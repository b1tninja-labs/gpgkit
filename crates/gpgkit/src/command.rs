//! Command framing (specification sections 7.1, 7.2, 7.4 and 7.7).
//!
//! No command is built with secure messaging.

use std::fmt;
use std::num::NonZeroU16;

use crate::key::{KeyRef, PrivateKey};
use crate::tlv::{self, Objects};
use crate::{
    APPLICATION_AID, AlgorithmAttributes, DataObject, ExtendedCapabilities, FrameError,
    Instruction, Kdf, KeyFingerprint, ParseError, PasswordFormat, PasswordStatus,
    SecureMessagingAlgorithm, TransferLimits,
};

/// The class byte: no secure messaging, last or only command of a chain.
const CLASS: u8 = 0x00;

/// The class byte: no secure messaging, not the last command of a chain.
const CLASS_CHAINED: u8 = 0x10;

/// The most data bytes a short and an extended length field name.
const SHORT_DATA: usize = 0xFF;
const EXTENDED_DATA: usize = 0xFFFF;

/// How the length fields of a command are coded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// One byte for each length: at most 255 bytes of data and 255 named expected bytes.
    Short,
    /// The extended fields: at most 65535 bytes of data. A card announces whether it accepts them.
    Extended,
}

/// How many bytes of answer a command asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Nothing,
    Maximum,
    Exactly(NonZeroU16),
}

/// One of the two user passwords and the admin password, as VERIFY addresses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Password {
    /// The user password, for computing a digital signature only.
    UserSigning,
    /// The user password, for the other operations.
    User,
    /// The admin password.
    Admin,
}

impl Password {
    const fn reference(self) -> u8 {
        match self {
            Self::UserSigning => 0x81,
            Self::User => 0x82,
            Self::Admin => 0x83,
        }
    }
}

/// The password that CHANGE REFERENCE DATA replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangeablePassword {
    /// The user password.
    User,
    /// The admin password.
    Admin,
}

/// What a maximum length of the password status bytes is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasswordKind {
    /// The user password.
    User,
    /// The resetting code.
    ResettingCode,
    /// The admin password.
    Admin,
}

impl fmt::Display for PasswordKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::User => "user password",
            Self::ResettingCode => "resetting code",
            Self::Admin => "admin password",
        })
    }
}

/// The passwords in a data field, one after the other: what each is and its length.
type Passwords = [Option<(PasswordKind, usize)>; 2];

/// The length of a PIN block of format 2.
const PIN_BLOCK: usize = 8;

/// Which instance of a data object SELECT DATA picks. Only the cardholder certificate has more than one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Occurrence {
    /// The first; for the certificate, that of the authentication key.
    First,
    /// The second; for the certificate, that of the decryption key.
    Second,
    /// The third; for the certificate, that of the signature key.
    Third,
}

/// An elementary file under the master file, outside the application, that GET DATA with the odd instruction byte
/// reads (sections 4.1.1, 4.1.3 and 7.2.6). Both are optional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElementaryFile {
    /// `EF.DIR`, which can declare the applications of the card.
    Directory,
    /// `EF.ATR/INFO`: the extended length information and the general feature management.
    AtrInfo,
}

impl ElementaryFile {
    /// The file identifier.
    #[must_use]
    pub const fn identifier(self) -> u16 {
        match self {
            Self::Directory => 0x2F00,
            Self::AtrInfo => 0x2F01,
        }
    }
}

/// The operation that MANAGE SECURITY ENVIRONMENT gives another key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssignableOperation {
    /// INTERNAL AUTHENTICATE.
    InternalAuthenticate,
    /// PSO: DECIPHER.
    Decipher,
}

/// A command to the `OpenPGP` application.
///
/// A command can hold a password, a key or a plain text, so its `Debug` output never shows the data field or its
/// length. [`Command::encode`] gives the bytes, and the caller then answers for them.
///
/// Before sending one, ask [`Command::consumes_retry`] and [`Command::destroys_key`].
#[derive(Clone, PartialEq, Eq)]
pub struct Command {
    instruction: Instruction,
    p1: u8,
    p2: u8,
    data: Vec<u8>,
    expect: Expect,
    passwords: Passwords,
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Command")
            .field("instruction", &self.instruction)
            .field("p1", &format_args!("{:02X}", self.p1))
            .field("p2", &format_args!("{:02X}", self.p2))
            .finish_non_exhaustive()
    }
}

impl Command {
    fn new(instruction: Instruction, p1: u8, p2: u8, data: Vec<u8>, expect: Expect) -> Self {
        Self {
            instruction,
            p1,
            p2,
            data,
            expect,
            passwords: [None; 2],
        }
    }

    fn with_passwords(mut self, passwords: Passwords) -> Self {
        self.passwords = passwords;
        self
    }

    /// A command addressed by a data object's tag, the high byte in `P1`.
    fn tagged(instruction: Instruction, object: DataObject, data: Vec<u8>, expect: Expect) -> Self {
        let [p1, p2] = object.tag().to_be_bytes();
        Self::new(instruction, p1, p2, data, expect)
    }

    /// SELECT of the `OpenPGP` application.
    #[must_use]
    pub fn select() -> Self {
        Self::new(
            Instruction::Select,
            0x04,
            0x00,
            APPLICATION_AID.to_vec(),
            Expect::Maximum,
        )
    }

    /// SELECT DATA: makes one instance of a data object the current one.
    ///
    /// # Errors
    ///
    /// [`FrameError::NotReadable`] for an object GET DATA does not give on its own, and [`FrameError::Occurrence`] for
    /// a later instance of anything but the cardholder certificate.
    pub fn select_data(object: DataObject, occurrence: Occurrence) -> Result<Self, FrameError> {
        if !readable(object) {
            return Err(FrameError::NotReadable(object));
        }
        if occurrence != Occurrence::First && object != DataObject::CardholderCertificate {
            return Err(FrameError::Occurrence);
        }
        let skip = match occurrence {
            Occurrence::First => 0x00,
            Occurrence::Second => 0x01,
            Occurrence::Third => 0x02,
        };
        let tag = object.tag().to_be_bytes();
        let tag = if tag[0] == 0 { &tag[1..] } else { &tag[..] };
        let list = tlv::encode(0x5C, tag)?;
        Ok(Self::new(
            Instruction::SelectData,
            skip,
            0x04,
            tlv::encode(0x60, &list)?,
            Expect::Maximum,
        ))
    }

    /// GET DATA.
    ///
    /// # Errors
    ///
    /// [`FrameError::NotReadable`] for an object the specification does not let GET DATA read on its own; most of
    /// those come inside a constructed object.
    pub fn get_data(object: DataObject) -> Result<Self, FrameError> {
        if !readable(object) {
            return Err(FrameError::NotReadable(object));
        }
        Ok(Self::tagged(
            Instruction::GetData,
            object,
            Vec::new(),
            Expect::Maximum,
        ))
    }

    /// GET DATA with the odd instruction byte: all data objects of a file at once, with an empty tag list. It is the one
    /// form the specification gives for this instruction.
    ///
    /// A card that indicates data object handling for the file (the card service data of the historical bytes, section
    /// 6.2) should answer it directly after a reset, without a selection. The answer is not parsed here.
    #[must_use]
    pub fn get_file_data(file: ElementaryFile) -> Self {
        let [p1, p2] = file.identifier().to_be_bytes();
        // A general reference: the tag list 5C, of no tags.
        Self::new(
            Instruction::GetDataOdd,
            p1,
            p2,
            vec![0x5C, 0x00],
            Expect::Maximum,
        )
    }

    /// GET NEXT DATA for the cardholder certificate, the one object the specification defines it for.
    #[must_use]
    pub fn get_next_certificate() -> Self {
        Self::tagged(
            Instruction::GetNextData,
            DataObject::CardholderCertificate,
            Vec::new(),
            Expect::Maximum,
        )
    }

    /// PUT DATA. An empty value deletes the content of an object of variable length.
    ///
    /// The length is checked where the specification fixes it. The coding is checked for the key derivation function
    /// object and the secure messaging key container, with or without their own tag and length, and for no other object.
    /// The maximum lengths a card announces for itself are checked by [`Command::frame`].
    ///
    /// Writing algorithm attributes, the AES key or a secure messaging key replaces or removes a key: see
    /// [`Command::destroys_key`].
    ///
    /// # Errors
    ///
    /// [`FrameError::NotWritable`] for an object the specification does not list for PUT DATA with a value (the
    /// extended header list is written by [`Command::import_key`]), [`FrameError::ValueLength`] for a value of a
    /// length the specification does not allow and [`FrameError::Content`] for a key derivation function object that
    /// [`Kdf::parse`] refuses or a key container that is not one `D1` and one `D2` of 0, 16 or 32 bytes.
    pub fn put_data(object: DataObject, value: &[u8]) -> Result<Self, FrameError> {
        if !writable(object) {
            return Err(FrameError::NotWritable(object));
        }
        if !allowed_length(object, value) {
            return Err(FrameError::ValueLength(object));
        }
        check_content(object, value)?;
        Ok(Self::tagged(
            Instruction::PutData,
            object,
            value.to_vec(),
            Expect::Nothing,
        ))
    }

    /// PUT DATA of the fingerprint of a key in the card (`C7` to `C9`).
    ///
    /// # Errors
    ///
    /// [`FrameError::ValueLength`] for a version 6 fingerprint, which a card has no room for.
    pub fn put_fingerprint(key: KeyRef, fingerprint: &KeyFingerprint) -> Result<Self, FrameError> {
        let object = match key {
            KeyRef::Signature => DataObject::FingerprintSignature,
            KeyRef::Decryption => DataObject::FingerprintDecryption,
            KeyRef::Authentication => DataObject::FingerprintAuthentication,
        };
        Self::put_data(object, fingerprint.as_bytes())
    }

    /// PUT DATA of the generation time of a key (`CE` to `D0`): the creation time its fingerprint was computed with.
    #[must_use]
    pub fn put_generation_time(key: KeyRef, created: u32) -> Self {
        let object = match key {
            KeyRef::Signature => DataObject::GenerationTimeSignature,
            KeyRef::Decryption => DataObject::GenerationTimeDecryption,
            KeyRef::Authentication => DataObject::GenerationTimeAuthentication,
        };
        Self::tagged(
            Instruction::PutData,
            object,
            created.to_be_bytes().to_vec(),
            Expect::Nothing,
        )
    }

    /// PUT DATA with the odd instruction byte: imports a private key, replacing the one in its place.
    ///
    /// The parts are checked against the card's algorithm attributes for this key: which parts there are and, for RSA
    /// and for the curves of the specification's annex, their lengths. Nothing is checked for an algorithm the
    /// specification does not describe, nor any length for a curve its annex does not list.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] for an empty part, [`FrameError::KeyForm`] for parts other than the attributes ask for,
    /// [`FrameError::PartLength`] for a part of a wrong length and [`FrameError::TooLong`] for more than a length
    /// field holds.
    pub fn import_key(
        key: KeyRef,
        private: &PrivateKey<'_>,
        attributes: &AlgorithmAttributes<'_>,
    ) -> Result<Self, FrameError> {
        private.check(attributes)?;
        Ok(Self::new(
            Instruction::PutDataOdd,
            0x3F,
            0xFF,
            private.header_list(key)?,
            Expect::Nothing,
        ))
    }

    /// VERIFY with a password. A wrong one uses up a try.
    ///
    /// The bytes are sent as given: a derived value or a PIN block is for the caller to make.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] for no bytes, which would ask for the status instead.
    pub fn verify(password: Password, value: &[u8]) -> Result<Self, FrameError> {
        let kind = match password {
            Password::UserSigning | Password::User => PasswordKind::User,
            Password::Admin => PasswordKind::Admin,
        };
        Ok(Self::new(
            Instruction::Verify,
            0x00,
            password.reference(),
            joined(&[value])?,
            Expect::Nothing,
        )
        .with_passwords([Some((kind, value.len())), None]))
    }

    /// VERIFY without data: asks whether a password is verified and, if not, how many tries are left.
    #[must_use]
    pub fn password_status(password: Password) -> Self {
        Self::new(
            Instruction::Verify,
            0x00,
            password.reference(),
            Vec::new(),
            Expect::Nothing,
        )
    }

    /// VERIFY that sets a password back to not verified.
    #[must_use]
    pub fn reset_verification(password: Password) -> Self {
        Self::new(
            Instruction::Verify,
            0xFF,
            password.reference(),
            Vec::new(),
            Expect::Nothing,
        )
    }

    /// CHANGE REFERENCE DATA: the old password followed by the new one. A wrong old one uses up a try.
    ///
    /// The minimum length of the new one is checked by [`Command::frame`], not here.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] if either is empty.
    pub fn change_password(
        password: ChangeablePassword,
        old: &[u8],
        new: &[u8],
    ) -> Result<Self, FrameError> {
        let (reference, kind) = match password {
            ChangeablePassword::User => (0x81, PasswordKind::User),
            ChangeablePassword::Admin => (0x83, PasswordKind::Admin),
        };
        Ok(Self::new(
            Instruction::ChangeReferenceData,
            0x00,
            reference,
            joined(&[old, new])?,
            Expect::Nothing,
        )
        .with_passwords([Some((kind, old.len())), Some((kind, new.len()))]))
    }

    /// RESET RETRY COUNTER with the resetting code: sets a new user password. A wrong code uses up a try.
    ///
    /// The minimum length of the new password is checked by [`Command::frame`], not here.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] if either is empty.
    pub fn reset_retry_counter_with_code(code: &[u8], new: &[u8]) -> Result<Self, FrameError> {
        Ok(Self::new(
            Instruction::ResetRetryCounter,
            0x00,
            0x81,
            joined(&[code, new])?,
            Expect::Nothing,
        )
        .with_passwords([
            Some((PasswordKind::ResettingCode, code.len())),
            Some((PasswordKind::User, new.len())),
        ]))
    }

    /// RESET RETRY COUNTER after the admin password was verified: sets a new user password.
    ///
    /// The minimum length of the new password is checked by [`Command::frame`], not here.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] if it is empty.
    pub fn reset_retry_counter_as_admin(new: &[u8]) -> Result<Self, FrameError> {
        Ok(Self::new(
            Instruction::ResetRetryCounter,
            0x02,
            0x81,
            joined(&[new])?,
            Expect::Nothing,
        )
        .with_passwords([Some((PasswordKind::User, new.len())), None]))
    }

    /// GENERATE ASYMMETRIC KEY PAIR: makes a new key in the card, replacing the one in its place.
    #[must_use]
    pub fn generate_key(key: KeyRef) -> Self {
        Self::new(
            Instruction::GenerateAsymmetricKeyPair,
            0x80,
            0x00,
            key.template().to_vec(),
            Expect::Maximum,
        )
    }

    /// GENERATE ASYMMETRIC KEY PAIR in its reading form: the public key of a key already in the card.
    #[must_use]
    pub fn read_public_key(key: KeyRef) -> Self {
        Self::new(
            Instruction::GenerateAsymmetricKeyPair,
            0x81,
            0x00,
            key.template().to_vec(),
            Expect::Maximum,
        )
    }

    fn security_operation(p1: u8, p2: u8, data: Vec<u8>) -> Self {
        Self::new(
            Instruction::PerformSecurityOperation,
            p1,
            p2,
            data,
            Expect::Maximum,
        )
    }

    /// PSO: COMPUTE DIGITAL SIGNATURE over a `DigestInfo` (RSA) or a hash value (elliptic curves).
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] for no input.
    pub fn sign(input: &[u8]) -> Result<Self, FrameError> {
        Ok(Self::security_operation(0x9E, 0x9A, joined(&[input])?))
    }

    /// PSO: DECIPHER of an RSA cryptogram.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] for no cryptogram.
    pub fn decipher_rsa(cryptogram: &[u8]) -> Result<Self, FrameError> {
        nonempty(cryptogram)?;
        let data = joined(&[&[0x00], cryptogram])?;
        Ok(Self::security_operation(0x80, 0x86, data))
    }

    /// PSO: DECIPHER with the card's AES key.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] for no cryptogram and [`FrameError::BlockLength`] unless it is whole AES blocks.
    pub fn decipher_aes(cryptogram: &[u8]) -> Result<Self, FrameError> {
        whole_blocks(cryptogram)?;
        let data = joined(&[&[0x02], cryptogram])?;
        Ok(Self::security_operation(0x80, 0x86, data))
    }

    /// PSO: DECIPHER for ECDH: the other party's public point, coded as its curve requires.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] for no point and [`FrameError::TooLong`] for more than a length field holds.
    pub fn ecdh(external_public_key: &[u8]) -> Result<Self, FrameError> {
        nonempty(external_public_key)?;
        let point = tlv::encode(0x86, external_public_key)?;
        let public = tlv::encode(0x7F49, &point)?;
        Ok(Self::security_operation(
            0x80,
            0x86,
            tlv::encode(0xA6, &public)?,
        ))
    }

    /// PSO: ENCIPHER with the card's AES key.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] for no plain text and [`FrameError::BlockLength`] unless it is whole AES blocks.
    pub fn encipher_aes(plain: &[u8]) -> Result<Self, FrameError> {
        whole_blocks(plain)?;
        Ok(Self::security_operation(0x86, 0x80, plain.to_vec()))
    }

    /// INTERNAL AUTHENTICATE over the authentication input.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] for no input.
    pub fn internal_authenticate(input: &[u8]) -> Result<Self, FrameError> {
        Ok(Self::new(
            Instruction::InternalAuthenticate,
            0x00,
            0x00,
            joined(&[input])?,
            Expect::Maximum,
        ))
    }

    /// MANAGE SECURITY ENVIRONMENT: which key an operation uses until the next SELECT or reset.
    ///
    /// # Errors
    ///
    /// [`FrameError::NotAssignable`] for the signature key.
    pub fn assign_key(operation: AssignableOperation, key: KeyRef) -> Result<Self, FrameError> {
        if key == KeyRef::Signature {
            return Err(FrameError::NotAssignable);
        }
        let p2 = match operation {
            AssignableOperation::InternalAuthenticate => 0xA4,
            AssignableOperation::Decipher => 0xB8,
        };
        Ok(Self::new(
            Instruction::ManageSecurityEnvironment,
            0x41,
            p2,
            tlv::encode(0x83, &[key.number()])?,
            Expect::Nothing,
        ))
    }

    /// GET RESPONSE, after a status word said that this many bytes are left; 0 asks for as many as there can be.
    #[must_use]
    pub fn get_response(remaining: u8) -> Self {
        let expect = NonZeroU16::new(remaining.into()).map_or(Expect::Maximum, Expect::Exactly);
        Self::new(Instruction::GetResponse, 0x00, 0x00, Vec::new(), expect)
    }

    /// GET CHALLENGE: random bytes from the card. More than 255 needs [`Encoding::Extended`].
    #[must_use]
    pub fn get_challenge(length: NonZeroU16) -> Self {
        Self::new(
            Instruction::GetChallenge,
            0x00,
            0x00,
            Vec::new(),
            Expect::Exactly(length),
        )
    }

    /// TERMINATE DF: puts the application into the termination state, from which ACTIVATE FILE erases it.
    #[must_use]
    pub fn terminate() -> Self {
        Self::new(
            Instruction::TerminateDf,
            0x00,
            0x00,
            Vec::new(),
            Expect::Nothing,
        )
    }

    /// ACTIVATE FILE: on a terminated application, resets every key, password and data object.
    #[must_use]
    pub fn activate() -> Self {
        Self::new(
            Instruction::ActivateFile,
            0x00,
            0x00,
            Vec::new(),
            Expect::Nothing,
        )
    }

    /// The instruction.
    #[must_use]
    pub const fn instruction(&self) -> Instruction {
        self.instruction
    }

    /// Whether sending this can use up one of the tries of a password or of the resetting code.
    #[must_use]
    pub fn consumes_retry(&self) -> bool {
        match self.instruction {
            Instruction::Verify => !self.data.is_empty(),
            Instruction::ChangeReferenceData => true,
            // With P1 = 02 the admin password was verified before, and nothing is compared here.
            Instruction::ResetRetryCounter => self.p1 == 0x00,
            _ => false,
        }
    }

    /// Whether sending this can destroy or replace a key in the card, or is a step to erasing them.
    #[must_use]
    pub fn destroys_key(&self) -> bool {
        match self.instruction {
            Instruction::GenerateAsymmetricKeyPair => self.p1 == 0x80,
            Instruction::PutDataOdd | Instruction::TerminateDf | Instruction::ActivateFile => true,
            Instruction::PutData => holds_or_governs_a_key(u16::from_be_bytes([self.p1, self.p2])),
            _ => false,
        }
    }

    /// The command as bytes: class, instruction, both parameters, then the length fields and data there are.
    ///
    /// This is always one command; [`Command::frame`] splits long data for a card that takes a chain and checks the
    /// lengths a card announces, which this does not.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLong`] if the data or the expected length does not fit the chosen [`Encoding`].
    pub fn encode(&self, encoding: Encoding) -> Result<Vec<u8>, FrameError> {
        self.write(CLASS, &self.data, self.expect, encoding)
    }

    /// The command as the card takes it: one command, or a chain to be sent in this order. Stop a chain at the first
    /// status word that is not success.
    ///
    /// One short command is used if the data and the expected length fit it, else one command with extended length
    /// fields if the card takes them, else a chain if the card takes one. No command is longer than the card's
    /// reported maximum. Only the last command of a chain asks for an answer.
    ///
    /// The bytes are as secret as the data, and their `Debug` output shows them.
    ///
    /// The maximum lengths that are in the limits are checked first: of an object written with PUT DATA, of each
    /// password and resetting code and of a challenge. So are the two secure messaging keys, whose length the announced
    /// algorithm fixes. A new password of CHANGE REFERENCE DATA or RESET RETRY COUNTER has at least 6 bytes for the
    /// user and 8 for the admin (sections 4.3.1, 7.2.3 and 7.2.4), whatever the limits hold.
    ///
    /// # Errors
    ///
    /// [`FrameError::ObjectTooLong`], [`FrameError::PasswordTooLong`], [`FrameError::PinBlockLength`],
    /// [`FrameError::ChallengeTooLong`] or [`FrameError::ValueLength`] for what the card's announcements rule out,
    /// [`FrameError::PasswordTooShort`] for a new password under its minimum and [`FrameError::TooLong`] if the card
    /// takes neither form of the command.
    pub fn frame(&self, limits: &TransferLimits) -> Result<Vec<Vec<u8>>, FrameError> {
        if let Some(capabilities) = limits.capabilities {
            self.check_capabilities(&capabilities)?;
        }
        if let Some(status) = limits.password_status {
            self.check_passwords(&status)?;
        }
        self.check_new_password()?;
        let most = limits.max_command.map_or(usize::MAX, usize::from);
        let single = |encoding| {
            self.encode(encoding)
                .ok()
                .filter(|bytes| bytes.len() <= most)
        };
        if let Some(bytes) = single(Encoding::Short) {
            return Ok(vec![bytes]);
        }
        if limits.extended {
            if let Some(bytes) = single(Encoding::Extended) {
                return Ok(vec![bytes]);
            }
        }
        if !limits.chaining || self.data.is_empty() {
            return Err(FrameError::TooLong);
        }
        // For each form: the longest data field, the header with its length field and the expected length field.
        // Extended fields are worth their bytes only if a data field can then be longer than a short one.
        let (encoding, field, header, tail) = if limits.extended && most > 7 + SHORT_DATA {
            (Encoding::Extended, EXTENDED_DATA, 7, 2)
        } else {
            (Encoding::Short, SHORT_DATA, 5, 1)
        };
        let tail = if self.expect == Expect::Nothing {
            0
        } else {
            tail
        };
        let block = field.min(most.saturating_sub(header));
        let last = field.min(most.saturating_sub(header + tail));
        if last == 0 {
            return Err(FrameError::TooLong);
        }
        let mut rest = self.data.as_slice();
        let mut chain = Vec::new();
        while rest.len() > last {
            // The last command must still carry data.
            let (part, after) = rest.split_at(block.min(rest.len() - 1));
            chain.push(self.write(CLASS_CHAINED, part, Expect::Nothing, encoding)?);
            rest = after;
        }
        chain.push(self.write(CLASS, rest, self.expect, encoding)?);
        Ok(chain)
    }

    /// The object PUT DATA writes.
    fn written_object(&self) -> Option<DataObject> {
        if self.instruction != Instruction::PutData {
            return None;
        }
        DataObject::from_tag(u16::from_be_bytes([self.p1, self.p2]))
    }

    /// The lengths the extended capabilities announce (section 4.4.3.7).
    fn check_capabilities(&self, capabilities: &ExtendedCapabilities) -> Result<(), FrameError> {
        use DataObject as D;
        if self.instruction == Instruction::GetChallenge {
            let max = capabilities.max_challenge;
            if matches!(self.expect, Expect::Exactly(length) if length.get() > max) {
                return Err(FrameError::ChallengeTooLong { max });
            }
        }
        let Some(object) = self.written_object() else {
            return Ok(());
        };
        let max = match object {
            D::CardholderCertificate => capabilities.max_certificate,
            D::PrivateUse1
            | D::PrivateUse2
            | D::PrivateUse3
            | D::PrivateUse4
            | D::LoginData
            | D::Url
            | D::AlgorithmAttributesSignature
            | D::AlgorithmAttributesDecryption
            | D::AlgorithmAttributesAuthentication
            | D::Kdf => capabilities.max_special_object,
            D::SecureMessagingEncryptionKey | D::SecureMessagingMacKey | D::SecureMessagingKeys => {
                return self.check_messaging_keys(object, capabilities);
            }
            _ => return Ok(()),
        };
        if self.data.len() > usize::from(max) {
            return Err(FrameError::ObjectTooLong { object, max });
        }
        Ok(())
    }

    /// A secure messaging key, if there is one in the value, has the length of the announced algorithm (section 4.4.2).
    fn check_messaging_keys(
        &self,
        object: DataObject,
        capabilities: &ExtendedCapabilities,
    ) -> Result<(), FrameError> {
        let length = match capabilities.secure_messaging_algorithm {
            SecureMessagingAlgorithm::Aes128 => 16,
            SecureMessagingAlgorithm::Aes256 => 32,
            _ => return Ok(()),
        };
        let fits = |key: &[u8]| key.is_empty() || key.len() == length;
        let all_fit = if object != DataObject::SecureMessagingKeys {
            fits(&self.data)
        } else if self.data.is_empty() {
            true
        } else {
            messaging_keys(&self.data)
                .map_err(|error| FrameError::Content(object, error))?
                .into_iter()
                .all(fits)
        };
        if !all_fit {
            return Err(FrameError::ValueLength(object));
        }
        Ok(())
    }

    /// The maximum lengths and the format of the password status bytes (sections 4.3 and 7.2.2 to 7.2.4). The resetting
    /// code has the format of the user password.
    fn check_passwords(&self, status: &PasswordStatus) -> Result<(), FrameError> {
        // PUT DATA of the resetting code; no bytes remove it.
        let written = (self.written_object() == Some(DataObject::ResettingCode)
            && !self.data.is_empty())
        .then_some((PasswordKind::ResettingCode, self.data.len()));
        for (kind, length) in self.passwords.into_iter().chain([written]).flatten() {
            let (format, max) = match kind {
                PasswordKind::User => (status.user_format, status.user_max_length),
                PasswordKind::ResettingCode => {
                    (status.user_format, status.resetting_code_max_length)
                }
                PasswordKind::Admin => (status.admin_format, status.admin_max_length),
            };
            match format {
                PasswordFormat::PinBlock2 if length != PIN_BLOCK => {
                    return Err(FrameError::PinBlockLength(kind));
                }
                PasswordFormat::Utf8OrDerived if length > usize::from(max) => {
                    return Err(FrameError::PasswordTooLong { kind, max });
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The minimum length of a new password (sections 4.3.1, 7.2.3 and 7.2.4). The text counts characters or digits; a
    /// character is at least a byte, and a PIN block or a derived value is longer than either minimum.
    fn check_new_password(&self) -> Result<(), FrameError> {
        if !matches!(
            self.instruction,
            Instruction::ChangeReferenceData | Instruction::ResetRetryCounter
        ) {
            return Ok(());
        }
        // The new password ends the data field of both.
        let Some((kind, length)) = self.passwords.into_iter().flatten().last() else {
            return Ok(());
        };
        let min = match kind {
            PasswordKind::User => 6,
            PasswordKind::ResettingCode | PasswordKind::Admin => 8,
        };
        if length < usize::from(min) {
            return Err(FrameError::PasswordTooShort { kind, min });
        }
        Ok(())
    }

    fn write(
        &self,
        class: u8,
        data: &[u8],
        expect: Expect,
        encoding: Encoding,
    ) -> Result<Vec<u8>, FrameError> {
        let mut out = vec![class, self.instruction.code(), self.p1, self.p2];
        match encoding {
            Encoding::Short => {
                if !data.is_empty() {
                    out.push(u8::try_from(data.len()).map_err(|_| FrameError::TooLong)?);
                    out.extend_from_slice(data);
                }
                match expect {
                    Expect::Nothing => {}
                    Expect::Maximum => out.push(0x00),
                    Expect::Exactly(length) => {
                        out.push(u8::try_from(length.get()).map_err(|_| FrameError::TooLong)?);
                    }
                }
            }
            Encoding::Extended => {
                if !data.is_empty() {
                    let length = u16::try_from(data.len()).map_err(|_| FrameError::TooLong)?;
                    out.push(0x00);
                    out.extend_from_slice(&length.to_be_bytes());
                    out.extend_from_slice(data);
                }
                let expected = match expect {
                    Expect::Nothing => None,
                    Expect::Maximum => Some(0),
                    Expect::Exactly(length) => Some(length.get()),
                };
                if let Some(expected) = expected {
                    // Without a data field the leading zero byte has not been written yet.
                    if data.is_empty() {
                        out.push(0x00);
                    }
                    out.extend_from_slice(&expected.to_be_bytes());
                }
            }
        }
        Ok(out)
    }
}

/// The objects section 4.4.1 lets GET DATA read on their own.
pub(crate) const fn readable(object: DataObject) -> bool {
    use DataObject as D;
    matches!(
        object,
        D::PrivateUse1
            | D::PrivateUse2
            | D::PrivateUse3
            | D::PrivateUse4
            | D::ApplicationIdentifier
            | D::LoginData
            | D::Url
            | D::HistoricalBytes
            | D::CardholderRelatedData
            | D::ApplicationRelatedData
            | D::ExtendedLengthInformation
            | D::GeneralFeatureManagement
            | D::PasswordStatus
            | D::KeyInformation
            | D::UserInteractionSignature
            | D::UserInteractionDecryption
            | D::UserInteractionAuthentication
            | D::SecuritySupportTemplate
            | D::CardholderCertificate
            | D::Kdf
            | D::AlgorithmInformation
            | D::SecureMessagingCertificate
    )
}

/// The objects section 4.4.2 lists for PUT DATA, without the extended header list.
pub(crate) const fn writable(object: DataObject) -> bool {
    use DataObject as D;
    matches!(
        object,
        D::PrivateUse1
            | D::PrivateUse2
            | D::PrivateUse3
            | D::PrivateUse4
            | D::Name
            | D::LoginData
            | D::LanguagePreferences
            | D::Sex
            | D::Url
            | D::CardholderCertificate
            | D::AlgorithmAttributesSignature
            | D::AlgorithmAttributesDecryption
            | D::AlgorithmAttributesAuthentication
            | D::PasswordStatus
            | D::FingerprintSignature
            | D::FingerprintDecryption
            | D::FingerprintAuthentication
            | D::CaFingerprint1
            | D::CaFingerprint2
            | D::CaFingerprint3
            | D::GenerationTimeSignature
            | D::GenerationTimeDecryption
            | D::GenerationTimeAuthentication
            | D::SecureMessagingEncryptionKey
            | D::SecureMessagingMacKey
            | D::ResettingCode
            | D::AesKey
            | D::UserInteractionSignature
            | D::UserInteractionDecryption
            | D::UserInteractionAuthentication
            | D::SecureMessagingKeys
            | D::Kdf
            | D::SecureMessagingCertificate
    )
}

/// Whether PUT DATA takes a value of this length (sections 4.4.2, 4.4.3.3 to 4.4.3.6 and 4.4.3.9). Objects whose
/// length the specification leaves open, or to the card, pass.
fn allowed_length(object: DataObject, value: &[u8]) -> bool {
    use DataObject as D;
    let length = value.len();
    match object {
        D::Name => length <= 39,
        D::LanguagePreferences => length <= 8 && length % 2 == 0,
        D::Sex => length == 1,
        D::PasswordStatus => length == 1 || length == 4,
        D::FingerprintSignature
        | D::FingerprintDecryption
        | D::FingerprintAuthentication
        | D::CaFingerprint1
        | D::CaFingerprint2
        | D::CaFingerprint3 => length == 20,
        D::GenerationTimeSignature
        | D::GenerationTimeDecryption
        | D::GenerationTimeAuthentication => length == 4,
        D::SecureMessagingEncryptionKey | D::SecureMessagingMacKey | D::AesKey => {
            matches!(length, 0 | 16 | 32)
        }
        D::ResettingCode => length == 0 || length >= 8,
        D::UserInteractionSignature
        | D::UserInteractionDecryption
        | D::UserInteractionAuthentication => length == 2,
        // RSA attributes are the algorithm identifier and five bytes.
        D::AlgorithmAttributesSignature
        | D::AlgorithmAttributesDecryption
        | D::AlgorithmAttributesAuthentication => value.first() != Some(&0x01) || length == 6,
        _ => true,
    }
}

/// The structure of the two constructed objects that PUT DATA takes and the specification describes. No bytes delete
/// the content.
fn check_content(object: DataObject, value: &[u8]) -> Result<(), FrameError> {
    if value.is_empty() {
        return Ok(());
    }
    let checked = match object {
        DataObject::Kdf => Kdf::parse(value).map(drop),
        DataObject::SecureMessagingKeys => messaging_keys(value).map(drop),
        _ => Ok(()),
    };
    checked.map_err(|error| FrameError::Content(object, error))
}

/// The two keys in the container `F4`: one `D1` and one `D2`, each of 0, 16 or 32 bytes, and nothing else.
fn messaging_keys(value: &[u8]) -> Result<[&[u8]; 2], ParseError> {
    const CONTAINER: u16 = 0x00F4;
    let objects = Objects::parse(tlv::unwrap(CONTAINER, value)?)?;
    let key = |tag| {
        let key = objects.get(tag)?.ok_or(ParseError::Missing(tag))?;
        if !matches!(key.len(), 0 | 16 | 32) {
            return Err(ParseError::Length(tag));
        }
        Ok(key)
    };
    let keys = [key(0x00D1)?, key(0x00D2)?];
    if objects.iter().count() != keys.len() {
        return Err(ParseError::Value(CONTAINER));
    }
    Ok(keys)
}

/// Whether writing the object with this tag replaces or removes a key.
const fn holds_or_governs_a_key(tag: u16) -> bool {
    use DataObject as D;
    matches!(
        DataObject::from_tag(tag),
        Some(
            D::AlgorithmAttributesSignature
                | D::AlgorithmAttributesDecryption
                | D::AlgorithmAttributesAuthentication
                | D::SecureMessagingEncryptionKey
                | D::SecureMessagingMacKey
                | D::SecureMessagingKeys
                | D::AesKey
        )
    )
}

fn nonempty(bytes: &[u8]) -> Result<(), FrameError> {
    if bytes.is_empty() {
        return Err(FrameError::Empty);
    }
    Ok(())
}

/// The parts one after another; none may be empty.
fn joined(parts: &[&[u8]]) -> Result<Vec<u8>, FrameError> {
    for part in parts {
        nonempty(part)?;
    }
    Ok(parts.concat())
}

fn whole_blocks(bytes: &[u8]) -> Result<(), FrameError> {
    nonempty(bytes)?;
    if bytes.len() % 16 != 0 {
        return Err(FrameError::BlockLength);
    }
    Ok(())
}
