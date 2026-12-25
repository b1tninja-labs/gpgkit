//! Command framing (specification sections 7.1, 7.2 and 7.4).
//!
//! Every command is built with the class byte for no secure messaging and no chaining.

use std::fmt;
use std::num::NonZeroU16;

use crate::key::{KeyRef, PrivateKey};
use crate::tlv;
use crate::{APPLICATION_AID, DataObject, FrameError, Instruction};

/// The class byte: no secure messaging, last or only command of a chain.
const CLASS: u8 = 0x00;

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
        }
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
    /// The value's length and coding are not checked. Writing algorithm attributes, the AES key or a secure
    /// messaging key replaces or removes a key: see [`Command::destroys_key`].
    ///
    /// # Errors
    ///
    /// [`FrameError::NotWritable`] for an object the specification does not list for PUT DATA with a value. The
    /// extended header list is written by [`Command::import_key`].
    pub fn put_data(object: DataObject, value: &[u8]) -> Result<Self, FrameError> {
        if !writable(object) {
            return Err(FrameError::NotWritable(object));
        }
        Ok(Self::tagged(
            Instruction::PutData,
            object,
            value.to_vec(),
            Expect::Nothing,
        ))
    }

    /// PUT DATA with the odd instruction byte: imports a private key, replacing the one in its place.
    ///
    /// The lengths of the parts are not checked against the card's algorithm attributes.
    ///
    /// # Errors
    ///
    /// [`FrameError::Empty`] for an empty part and [`FrameError::TooLong`] for more than a length field holds.
    pub fn import_key(key: KeyRef, private: &PrivateKey<'_>) -> Result<Self, FrameError> {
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
        Ok(Self::new(
            Instruction::Verify,
            0x00,
            password.reference(),
            joined(&[value])?,
            Expect::Nothing,
        ))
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
    /// # Errors
    ///
    /// [`FrameError::Empty`] if either is empty.
    pub fn change_password(
        password: ChangeablePassword,
        old: &[u8],
        new: &[u8],
    ) -> Result<Self, FrameError> {
        let reference = match password {
            ChangeablePassword::User => 0x81,
            ChangeablePassword::Admin => 0x83,
        };
        Ok(Self::new(
            Instruction::ChangeReferenceData,
            0x00,
            reference,
            joined(&[old, new])?,
            Expect::Nothing,
        ))
    }

    /// RESET RETRY COUNTER with the resetting code: sets a new user password. A wrong code uses up a try.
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
        ))
    }

    /// RESET RETRY COUNTER after the admin password was verified: sets a new user password.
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
        ))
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
    /// # Errors
    ///
    /// [`FrameError::TooLong`] if the data or the expected length does not fit the chosen [`Encoding`]. Command
    /// chaining is not built.
    pub fn encode(&self, encoding: Encoding) -> Result<Vec<u8>, FrameError> {
        let mut out = vec![CLASS, self.instruction.code(), self.p1, self.p2];
        match encoding {
            Encoding::Short => {
                if !self.data.is_empty() {
                    out.push(u8::try_from(self.data.len()).map_err(|_| FrameError::TooLong)?);
                    out.extend_from_slice(&self.data);
                }
                match self.expect {
                    Expect::Nothing => {}
                    Expect::Maximum => out.push(0x00),
                    Expect::Exactly(length) => {
                        out.push(u8::try_from(length.get()).map_err(|_| FrameError::TooLong)?);
                    }
                }
            }
            Encoding::Extended => {
                if !self.data.is_empty() {
                    let length = u16::try_from(self.data.len()).map_err(|_| FrameError::TooLong)?;
                    out.push(0x00);
                    out.extend_from_slice(&length.to_be_bytes());
                    out.extend_from_slice(&self.data);
                }
                let expected = match self.expect {
                    Expect::Nothing => None,
                    Expect::Maximum => Some(0),
                    Expect::Exactly(length) => Some(length.get()),
                };
                if let Some(expected) = expected {
                    // Without a data field the leading zero byte has not been written yet.
                    if self.data.is_empty() {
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
