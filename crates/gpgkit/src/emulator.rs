//! An emulated `OpenPGP` card held in memory (specification chapters 5 to 7).
//!
//! It stands in for a card in tests. It does no cryptography: it keeps no private or AES key, only that there is
//! one, and refuses with [`NeedsCryptography`] what only a key could answer, unless a test staged the answer. Where the
//! specification does not settle a behaviour, the choice is listed in `docs/sources.md`.

mod apdu;
mod keys;
mod objects;
mod password;

use std::error::Error;
use std::fmt;

use self::apdu::Apdu;
use self::keys::Keys;
use self::objects::Objects;
use self::password::Passwords;
use crate::{APPLICATION_AID, DataObject, Instruction, KeyRef, PublicKey, Status};

/// The longest command and the longest answer, status word included, that the card announces.
const MAX_APDU: u16 = 2048;
/// The most data a chain may add up to: what an extended length field can say.
const MAX_CHAINED: usize = 0xFFFF;

/// An operation the emulated card does not do, because it takes real cryptography or randomness.
///
/// The card checks what it can first (selection, passwords, the presence of a key), so this means a real card would
/// have gone on to compute an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NeedsCryptography {
    /// Making a key pair, without a public key staged by [`EmulatedCard::stage_generated_key`].
    KeyGeneration,
    /// The public key of a key imported without it.
    PublicKeyDerivation,
    /// PSO: COMPUTE DIGITAL SIGNATURE, without an answer staged by [`EmulatedCard::stage_signature`].
    Signature,
    /// PSO: DECIPHER.
    Decipherment,
    /// PSO: ENCIPHER.
    Encipherment,
    /// INTERNAL AUTHENTICATE, without an answer staged by [`EmulatedCard::stage_authentication`].
    Authentication,
}

impl fmt::Display for NeedsCryptography {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let operation = match self {
            Self::KeyGeneration => "key generation",
            Self::PublicKeyDerivation => "deriving a public key",
            Self::Signature => "signing",
            Self::Decipherment => "deciphering",
            Self::Encipherment => "enciphering",
            Self::Authentication => "authentication",
        };
        write!(f, "the emulated card does not do {operation}")
    }
}

impl Error for NeedsCryptography {}

/// A public key offered to [`EmulatedCard::stage_generated_key`] that the key's algorithm attributes do not allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyDoesNotFit;

impl fmt::Display for KeyDoesNotFit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the public key does not fit the algorithm attributes")
    }
}

impl Error for KeyDoesNotFit {}

/// Why a command ends without success.
#[derive(Debug, Clone, Copy)]
enum Stop {
    /// The card answers with this status word.
    Status(Status),
    /// The card cannot answer at all.
    Crypto(NeedsCryptography),
}

impl From<Status> for Stop {
    fn from(status: Status) -> Self {
        Self::Status(status)
    }
}

impl From<NeedsCryptography> for Stop {
    fn from(refusal: NeedsCryptography) -> Self {
        Self::Crypto(refusal)
    }
}

/// The data field of a successful answer.
type Outcome = Result<Vec<u8>, Stop>;

/// The commands of a chain received so far (section 7.7).
struct Chain {
    instruction: u8,
    p1: u8,
    p2: u8,
    data: Vec<u8>,
}

impl Chain {
    /// Whether this command carries on the chain: the same instruction and parameter bytes.
    fn continues_with(&self, apdu: &Apdu<'_>) -> bool {
        (self.instruction, self.p1, self.p2) == (apdu.instruction, apdu.p1, apdu.p2)
    }
}

/// What a reset of the card or a SELECT forgets.
#[derive(Default)]
struct Session {
    selected: bool,
    /// Whether PW1 (`81`), PW1 (`82`) and PW3 (`83`) are verified.
    verified: [bool; 3],
    /// The current data object and which instance of it.
    current: Option<(DataObject, usize)>,
    /// What is left of an answer, for GET RESPONSE.
    pending: Vec<u8>,
    /// A chain that waits for its next command.
    chain: Option<Chain>,
    /// The keys MANAGE SECURITY ENVIRONMENT gave to PSO: DECIPHER and INTERNAL AUTHENTICATE.
    decipher_key: Option<KeyRef>,
    authenticate_key: Option<KeyRef>,
}

/// Everything ACTIVATE FILE sets back after a termination.
#[derive(Default)]
struct Contents {
    passwords: Passwords,
    keys: Keys,
    objects: Objects,
}

/// An emulated `OpenPGP` card, in memory only.
///
/// It says what it is: its application identifier carries the manufacturer [`EmulatedCard::MANUFACTURER`], which the
/// specification reserves for test purposes, and the serial number [`EmulatedCard::SERIAL`], the letters `EMUL`.
///
/// It starts with the default passwords of the specification (section 4.3.1). It is not a place for a real secret: it
/// does not wipe the passwords it holds from memory. Its `Debug` output shows none of its content.
#[derive(Default)]
pub struct EmulatedCard {
    session: Session,
    contents: Contents,
    terminated: bool,
}

impl fmt::Debug for EmulatedCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmulatedCard")
            .field("selected", &self.session.selected)
            .field("terminated", &self.terminated)
            .finish_non_exhaustive()
    }
}

impl EmulatedCard {
    /// The manufacturer in the application identifier: one of the two values reserved for test purposes.
    pub const MANUFACTURER: u16 = 0xFFFF;
    /// The serial number in the application identifier.
    pub const SERIAL: u32 = u32::from_be_bytes(*b"EMUL");

    /// A card as delivered: default passwords, no keys, empty data objects, nothing selected.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets the card, as removing and inserting it would: nothing is selected or verified.
    pub fn reset(&mut self) {
        self.session = Session::default();
    }

    /// Gives the card the public key that the next GENERATE ASYMMETRIC KEY PAIR of this key is to answer with.
    ///
    /// The card cannot make a key pair, so without this it refuses to. The bytes need not belong to any private key.
    ///
    /// # Errors
    ///
    /// [`KeyDoesNotFit`] unless the key has the kind and lengths of the current algorithm attributes.
    pub fn stage_generated_key(
        &mut self,
        key: KeyRef,
        public: PublicKey<'_>,
    ) -> Result<(), KeyDoesNotFit> {
        self.contents.keys.stage(key, public)
    }

    /// Gives the card the answer of the next PSO: COMPUTE DIGITAL SIGNATURE that it accepts.
    ///
    /// The card cannot sign, so without this it refuses to. The bytes are given back as they are and need not be a
    /// signature of anything. The card treats the command as a real card would: a command it refuses gets a status word
    /// and leaves the answer staged, and one it accepts counts in the signature counter and uses the answer up. Staging
    /// again replaces the answer; ACTIVATE FILE after a termination drops it.
    pub fn stage_signature(&mut self, signature: &[u8]) {
        self.contents.keys.staged_signature = Some(signature.to_vec());
    }

    /// Gives the card the answer of the next INTERNAL AUTHENTICATE that it accepts.
    ///
    /// As [`EmulatedCard::stage_signature`], but this command does not count in the signature counter.
    pub fn stage_authentication(&mut self, signature: &[u8]) {
        self.contents.keys.staged_authentication = Some(signature.to_vec());
    }

    /// Takes one command as bytes and gives the answer as bytes, the status word last.
    ///
    /// # Errors
    ///
    /// [`NeedsCryptography`] where a card would have had to compute the answer.
    pub fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, NeedsCryptography> {
        let pending = std::mem::take(&mut self.session.pending);
        // Whatever comes next, well formed or not, ends the wait unless it carries the chain on.
        let chain = self.session.chain.take();
        let outcome = Apdu::parse(command).map_err(Stop::Status).and_then(|apdu| {
            let expected = apdu.expected;
            let data = self.join(&apdu, chain, pending)?;
            Ok((data, expected))
        });
        match outcome {
            Ok((data, expected)) => Ok(self.answer(data, expected)),
            Err(Stop::Status(status)) => Ok(status.word().to_be_bytes().to_vec()),
            Err(Stop::Crypto(refusal)) => Err(refusal),
        }
    }

    /// Cuts an answer to what was asked for and what the card sends at once, keeping the rest for GET RESPONSE.
    fn answer(&mut self, mut data: Vec<u8>, expected: usize) -> Vec<u8> {
        let part = expected.min(usize::from(MAX_APDU) - 2);
        let status = if data.len() > part {
            self.session.pending = data.split_off(part);
            // 00 stands for more than one byte can count.
            Status::MoreData(u8::try_from(self.session.pending.len()).unwrap_or(0))
        } else {
            Status::Success
        };
        data.extend(status.word().to_be_bytes());
        data
    }

    /// Stores a command of a chain, or runs the command with the data of the whole chain.
    fn join(&mut self, apdu: &Apdu<'_>, chain: Option<Chain>, pending: Vec<u8>) -> Outcome {
        let mut data = match chain {
            Some(chain) if chain.continues_with(apdu) => chain.data,
            Some(_) => return Err(Status::LastCommandOfChainExpected.into()),
            None if apdu.chained => Vec::new(),
            None => return self.dispatch(apdu, pending),
        };
        if data.len() + apdu.data.len() > MAX_CHAINED {
            return Err(Status::WrongLength.into());
        }
        data.extend_from_slice(apdu.data);
        if apdu.chained {
            self.admit(apdu.instruction)?;
            self.session.chain = Some(Chain {
                instruction: apdu.instruction,
                p1: apdu.p1,
                p2: apdu.p2,
                data,
            });
            return Ok(Vec::new());
        }
        self.dispatch(
            &Apdu {
                data: &data,
                ..*apdu
            },
            pending,
        )
    }

    /// Whether the card takes this instruction in the state it is in.
    fn admit(&self, code: u8) -> Result<Instruction, Status> {
        let instruction = Instruction::from_code(code).ok_or(Status::InstructionNotSupported)?;
        let admitted = match instruction {
            // The extended capabilities announce none, so the card has no such instruction.
            Instruction::GetChallenge => return Err(Status::InstructionNotSupported),
            Instruction::Select => true,
            // EF.ATR/INFO is not part of the application, so it needs no selection.
            Instruction::GetDataOdd => !self.terminated,
            Instruction::ActivateFile => self.session.selected,
            _ => self.session.selected && !self.terminated,
        };
        if admitted {
            Ok(instruction)
        } else {
            Err(Status::ConditionsNotSatisfied)
        }
    }

    fn dispatch(&mut self, apdu: &Apdu<'_>, pending: Vec<u8>) -> Outcome {
        match self.admit(apdu.instruction)? {
            Instruction::Select => self.select(apdu),
            Instruction::GetDataOdd => objects::information_file(apdu),
            Instruction::Verify => self.verify(apdu),
            Instruction::ChangeReferenceData => self.change_reference_data(apdu),
            Instruction::ResetRetryCounter => self.reset_retry_counter(apdu),
            Instruction::SelectData => self.select_data(apdu),
            Instruction::GetData => self.get_data(apdu),
            Instruction::GetNextData => self.get_next_data(apdu),
            Instruction::PutData => self.put_data(apdu),
            Instruction::PutDataOdd => self.import_key(apdu),
            Instruction::GenerateAsymmetricKeyPair => self.generate(apdu),
            Instruction::PerformSecurityOperation => self.security_operation(apdu),
            Instruction::InternalAuthenticate => self.internal_authenticate(apdu),
            Instruction::ManageSecurityEnvironment => self.manage_security_environment(apdu),
            Instruction::GetResponse => get_response(apdu, pending),
            // Refused by `admit`.
            Instruction::GetChallenge => Err(Status::InstructionNotSupported.into()),
            Instruction::TerminateDf => self.terminate(apdu),
            Instruction::ActivateFile => self.activate(apdu),
        }
    }

    fn select(&mut self, apdu: &Apdu<'_>) -> Outcome {
        apdu.parameters(0x04, 0x00)?;
        // Every SELECT forgets what was verified, whether or not it finds anything.
        let selected = self.session.selected;
        self.session = Session {
            selected,
            ..Session::default()
        };
        let aid = objects::application_identifier();
        if apdu.data.len() < APPLICATION_AID.len() || !aid.starts_with(apdu.data) {
            return Err(Status::FileNotFound.into());
        }
        self.session.selected = true;
        if self.terminated {
            return Err(Status::Terminated.into());
        }
        Ok(Vec::new())
    }

    /// TERMINATE DF needs the admin password, unless that is blocked.
    fn terminate(&mut self, apdu: &Apdu<'_>) -> Outcome {
        apdu.parameters(0x00, 0x00)?;
        apdu.no_data()?;
        if !self.contents.passwords.admin_blocked() {
            self.require_admin()?;
        }
        self.terminated = true;
        self.session = Session {
            selected: true,
            ..Session::default()
        };
        Ok(Vec::new())
    }

    /// ACTIVATE FILE resets a terminated application and does nothing to an operational one.
    fn activate(&mut self, apdu: &Apdu<'_>) -> Outcome {
        apdu.parameters(0x00, 0x00)?;
        apdu.no_data()?;
        if self.terminated {
            self.contents = Contents::default();
            self.terminated = false;
        }
        Ok(Vec::new())
    }
}

fn get_response(apdu: &Apdu<'_>, pending: Vec<u8>) -> Outcome {
    apdu.parameters(0x00, 0x00)?;
    apdu.no_data()?;
    if pending.is_empty() {
        return Err(Status::ConditionsNotSatisfied.into());
    }
    Ok(pending)
}
