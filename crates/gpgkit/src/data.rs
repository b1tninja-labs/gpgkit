//! The data objects of GET DATA answers (specification sections 4.4.1 and 4.4.3, and 7.2.6).
//!
//! Section 4.4.1 says a constructed object comes with its tag and length, while the example of section 7.2.6 shows one
//! without them, so both forms are read. Objects the specification does not name are ignored.

use std::fmt;

use crate::algorithm::{self, AlgorithmAttributes};
use crate::tlv::{self, Objects};
use crate::{AidError, ApplicationId, HistoricalBytes, KeyRef, ParseError};

/// One value for each of the three keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PerKey<T> {
    /// For the signature key.
    pub signature: T,
    /// For the decryption key.
    pub decryption: T,
    /// For the authentication key.
    pub authentication: T,
}

impl<T> PerKey<T> {
    /// The value for this key.
    #[must_use]
    pub const fn get(&self, key: KeyRef) -> &T {
        match key {
            KeyRef::Signature => &self.signature,
            KeyRef::Decryption => &self.decryption,
            KeyRef::Authentication => &self.authentication,
        }
    }
}

/// A key fingerprint.
pub type Fingerprint = [u8; 20];

/// The largest command and answer a card takes (data object `7F66`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedLength {
    /// The most bytes in a command.
    pub max_command: u16,
    /// The most bytes in an answer.
    pub max_response: u16,
}

impl ExtendedLength {
    /// Reads the object, with or without its own tag and length.
    ///
    /// # Errors
    ///
    /// [`ParseError::Value`] unless it is two integers, [`ParseError::Length`] unless each has two bytes, and the errors
    /// of a malformed data object.
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        const TAG: u16 = 0x7F66;
        let objects = Objects::parse(tlv::unwrap(TAG, data)?)?;
        let mut objects = objects.iter();
        let (Some((0x02, command)), Some((0x02, response)), None) =
            (objects.next(), objects.next(), objects.next())
        else {
            return Err(ParseError::Value(TAG));
        };
        Ok(Self {
            max_command: u16::from_be_bytes(tlv::exact(TAG, command)?),
            max_response: u16::from_be_bytes(tlv::exact(TAG, response)?),
        })
    }
}

/// The hardware for user interaction a card has (data object `7F74`): the first byte of its feature list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GeneralFeatures(pub u8);

impl GeneralFeatures {
    /// Whether there is a button, the one feature whose behaviour the specification defines.
    #[must_use]
    pub const fn button(self) -> bool {
        self.0 & 0x20 != 0
    }

    /// Reads the object, with or without its own tag and length.
    ///
    /// # Errors
    ///
    /// [`ParseError::Missing`] or [`ParseError::Length`] without a feature byte, and the errors of a malformed data
    /// object.
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        let objects = Objects::parse(tlv::unwrap(0x7F74, data)?)?;
        match objects.get(0x81)? {
            Some([first, ..]) => Ok(Self(*first)),
            Some([]) => Err(ParseError::Length(0x81)),
            None => Err(ParseError::Missing(0x81)),
        }
    }
}

/// The secure messaging algorithm a card announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecureMessagingAlgorithm {
    /// None, or a proprietary one.
    NoneOrProprietary,
    /// AES with 128 bits.
    Aes128,
    /// AES with 256 bits.
    Aes256,
    /// `SCP11b`.
    Scp11b,
    /// A value the specification does not define.
    Other(u8),
}

/// What the application can do (data object `C0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedCapabilities {
    /// The first byte, one bit for each optional function.
    pub flags: u8,
    /// The secure messaging algorithm.
    pub secure_messaging_algorithm: SecureMessagingAlgorithm,
    /// The longest challenge GET CHALLENGE gives.
    pub max_challenge: u16,
    /// The longest cardholder certificate.
    pub max_certificate: u16,
    /// The longest of the objects without a length of their own, such as login data and URL.
    pub max_special_object: u16,
    /// Whether PIN block format 2 is supported.
    pub pin_block_2: bool,
    /// Whether MANAGE SECURITY ENVIRONMENT can reassign the decryption and authentication keys.
    pub manage_security_environment: bool,
}

macro_rules! flags {
    ($($(#[$doc:meta])* $name:ident = $bit:literal,)*) => {
        impl ExtendedCapabilities {
            $(
                $(#[$doc])*
                #[must_use]
                pub const fn $name(&self) -> bool {
                    self.flags & $bit != 0
                }
            )*
        }
    };
}

flags! {
    /// Whether secure messaging is supported.
    secure_messaging = 0x80,
    /// Whether GET CHALLENGE is supported.
    get_challenge = 0x40,
    /// Whether a key can be imported.
    key_import = 0x20,
    /// Whether the password status bytes can be written.
    password_status_changeable = 0x10,
    /// Whether the private use objects are there.
    private_use_objects = 0x08,
    /// Whether the algorithm attributes can be written.
    algorithm_attributes_changeable = 0x04,
    /// Whether deciphering and enciphering with AES are supported.
    aes = 0x02,
    /// Whether the key derivation function object is there.
    kdf = 0x01,
}

impl ExtendedCapabilities {
    fn parse(value: &[u8]) -> Result<Self, ParseError> {
        const TAG: u16 = 0x00C0;
        let [flags, sm, c0, c1, h0, h1, s0, s1, pin, mse] = tlv::exact(TAG, value)?;
        let boolean = |byte| match byte {
            0x00 => Ok(false),
            0x01 => Ok(true),
            _ => Err(ParseError::Value(TAG)),
        };
        Ok(Self {
            flags,
            secure_messaging_algorithm: match sm {
                0x00 => SecureMessagingAlgorithm::NoneOrProprietary,
                0x01 => SecureMessagingAlgorithm::Aes128,
                0x02 => SecureMessagingAlgorithm::Aes256,
                0x03 => SecureMessagingAlgorithm::Scp11b,
                other => SecureMessagingAlgorithm::Other(other),
            },
            max_challenge: u16::from_be_bytes([c0, c1]),
            max_certificate: u16::from_be_bytes([h0, h1]),
            max_special_object: u16::from_be_bytes([s0, s1]),
            pin_block_2: boolean(pin)?,
            manage_security_environment: boolean(mse)?,
        })
    }
}

/// How a password is coded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasswordFormat {
    /// UTF-8, or a derived password.
    Utf8OrDerived,
    /// PIN block format 2.
    PinBlock2,
}

impl PasswordFormat {
    /// Bit 8 of a status byte is the format, bits 1 to 7 the longest password.
    const fn split(byte: u8) -> (Self, u8) {
        let format = if byte & 0x80 == 0 {
            Self::Utf8OrDerived
        } else {
            Self::PinBlock2
        };
        (format, byte & 0x7F)
    }
}

/// The password status bytes (data object `C4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PasswordStatus {
    /// Whether one verification of the user password serves for several signatures.
    pub signing_password_stays_verified: bool,
    /// The coding of the user password.
    pub user_format: PasswordFormat,
    /// The longest user password.
    pub user_max_length: u8,
    /// The longest resetting code.
    pub resetting_code_max_length: u8,
    /// The coding of the admin password.
    pub admin_format: PasswordFormat,
    /// The longest admin password.
    pub admin_max_length: u8,
    /// The tries left for the user password; 0 means blocked.
    pub user_tries: u8,
    /// The tries left for the resetting code; 0 means blocked.
    pub resetting_code_tries: u8,
    /// The tries left for the admin password; 0 means blocked.
    pub admin_tries: u8,
}

impl PasswordStatus {
    /// Reads the value of the object.
    ///
    /// # Errors
    ///
    /// [`ParseError::Length`] unless there are 7 bytes and [`ParseError::Value`] for a first byte other than `00` or
    /// `01`.
    pub fn parse(value: &[u8]) -> Result<Self, ParseError> {
        const TAG: u16 = 0x00C4;
        let [
            validity,
            user,
            code,
            admin,
            user_tries,
            code_tries,
            admin_tries,
        ] = tlv::exact(TAG, value)?;
        let signing_password_stays_verified = match validity {
            0x00 => false,
            0x01 => true,
            _ => return Err(ParseError::Value(TAG)),
        };
        let (user_format, user_max_length) = PasswordFormat::split(user);
        let (admin_format, admin_max_length) = PasswordFormat::split(admin);
        Ok(Self {
            signing_password_stays_verified,
            user_format,
            user_max_length,
            resetting_code_max_length: code,
            admin_format,
            admin_max_length,
            user_tries,
            resetting_code_tries: code_tries,
            admin_tries,
        })
    }
}

/// Where a key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyStatus {
    /// There is no key.
    NotPresent,
    /// The card generated it.
    Generated,
    /// It was imported.
    Imported,
    /// A value the specification does not define.
    Other(u8),
}

/// Which keys a card has (data object `DE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInformation {
    /// Each key reference number with its status, in the card's order; further keys may follow the three.
    pub entries: Vec<(u8, KeyStatus)>,
}

impl KeyInformation {
    /// Reads the value of the object.
    ///
    /// # Errors
    ///
    /// [`ParseError::Length`] unless there are at least 6 bytes, in pairs, and [`ParseError::Value`] if a key reference
    /// comes twice.
    pub fn parse(value: &[u8]) -> Result<Self, ParseError> {
        const TAG: u16 = 0x00DE;
        if value.len() < 6 || value.len() % 2 != 0 {
            return Err(ParseError::Length(TAG));
        }
        let mut seen = [false; 256];
        let mut entries = Vec::new();
        for pair in value.chunks_exact(2) {
            if std::mem::replace(&mut seen[usize::from(pair[0])], true) {
                return Err(ParseError::Value(TAG));
            }
            let status = match pair[1] {
                0x00 => KeyStatus::NotPresent,
                0x01 => KeyStatus::Generated,
                0x02 => KeyStatus::Imported,
                other => KeyStatus::Other(other),
            };
            entries.push((pair[0], status));
        }
        Ok(Self { entries })
    }

    /// The status of one of the three keys, if the card lists its default reference number.
    #[must_use]
    pub fn status(&self, key: KeyRef) -> Option<KeyStatus> {
        self.entries
            .iter()
            .find(|(number, _)| *number == key.number())
            .map(|&(_, status)| status)
    }
}

/// Whether an operation waits for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TouchPolicy {
    /// It does not.
    Disabled,
    /// It does.
    Enabled,
    /// It does, and this cannot be changed.
    Permanent,
    /// Another value; `03` and `04` are reserved for one vendor.
    Other(u8),
}

/// A user interaction flag (data objects `D6` to `D8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UserInteraction {
    /// Whether the operation waits for the user.
    pub policy: TouchPolicy,
    /// The feature byte of general feature management.
    pub features: GeneralFeatures,
}

impl UserInteraction {
    /// Reads the value of the flag of this key.
    ///
    /// # Errors
    ///
    /// [`ParseError::Length`] unless there are 2 bytes.
    pub fn parse(key: KeyRef, value: &[u8]) -> Result<Self, ParseError> {
        let tag = match key {
            KeyRef::Signature => 0x00D6,
            KeyRef::Decryption => 0x00D7,
            KeyRef::Authentication => 0x00D8,
        };
        let [policy, features] = tlv::exact(tag, value)?;
        Ok(Self {
            policy: match policy {
                0x00 => TouchPolicy::Disabled,
                0x01 => TouchPolicy::Enabled,
                0x02 => TouchPolicy::Permanent,
                other => TouchPolicy::Other(other),
            },
            features: GeneralFeatures(features),
        })
    }
}

/// The fourth entry that some cards add to the fingerprints (`C5`), the CA fingerprints (`C6`) and the generation
/// times (`CD`), which the specification fixes at three each (section 4.4.1). What it is is not known here.
///
/// A `YubiKey` 5C NFC FIPS with firmware 5.4.3 sent 80 bytes for `C5` and `C6` and 16 for `CD` on 2026-12-30, which
/// are 20 and 4 bytes more than the specification's 60 and 12. The first three entries are the signature,
/// decryption and authentication keys, as in the specification. The specification reserves `DB`, `DC` and `DD` for
/// the fingerprint, CA fingerprint and generation time of Yubico's attestation key, and that card sends none of
/// them, so the fourth entry is not shown to be that key's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraEntry {
    /// The fourth fingerprint, in `C5`; `None` for all zero bytes.
    pub fingerprint: Option<Fingerprint>,
    /// The fourth CA fingerprint, in `C6`; `None` for all zero bytes.
    pub ca_fingerprint: Option<Fingerprint>,
    /// The fourth generation time, in `CD`; `None` for zero.
    pub generation_time: Option<u32>,
}

/// The application related data (data object `6E`).
///
/// Every field is optional here: which objects a card must send depends on what it supports. An object that is there
/// and wrong fails the whole answer. Only what is inside the historical bytes waits until it is asked for; their
/// limit of 15 bytes is checked with the rest.
///
/// The `Debug` output shows whether the fingerprints and the historical bytes are there, never what they hold, and no
/// serial number. A field taken on its own, such as `fingerprints`, is a plain array and shows its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ApplicationRelatedData<'a> {
    /// The full application identifier.
    pub application_id: Option<ApplicationId>,
    /// The historical bytes as sent, at most 15: see [`ApplicationRelatedData::historical`].
    pub historical_bytes: Option<&'a [u8]>,
    /// The longest command and answer.
    pub extended_length: Option<ExtendedLength>,
    /// The hardware for user interaction.
    pub general_features: Option<GeneralFeatures>,
    /// What the application can do.
    pub capabilities: Option<ExtendedCapabilities>,
    /// The algorithm attributes of the keys.
    pub algorithms: PerKey<Option<AlgorithmAttributes<'a>>>,
    /// The password status bytes.
    pub password_status: Option<PasswordStatus>,
    /// The fingerprints of the keys. The inner `None` is the card's zero bytes, no key defined.
    pub fingerprints: Option<PerKey<Option<Fingerprint>>>,
    /// The fingerprints of the three trusted certification keys; `None` for a free entry.
    pub ca_fingerprints: Option<[Option<Fingerprint>; 3]>,
    /// When the keys were generated, in seconds since 1 January 1970; `None` for not specified.
    pub generation_times: Option<PerKey<Option<u32>>>,
    /// The fourth entry of `C5`, `C6` and `CD` when a card sends one: see [`ExtraEntry`]. `None` for a card
    /// that sends the three the specification defines.
    pub extra_entry: Option<ExtraEntry>,
    /// Which keys are there.
    pub key_information: Option<KeyInformation>,
    /// The user interaction flags.
    pub user_interaction: PerKey<Option<UserInteraction>>,
}

/// Stands in `Debug` output for a value that identifies the card.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("..")
    }
}

impl fmt::Debug for ApplicationRelatedData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Taken apart in full, so that a new field cannot be left out without a decision.
        let Self {
            application_id,
            historical_bytes,
            extended_length,
            general_features,
            capabilities,
            algorithms,
            password_status,
            fingerprints,
            ca_fingerprints,
            generation_times,
            extra_entry,
            key_information,
            user_interaction,
        } = self;
        f.debug_struct("ApplicationRelatedData")
            .field("application_id", application_id)
            // The parser skips objects it does not know, and those can hold anything.
            .field("historical_bytes", &historical_bytes.map(|_| Redacted))
            .field("extended_length", extended_length)
            .field("general_features", general_features)
            .field("capabilities", capabilities)
            .field("algorithms", algorithms)
            .field("password_status", password_status)
            .field("fingerprints", &fingerprints.map(|_| Redacted))
            .field("ca_fingerprints", &ca_fingerprints.map(|_| Redacted))
            .field("generation_times", generation_times)
            .field("extra_entry", &extra_entry.map(|_| Redacted))
            .field("key_information", key_information)
            .field("user_interaction", user_interaction)
            .finish()
    }
}

impl<'a> ApplicationRelatedData<'a> {
    /// Reads the answer to GET DATA for the application related data, with or without its own tag and length. The
    /// objects are looked for beside and inside the discretionary data objects (`73`).
    ///
    /// # Errors
    ///
    /// [`ParseError::Length`] or [`ParseError::Value`] for an object that breaks what the specification fixes,
    /// [`ParseError::Duplicate`] for an object sent twice, and the errors of a malformed data object.
    pub fn parse(data: &'a [u8]) -> Result<Self, ParseError> {
        let mut objects = Objects::parse(tlv::unwrap(0x006E, data)?)?;
        if let Some(discretionary) = objects.get(0x0073)? {
            objects.append(Objects::parse(discretionary)?);
        }
        let application_id = objects
            .get(0x004F)?
            .map(|value| {
                ApplicationId::parse(value).map_err(|error| match error {
                    AidError::Length(_) => ParseError::Length(0x004F),
                    AidError::NotOpenPgp => ParseError::Value(0x004F),
                })
            })
            .transpose()?;
        let historical_bytes = objects.get(0x5F52)?;
        if historical_bytes.is_some_and(|value| value.len() > 15) {
            return Err(ParseError::Length(0x5F52));
        }
        let algorithm = |key| {
            objects
                .get(algorithm::tag(key))?
                .map(|value| AlgorithmAttributes::parse(key, value))
                .transpose()
        };
        let interaction = |tag, key| {
            objects
                .get(tag)?
                .map(|value| UserInteraction::parse(key, value))
                .transpose()
        };
        let prints = objects
            .get(0x00C5)?
            .map(|value| fingerprints(0x00C5, value))
            .transpose()?;
        let ca_prints = objects
            .get(0x00C6)?
            .map(|value| fingerprints(0x00C6, value))
            .transpose()?;
        let times = objects.get(0x00CD)?.map(generation_times).transpose()?;
        let fourth = (
            prints.and_then(|(_, fourth)| fourth),
            ca_prints.and_then(|(_, fourth)| fourth),
            times.and_then(|(_, fourth)| fourth),
        );
        Ok(Self {
            application_id,
            historical_bytes,
            extended_length: objects
                .get(0x7F66)?
                .map(ExtendedLength::parse)
                .transpose()?,
            general_features: objects
                .get(0x7F74)?
                .map(GeneralFeatures::parse)
                .transpose()?,
            capabilities: objects
                .get(0x00C0)?
                .map(ExtendedCapabilities::parse)
                .transpose()?,
            algorithms: PerKey {
                signature: algorithm(KeyRef::Signature)?,
                decryption: algorithm(KeyRef::Decryption)?,
                authentication: algorithm(KeyRef::Authentication)?,
            },
            password_status: objects
                .get(0x00C4)?
                .map(PasswordStatus::parse)
                .transpose()?,
            fingerprints: prints.map(|([signature, decryption, authentication], _)| PerKey {
                signature,
                decryption,
                authentication,
            }),
            ca_fingerprints: ca_prints.map(|(three, _)| three),
            generation_times: times.map(|(three, _)| three),
            extra_entry: match fourth {
                (None, None, None) => None,
                (fingerprint, ca_fingerprint, generation_time) => Some(ExtraEntry {
                    fingerprint: fingerprint.flatten(),
                    ca_fingerprint: ca_fingerprint.flatten(),
                    generation_time: generation_time.flatten(),
                }),
            },
            key_information: objects
                .get(0x00DE)?
                .map(KeyInformation::parse)
                .transpose()?,
            user_interaction: PerKey {
                signature: interaction(0x00D6, KeyRef::Signature)?,
                decryption: interaction(0x00D7, KeyRef::Decryption)?,
                authentication: interaction(0x00D8, KeyRef::Authentication)?,
            },
        })
    }

    /// The historical bytes taken apart, if the card sent them.
    ///
    /// # Errors
    ///
    /// As [`HistoricalBytes::parse`].
    pub fn historical(&self) -> Result<Option<HistoricalBytes>, ParseError> {
        self.historical_bytes
            .map(HistoricalBytes::parse)
            .transpose()
    }
}

/// Three fingerprints of 20 bytes, and the fourth if the card sends one ([`ExtraEntry`]); all zero bytes stand
/// for none. Any length but 60 and 80 is refused.
type Fingerprints = ([Option<Fingerprint>; 3], Option<Option<Fingerprint>>);

fn fingerprints(tag: u16, value: &[u8]) -> Result<Fingerprints, ParseError> {
    if value.len() != 60 && value.len() != 80 {
        return Err(ParseError::Length(tag));
    }
    let mut entries = Vec::with_capacity(4);
    for bytes in value.chunks_exact(20) {
        let fingerprint: Fingerprint = tlv::exact(tag, bytes)?;
        entries.push((fingerprint != [0; 20]).then_some(fingerprint));
    }
    let fourth = (entries.len() == 4).then(|| entries[3]);
    Ok(([entries[0], entries[1], entries[2]], fourth))
}

/// Three big-endian times of 4 bytes, and the fourth if the card sends one; zero stands for not specified. Any length
/// but 12 and 16 is refused.
type Times = (PerKey<Option<u32>>, Option<Option<u32>>);

fn generation_times(value: &[u8]) -> Result<Times, ParseError> {
    if value.len() != 12 && value.len() != 16 {
        return Err(ParseError::Length(0x00CD));
    }
    let mut times = Vec::with_capacity(4);
    for bytes in value.chunks_exact(4) {
        let seconds = u32::from_be_bytes(tlv::exact(0x00CD, bytes)?);
        times.push((seconds != 0).then_some(seconds));
    }
    let fourth = (times.len() == 4).then(|| times[3]);
    Ok((
        PerKey {
            signature: times[0],
            decryption: times[1],
            authentication: times[2],
        },
        fourth,
    ))
}

/// The security support template (data object `7A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SecuritySupport {
    /// How often COMPUTE DIGITAL SIGNATURE was used with the current signature key.
    pub signature_count: u32,
}

impl SecuritySupport {
    /// Reads the answer to GET DATA for the template, with or without its own tag and length.
    ///
    /// # Errors
    ///
    /// [`ParseError::Missing`] without the counter, [`ParseError::Length`] unless it has 3 bytes, and the errors of a
    /// malformed data object.
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        let objects = Objects::parse(tlv::unwrap(0x007A, data)?)?;
        let counter = objects.get(0x0093)?.ok_or(ParseError::Missing(0x0093))?;
        let [high, middle, low] = tlv::exact(0x0093, counter)?;
        Ok(Self {
            signature_count: u32::from_be_bytes([0, high, middle, low]),
        })
    }
}

/// The sex of the cardholder, as `ISO 5218` numbers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sex {
    /// `30`, the default.
    NotKnown,
    /// `31`.
    Male,
    /// `32`.
    Female,
    /// `39`.
    NotApplicable,
    /// A value the specification does not define.
    Other(u8),
}

/// The cardholder related data (data object `65`). Its `Debug` output shows none of it: it is about a person.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CardholderData<'a> {
    /// The name in `ISO 8859-1`, `<` separating its items and `<<` the family name from the forenames; at most 39
    /// bytes.
    pub name: Option<&'a [u8]>,
    /// Up to four `ISO 639-1` codes of two bytes each, the preferred first; the letters are not checked.
    pub languages: Option<&'a [u8]>,
    /// The sex.
    pub sex: Option<Sex>,
}

impl fmt::Debug for CardholderData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardholderData").finish_non_exhaustive()
    }
}

impl<'a> CardholderData<'a> {
    /// Reads the answer to GET DATA for the cardholder related data, with or without its own tag and length.
    ///
    /// # Errors
    ///
    /// [`ParseError::Length`] for a name over 39 bytes, languages that are not up to four pairs or a sex that is not one
    /// byte, [`ParseError::Duplicate`], and the errors of a malformed data object.
    pub fn parse(data: &'a [u8]) -> Result<Self, ParseError> {
        let objects = Objects::parse(tlv::unwrap(0x0065, data)?)?;
        let name = objects.get(0x005B)?;
        if name.is_some_and(|name| name.len() > 39) {
            return Err(ParseError::Length(0x005B));
        }
        let languages = objects.get(0x5F2D)?;
        if languages.is_some_and(|codes| codes.len() > 8 || codes.len() % 2 != 0) {
            return Err(ParseError::Length(0x5F2D));
        }
        let sex = match objects.get(0x5F35)? {
            Some(value) => Some(match tlv::exact(0x5F35, value)? {
                [0x30] => Sex::NotKnown,
                [0x31] => Sex::Male,
                [0x32] => Sex::Female,
                [0x39] => Sex::NotApplicable,
                [other] => Sex::Other(other),
            }),
            None => None,
        };
        Ok(Self {
            name,
            languages,
            sex,
        })
    }
}

/// The cryptogram in the answer of PSO: ENCIPHER, after the padding indicator byte that names AES (section 7.2.12).
/// It can be given to [`crate::Command::decipher_aes`].
///
/// # Errors
///
/// [`ParseError::Cryptogram`] without the indicator `02` or unless whole AES blocks follow it.
pub fn aes_cryptogram(data: &[u8]) -> Result<&[u8], ParseError> {
    let [0x02, cryptogram @ ..] = data else {
        return Err(ParseError::Cryptogram);
    };
    if cryptogram.is_empty() || cryptogram.len() % 16 != 0 {
        return Err(ParseError::Cryptogram);
    }
    Ok(cryptogram)
}
