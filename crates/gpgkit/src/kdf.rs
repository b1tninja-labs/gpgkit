//! The key derivation function object (specification section 4.3.2).

use std::fmt;

use crate::ParseError;
use crate::tlv::{self, Objects};

/// How passwords are derived before they are sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KdfAlgorithm {
    /// Not derived: passwords are sent as they are.
    None,
    /// The iterated and salted string-to-key function of `OpenPGP`.
    IteratedSaltedS2k,
    /// A value the specification does not define.
    Other(u8),
}

/// The hash of the derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KdfHash {
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
    /// A value the specification does not define.
    Other(u8),
}

/// The content of the key derivation function object (`F9`). The card does not evaluate it; the terminal does.
///
/// The specification says an empty or invalid object means the standard password format. An empty one reads as
/// [`KdfAlgorithm::None`]; for one that does not parse, falling back is the caller's choice. Salts and hashes are never
/// shown by `Debug`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Kdf<'a> {
    /// The derivation function.
    pub algorithm: KdfAlgorithm,
    /// Its hash.
    pub hash: Option<KdfHash>,
    /// The iteration count.
    pub iterations: Option<u32>,
    /// The salt of the user password.
    pub user_salt: Option<&'a [u8]>,
    /// The salt of the resetting code.
    pub resetting_code_salt: Option<&'a [u8]>,
    /// The salt of the admin password.
    pub admin_salt: Option<&'a [u8]>,
    /// The derived initial user password.
    pub initial_user_hash: Option<&'a [u8]>,
    /// The derived initial admin password.
    pub initial_admin_hash: Option<&'a [u8]>,
}

impl fmt::Debug for Kdf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kdf")
            .field("algorithm", &self.algorithm)
            .field("hash", &self.hash)
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

impl<'a> Kdf<'a> {
    /// Reads the answer to GET DATA for the object, with or without its own tag and length.
    ///
    /// # Errors
    ///
    /// [`ParseError::Missing`] without the algorithm byte, [`ParseError::Length`] for an algorithm or hash that is not
    /// one byte or a count that is not four, and the errors of a malformed data object.
    pub fn parse(data: &'a [u8]) -> Result<Self, ParseError> {
        let objects = Objects::parse(tlv::unwrap(0x00F9, data)?)?;
        let algorithm = match objects.get(0x81)? {
            Some(value) => match tlv::exact(0x81, value)? {
                [0x00] => KdfAlgorithm::None,
                [0x03] => KdfAlgorithm::IteratedSaltedS2k,
                [other] => KdfAlgorithm::Other(other),
            },
            None if objects.iter().next().is_none() => KdfAlgorithm::None,
            None => return Err(ParseError::Missing(0x81)),
        };
        let hash = match objects.get(0x82)? {
            Some(value) => Some(match tlv::exact(0x82, value)? {
                [0x08] => KdfHash::Sha256,
                [0x0A] => KdfHash::Sha512,
                [other] => KdfHash::Other(other),
            }),
            None => None,
        };
        let iterations = match objects.get(0x83)? {
            Some(value) => Some(u32::from_be_bytes(tlv::exact(0x83, value)?)),
            None => None,
        };
        Ok(Self {
            algorithm,
            hash,
            iterations,
            user_salt: objects.get(0x84)?,
            resetting_code_salt: objects.get(0x85)?,
            admin_salt: objects.get(0x86)?,
            initial_user_hash: objects.get(0x87)?,
            initial_admin_hash: objects.get(0x88)?,
        })
    }
}
