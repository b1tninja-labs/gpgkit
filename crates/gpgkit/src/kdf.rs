//! The key derivation function object (specification section 4.3.2). The salt length is that of the string-to-key
//! function the specification names (`RFC 4880` section 3.7.1.3).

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
}

/// The hash of the derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KdfHash {
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

impl KdfHash {
    /// The bytes of a hash value.
    const fn length(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }
}

/// The salt of `OpenPGP`'s salted string-to-key functions.
const SALT: usize = 8;

/// The content of the key derivation function object (`F9`). The card does not evaluate it; the terminal does.
///
/// The specification says an empty or invalid object means the standard password format. An empty one reads as
/// [`KdfAlgorithm::None`]; for one that does not parse, falling back is the caller's choice, and a wrong choice costs a
/// password try. Salts and hashes are never shown by `Debug`.
///
/// With [`KdfAlgorithm::IteratedSaltedS2k`] the hash, the count and the salts of the user and admin password are there,
/// each salt has 8 bytes and each initial hash the length of the hash. With [`KdfAlgorithm::None`] salts and initial
/// values may be there, of any length.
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
    /// [`ParseError::Missing`] without the algorithm byte or, for the iterated and salted function, without the hash,
    /// the count or the salt of the user or admin password; [`ParseError::Value`] for an algorithm or hash the
    /// specification does not define; [`ParseError::Length`] for an algorithm or hash that is not one byte, a count that
    /// is not four and a salt or initial hash of a wrong length; [`ParseError::Duplicate`] and the errors of a malformed
    /// data object.
    pub fn parse(data: &'a [u8]) -> Result<Self, ParseError> {
        let objects = Objects::parse(tlv::unwrap(0x00F9, data)?)?;
        let algorithm = match objects.get(0x81)? {
            Some(value) => match tlv::exact(0x81, value)? {
                [0x00] => KdfAlgorithm::None,
                [0x03] => KdfAlgorithm::IteratedSaltedS2k,
                _ => return Err(ParseError::Value(0x81)),
            },
            None if objects.iter().next().is_none() => KdfAlgorithm::None,
            None => return Err(ParseError::Missing(0x81)),
        };
        let hash = match objects.get(0x82)? {
            Some(value) => Some(match tlv::exact(0x82, value)? {
                [0x08] => KdfHash::Sha256,
                [0x0A] => KdfHash::Sha512,
                _ => return Err(ParseError::Value(0x82)),
            }),
            None => None,
        };
        let iterations = match objects.get(0x83)? {
            Some(value) => Some(u32::from_be_bytes(tlv::exact(0x83, value)?)),
            None => None,
        };
        let kdf = Self {
            algorithm,
            hash,
            iterations,
            user_salt: objects.get(0x84)?,
            resetting_code_salt: objects.get(0x85)?,
            admin_salt: objects.get(0x86)?,
            initial_user_hash: objects.get(0x87)?,
            initial_admin_hash: objects.get(0x88)?,
        };
        if kdf.algorithm == KdfAlgorithm::IteratedSaltedS2k {
            kdf.check_derivation()?;
        }
        Ok(kdf)
    }

    /// What deriving a password takes, and the lengths the function and its hash fix.
    fn check_derivation(&self) -> Result<(), ParseError> {
        let hash = self.hash.ok_or(ParseError::Missing(0x82))?;
        self.iterations.ok_or(ParseError::Missing(0x83))?;
        self.user_salt.ok_or(ParseError::Missing(0x84))?;
        self.admin_salt.ok_or(ParseError::Missing(0x86))?;
        let fields = [
            (0x84, self.user_salt, SALT),
            (0x85, self.resetting_code_salt, SALT),
            (0x86, self.admin_salt, SALT),
            (0x87, self.initial_user_hash, hash.length()),
            (0x88, self.initial_admin_hash, hash.length()),
        ];
        for (tag, value, length) in fields {
            if value.is_some_and(|value| value.len() != length) {
                return Err(ParseError::Length(tag));
            }
        }
        Ok(())
    }
}
