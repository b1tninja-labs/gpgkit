//! The application identifier (specification section 4.2.1).

use std::error::Error;
use std::fmt;

/// The bytes that select the `OpenPGP` application: the registered provider identifier and the application byte.
/// A card's full identifier starts with them.
pub const APPLICATION_AID: [u8; 6] = [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];

/// The length of a card's full application identifier.
const FULL_LENGTH: usize = 16;

/// A card's full application identifier, taken apart. The two reserved bytes at the end are not kept or checked.
///
/// The serial number tells one person's card from another, so the `Debug` output never shows it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApplicationId {
    /// The application version as the card codes it: main then secondary version, each in binary-coded decimal.
    pub version: [u8; 2],
    /// The manufacturer of the application.
    pub manufacturer: u16,
    /// The serial number, unique for one manufacturer.
    pub serial: u32,
}

impl fmt::Debug for ApplicationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplicationId")
            .field("version", &self.version)
            .field("manufacturer", &self.manufacturer)
            .finish_non_exhaustive()
    }
}

impl ApplicationId {
    /// Takes apart the 16 bytes of a card's application identifier.
    ///
    /// # Errors
    ///
    /// [`AidError::Length`] unless there are exactly 16 bytes, and [`AidError::NotOpenPgp`] unless they start with
    /// [`APPLICATION_AID`].
    pub fn parse(bytes: &[u8]) -> Result<Self, AidError> {
        let full: &[u8; FULL_LENGTH] = bytes
            .try_into()
            .map_err(|_| AidError::Length(bytes.len()))?;
        let [
            p0,
            p1,
            p2,
            p3,
            p4,
            p5,
            major,
            minor,
            m0,
            m1,
            s0,
            s1,
            s2,
            s3,
            _,
            _,
        ] = *full;
        if [p0, p1, p2, p3, p4, p5] != APPLICATION_AID {
            return Err(AidError::NotOpenPgp);
        }
        Ok(Self {
            version: [major, minor],
            manufacturer: u16::from_be_bytes([m0, m1]),
            serial: u32::from_be_bytes([s0, s1, s2, s3]),
        })
    }
}

/// Why bytes are not an `OpenPGP` application identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AidError {
    /// The wrong number of bytes; this many were given.
    Length(usize),
    /// The bytes name another application.
    NotOpenPgp,
}

impl fmt::Display for AidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length(length) => {
                write!(
                    f,
                    "an application identifier has {FULL_LENGTH} bytes, not {length}"
                )
            }
            Self::NotOpenPgp => f.write_str("not the OpenPGP application"),
        }
    }
}

impl Error for AidError {}
