//! The public key that GENERATE ASYMMETRIC KEY PAIR answers with (specification section 7.2.14).

use core::fmt;

use crate::ParseError;
use crate::tlv::{self, Objects};

/// The tag of the set of public key data objects.
const TEMPLATE: u16 = 0x7F49;

/// A public key as a card gives it, after generating a key pair or when asked for the key it has.
///
/// The lengths are not checked against the algorithm attributes.
///
/// `Debug` shows the kind of key and none of its bytes, since a public key identifies its owner. A field taken on its
/// own still prints.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublicKey<'a> {
    /// An RSA key.
    Rsa {
        /// The modulus.
        modulus: &'a [u8],
        /// The public exponent.
        exponent: &'a [u8],
    },
    /// An elliptic curve key.
    Ec {
        /// The public point, coded as its curve requires.
        point: &'a [u8],
    },
}

impl fmt::Debug for PublicKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Rsa { .. } => "Rsa",
            Self::Ec { .. } => "Ec",
        };
        f.debug_struct(kind).finish_non_exhaustive()
    }
}

impl<'a> PublicKey<'a> {
    /// Reads the whole data field of the answer, after any GET RESPONSE parts were joined. Other data objects inside
    /// the template are ignored, as the specification allows.
    ///
    /// # Errors
    ///
    /// [`ParseError::Value`] unless the answer is a public key template holding either a modulus and an exponent or a
    /// point, [`ParseError::Missing`] for half an RSA key, [`ParseError::Length`] for an empty part, and the errors of a
    /// malformed data object.
    pub fn parse(data: &'a [u8]) -> Result<Self, ParseError> {
        let (tag, value, rest) = tlv::split(data)?;
        if tag != TEMPLATE {
            return Err(ParseError::Value(TEMPLATE));
        }
        if !rest.is_empty() {
            return Err(ParseError::Trailing);
        }
        let objects = Objects::parse(value)?;
        let part = |tag| match objects.get(tag)? {
            Some([]) => Err(ParseError::Length(tag)),
            part => Ok(part),
        };
        match (part(0x81)?, part(0x82)?, part(0x86)?) {
            (Some(modulus), Some(exponent), None) => Ok(Self::Rsa { modulus, exponent }),
            (None, None, Some(point)) => Ok(Self::Ec { point }),
            (Some(_), None, None) => Err(ParseError::Missing(0x82)),
            (None, Some(_), None) => Err(ParseError::Missing(0x81)),
            _ => Err(ParseError::Value(TEMPLATE)),
        }
    }
}
