//! The public key that GENERATE ASYMMETRIC KEY PAIR answers with (specification section 7.2.14).

use core::fmt;

use crate::tlv::{self, Objects};
use crate::{AlgorithmAttributes, ParseError};

/// The tag of the set of public key data objects.
const TEMPLATE: u16 = 0x7F49;

/// A public key as a card gives it, after generating a key pair or when asked for the key it has.
///
/// [`PublicKey::parse`] does not have the algorithm attributes; [`PublicKey::check`] holds the key against them.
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
    /// Whether the key is of the kind the algorithm attributes of its slot name, with their lengths (sections 4.4.3.9
    /// and 7.2.14). A modulus has exactly the length the attributes give; an exponent is not empty and no longer than
    /// theirs; a point on a curve of the annex has `z+1`, `2z` or `2z+1` bytes for a field of `z` bytes.
    ///
    /// Only kind and lengths are looked at, not the numbers or the point. Nothing is checked for an algorithm the
    /// specification does not describe, nor the length of a point on a curve its annex does not list.
    ///
    /// # Errors
    ///
    /// [`ParseError::Value`] for a key of the other kind and [`ParseError::Length`] with the tag of the part that has a
    /// wrong length.
    pub fn check(&self, attributes: &AlgorithmAttributes<'_>) -> Result<(), ParseError> {
        let fits = |tag, passes: bool| {
            if passes {
                Ok(())
            } else {
                Err(ParseError::Length(tag))
            }
        };
        match (*attributes, *self) {
            (
                AlgorithmAttributes::Rsa {
                    modulus_bits,
                    exponent_bits,
                    ..
                },
                Self::Rsa { modulus, exponent },
            ) => {
                fits(0x81, modulus.len() == usize::from(modulus_bits).div_ceil(8))?;
                let most = usize::from(exponent_bits).div_ceil(8);
                fits(0x82, !exponent.is_empty() && exponent.len() <= most)
            }
            (AlgorithmAttributes::Ec { .. }, Self::Ec { point }) => match attributes.curve() {
                Some(curve) => fits(0x86, curve.point_length_fits(point.len())),
                None => Ok(()),
            },
            (AlgorithmAttributes::Other { .. }, _) => Ok(()),
            _ => Err(ParseError::Value(TEMPLATE)),
        }
    }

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
