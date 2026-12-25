//! Algorithm attributes and algorithm information (specification sections 4.4.3.9 and 4.4.3.11).

use crate::tlv::{self, Objects};
use crate::{KeyRef, ParseError};

/// How a card wants an RSA private key to be imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RsaImportFormat {
    /// `e`, `p` and `q`.
    Standard,
    /// The standard form with the modulus.
    StandardWithModulus,
    /// The Chinese Remainder Theorem form.
    Crt,
    /// The Chinese Remainder Theorem form with the modulus.
    CrtWithModulus,
}

/// What an elliptic curve key is used with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcUse {
    /// ECDSA, for signing and authentication.
    Ecdsa,
    /// ECDH, for deciphering.
    Ecdh,
}

/// The algorithm attributes of one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlgorithmAttributes<'a> {
    /// RSA.
    Rsa {
        /// The length of the modulus in bits.
        modulus_bits: u16,
        /// The length of the public exponent in bits.
        exponent_bits: u16,
        /// The form of a private key to import.
        import: RsaImportFormat,
    },
    /// ECDSA or ECDH.
    Ec {
        /// Which of the two.
        usage: EcUse,
        /// The object identifier of the curve, without tag and length. It is not checked against a list of curves.
        oid: &'a [u8],
        /// Whether an imported key brings its public key.
        import_with_public_key: bool,
    },
    /// An algorithm identifier the card specification does not describe.
    Other {
        /// The identifier.
        id: u8,
        /// The bytes after it.
        rest: &'a [u8],
    },
}

/// The tag of the attributes of this key.
pub(crate) const fn tag(key: KeyRef) -> u16 {
    match key {
        KeyRef::Signature => 0x00C1,
        KeyRef::Decryption => 0x00C2,
        KeyRef::Authentication => 0x00C3,
    }
}

impl<'a> AlgorithmAttributes<'a> {
    /// Reads the value of the attributes of this key, without tag and length.
    ///
    /// # Errors
    ///
    /// [`ParseError::Length`] for an empty value, an RSA value of other than 6 bytes or an elliptic curve value without
    /// a curve, and [`ParseError::Value`] for an RSA import format the specification does not define.
    pub fn parse(key: KeyRef, value: &'a [u8]) -> Result<Self, ParseError> {
        let tag = tag(key);
        let (&id, rest) = value.split_first().ok_or(ParseError::Length(tag))?;
        let usage = match id {
            0x01 => {
                let [n0, n1, e0, e1, format] = tlv::exact::<5>(tag, rest)?;
                let import = match format {
                    0x00 => RsaImportFormat::Standard,
                    0x01 => RsaImportFormat::StandardWithModulus,
                    0x02 => RsaImportFormat::Crt,
                    0x03 => RsaImportFormat::CrtWithModulus,
                    _ => return Err(ParseError::Value(tag)),
                };
                return Ok(Self::Rsa {
                    modulus_bits: u16::from_be_bytes([n0, n1]),
                    exponent_bits: u16::from_be_bytes([e0, e1]),
                    import,
                });
            }
            0x12 => EcUse::Ecdh,
            0x13 => EcUse::Ecdsa,
            _ => return Ok(Self::Other { id, rest }),
        };
        // The last byte of an object identifier has bit 8 clear, so a final FF is the import format.
        let (oid, import_with_public_key) = match rest {
            [oid @ .., 0xFF] => (oid, true),
            oid => (oid, false),
        };
        if oid.is_empty() {
            return Err(ParseError::Length(tag));
        }
        Ok(Self::Ec {
            usage,
            oid,
            import_with_public_key,
        })
    }
}

/// The algorithm attributes a card supports (data object `FA`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmInformation<'a> {
    /// Each supported set of attributes with its key, in the card's order. Entries for other keys are left out.
    pub entries: Vec<(KeyRef, AlgorithmAttributes<'a>)>,
}

impl<'a> AlgorithmInformation<'a> {
    /// Reads the answer to GET DATA for the algorithm information, with or without its own tag and length.
    ///
    /// # Errors
    ///
    /// Any [`ParseError`] of a malformed data object or of an entry's attributes.
    pub fn parse(data: &'a [u8]) -> Result<Self, ParseError> {
        let mut entries = Vec::new();
        for (tag, value) in Objects::parse(tlv::unwrap(0x00FA, data)?)?.iter() {
            let key = match tag {
                0x00C1 => KeyRef::Signature,
                0x00C2 => KeyRef::Decryption,
                0x00C3 => KeyRef::Authentication,
                _ => continue,
            };
            entries.push((key, AlgorithmAttributes::parse(key, value)?));
        }
        Ok(Self { entries })
    }
}
