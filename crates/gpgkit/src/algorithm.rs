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

/// An elliptic curve of the specification's annex (chapter 10). A card may support others (section 4.4.3.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Curve {
    /// ansix9p256r1.
    AnsiX9P256r1,
    /// ansix9p384r1.
    AnsiX9P384r1,
    /// ansix9p521r1.
    AnsiX9P521r1,
    /// brainpoolP256r1.
    BrainpoolP256r1,
    /// brainpoolP384r1.
    BrainpoolP384r1,
    /// brainpoolP512r1.
    BrainpoolP512r1,
}

impl Curve {
    /// Every curve of the annex, in its order.
    pub const ALL: [Self; 6] = [
        Self::AnsiX9P256r1,
        Self::AnsiX9P384r1,
        Self::AnsiX9P521r1,
        Self::BrainpoolP256r1,
        Self::BrainpoolP384r1,
        Self::BrainpoolP512r1,
    ];

    /// The curve with this object identifier, coded as in the algorithm attributes: without tag and length.
    #[must_use]
    pub fn from_oid(oid: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|curve| curve.oid() == oid)
    }

    /// The object identifier, without tag and length.
    #[must_use]
    pub const fn oid(self) -> &'static [u8] {
        match self {
            Self::AnsiX9P256r1 => &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
            Self::AnsiX9P384r1 => &[0x2B, 0x81, 0x04, 0x00, 0x22],
            Self::AnsiX9P521r1 => &[0x2B, 0x81, 0x04, 0x00, 0x23],
            Self::BrainpoolP256r1 => &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
            Self::BrainpoolP384r1 => &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B],
            Self::BrainpoolP512r1 => &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D],
        }
    }

    /// The bytes of a field element: the size of the field rounded up to whole bytes (section 4.4.3.12).
    #[must_use]
    pub const fn field_size(self) -> usize {
        match self {
            Self::AnsiX9P256r1 | Self::BrainpoolP256r1 => 32,
            Self::AnsiX9P384r1 | Self::BrainpoolP384r1 => 48,
            Self::BrainpoolP512r1 => 64,
            Self::AnsiX9P521r1 => 66,
        }
    }

    /// Whether a public point of this many bytes fits: section 7.2.14 gives `z+1` or `2z`, and `2z+1` in the format
    /// with the leading `04`.
    pub(crate) const fn point_length_fits(self, length: usize) -> bool {
        let z = self.field_size();
        length == z + 1 || length == 2 * z || length == 2 * z + 1
    }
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
        /// The object identifier of the curve, without tag and length. Any is read; see
        /// [`AlgorithmAttributes::curve`].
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
    /// The curve of the annex these attributes name, or `None` for another curve and for other algorithms.
    #[must_use]
    pub fn curve(&self) -> Option<Curve> {
        match self {
            Self::Ec { oid, .. } => Curve::from_oid(oid),
            _ => None,
        }
    }

    /// The value for PUT DATA of `C1`, `C2` or `C3`: what [`AlgorithmAttributes::parse`] reads. Whether a card takes it
    /// is in its algorithm information.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match *self {
            Self::Rsa {
                modulus_bits,
                exponent_bits,
                import,
            } => {
                let [n0, n1] = modulus_bits.to_be_bytes();
                let [e0, e1] = exponent_bits.to_be_bytes();
                let format = match import {
                    RsaImportFormat::Standard => 0x00,
                    RsaImportFormat::StandardWithModulus => 0x01,
                    RsaImportFormat::Crt => 0x02,
                    RsaImportFormat::CrtWithModulus => 0x03,
                };
                vec![0x01, n0, n1, e0, e1, format]
            }
            Self::Ec {
                usage,
                oid,
                import_with_public_key,
            } => {
                let id = match usage {
                    EcUse::Ecdh => 0x12,
                    EcUse::Ecdsa => 0x13,
                };
                let format: &[u8] = if import_with_public_key { &[0xFF] } else { &[] };
                [&[id][..], oid, format].concat()
            }
            Self::Other { id, rest } => [&[id][..], rest].concat(),
        }
    }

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
