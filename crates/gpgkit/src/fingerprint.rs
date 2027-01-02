//! Public key material, fingerprints and key identifiers (`RFC 9580` sections 3.2, 5.5.2, 5.5.4 and 5.5.5).
//!
//! A fingerprint is a hash of the public key packet body: version, creation time, algorithm and material. The same
//! numbers with another creation time are another key, so a tool that computes the fingerprint of a key on a card must
//! hash the generation time it writes to the card with it.

use std::error::Error;
use std::fmt;

use crate::{
    AlgorithmAttributes, EcUse, EcdhKdf, Fingerprint, OpenPgpCurve, PublicKey, PublicKeyAlgorithm,
};

/// A key packet version. Versions 2 and 3, deprecated, are not built (their fingerprint is MD5); `pgpenv` reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyVersion {
    /// Version 4: SHA-1, deprecated by `RFC 9580` and what a card holds.
    V4,
    /// Version 6: SHA2-256.
    V6,
}

/// Why key material cannot be encoded. None of these carry the bytes that were offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyError {
    /// A curve the table of `RFC 9580` section 9.2 does not list.
    UnknownCurve,
    /// The algorithm may not use this curve, or the key kind does not fit the card's algorithm attributes.
    Algorithm,
    /// A deprecated curve in a version 6 key.
    LegacyInVersion6,
    /// A point that is not in the wire format of its curve (section 11.2), or a native key of the wrong length.
    Point,
    /// A number that is zero or empty.
    Zero,
    /// The material does not fit the length fields.
    TooLong,
    /// An ECDH key from a card without the key derivation parameters, which the card does not hold.
    NoKdf,
    /// Signatures and exports are made for version 4 keys only.
    Version,
    /// A primary key that cannot sign, or of an algorithm signatures are not built for.
    CannotSign,
    /// A subkey that certifies or signs needs a signature of its own. A signing one is bound with
    /// [`SignatureDraft::signing_subkey_binding`](crate::SignatureDraft::signing_subkey_binding), which refuses flags
    /// that do not say the subkey signs; a certifying one is not built.
    BackSignature,
    /// A packet offered as a subkey's own signature that is not the primary key binding signature of those two keys.
    WrongBackSignature,
    /// A card's signature of another length than its key's.
    Signature,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownCurve => "a curve that is not listed",
            Self::Algorithm => "the algorithm does not fit the key",
            Self::LegacyInVersion6 => "a deprecated curve in a version 6 key",
            Self::Point => "not the wire format of the curve",
            Self::Zero => "a number that is zero",
            Self::TooLong => "too long for the length field",
            Self::NoKdf => "an ECDH key needs its key derivation parameters",
            Self::Version => "only version 4 keys are signed here",
            Self::CannotSign => "this key cannot make the signature",
            Self::BackSignature => "the subkey's flags do not fit this kind of binding",
            Self::WrongBackSignature => "not the subkey's signature over these keys",
            Self::Signature => "the card's signature has a wrong length",
        })
    }
}

impl Error for KeyError {}

/// The algorithm specific part of a public key.
///
/// `Debug` names the algorithm and shows none of the bytes, since a public key identifies its owner. A field taken on
/// its own still prints.
#[derive(Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyMaterial {
    /// RSA: the modulus and the public exponent, big-endian. Leading zero bytes are dropped.
    Rsa {
        /// The modulus.
        n: Vec<u8>,
        /// The public exponent.
        e: Vec<u8>,
    },
    /// ECDSA: a curve and an uncompressed point, `04 || x || y`.
    Ecdsa {
        /// The curve.
        curve: OpenPgpCurve,
        /// The point.
        point: Vec<u8>,
    },
    /// ECDH: a curve, a point in the format of that curve and the key derivation parameters.
    Ecdh {
        /// The curve.
        curve: OpenPgpCurve,
        /// The point: `04 || x || y`, or `40` and the 32 native bytes for `Curve25519Legacy`.
        point: Vec<u8>,
        /// The key derivation parameters.
        kdf: EcdhKdf,
    },
    /// `EdDSALegacy` on `Ed25519Legacy`: `40` and the 32 native bytes.
    EddsaLegacy {
        /// The point.
        point: Vec<u8>,
    },
    /// X25519: 32 native bytes.
    X25519([u8; 32]),
    /// X448: 56 native bytes.
    X448([u8; 56]),
    /// Ed25519: 32 native bytes.
    Ed25519([u8; 32]),
    /// Ed448: 57 native bytes.
    Ed448([u8; 57]),
    /// Any other algorithm, with its part already in the wire form of its own specification. Nothing is checked.
    Other {
        /// The algorithm identifier.
        algorithm: u8,
        /// The algorithm specific bytes.
        encoded: Vec<u8>,
    },
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match PublicKeyAlgorithm::from_id(self.algorithm_id()) {
            Some(algorithm) => write!(f, "{algorithm:?} {{ .. }}"),
            None => write!(f, "Algorithm({}) {{ .. }}", self.algorithm_id()),
        }
    }
}

/// Appends a number as a multiprecision integer (section 3.2): the length in bits, then the bytes.
pub(crate) fn mpi(out: &mut Vec<u8>, value: &[u8]) -> Result<(), KeyError> {
    let start = value
        .iter()
        .position(|&byte| byte != 0)
        .ok_or(KeyError::Zero)?;
    let value = &value[start..];
    let bits = value.len() * 8 - value[0].leading_zeros() as usize;
    let bits = u16::try_from(bits).map_err(|_| KeyError::TooLong)?;
    out.extend(bits.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// Whether a point has the wire format of its curve (section 11.2): the prefix and the length.
fn check_point(curve: OpenPgpCurve, point: &[u8]) -> Result<(), KeyError> {
    let size = curve.field_size();
    let (prefix, length) = if curve.legacy() {
        (0x40, 1 + size)
    } else {
        (0x04, 1 + 2 * size)
    };
    if point.len() == length && point[0] == prefix {
        Ok(())
    } else {
        Err(KeyError::Point)
    }
}

/// The curve OID with its length, then the point.
fn curve_and_point(
    out: &mut Vec<u8>,
    curve: OpenPgpCurve,
    algorithm: PublicKeyAlgorithm,
    point: &[u8],
) -> Result<(), KeyError> {
    if !curve.allows(algorithm) {
        return Err(KeyError::Algorithm);
    }
    check_point(curve, point)?;
    let oid = curve.oid();
    out.push(u8::try_from(oid.len()).map_err(|_| KeyError::TooLong)?);
    out.extend_from_slice(oid);
    mpi(out, point)
}

impl KeyMaterial {
    /// The public key algorithm identifier.
    #[must_use]
    pub const fn algorithm_id(&self) -> u8 {
        let algorithm = match self {
            Self::Rsa { .. } => PublicKeyAlgorithm::Rsa,
            Self::Ecdsa { .. } => PublicKeyAlgorithm::Ecdsa,
            Self::Ecdh { .. } => PublicKeyAlgorithm::Ecdh,
            Self::EddsaLegacy { .. } => PublicKeyAlgorithm::EddsaLegacy,
            Self::X25519(_) => PublicKeyAlgorithm::X25519,
            Self::X448(_) => PublicKeyAlgorithm::X448,
            Self::Ed25519(_) => PublicKeyAlgorithm::Ed25519,
            Self::Ed448(_) => PublicKeyAlgorithm::Ed448,
            Self::Other { algorithm, .. } => return *algorithm,
        };
        algorithm.id()
    }

    /// The curve, for the elliptic curve algorithms that name one.
    #[must_use]
    pub const fn curve(&self) -> Option<OpenPgpCurve> {
        match self {
            Self::Ecdsa { curve, .. } | Self::Ecdh { curve, .. } => Some(*curve),
            Self::EddsaLegacy { .. } => Some(OpenPgpCurve::Ed25519Legacy),
            _ => None,
        }
    }

    /// The algorithm specific bytes of the packet.
    fn encode(&self) -> Result<Vec<u8>, KeyError> {
        let mut out = Vec::new();
        match self {
            Self::Rsa { n, e } => {
                mpi(&mut out, n)?;
                mpi(&mut out, e)?;
            }
            Self::Ecdsa { curve, point } => {
                curve_and_point(&mut out, *curve, PublicKeyAlgorithm::Ecdsa, point)?;
            }
            Self::Ecdh { curve, point, kdf } => {
                curve_and_point(&mut out, *curve, PublicKeyAlgorithm::Ecdh, point)?;
                out.extend([0x03, 0x01, kdf.hash.id(), kdf.cipher.id()]);
            }
            Self::EddsaLegacy { point } => {
                curve_and_point(
                    &mut out,
                    OpenPgpCurve::Ed25519Legacy,
                    PublicKeyAlgorithm::EddsaLegacy,
                    point,
                )?;
            }
            Self::X25519(key) | Self::Ed25519(key) => out.extend_from_slice(key),
            Self::X448(key) => out.extend_from_slice(key),
            Self::Ed448(key) => out.extend_from_slice(key),
            Self::Other { encoded, .. } => out.extend_from_slice(encoded),
        }
        Ok(out)
    }

    /// The material of a key a card gave, read with the algorithm attributes of its slot.
    ///
    /// A card holds no key derivation parameters, so an ECDH key needs `kdf`; it is ignored for other keys. A point on
    /// a NIST or brainpool curve may come as `x || y` without the leading `04` (card specification section 7.2.14), and
    /// one on a legacy curve as 32 native bytes without the `40`; both are completed. A compressed point is refused.
    /// The attribute identifier 22, `EdDSALegacy`, is read as such although the card specification does not describe
    /// it. Lengths are not held against the attributes here; [`PublicKey::check`] does that.
    ///
    /// # Errors
    ///
    /// [`KeyError::Algorithm`] for a key of another kind than the attributes, [`KeyError::UnknownCurve`],
    /// [`KeyError::Point`] and [`KeyError::NoKdf`].
    pub fn from_card(
        key: &PublicKey<'_>,
        attributes: &AlgorithmAttributes<'_>,
        kdf: Option<EcdhKdf>,
    ) -> Result<Self, KeyError> {
        let curve_of = |oid: &[u8]| OpenPgpCurve::from_oid(oid).ok_or(KeyError::UnknownCurve);
        let complete = |curve: OpenPgpCurve, point: &[u8]| {
            let size = curve.field_size();
            let mut full = Vec::with_capacity(point.len() + 1);
            if curve.legacy() && point.len() == size {
                full.push(0x40);
            } else if !curve.legacy() && point.len() == 2 * size {
                full.push(0x04);
            }
            full.extend_from_slice(point);
            check_point(curve, &full).map(|()| full)
        };
        match (*key, *attributes) {
            (PublicKey::Rsa { modulus, exponent }, AlgorithmAttributes::Rsa { .. }) => {
                Ok(Self::Rsa {
                    n: modulus.to_vec(),
                    e: exponent.to_vec(),
                })
            }
            (PublicKey::Ec { point }, AlgorithmAttributes::Ec { usage, oid, .. }) => {
                let curve = curve_of(oid)?;
                let algorithm = match usage {
                    EcUse::Ecdsa => PublicKeyAlgorithm::Ecdsa,
                    EcUse::Ecdh => PublicKeyAlgorithm::Ecdh,
                };
                if !curve.allows(algorithm) {
                    return Err(KeyError::Algorithm);
                }
                let point = complete(curve, point)?;
                Ok(match usage {
                    EcUse::Ecdsa => Self::Ecdsa { curve, point },
                    EcUse::Ecdh => Self::Ecdh {
                        curve,
                        point,
                        kdf: kdf.ok_or(KeyError::NoKdf)?,
                    },
                })
            }
            (PublicKey::Ec { point }, AlgorithmAttributes::Other { id: 22, rest }) => {
                let oid = rest.strip_suffix(&[0xFF]).unwrap_or(rest);
                let curve = curve_of(oid)?;
                if !curve.allows(PublicKeyAlgorithm::EddsaLegacy) {
                    return Err(KeyError::Algorithm);
                }
                Ok(Self::EddsaLegacy {
                    point: complete(curve, point)?,
                })
            }
            _ => Err(KeyError::Algorithm),
        }
    }
}

/// A public key or public subkey packet; primary keys and subkeys have the same fingerprint computation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PublicKeyPacket {
    /// The packet version.
    pub version: KeyVersion,
    /// When the key was created, in seconds since 1970. A card keeps this as the generation time.
    pub created: u32,
    /// The algorithm specific part.
    pub material: KeyMaterial,
}

impl PublicKeyPacket {
    /// The packet body: what the fingerprint covers, without the packet header.
    ///
    /// # Errors
    ///
    /// Any [`KeyError`] of material that cannot be encoded, [`KeyError::LegacyInVersion6`], and
    /// [`KeyError::TooLong`] for a version 4 body over 65535 bytes.
    pub fn body(&self) -> Result<Vec<u8>, KeyError> {
        if self.version == KeyVersion::V6 && self.material.curve().is_some_and(OpenPgpCurve::legacy)
        {
            return Err(KeyError::LegacyInVersion6);
        }
        let material = self.material.encode()?;
        let mut body = vec![match self.version {
            KeyVersion::V4 => 4,
            KeyVersion::V6 => 6,
        }];
        body.extend(self.created.to_be_bytes());
        body.push(self.material.algorithm_id());
        if self.version == KeyVersion::V6 {
            let count = u32::try_from(material.len()).map_err(|_| KeyError::TooLong)?;
            body.extend(count.to_be_bytes());
        }
        body.extend(material);
        if self.version == KeyVersion::V4 && body.len() > usize::from(u16::MAX) {
            return Err(KeyError::TooLong);
        }
        Ok(body)
    }

    /// The fingerprint (section 5.5.4).
    ///
    /// # Errors
    ///
    /// As [`PublicKeyPacket::body`].
    pub fn fingerprint(&self) -> Result<KeyFingerprint, KeyError> {
        let body = self.body()?;
        Ok(match self.version {
            KeyVersion::V4 => {
                let length = u16::try_from(body.len()).map_err(|_| KeyError::TooLong)?;
                let mut hashed = vec![0x99];
                hashed.extend(length.to_be_bytes());
                hashed.extend(body);
                KeyFingerprint::V4(cryptokit::sha1::sha1(&hashed))
            }
            KeyVersion::V6 => {
                let length = u32::try_from(body.len()).map_err(|_| KeyError::TooLong)?;
                let mut hashed = vec![0x9B];
                hashed.extend(length.to_be_bytes());
                hashed.extend(body);
                KeyFingerprint::V6(cryptokit::sha2::sha256(&hashed))
            }
        })
    }
}

/// The fingerprint of a key, of 20 bytes (version 4) or 32 (version 6).
///
/// `Debug` shows the version only; [`fmt::Display`] writes the upper case hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyFingerprint {
    /// Of a version 4 key.
    V4([u8; 20]),
    /// Of a version 6 key.
    V6([u8; 32]),
}

impl KeyFingerprint {
    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V4(bytes) => bytes,
            Self::V6(bytes) => bytes,
        }
    }

    /// The key identifier: the low 64 bits of a version 4 fingerprint, the high 64 bits of a version 6 one. Two keys
    /// can share it.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        let mut id = [0; 8];
        match self {
            Self::V4(bytes) => id.copy_from_slice(&bytes[12..]),
            Self::V6(bytes) => id.copy_from_slice(&bytes[..8]),
        }
        KeyId(id)
    }

    /// The fingerprint as a card stores it (data objects `C7` to `C9`), which has room for 20 bytes only.
    #[must_use]
    pub const fn for_card(&self) -> Option<Fingerprint> {
        match self {
            Self::V4(bytes) => Some(*bytes),
            Self::V6(_) => None,
        }
    }
}

fn hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02X}"))
}

impl fmt::Display for KeyFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(f, self.as_bytes())
    }
}

impl fmt::Debug for KeyFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::V4(_) => "V4(..)",
            Self::V6(_) => "V6(..)",
        })
    }
}

/// A 64-bit key identifier. `Debug` shows none of it; [`fmt::Display`] writes the upper case hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId(pub [u8; 8]);

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(f, &self.0)
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyId(..)")
    }
}
