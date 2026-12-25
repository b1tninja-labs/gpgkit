//! Key references and private key import (specification sections 4.4.3.12 and 7.2.14, and chapter 5).

use std::fmt;

use crate::tlv;
use crate::{AlgorithmAttributes, FrameError, RsaImportFormat};

/// One of the application's three keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyRef {
    /// The signature key.
    Signature,
    /// The decryption key.
    Decryption,
    /// The authentication key.
    Authentication,
}

impl KeyRef {
    /// The key reference number.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Signature => 0x01,
            Self::Decryption => 0x02,
            Self::Authentication => 0x03,
        }
    }

    /// The control reference template that names the key, in its short form.
    pub(crate) const fn template(self) -> [u8; 2] {
        match self {
            Self::Signature => [0xB6, 0x00],
            Self::Decryption => [0xB8, 0x00],
            Self::Authentication => [0xA4, 0x00],
        }
    }
}

/// The parts of a private key to import. Which form a card takes is in its algorithm attributes.
///
/// The `Debug` output names the form only.
#[derive(Clone, Copy)]
pub enum PrivateKey<'a> {
    /// An RSA key.
    Rsa {
        /// The public exponent.
        e: &'a [u8],
        /// The first prime.
        p: &'a [u8],
        /// The second prime.
        q: &'a [u8],
        /// The further values of the Chinese Remainder Theorem forms.
        crt: Option<Crt<'a>>,
        /// The modulus, for the forms that carry it.
        modulus: Option<&'a [u8]>,
    },
    /// An elliptic curve key, for signing, authentication or ECDH.
    Ec {
        /// The private key, big-endian and zero-padded to the field size.
        private: &'a [u8],
        /// The public key, for the form that carries it.
        public: Option<&'a [u8]>,
    },
}

/// The values the Chinese Remainder Theorem forms of an RSA key add.
#[derive(Clone, Copy)]
pub struct Crt<'a> {
    /// The inverse of `q` modulo `p`.
    pub pq: &'a [u8],
    /// The private exponent modulo `p - 1`.
    pub dp1: &'a [u8],
    /// The private exponent modulo `q - 1`.
    pub dq1: &'a [u8],
}

impl fmt::Debug for Crt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Crt").finish_non_exhaustive()
    }
}

impl fmt::Debug for PrivateKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let form = match self {
            Self::Rsa { .. } => "Rsa",
            Self::Ec { .. } => "Ec",
        };
        f.debug_struct(form).finish_non_exhaustive()
    }
}

/// The field size in bytes of the curves in the specification's annex (chapter 10), by object identifier.
fn field_size(oid: &[u8]) -> Option<usize> {
    match oid {
        // ansix9p256r1 and brainpoolP256r1.
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
        | [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07] => Some(32),
        // ansix9p384r1 and brainpoolP384r1.
        [0x2B, 0x81, 0x04, 0x00, 0x22] | [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B] => {
            Some(48)
        }
        // ansix9p521r1.
        [0x2B, 0x81, 0x04, 0x00, 0x23] => Some(66),
        // brainpoolP512r1.
        [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D] => Some(64),
        _ => None,
    }
}

/// A part with the tag it has in the private key template, refused unless its length passes.
fn part(tag: u16, value: &[u8], passes: impl Fn(usize) -> bool) -> Result<(), FrameError> {
    if value.is_empty() {
        return Err(FrameError::Empty);
    }
    if !passes(value.len()) {
        return Err(FrameError::PartLength(tag));
    }
    Ok(())
}

impl PrivateKey<'_> {
    /// Whether these are the parts the algorithm attributes ask for, with their lengths (sections 4.4.3.9 and
    /// 4.4.3.12).
    pub(crate) fn check(&self, attributes: &AlgorithmAttributes<'_>) -> Result<(), FrameError> {
        match (*attributes, *self) {
            (
                AlgorithmAttributes::Rsa {
                    modulus_bits,
                    exponent_bits,
                    import,
                },
                Self::Rsa {
                    e,
                    p,
                    q,
                    crt,
                    modulus,
                },
            ) => {
                let (with_crt, with_modulus) = match import {
                    RsaImportFormat::Standard => (false, false),
                    RsaImportFormat::StandardWithModulus => (false, true),
                    RsaImportFormat::Crt => (true, false),
                    RsaImportFormat::CrtWithModulus => (true, true),
                };
                if crt.is_some() != with_crt || modulus.is_some() != with_modulus {
                    return Err(FrameError::KeyForm);
                }
                let exponent = usize::from(exponent_bits).div_ceil(8);
                let prime = usize::from(modulus_bits).div_ceil(16);
                let whole = usize::from(modulus_bits).div_ceil(8);
                part(0x91, e, |length| length <= exponent)?;
                part(0x92, p, |length| length == prime)?;
                part(0x93, q, |length| length == prime)?;
                if let Some(Crt { pq, dp1, dq1 }) = crt {
                    // Each is reduced by a prime or by one less, so it is no longer than a prime.
                    part(0x94, pq, |length| length <= prime)?;
                    part(0x95, dp1, |length| length <= prime)?;
                    part(0x96, dq1, |length| length <= prime)?;
                }
                if let Some(n) = modulus {
                    part(0x97, n, |length| length == whole)?;
                }
                Ok(())
            }
            (
                AlgorithmAttributes::Ec {
                    oid,
                    import_with_public_key,
                    ..
                },
                Self::Ec { private, public },
            ) => {
                if public.is_some() != import_with_public_key {
                    return Err(FrameError::KeyForm);
                }
                let Some(size) = field_size(oid) else {
                    return Ok(());
                };
                part(0x92, private, |length| length == size)?;
                if let Some(point) = public {
                    // The text gives a point 2z or z+1 bytes, and 2z+1 in the format with the leading 04.
                    part(0x99, point, |length| {
                        length == size + 1 || length == 2 * size || length == 2 * size + 1
                    })?;
                }
                Ok(())
            }
            (AlgorithmAttributes::Other { .. }, _) => Ok(()),
            _ => Err(FrameError::KeyForm),
        }
    }

    /// The extended header list: the key's template, the tags and lengths of the parts, then the parts themselves.
    pub(crate) fn header_list(&self, key: KeyRef) -> Result<Vec<u8>, FrameError> {
        let parts: Vec<(u16, &[u8])> = match *self {
            Self::Rsa {
                e,
                p,
                q,
                crt,
                modulus,
            } => {
                let mut parts = vec![(0x91, e), (0x92, p), (0x93, q)];
                if let Some(Crt { pq, dp1, dq1 }) = crt {
                    parts.extend([(0x94, pq), (0x95, dp1), (0x96, dq1)]);
                }
                parts.extend(modulus.map(|n| (0x97, n)));
                parts
            }
            Self::Ec { private, public } => {
                let mut parts = vec![(0x92, private)];
                parts.extend(public.map(|point| (0x99, point)));
                parts
            }
        };
        let mut template = Vec::new();
        let mut values = Vec::new();
        for (tag, value) in parts {
            if value.is_empty() {
                return Err(FrameError::Empty);
            }
            template.extend(tlv::header(tag, value.len())?);
            values.extend_from_slice(value);
        }
        let mut list = key.template().to_vec();
        list.extend(tlv::encode(0x7F48, &template)?);
        list.extend(tlv::encode(0x5F48, &values)?);
        tlv::encode(0x4D, &list)
    }
}
