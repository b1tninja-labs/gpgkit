//! Key references and private key import (specification sections 4.4.3.12 and 7.2.14, and chapter 5).

use std::fmt;

use crate::FrameError;
use crate::tlv;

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

impl PrivateKey<'_> {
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
