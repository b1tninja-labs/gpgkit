//! The `OpenPGP` algorithm identifiers and curves: `RFC 9580` sections 9.1, 9.2, 9.3, 9.5 and 11.5.1, and the post-quantum
//! identifiers of `RFC 9980` section 2.1.
//!
//! These are the identifiers of the `OpenPGP` message format. The card's own algorithm attributes are in
//! [`AlgorithmAttributes`](crate::AlgorithmAttributes), and the six curves of the card specification's annex in
//! [`Curve`](crate::Curve).

/// A public key algorithm. Reserved and private identifiers are not listed; [`PublicKeyAlgorithm::from_id`] answers
/// `None` for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PublicKeyAlgorithm {
    /// RSA, to encrypt or sign.
    Rsa,
    /// RSA, to encrypt only.
    RsaEncryptOnly,
    /// RSA, to sign only.
    RsaSignOnly,
    /// Elgamal, to encrypt only.
    Elgamal,
    /// DSA.
    Dsa,
    /// ECDH.
    Ecdh,
    /// ECDSA.
    Ecdsa,
    /// `EdDSALegacy`, deprecated.
    EddsaLegacy,
    /// X25519.
    X25519,
    /// X448.
    X448,
    /// Ed25519.
    Ed25519,
    /// Ed448.
    Ed448,
    /// ML-DSA-65 with Ed25519.
    MlDsa65Ed25519,
    /// ML-DSA-87 with Ed448.
    MlDsa87Ed448,
    /// SLH-DSA-SHAKE-128s.
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-128f.
    SlhDsaShake128f,
    /// SLH-DSA-SHAKE-256s.
    SlhDsaShake256s,
    /// ML-KEM-768 with X25519.
    MlKem768X25519,
    /// ML-KEM-1024 with X448.
    MlKem1024X448,
}

impl PublicKeyAlgorithm {
    /// Every algorithm listed, by identifier.
    pub const ALL: [Self; 19] = [
        Self::Rsa,
        Self::RsaEncryptOnly,
        Self::RsaSignOnly,
        Self::Elgamal,
        Self::Dsa,
        Self::Ecdh,
        Self::Ecdsa,
        Self::EddsaLegacy,
        Self::X25519,
        Self::X448,
        Self::Ed25519,
        Self::Ed448,
        Self::MlDsa65Ed25519,
        Self::MlDsa87Ed448,
        Self::SlhDsaShake128s,
        Self::SlhDsaShake128f,
        Self::SlhDsaShake256s,
        Self::MlKem768X25519,
        Self::MlKem1024X448,
    ];

    /// The identifier.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Rsa => 1,
            Self::RsaEncryptOnly => 2,
            Self::RsaSignOnly => 3,
            Self::Elgamal => 16,
            Self::Dsa => 17,
            Self::Ecdh => 18,
            Self::Ecdsa => 19,
            Self::EddsaLegacy => 22,
            Self::X25519 => 25,
            Self::X448 => 26,
            Self::Ed25519 => 27,
            Self::Ed448 => 28,
            Self::MlDsa65Ed25519 => 30,
            Self::MlDsa87Ed448 => 31,
            Self::SlhDsaShake128s => 32,
            Self::SlhDsaShake128f => 33,
            Self::SlhDsaShake256s => 34,
            Self::MlKem768X25519 => 35,
            Self::MlKem1024X448 => 36,
        }
    }

    /// The algorithm with this identifier.
    #[must_use]
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|algorithm| algorithm.id() == id)
    }

    /// Whether a key of this algorithm can make signatures.
    #[must_use]
    pub const fn can_sign(self) -> bool {
        matches!(
            self,
            Self::Rsa
                | Self::RsaSignOnly
                | Self::Dsa
                | Self::Ecdsa
                | Self::EddsaLegacy
                | Self::Ed25519
                | Self::Ed448
                | Self::MlDsa65Ed25519
                | Self::MlDsa87Ed448
                | Self::SlhDsaShake128s
                | Self::SlhDsaShake128f
                | Self::SlhDsaShake256s
        )
    }

    /// Whether a key of this algorithm can receive encrypted session keys.
    #[must_use]
    pub const fn can_encrypt(self) -> bool {
        matches!(
            self,
            Self::Rsa
                | Self::RsaEncryptOnly
                | Self::Elgamal
                | Self::Ecdh
                | Self::X25519
                | Self::X448
                | Self::MlKem768X25519
                | Self::MlKem1024X448
        )
    }

    /// Whether `RFC 9580` section 9.1 calls keys of this algorithm deprecated.
    #[must_use]
    pub const fn deprecated(self) -> bool {
        matches!(
            self,
            Self::Rsa
                | Self::RsaEncryptOnly
                | Self::RsaSignOnly
                | Self::Elgamal
                | Self::Dsa
                | Self::EddsaLegacy
        )
    }
}

/// A curve an `OpenPGP` key names by object identifier (section 9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OpenPgpCurve {
    /// NIST P-256.
    NistP256,
    /// NIST P-384.
    NistP384,
    /// NIST P-521.
    NistP521,
    /// brainpoolP256r1.
    BrainpoolP256r1,
    /// brainpoolP384r1.
    BrainpoolP384r1,
    /// brainpoolP512r1.
    BrainpoolP512r1,
    /// `Ed25519Legacy`, deprecated and only in version 4 keys.
    Ed25519Legacy,
    /// `Curve25519Legacy`, deprecated and only in version 4 keys.
    Curve25519Legacy,
}

impl OpenPgpCurve {
    /// Every curve of the table, in its order.
    pub const ALL: [Self; 8] = [
        Self::NistP256,
        Self::NistP384,
        Self::NistP521,
        Self::BrainpoolP256r1,
        Self::BrainpoolP384r1,
        Self::BrainpoolP512r1,
        Self::Ed25519Legacy,
        Self::Curve25519Legacy,
    ];

    /// The object identifier as `OpenPGP` writes it: without the DER tag and length.
    #[must_use]
    pub const fn oid(self) -> &'static [u8] {
        match self {
            Self::NistP256 => &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
            Self::NistP384 => &[0x2B, 0x81, 0x04, 0x00, 0x22],
            Self::NistP521 => &[0x2B, 0x81, 0x04, 0x00, 0x23],
            Self::BrainpoolP256r1 => &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
            Self::BrainpoolP384r1 => &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B],
            Self::BrainpoolP512r1 => &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D],
            Self::Ed25519Legacy => &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01],
            Self::Curve25519Legacy => &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01],
        }
    }

    /// The curve with this object identifier.
    #[must_use]
    pub fn from_oid(oid: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|curve| curve.oid() == oid)
    }

    /// The bytes of a field element (the column "fsize").
    #[must_use]
    pub const fn field_size(self) -> usize {
        match self {
            Self::NistP256
            | Self::BrainpoolP256r1
            | Self::Ed25519Legacy
            | Self::Curve25519Legacy => 32,
            Self::NistP384 | Self::BrainpoolP384r1 => 48,
            Self::BrainpoolP512r1 => 64,
            Self::NistP521 => 66,
        }
    }

    /// Whether the curve is one of the two deprecated ones that only version 4 keys may use.
    #[must_use]
    pub const fn legacy(self) -> bool {
        matches!(self, Self::Ed25519Legacy | Self::Curve25519Legacy)
    }

    /// Whether a key of this algorithm may name the curve (the column "Usage").
    #[must_use]
    pub const fn allows(self, algorithm: PublicKeyAlgorithm) -> bool {
        use PublicKeyAlgorithm as A;
        match self {
            Self::Ed25519Legacy => matches!(algorithm, A::EddsaLegacy),
            Self::Curve25519Legacy => matches!(algorithm, A::Ecdh),
            _ => matches!(algorithm, A::Ecdsa | A::Ecdh),
        }
    }
}

/// A hash algorithm identifier (section 9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// RIPEMD-160.
    Ripemd160,
    /// SHA2-256.
    Sha256,
    /// SHA2-384.
    Sha384,
    /// SHA2-512.
    Sha512,
    /// SHA2-224.
    Sha224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-512.
    Sha3_512,
}

impl HashAlgorithm {
    /// Every algorithm listed.
    pub const ALL: [Self; 9] = [
        Self::Md5,
        Self::Sha1,
        Self::Ripemd160,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha224,
        Self::Sha3_256,
        Self::Sha3_512,
    ];

    /// The identifier.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Md5 => 1,
            Self::Sha1 => 2,
            Self::Ripemd160 => 3,
            Self::Sha256 => 8,
            Self::Sha384 => 9,
            Self::Sha512 => 10,
            Self::Sha224 => 11,
            Self::Sha3_256 => 12,
            Self::Sha3_512 => 14,
        }
    }

    /// The algorithm with this identifier.
    #[must_use]
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|algorithm| algorithm.id() == id)
    }
}

/// A symmetric key algorithm identifier (section 9.3), without the plaintext identifier 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SymmetricAlgorithm {
    /// IDEA.
    Idea,
    /// `TripleDES`.
    TripleDes,
    /// CAST5 with a 128-bit key.
    Cast5,
    /// Blowfish with a 128-bit key.
    Blowfish,
    /// AES with a 128-bit key.
    Aes128,
    /// AES with a 192-bit key.
    Aes192,
    /// AES with a 256-bit key.
    Aes256,
    /// Twofish with a 256-bit key.
    Twofish,
    /// Camellia with a 128-bit key.
    Camellia128,
    /// Camellia with a 192-bit key.
    Camellia192,
    /// Camellia with a 256-bit key.
    Camellia256,
}

impl SymmetricAlgorithm {
    /// Every algorithm listed.
    pub const ALL: [Self; 11] = [
        Self::Idea,
        Self::TripleDes,
        Self::Cast5,
        Self::Blowfish,
        Self::Aes128,
        Self::Aes192,
        Self::Aes256,
        Self::Twofish,
        Self::Camellia128,
        Self::Camellia192,
        Self::Camellia256,
    ];

    /// The identifier.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Idea => 1,
            Self::TripleDes => 2,
            Self::Cast5 => 3,
            Self::Blowfish => 4,
            Self::Aes128 => 7,
            Self::Aes192 => 8,
            Self::Aes256 => 9,
            Self::Twofish => 10,
            Self::Camellia128 => 11,
            Self::Camellia192 => 12,
            Self::Camellia256 => 13,
        }
    }

    /// The algorithm with this identifier.
    #[must_use]
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|algorithm| algorithm.id() == id)
    }
}

/// The key derivation parameters of an ECDH public key (section 5.5.5.6). They are part of what the fingerprint
/// hashes, so the same point with other parameters is another key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EcdhKdf {
    /// The hash of the key derivation.
    pub hash: HashAlgorithm,
    /// The algorithm that wraps the session key.
    pub cipher: SymmetricAlgorithm,
}

impl EcdhKdf {
    /// The parameters section 11.5.1 gives for a curve: required in a version 6 key, recommended in a version 4 one.
    /// `None` for the curve that only signs. A key that already exists may have others; read its own.
    #[must_use]
    pub const fn for_curve(curve: OpenPgpCurve) -> Option<Self> {
        use HashAlgorithm as H;
        use SymmetricAlgorithm as S;
        let (hash, cipher) = match curve {
            OpenPgpCurve::NistP256
            | OpenPgpCurve::BrainpoolP256r1
            | OpenPgpCurve::Curve25519Legacy => (H::Sha256, S::Aes128),
            OpenPgpCurve::NistP384 | OpenPgpCurve::BrainpoolP384r1 => (H::Sha384, S::Aes192),
            OpenPgpCurve::NistP521 | OpenPgpCurve::BrainpoolP512r1 => (H::Sha512, S::Aes256),
            OpenPgpCurve::Ed25519Legacy => return None,
        };
        Some(Self { hash, cipher })
    }
}
