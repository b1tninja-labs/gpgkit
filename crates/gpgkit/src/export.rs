//! A public key `gpg` can import, made with signatures from a card (`RFC 9580` sections 4.2, 5.2, 5.5.1, 5.11 and 6).
//!
//! Without I/O: a [`SignatureDraft`] gives the bytes for the card's PSO: COMPUTE DIGITAL SIGNATURE and takes the card's
//! answer. Only version 4 keys and signatures are made, which is what a card holds. The signer is the primary key, so it
//! is in the card's signature slot. A subkey that signs would need a signature of its own over the primary key, which is
//! not built.

use crate::{
    HashAlgorithm, KeyError, KeyFlags, KeyMaterial, KeyVersion, PublicKeyPacket, SymmetricAlgorithm,
};

const SIGNATURE: u8 = 2;
const PUBLIC_KEY: u8 = 6;
const USER_ID: u8 = 13;
const PUBLIC_SUBKEY: u8 = 14;

/// The positive certification of a user ID.
const CERTIFICATION: u8 = 0x13;
const SUBKEY_BINDING: u8 = 0x18;

/// The DER bytes before the hash in a `DigestInfo` (card specification section 7.2.10.2).
fn digest_info(hash: HashAlgorithm) -> Option<&'static [u8]> {
    const SHA256: &[u8] = &[
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    const SHA384: &[u8] = &[
        0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        0x05, 0x00, 0x04, 0x30,
    ];
    const SHA512: &[u8] = &[
        0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        0x05, 0x00, 0x04, 0x40,
    ];
    match hash {
        HashAlgorithm::Sha256 => Some(SHA256),
        HashAlgorithm::Sha384 => Some(SHA384),
        HashAlgorithm::Sha512 => Some(SHA512),
        _ => None,
    }
}

/// What the card answers with, and what it is asked to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Rsa {
        modulus: usize,
    },
    /// `r` then `s`, each of this many bytes.
    Ecdsa {
        size: usize,
    },
    /// `R` then `S`, 32 bytes each.
    Eddsa,
}

/// A signature waiting for the card.
///
/// `Debug` shows neither the hash nor the signed data.
#[derive(Clone, PartialEq, Eq)]
pub struct SignatureDraft {
    /// The packet body up to the end of the hashed subpackets.
    hashed: Vec<u8>,
    unhashed: Vec<u8>,
    digest: Vec<u8>,
    hash: HashAlgorithm,
    scheme: Scheme,
}

impl std::fmt::Debug for SignatureDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureDraft")
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

/// The scheme of a signing key and the hash it gets: SHA2-256 for RSA, and for a curve the smallest of SHA2-256, 384
/// and 512 that covers its field (sections 5.2.3.2 and 5.2.3.3).
fn scheme(material: &KeyMaterial) -> Result<(Scheme, HashAlgorithm), KeyError> {
    let for_field = |size: usize| match size {
        0..=32 => HashAlgorithm::Sha256,
        33..=48 => HashAlgorithm::Sha384,
        _ => HashAlgorithm::Sha512,
    };
    match material {
        KeyMaterial::Rsa { n, .. } => {
            let modulus = n.iter().skip_while(|&&byte| byte == 0).count();
            Ok((Scheme::Rsa { modulus }, HashAlgorithm::Sha256))
        }
        KeyMaterial::Ecdsa { curve, .. } => {
            let size = curve.field_size();
            Ok((Scheme::Ecdsa { size }, for_field(size)))
        }
        KeyMaterial::EddsaLegacy { .. } => Ok((Scheme::Eddsa, HashAlgorithm::Sha256)),
        _ => Err(KeyError::CannotSign),
    }
}

fn digest_of(hash: HashAlgorithm, data: &[u8]) -> Vec<u8> {
    match hash {
        HashAlgorithm::Sha384 => cryptokit::sha2::sha384(data).to_vec(),
        HashAlgorithm::Sha512 => cryptokit::sha2::sha512(data).to_vec(),
        _ => cryptokit::sha2::sha256(data).to_vec(),
    }
}

/// Appends one subpacket. Every one made here is shorter than 192 bytes, so its length has one byte.
fn subpacket(out: &mut Vec<u8>, kind: u8, body: &[u8]) -> Result<(), KeyError> {
    let length = u8::try_from(body.len() + 1)
        .ok()
        .filter(|&length| length < 192)
        .ok_or(KeyError::TooLong)?;
    out.extend([length, kind]);
    out.extend_from_slice(body);
    Ok(())
}

/// A key as signatures hash it: `99`, the length and the body (section 5.2.4).
fn hashed_key(out: &mut Vec<u8>, key: &PublicKeyPacket) -> Result<(), KeyError> {
    if key.version != KeyVersion::V4 {
        return Err(KeyError::Version);
    }
    let body = key.body()?;
    let length = u16::try_from(body.len()).map_err(|_| KeyError::TooLong)?;
    out.push(0x99);
    out.extend(length.to_be_bytes());
    out.extend(body);
    Ok(())
}

/// The trailer of a version 4 signature: the signed part of its body, `04 FF` and that part's length.
fn trailer(data: &mut Vec<u8>, hashed: &[u8]) -> Result<(), KeyError> {
    let length = u32::try_from(hashed.len()).map_err(|_| KeyError::TooLong)?;
    data.extend_from_slice(hashed);
    data.extend([0x04, 0xFF]);
    data.extend(length.to_be_bytes());
    Ok(())
}

impl SignatureDraft {
    /// The primary key's certification of a user ID, stating what the primary key may be used for. It asks for AES and
    /// SHA2 and for version 1 encrypted data.
    ///
    /// # Errors
    ///
    /// [`KeyError::Version`], [`KeyError::CannotSign`] for a primary key that cannot sign, [`KeyError::TooLong`] for a
    /// user ID over 4 GiB and the errors of the key's body.
    pub fn certification(
        primary: &PublicKeyPacket,
        user_id: &str,
        flags: KeyFlags,
        created: u32,
    ) -> Result<Self, KeyError> {
        let mut data = Vec::new();
        hashed_key(&mut data, primary)?;
        let length = u32::try_from(user_id.len()).map_err(|_| KeyError::TooLong)?;
        data.push(0xB4);
        data.extend(length.to_be_bytes());
        data.extend_from_slice(user_id.as_bytes());

        let ids = |all: &[SymmetricAlgorithm]| -> Vec<u8> { all.iter().map(|a| a.id()).collect() };
        let mut preferences = Vec::new();
        subpacket(
            &mut preferences,
            11,
            &ids(&[SymmetricAlgorithm::Aes256, SymmetricAlgorithm::Aes128]),
        )?;
        subpacket(
            &mut preferences,
            21,
            &[HashAlgorithm::Sha512.id(), HashAlgorithm::Sha256.id()],
        )?;
        subpacket(&mut preferences, 30, &[0x01])?;
        Self::new(primary, CERTIFICATION, flags, created, &preferences, data)
    }

    /// The primary key's binding of a subkey.
    ///
    /// # Errors
    ///
    /// [`KeyError::BackSignature`] for a subkey that certifies or signs, and otherwise as
    /// [`SignatureDraft::certification`].
    pub fn subkey_binding(
        primary: &PublicKeyPacket,
        subkey: &PublicKeyPacket,
        flags: KeyFlags,
        created: u32,
    ) -> Result<Self, KeyError> {
        if flags.can_sign() || flags.can_certify() {
            return Err(KeyError::BackSignature);
        }
        let mut data = Vec::new();
        hashed_key(&mut data, primary)?;
        hashed_key(&mut data, subkey)?;
        Self::new(primary, SUBKEY_BINDING, flags, created, &[], data)
    }

    fn new(
        primary: &PublicKeyPacket,
        kind: u8,
        flags: KeyFlags,
        created: u32,
        preferences: &[u8],
        mut data: Vec<u8>,
    ) -> Result<Self, KeyError> {
        let (scheme, hash) = scheme(&primary.material)?;
        let fingerprint = primary.fingerprint()?;

        let mut subpackets = Vec::new();
        subpacket(&mut subpackets, 2, &created.to_be_bytes())?;
        // Key flags, subpacket 27 (`1B`), marked critical by the high bit.
        subpacket(&mut subpackets, 0x80 | 0x1B, &[flags.0])?;
        subpackets.extend_from_slice(preferences);
        let issuer = [&[0x04], fingerprint.as_bytes()].concat();
        subpacket(&mut subpackets, 33, &issuer)?;

        let mut hashed = vec![0x04, kind, primary.material.algorithm_id(), hash.id()];
        let length = u16::try_from(subpackets.len()).map_err(|_| KeyError::TooLong)?;
        hashed.extend(length.to_be_bytes());
        hashed.extend(subpackets);

        let mut unhashed = Vec::new();
        subpacket(&mut unhashed, 16, &fingerprint.key_id().0)?;

        trailer(&mut data, &hashed)?;
        Ok(Self {
            digest: digest_of(hash, &data),
            hashed,
            unhashed,
            hash,
            scheme,
        })
    }

    /// The hash of the signed data.
    #[must_use]
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// The data for [`Command::sign`](crate::Command::sign): a `DigestInfo` for RSA, the hash for a curve.
    #[must_use]
    pub fn card_input(&self) -> Vec<u8> {
        match (self.scheme, digest_info(self.hash)) {
            (Scheme::Rsa { .. }, Some(prefix)) => [prefix, &self.digest].concat(),
            _ => self.digest.clone(),
        }
    }

    /// The signature packet, with the card's answer: the RSA signature, or `r` and `s` one after the other, each as
    /// long as the field.
    ///
    /// # Errors
    ///
    /// [`KeyError::Signature`] for an answer of another length than the key's.
    pub fn finish(&self, signature: &[u8]) -> Result<Vec<u8>, KeyError> {
        let (length_fits, half) = match self.scheme {
            Scheme::Rsa { modulus } => (!signature.is_empty() && signature.len() <= modulus, None),
            Scheme::Ecdsa { size } => (signature.len() == 2 * size, Some(size)),
            Scheme::Eddsa => (signature.len() == 64, Some(32)),
        };
        if !length_fits {
            return Err(KeyError::Signature);
        }
        let mut body = self.hashed.clone();
        let length = u16::try_from(self.unhashed.len()).map_err(|_| KeyError::TooLong)?;
        body.extend(length.to_be_bytes());
        body.extend_from_slice(&self.unhashed);
        body.extend_from_slice(&self.digest[..2]);
        match half {
            None => crate::fingerprint::mpi(&mut body, signature)?,
            Some(size) => {
                crate::fingerprint::mpi(&mut body, &signature[..size])?;
                crate::fingerprint::mpi(&mut body, &signature[size..])?;
            }
        }
        packet(SIGNATURE, &body)
    }
}

/// A packet with a header of the current format (section 4.2.1).
fn packet(kind: u8, body: &[u8]) -> Result<Vec<u8>, KeyError> {
    let mut out = vec![0xC0 | kind];
    match body.len() {
        length @ 0..=191 => out.push(u8::try_from(length).map_err(|_| KeyError::TooLong)?),
        length @ 192..=8383 => {
            let [high, low] = u16::try_from(length - 192)
                .map_err(|_| KeyError::TooLong)?
                .to_be_bytes();
            out.extend([high + 192, low]);
        }
        length => {
            out.push(0xFF);
            out.extend(
                u32::try_from(length)
                    .map_err(|_| KeyError::TooLong)?
                    .to_be_bytes(),
            );
        }
    }
    out.extend_from_slice(body);
    Ok(out)
}

/// The binary public key: the primary key, the user ID with its certification, and each subkey with its binding. The
/// signatures are the packets [`SignatureDraft::finish`] gave.
///
/// # Errors
///
/// [`KeyError::Version`] and the errors of the keys' bodies.
pub fn public_key_block(
    primary: &PublicKeyPacket,
    user_id: &str,
    certification: &[u8],
    subkeys: &[(&PublicKeyPacket, &[u8])],
) -> Result<Vec<u8>, KeyError> {
    let body = |key: &PublicKeyPacket| {
        if key.version == KeyVersion::V4 {
            key.body()
        } else {
            Err(KeyError::Version)
        }
    };
    let mut out = packet(PUBLIC_KEY, &body(primary)?)?;
    out.extend(packet(USER_ID, user_id.as_bytes())?);
    out.extend_from_slice(certification);
    for (subkey, binding) in subkeys {
        out.extend(packet(PUBLIC_SUBKEY, &body(subkey)?)?);
        out.extend_from_slice(binding);
    }
    Ok(out)
}

/// The CRC24 of section 6.1.
fn crc24(data: &[u8]) -> u32 {
    let mut crc = 0x00B7_04CE_u32;
    for &byte in data {
        crc ^= u32::from(byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// Appends the base64 digits of up to three bytes, with padding.
fn base64_group(out: &mut String, group: &[u8]) {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let byte = |i: usize| u32::from(group.get(i).copied().unwrap_or(0));
    let bits = (byte(0) << 16) | (byte(1) << 8) | byte(2);
    for i in 0..4 {
        out.push(if i <= group.len() {
            char::from(DIGITS[(bits >> (18 - 6 * i)) as usize & 63])
        } else {
            '='
        });
    }
}

/// The ASCII armor of a public key block, with the checksum. `RFC 9580` discourages the checksum unless a reader needs
/// it, and `GnuPG` 2.4.9 does: without one it reports an error after a block whose length is a multiple of three.
#[must_use]
pub fn armor_public_key(block: &[u8]) -> String {
    let mut out = String::from("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n");
    // 48 bytes are 64 digits, within the 76 a line may have.
    for line in block.chunks(48) {
        for group in line.chunks(3) {
            base64_group(&mut out, group);
        }
        out.push('\n');
    }
    out.push('=');
    base64_group(&mut out, &crc24(block).to_be_bytes()[1..]);
    out.push('\n');
    out.push_str("-----END PGP PUBLIC KEY BLOCK-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `RFC 9580` appendix A.2: a version 4 signature over the document "`OpenPGP`".
    #[test]
    fn the_trailer_of_the_sample_signature() {
        let hashed = [
            0x04, 0x00, 0x16, 0x08, 0x00, 0x06, 0x05, 0x02, 0x55, 0xF9, 0x5F, 0x95,
        ];
        let mut data = b"OpenPGP".to_vec();
        trailer(&mut data, &hashed).unwrap();
        let digest = digest_of(HashAlgorithm::Sha256, &data);
        assert_eq!(
            digest[..8],
            [0xF6, 0x22, 0x0A, 0x3F, 0x75, 0x78, 0x14, 0xF4]
        );
        assert_eq!(
            digest[24..],
            [0xAD, 0x87, 0x1F, 0x30, 0xB1, 0x74, 0x02, 0x80]
        );
    }

    #[test]
    fn packet_lengths_take_one_two_or_five_bytes() {
        let header = |length: usize| {
            let out = packet(2, &vec![0; length]).unwrap();
            out[..out.len() - length].to_vec()
        };
        assert_eq!(header(191), [0xC2, 191]);
        assert_eq!(header(192), [0xC2, 192, 0]);
        assert_eq!(header(8383), [0xC2, 223, 255]);
        assert_eq!(header(8384), [0xC2, 255, 0, 0, 0x20, 0xC0]);
    }
}
