//! A primary key with its subkeys, what each may be used for, and which of the card's three keys it can be.
//!
//! The uses of a key are stated in signatures (`RFC 9580` section 5.2.3.29), which this crate does not read; the caller
//! fills them in, from `pgpenv` or elsewhere. Nothing here says that a key is valid, unexpired or not revoked.

use crate::{Fingerprint, KeyError, KeyRef, PerKey, PublicKeyAlgorithm, PublicKeyPacket};

/// The key flags of a signature, first octet (section 5.2.3.29). Later octets hold only reserved flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct KeyFlags(pub u8);

macro_rules! flags {
    ($($(#[$doc:meta])* $name:ident, $constant:ident = $bit:literal;)*) => {
        impl KeyFlags {
            $(
                #[doc = concat!("The flag `", stringify!($constant), "`.")]
                pub const $constant: Self = Self($bit);

                $(#[$doc])*
                #[must_use]
                pub const fn $name(self) -> bool {
                    self.0 & $bit != 0
                }
            )*
        }
    };
}

flags! {
    /// May certify other keys.
    can_certify, CERTIFY = 0x01;
    /// May sign data.
    can_sign, SIGN = 0x02;
    /// May encrypt communications.
    can_encrypt_communications, ENCRYPT_COMMUNICATIONS = 0x04;
    /// May encrypt storage.
    can_encrypt_storage, ENCRYPT_STORAGE = 0x08;
    /// The private key may have been split.
    split, SPLIT = 0x10;
    /// May authenticate.
    can_authenticate, AUTHENTICATE = 0x20;
    /// More than one person may have the private key.
    group, GROUP = 0x80;
}

impl KeyFlags {
    /// The flags of a key flags subpacket. A short or empty value has the unstated flags clear.
    #[must_use]
    pub fn from_octets(octets: &[u8]) -> Self {
        Self(octets.first().copied().unwrap_or(0))
    }
}

impl std::ops::BitOr for KeyFlags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl KeyRef {
    /// Whether the card's operation for this key serves what the flags allow: signing and certifying are signatures,
    /// either kind of encryption is deciphering, and authentication is internal authentication.
    #[must_use]
    pub const fn serves(self, flags: KeyFlags) -> bool {
        match self {
            Self::Signature => flags.can_sign() || flags.can_certify(),
            Self::Decryption => flags.can_encrypt_communications() || flags.can_encrypt_storage(),
            Self::Authentication => flags.can_authenticate(),
        }
    }

    /// Whether a key of this algorithm can do the card's operation for this key at all: the decryption key needs an
    /// encryption algorithm, the others a signature algorithm. It does not say that a given card supports it; that is
    /// in the card's algorithm information.
    #[must_use]
    pub const fn accepts(self, algorithm: PublicKeyAlgorithm) -> bool {
        match self {
            Self::Decryption => algorithm.can_encrypt(),
            Self::Signature | Self::Authentication => algorithm.can_sign(),
        }
    }
}

/// One key of a certificate: the primary key or a subkey.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ComponentKey {
    /// The public key packet.
    pub packet: PublicKeyPacket,
    /// What the key may be used for, as its binding or self-signature says.
    pub flags: KeyFlags,
}

impl ComponentKey {
    /// Whether this key can be the card's key: its flags ask for that operation and its algorithm can do it.
    #[must_use]
    pub fn fits(&self, key: KeyRef) -> bool {
        PublicKeyAlgorithm::from_id(self.packet.material.algorithm_id())
            .is_some_and(|algorithm| key.accepts(algorithm) && key.serves(self.flags))
    }
}

/// A primary key and its subkeys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Certificate {
    /// The primary key.
    pub primary: ComponentKey,
    /// The subkeys, in the order they came.
    pub subkeys: Vec<ComponentKey>,
}

impl Certificate {
    /// The primary key, then the subkeys.
    pub fn keys(&self) -> impl Iterator<Item = &ComponentKey> {
        std::iter::once(&self.primary).chain(&self.subkeys)
    }

    /// The keys that can be this card key, in the certificate's order. Choosing among them is the caller's matter.
    pub fn candidates(&self, key: KeyRef) -> impl Iterator<Item = &ComponentKey> {
        self.keys().filter(move |component| component.fits(key))
    }

    /// For each card key, the key of this certificate whose fingerprint the card holds there. Flags are not looked at:
    /// the card's fingerprint is what names the key. A card holds version 4 fingerprints only.
    ///
    /// # Errors
    ///
    /// The [`KeyError`] of the first key whose fingerprint cannot be computed.
    pub fn on_card(
        &self,
        fingerprints: &PerKey<Option<Fingerprint>>,
    ) -> Result<PerKey<Option<&ComponentKey>>, KeyError> {
        let mut found = PerKey {
            signature: None,
            decryption: None,
            authentication: None,
        };
        for component in self.keys() {
            let Some(own) = component.packet.fingerprint()?.for_card() else {
                continue;
            };
            let own = Some(own);
            if fingerprints.signature == own {
                found.signature = Some(component);
            }
            if fingerprints.decryption == own {
                found.decryption = Some(component);
            }
            if fingerprints.authentication == own {
                found.authentication = Some(component);
            }
        }
        Ok(found)
    }
}
