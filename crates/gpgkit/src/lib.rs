//! `GnuPG` and `OpenPGP` card protocols as typed, I/O-free Rust
//!
//! So far this holds the identifiers of the `OpenPGP` card application, the framing of its commands and answers,
//! parsers for the data objects in those answers and an emulated card in memory, after version 3.4.1 of its
//! specification, and the `OpenPGP` algorithm registry, public key fingerprints and a model of a key with its subkeys,
//! after `RFC 9580` (`docs/sources.md`). It also makes the public key block of a key on a card, with the signatures the
//! card is asked for ([`SignatureDraft`]). Nothing here talks to a card.

mod aid;
mod algorithm;
mod certificate;
mod command;
mod data;
mod emulator;
mod error;
mod export;
mod fingerprint;
mod historical;
mod instruction;
mod kdf;
mod key;
mod public_key;
mod registry;
mod response;
mod status;
mod tag;
mod tlv;
mod transfer;

pub use aid::{APPLICATION_AID, AidError, ApplicationId};
pub use algorithm::{AlgorithmAttributes, AlgorithmInformation, Curve, EcUse, RsaImportFormat};
pub use certificate::{Certificate, ComponentKey, KeyFlags};
pub use command::{
    AssignableOperation, ChangeablePassword, Command, ElementaryFile, Encoding, Occurrence,
    Password, PasswordKind,
};
pub use data::{
    ApplicationRelatedData, CardholderData, ExtendedCapabilities, ExtendedLength, ExtraEntry,
    Fingerprint, GeneralFeatures, KeyInformation, KeyStatus, PasswordFormat, PasswordStatus,
    PerKey, SecureMessagingAlgorithm, SecuritySupport, Sex, TouchPolicy, UserInteraction,
    aes_cryptogram,
};
pub use emulator::{EmulatedCard, KeyDoesNotFit, NeedsCryptography};
pub use error::{FrameError, ParseError};
pub use export::{SignatureDraft, armor_public_key, public_key_block};
pub use fingerprint::{KeyError, KeyFingerprint, KeyId, KeyMaterial, KeyVersion, PublicKeyPacket};
pub use historical::{CardCapabilities, CardServiceData, HistoricalBytes, LifeCycle};
pub use instruction::Instruction;
pub use kdf::{Kdf, KdfAlgorithm, KdfHash};
pub use key::{Crt, KeyRef, PrivateKey};
pub use public_key::PublicKey;
pub use registry::{EcdhKdf, HashAlgorithm, OpenPgpCurve, PublicKeyAlgorithm, SymmetricAlgorithm};
pub use response::Response;
pub use status::Status;
pub use tag::DataObject;
pub use transfer::TransferLimits;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "gpgkit");
    }
}
