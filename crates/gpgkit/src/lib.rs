//! `GnuPG` and `OpenPGP` card protocols as typed, I/O-free Rust
//!
//! So far this holds the identifiers of the `OpenPGP` card application, the framing of its commands and answers,
//! parsers for the data objects in those answers and an emulated card in memory, after version 3.4.1 of its
//! specification (`docs/sources.md`). Nothing here talks to a card.

mod aid;
mod algorithm;
mod command;
mod data;
mod emulator;
mod error;
mod historical;
mod instruction;
mod kdf;
mod key;
mod public_key;
mod response;
mod status;
mod tag;
mod tlv;
mod transfer;

pub use aid::{APPLICATION_AID, AidError, ApplicationId};
pub use algorithm::{AlgorithmAttributes, AlgorithmInformation, Curve, EcUse, RsaImportFormat};
pub use command::{
    AssignableOperation, ChangeablePassword, Command, ElementaryFile, Encoding, Occurrence,
    Password, PasswordKind,
};
pub use data::{
    ApplicationRelatedData, CardholderData, ExtendedCapabilities, ExtendedLength, Fingerprint,
    GeneralFeatures, KeyInformation, KeyStatus, PasswordFormat, PasswordStatus, PerKey,
    SecureMessagingAlgorithm, SecuritySupport, Sex, TouchPolicy, UserInteraction, aes_cryptogram,
};
pub use emulator::{EmulatedCard, KeyDoesNotFit, NeedsCryptography};
pub use error::{FrameError, ParseError};
pub use historical::{CardCapabilities, CardServiceData, HistoricalBytes, LifeCycle};
pub use instruction::Instruction;
pub use kdf::{Kdf, KdfAlgorithm, KdfHash};
pub use key::{Crt, KeyRef, PrivateKey};
pub use public_key::PublicKey;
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
