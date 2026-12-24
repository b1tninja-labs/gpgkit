//! `GnuPG` and `OpenPGP` card protocols as typed, I/O-free Rust
//!
//! So far this holds the identifiers of the `OpenPGP` card application and the framing of its commands and answers,
//! after version 3.4.1 of its specification (`docs/sources.md`). Nothing here talks to a card.

mod aid;
mod command;
mod error;
mod instruction;
mod key;
mod response;
mod status;
mod tag;
mod tlv;

pub use aid::{APPLICATION_AID, AidError, ApplicationId};
pub use command::{
    AssignableOperation, ChangeablePassword, Command, Encoding, Occurrence, Password,
};
pub use error::FrameError;
pub use instruction::Instruction;
pub use key::{Crt, KeyRef, PrivateKey};
pub use response::Response;
pub use status::Status;
pub use tag::DataObject;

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
