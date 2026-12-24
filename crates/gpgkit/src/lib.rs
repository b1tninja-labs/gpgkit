//! `GnuPG` and `OpenPGP` card protocols as typed, I/O-free Rust
//!
//! So far this holds the identifiers of the `OpenPGP` card application, after version 3.4.1 of its specification
//! (`docs/sources.md`). Nothing here talks to a card.

mod aid;
mod instruction;
mod status;
mod tag;

pub use aid::{APPLICATION_AID, AidError, ApplicationId};
pub use instruction::Instruction;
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
