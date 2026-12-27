# gpgkit

GnuPG and OpenPGP card protocols as typed, I/O-free Rust

Status: early. The identifiers of the OpenPGP card application (application identifier, instruction bytes, data
object tags, status words) are typed, and its commands and answers are framed: `Command` builds the bytes and says
whether sending them can use up a password try or destroy a key; long data is split into a chain or given extended
length fields as the card reports, after the maximum lengths the card announces for objects, passwords and challenges
are checked and a new password is held to the specification's minimum; `Response` splits an answer. `EmulatedCard` answers commands, chained ones included, from
memory, says in its application identifier that it is for test use, and does no cryptography. Secure messaging is
not built, and nothing talks to a card.

## Use

    cargo add gpgkit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
