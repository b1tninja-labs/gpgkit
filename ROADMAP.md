# gpgkit roadmap: the obligation matrix and the open decisions

Written 2026-12-23. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust
projects. Rungs 0 and 1 are done; no command is framed and there is no I/O.

Status:

- `[ok]` the named test exists and passed on the date given; for a row whose work is not code, the review was done.
- `[open]` not built; the test cell names the stub, or says `none` for a row whose work is not code.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Source import: the OpenPGP card specification is served by `primarysource` or pinned locally, and the choice is recorded (rung 0) | `docs/sources.md`; served as `gnupg:openpgp-card`, version 3.4.1 | none: review, 2026-12-23 |
| [ok] | Constants: application identifier, instructions, data object tags and status words, typed and checked against the specification (rung 1); Yubico's attestation values are left to `ybkit` | card specification §4.2.1, §4.4.1, §4.4.2, §7.1, §7.2, §7.9 | `crates/gpgkit/tests/identifiers.rs`, 2026-12-23 |
| [open] | Command and answer framing for selection, data objects and the key operations, with the commands that consume a retry or destroy a key marked (rung 2); includes class and parameter bytes, which data objects each command reaches, and the key import tags | card specification §7, §4.4; partly read | none: not started |
| [open] | An in-memory emulated card that reports itself as emulated (rung 3) | `PLAN.md`, "What it must not do" | none: not started |

## Open decisions (owner)

| # | Decision | Default until answered |
|---|---|---|
| G1 | Scope: only the card protocol, or also the `gpg-agent` protocol and OpenPGP packets in Rust (`pgpenv` reads packets in Python) | card protocol only |
| G2 | Path dependency on `cardkit` for the APDU layer | no dependency |
| G3 | A GitHub repository, and its visibility. The owner asked for the push on 2026-12-23, then for it to be public | public: `b1tninja-labs/gpgkit` |
