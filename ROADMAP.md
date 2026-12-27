# gpgkit roadmap: the obligation matrix and the open decisions

Written 2026-12-23. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust
projects. Rung 1 is built, rung 0 awaits review, rungs 2 and 3 are built in part; there is no I/O.

Status:

- `[ok]` the named test exists and passed on the date given.
- `[open]` not built, or built with gaps; the test cell names the stub or the partial test and the gaps, or says
  `none` for a row whose work is not code.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Source import: the OpenPGP card specification is served by `primarysource` or pinned locally, and the choice is recorded (rung 0) | `docs/sources.md`; served as `gnupg:openpgp-card`, version 3.4.1 | none: review |
| [ok] | Constants: application identifier, instructions, data object tags and status words, typed and checked against the specification (rung 1); Yubico's attestation values are left to `ybkit` | card specification §4.2.1, §4.4.1, §4.4.2, §7.1, §7.2, §7.9 | `crates/gpgkit/tests/identifiers.rs`, 2026-12-23 |
| [open] | Command and answer framing for selection, data objects and the key operations, with the commands that consume a retry or destroy a key marked (rung 2); includes class and parameter bytes, which data objects each command reaches, and the key import tags | card specification §4.4, §7 | `crates/gpgkit/tests/framing.rs`, 2026-12-23, and `crates/gpgkit/tests/objects.rs`, 2026-12-24, cover part; `framing.rs` covers command chaining, extended length, the fixed lengths, the maxima a card announces (checked by `frame`, not by `encode`) and the contents of `F4` and the KDF object, 2026-12-25; `objects.rs` covers the KDF object and `emulator.rs` the agreement on the maxima. Gaps: no secure messaging (class bytes `00` and `10` only); no command was chained to a card; `frame` checks only the maxima it was given, and none for objects the specification leaves under "etc." (`FB`); the minimum length of a new user or admin password is checked by `frame` (not by `encode`), in bytes; key parts of an algorithm the specification does not describe, or of a curve its annex does not list, are not checked for length; no GET DATA with the odd instruction byte; data objects and public keys are parsed; the lengths in a public key are checked against the algorithm attributes only when the caller asks (`PublicKey::check`), and curve identifiers are matched against the six of the annex (`Curve`), so a point on another curve and a key of an undescribed algorithm are not checked; the card holder certificate, login data, URL and private use objects stay opaque, and no parser was run against a card; passwords and keys held in a command are not wiped from memory; the length fields follow the examples of the specification, `ISO 7816-4` not read |
| [open] | An in-memory emulated card that reports itself as emulated (rung 3) | `PLAN.md`, "What it must not do"; card specification §4.1.3, §4.3, §4.4, §5, §7 | `crates/gpgkit/tests/emulator.rs`, 2026-12-27, covers selection, the data objects, passwords and retry counters in both formats (UTF-8 and PIN block format 2), command chaining, `EF.ATR/INFO` through GET DATA with the odd instruction byte, key import, public key read, access conditions and life cycle. Gaps: no cryptography, so signing, deciphering, enciphering, authentication, GET CHALLENGE and, without a staged public key, key generation are refused with `NeedsCryptography`; the signature counter therefore stays zero; class bytes `00` and `10` only (no secure messaging); no response is chained other than through GET RESPONSE; no `EF.DIR`, and `EF.ATR/INFO` is read only whole; GET CHALLENGE is refused with `NeedsCryptography` although the card announces none, while `frame` refuses it for that card; where the specification is silent the behaviour is an assumption (`docs/sources.md`), and none was compared with a card |

## Open decisions (owner)

| # | Decision | Default until answered |
|---|---|---|
| G1 | Scope: only the card protocol, or also the `gpg-agent` protocol and OpenPGP packets in Rust (`pgpenv` reads packets in Python) | card protocol only |
| G2 | Path dependency on `cardkit` for the APDU layer | no dependency |
| G3 | A GitHub repository, and its visibility. The owner asked for the push on 2026-12-23, then for it to be public | public: `b1tninja-labs/gpgkit` |
