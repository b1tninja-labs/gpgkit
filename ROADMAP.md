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
| [open] | Command and answer framing for selection, data objects and the key operations, with the commands that consume a retry or destroy a key marked (rung 2); includes class and parameter bytes, which data objects each command reaches, and the key import tags | card specification §4.4, §7 | `crates/gpgkit/tests/framing.rs`, 2026-12-23, and `crates/gpgkit/tests/objects.rs`, 2026-12-24, cover part; `framing.rs` covers command chaining, extended length, the fixed lengths, the maxima a card announces (checked by `frame`, not by `encode`) and the contents of `F4` and the KDF object, 2026-12-25; `objects.rs` covers the KDF object and `emulator.rs` the agreement on the maxima. Gaps: no secure messaging (class bytes `00` and `10` only); no command was chained to a card; `frame` checks only the maxima it was given, and none for objects the specification leaves under "etc." (`FB`); the minimum length of a new user or admin password is checked by `frame` (not by `encode`), in bytes; key parts of an algorithm the specification does not describe, or of a curve its annex does not list, are not checked for length; GET DATA with the odd instruction byte is framed only as section 7.2.6 and section 4.1 use it, all of `EF.DIR` or `EF.ATR/INFO`, and their answers are not parsed as files; data objects and public keys are parsed; the lengths in a public key are checked against the algorithm attributes only when the caller asks (`PublicKey::check`), and curve identifiers are matched against the six of the annex (`Curve`), so a point on another curve and a key of an undescribed algorithm are not checked; the card holder certificate, login data, URL and private use objects stay opaque, and no parser was run against a card; passwords and keys held in a command are not wiped from memory; the length fields follow the examples of the specification, `ISO 7816-4` not read |
| [open] | An in-memory emulated card that reports itself as emulated (rung 3) | `PLAN.md`, "What it must not do"; card specification §4.1.3, §4.3, §4.4, §5, §7 | `crates/gpgkit/tests/emulator.rs`, 2027-01-01, covers selection, the data objects, passwords and retry counters in both formats (UTF-8 and PIN block format 2), command chaining, `EF.ATR/INFO` through GET DATA with the odd instruction byte, key import, public key read, access conditions and life cycle, and PSO: CDS and INTERNAL AUTHENTICATE giving an answer staged by the test, with PW1 validity, key presence, the user interaction flag and the signature counter. Gaps: no cryptography, so deciphering and enciphering and, without a staged answer, signing, authentication and key generation are refused with `NeedsCryptography`; class bytes `00` and `10` only (no secure messaging); no response is chained other than through GET RESPONSE; no `EF.DIR`, and `EF.ATR/INFO` is read only whole; where the specification is silent the behaviour is an assumption (`docs/sources.md`), and none was compared with a card |
| [ok] | The `OpenPGP` algorithm and curve registry, and version 4 and 6 fingerprints and key identifiers of public keys, including the key a card holds | `RFC 9580` §5.5.4, §5.5.5, §9, §11.2, appendix A.1 and A.3; `RFC 9980` §2.1 | `crates/gpgkit/tests/openpgp.rs`, 2026-12-29 |
| [ok] | Algorithm attributes as PUT DATA writes them, and writing a key's fingerprint and generation time | card specification §4.4.3.9, §7.2.8 | `crates/gpgkit/tests/export.rs`, on the emulated card, 2026-12-29 |
| [ok] | The public key block of a version 4 key on a card, its signatures made through PSO: CDS, with ASCII armor. `GnuPG` 2.4.9 imported it and checked the signatures with `OpenSSL` standing in for the card; no card was used | `RFC 9580` §4.2, §5.2, §5.5.1, §5.11, §6; card specification §7.2.10 | `crates/gpgkit/tests/export.rs`, 2026-12-29 |
| [ok] | Exporting a version 4 subkey that signs, with its primary key binding signature embedded in the binding. `GnuPG` 2.4.9 accepted the subkey as signing, with `OpenSSL` standing in for the signer; no card was used | `RFC 9580` §5.2.1.8, §5.2.1.9, §5.2.3.34 | `crates/gpgkit/tests/export.rs`, 2027-01-01 |
| [open] | Exporting a subkey that certifies; version 6 export | `RFC 9580` §5.2.1 | none |
| [ok] | A primary key with its subkeys, their key flags, and which of the card's three keys each can be or is | `RFC 9580` §5.2.3.29; card specification §4.4.2 | `crates/gpgkit/tests/openpgp.rs`, 2026-12-29 |
| [open] | The keygrip `gpg-agent` names keys by | `gnupg:agent-protocol` §2.6 | none: the layout it hashes is in no served source; a search found published prose for RSA only (`docs/sources.md`) |

## Open decisions (owner)

| # | Decision | Default until answered |
|---|---|---|
| G1 | Scope: only the card protocol, or also the `gpg-agent` protocol and OpenPGP packets in Rust (`pgpenv` reads packets in Python) | card protocol, and public key material, fingerprints and key flags, and the packets and self-signatures that export a card's key (asked for 2026-12-29); no other packets or signatures |
| G2 | Path dependency on `cardkit` for the APDU layer | no dependency |
| G3 | A GitHub repository, and its visibility. The owner asked for the push on 2026-12-23, then for it to be public | public: `b1tninja-labs/gpgkit` |
