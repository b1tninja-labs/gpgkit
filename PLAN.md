# gpgkit: GnuPG and OpenPGP card protocols as typed, I/O-free Rust

Status: **scaffolded 2026-12-23 at the owner's request; untiered and unsequenced.** Rungs 1 to 3 are built, rungs 2 and 3 with the gaps in `ROADMAP.md`; no I/O is.

## The idea

What `gpg` talks to when a key lives on a smart card or token: the OpenPGP card application (selection, data objects,
key slots, signing, decryption, authentication), as typed commands and answers with no I/O, so a test can talk to, or
stand in for, such a card without hand-written bytes.

## Where the neighbours stop

| Concern | Where it lives |
|---|---|
| CCID framing and APDU exchange | `cardkit` |
| Yubico's own additions to the OpenPGP application (touch policy, attestation) | `ybkit` |
| OpenPGP algorithm registry, public key fingerprints, subkeys and their card keys | here |
| Reading OpenPGP packets and keyrings, verifying signatures, revocation and expiry (`RFC 9580`), in Python | `pgpenv` |
| Exporting the public key of a card: the packets and the two self-signatures the card makes | here |
| Cryptographic primitives | `cryptokit` (the owner said this project may use it, 2026-12-23): SHA-1 and SHA-256 for fingerprints |

## Ladder

0. Sources: get the OpenPGP card specification read through `primarysource`, and record it in `docs/sources.md`.
1. Identifiers: application identifier, instructions, data object tags and status words as typed values.
2. Command and answer framing.
3. An emulated card that reports itself as emulated.

## What it must not do

No layout, tag or status word from memory. No real card without the owner naming it, and nothing that consumes a PIN
retry, writes a key or resets a card. No key material or PIN in the repository, a log or a test fixture.
