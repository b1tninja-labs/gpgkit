# Sources

| Source | State |
|---|---|
| OpenPGP card specification, version 3.4.1 of 2020-03-18, `gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.pdf` | served by `primarysource` as `gnupg:openpgp-card`, fetched 2026-12-24 by its manifest, sha256 `2d2652a2bd69…`; read in part 2026-12-23 and 2026-12-24, see below |
| GnuPG manuals: `gnupg:agent-protocol`, `gnupg:scdaemon-protocol`, `gnupg:assuan` | served by `primarysource`; not read (ROADMAP G1) |
| `Rec. ITU-T X.690` (02/2021), BER | served by `primarysource`; §8.1.2.4, §8.1.2.4.1 and §8.1.2.4.2 read 2026-12-24 for two-byte tags |
| `RFC 9580`, OpenPGP | current; read in part 2026-12-29 through `primarysource` `rfc_read`, see below. Errata listed the same day: none changes what is built |
| `RFC 9980`, post-quantum OpenPGP | §2.1 and §3.5 read 2026-12-29, for the algorithm identifiers |
| `RFC 4880`, OpenPGP, obsoleted by `RFC 9580` | the one the card specification names; §3.7.1.2 and §3.7.1.3 read 2026-12-25 through `primarysource` `rfc get` for the 8-octet salt |

Read from the card specification: §4.2.1 (application identifier), §4.4.1 and §4.4.2 (data object tables), parts of
§4.4.3, §7.1 (commands), the command blocks of §7.2, §7.4 (class bytes) and §7.9 (status bytes).

Read for the framing (rung 2), 2026-12-23: §4.4.1 to §4.4.4 (which objects GET DATA and PUT DATA reach, the private key
template, length fields), chapter 5 (access conditions, key reference numbers), §7.1 and §7.2.1 to §7.2.18, §7.3 to
§7.9. §4.4.1 prints in italics the objects GET DATA does not read on their own; the italics were read from the font
names in the stored file with `pypdf`.

Taken from the examples and command blocks, not from `ISO 7816-4`, which was not read: the extended length fields
(§7.2.6, §7.2.9, §7.2.14, §7.2.15). Inferred: the extended length field of a command with data and no answer, and the
one-byte tag in the tag list of SELECT DATA (§7.2.5 shows a two-byte tag).

The text `primarysource` serves for the §4.4 tables loses the order of the tag column, so the tags were read from
`pdftotext -raw` of the same stored file. No page text is kept in this repository.

Read for the data object parsers (rung 2), 2026-12-24, from `pdftotext -raw` of the stored file: §4.1.3.1, §4.1.3.2,
§4.2.1, §4.3.2, §4.4.1, §4.4.2, §4.4.3.1 to §4.4.3.11, §4.4.4, chapter 6, §7.2.6, §7.2.7, §7.2.14 and the response
blocks of chapter 7. The `-layout` output of the §4.4.1 table was looked at too; it does not show which objects sit
inside the discretionary data objects (`73`).

Read for chaining and lengths (rung 2), 2026-12-25, through `primarysource` `gnupg read`: §4.1.3.1, §4.3.2, §4.3.4,
§4.4.2, §4.4.3.1, §4.4.3.3 to §4.4.3.7, §4.4.3.9, §4.4.3.10, §4.4.3.12, §4.4.4, §6.1, §6.2, §7.2 (searched for the
class bytes and the public key formats), §7.3, §7.4, §7.7 and chapter 10. §7.4 gives the class bytes of a chain (`10`,
last `00`), so `ISO 7816-4` was not needed for them.

Chosen where the card text does not settle chaining and extended length:

- §7.7 asks for data fields as long as the card's maximum input buffer, and in the next sentence for whole commands no
  longer than it. No command is longer than the maximum of `7F66`.
- Without `7F66`, §4.1.3.1 assumes "256 (dec.) bytes (short length)": read as the limits of the short fields, a data
  field of at most 255 bytes, not as a count of the whole command.
- The extended fields are used only with both the capability bit of §6.1 and `7F66`, which §6.1 requires with it.
- Commands of a chain before the last carry no expected length field, and the last one carries at least one data byte.
  The text shows neither.
- Any command with data may be chained: no command block of §7.2 says which may.

Chosen for the lengths of §4.4.2 and §4.4.3.12:

- An empty value is accepted for `D1`, `D2` and `D5` (16 or 32 bytes otherwise): §4.4.2 speaks of deleting both secure
  messaging keys through `F4`, and does not say which objects can be emptied.
- `C1` to `C3` are checked only for RSA (§4.4.3.9: six bytes).
- The public exponent may be shorter than the length the attributes give (§4.4.3.12 requires `010001` to be accepted).
  The primes and the modulus are exact. The three further CRT values are at most as long as a prime, which follows from
  the arithmetic; the text gives no length.
- Which parts an import has (CRT values, modulus, public key) must match the attributes exactly, from the text on
  stripping unnecessary objects.
- An elliptic curve private key is as long as the field of the prime in chapter 10. A public key is `z+1`, `2z` or
  `2z+1` bytes: §7.2.14 gives `2z or z+1` and also the format `04 || x || y`.

The specification says two things, or a wrong one, in these places:

- §4.4.1 says a constructed object is returned with its tag and length; the example of §7.2.6 for `65` has neither.
  Both forms are read, for `6E`, `65`, `7A`, `F9`, `FA`, `7F66` and `7F74`. `7F49` must have them (§7.2.14).
- The example KDF object of §4.3.2 gives the outer length `5E`, but the objects it lists take 110 bytes, not 94. A
  parser given that length would refuse it; no test copies it.
- §4.4.1 gives the application identifier 5 to 16 bytes, §4.2.1 16. The parser requires 16.

Inferred, not settled by the text:

- `C0` to `DE` and `D6` to `D8` are looked for beside and inside `73`; the same object in both places is refused.
- Every object in `6E`, `65` and `FA` is optional to the parser. A repeated one is refused, except in `FA`, which lists
  several of a kind.
- A tag has two bytes when the five low bits of its first byte are set (`X.690`, not `ISO 7816-4`, which was not
  read); a longer tag is refused. Padding bytes between objects are not skipped.
- A final `FF` of elliptic curve attributes is the import format, never part of the curve identifier. A final `00` is
  left in the identifier: the text names no byte for the standard format.
- A length the text gives as a maximum or a range is enforced for the historical bytes (15), the name (39) and the
  languages (pairs, at most 8 bytes; none is accepted, since PUT DATA can empty an object of variable length).
- `DE` is refused when a key reference repeats.
- Undefined values are refused for the RSA import format, the first password status byte, the last two bytes of `C0`
  and the algorithm and hash of the KDF object (§4.3.2 calls an invalid object the standard format, so it must not read
  as a derivation); elsewhere they are kept in an `Other` case.
- A key derivation object without the algorithm byte is refused unless it is empty; the caller decides whether to fall
  back to the standard password format, as §4.3.2 describes for an invalid object.
- A public key template with both an RSA part and a point, or with neither, is refused.

Read for GET DATA with the odd instruction byte, 2026-12-27, through `primarysource` `gnupg read`: §4.1.1 to §4.1.3,
§6.2, §7.1, §7.2.6 and §7.2.7; `gnupg search` for the instruction byte and the two file identifiers.

- §7.2.6 gives the instruction for reading `EF.DIR` (`2F00`, §4.1.1) and `EF.ATR/INFO` (`2F01`, §4.1.3), with a general
  reference data object in the data field, and no other use. §4.1.1 and §4.1.3 give the one form: the file identifier
  in the parameter bytes and the empty tag list `5C00`. No other tag list is framed.
- The secure messaging class byte `0C` of §7.2.6 is not used.

Left out of the typed values on purpose: the tags and the instruction the specification reserves for Yubico's
attestation: Yubico's additions belong to `ybkit` (`PLAN.md`).

Read for the announced maxima and the KDF object, 2026-12-25, through `primarysource` `gnupg read`: §4.1.3.1, §4.3.1 to
§4.3.4, §4.4.1, §4.4.2, §4.4.3.1, §4.4.3.2, §4.4.3.6 to §4.4.3.12, §4.4.4, §7.2.2 to §7.2.4, §7.2.8, §7.2.11,
§7.2.13, §7.2.15, §7.7.

What `Command::frame` checks, and where it comes from:

- `C0` (§4.4.3.7): the challenge, the cardholder certificate and the objects without a length of their own, of which
  the text names private use, login data, URL, algorithm attributes and KDF, followed by "etc.". Only the named ones
  are checked; `FB` is not.
- The password status bytes (§4.4.2, §7.2.2 to §7.2.4): VERIFY, both passwords of CHANGE REFERENCE DATA, the code and
  the new password of RESET RETRY COUNTER, and PUT DATA of `D3`. A PIN block of format 2 is 8 bytes (§7.2.2), and its
  announced length, which counts digits, is not checked.
- The resetting code has no format bit of its own: it takes that of the user password (§4.3.3, "valid for all
  passwords and the resetting code").
- The secure messaging keys `D1` and `D2`, alone or in `F4`, have 16 or 32 bytes by the announced AES algorithm
  (§4.4.2, "shall match"). `D5` is not tied to it.
- `max_response` of `7F66` bounds no command: the card answers `61xx` for what is longer (§4.1.3.1).
- Minimum lengths of passwords are not announced. PUT DATA of `D3` is checked for 8 (§4.3.4), and a new password of
  CHANGE REFERENCE DATA or RESET RETRY COUNTER for 6 (user) or 8 (admin).

The KDF object and `F4`:

- With algorithm `03` the hash, count, user salt and admin salt are required: a password cannot be derived without
  them. The salt of the resetting code and the initial hashes are optional. The text does not say which objects may be
  left out, except that with `00` all of them may.
- Salts have 8 bytes (`RFC 4880` §3.7.1.3, the function §4.3.2 names). An initial hash is as long as the hash: 32 bytes
  in the example of §4.3.2, 64 for SHA512 (same section). With `00` neither is checked. The count is not checked.
- Objects the text does not name are ignored in `F9`. `F4` holds one `D1` and one `D2` and nothing else: "both keys"
  is read as requiring both.
- PUT DATA of `F9` and `F4` takes the value with or without the object's own tag and length, and sends it as given;
  §7.2.8 says only that simple objects go without. An empty value is not checked.

Read for new password minima, public key lengths and curves, 2026-12-27, through `primarysource` `gnupg read`: §4.3,
§4.3.1 to §4.3.4, §4.4.3.7, §4.4.3.9 to §4.4.3.12, §7.2.3, §7.2.4, §7.2.14 and chapter 10.

- The minima are those of §4.3.1, §7.2.3 and §7.2.4 (§7.2.4: the user password only, which is all it sets). The text
  counts characters or digits and `frame` counts bytes, so it never refuses a password that is long enough but passes
  some with fewer characters of several bytes each. A PIN block of format 2 has 8 bytes (§7.2.2); the digits inside,
  which §7.2.3 and §7.2.4 have the card count, are not checked. Nor are they for a derived value (§4.3.2).
- A modulus is as long as the attributes say, in whole bytes. §4.4.3.9 relates the attributes to the output of
  GENERATE ASYMMETRIC KEY PAIR and the example of §7.2.14 has 256 bytes for 2048 bits; the text does not say whether a
  leading zero byte may be added, and one is refused.
- The exponent of a public key is at most as long as the attributes say and not empty: §7.2.14 codes its own number of
  bytes, and no length is fixed by the text.
- A point is `z+1`, `2z` or `2z+1` bytes (§7.2.14), `z` the field size of the curve in chapter 10. The first byte is
  not checked: the text names `04` for the uncompressed format and no byte for the others.
- The six curve identifiers and names are those of chapter 10. §4.4.3.10 lets a card support others, so another
  identifier is read and kept, and nothing about its lengths is checked.

Read for the emulated card (rung 3), 2026-12-25: chapter 2, §4.1.2, §4.1.3, §4.2, §4.3, §4.4.3, §4.4.4, chapter 5,
chapter 6, §7.1, §7.2.1 to §7.2.18, §7.4, §7.7 to §7.9 through `primarysource`; the tables of §4.4.1 and §4.4.2 and the
curve identifiers of chapter 10 from `pdftotext -raw` of the stored file.

Read for chaining, PIN block format 2 and `EF.ATR/INFO` in the emulated card, 2026-12-27, through `primarysource`
`gnupg read`: §4.1.3, §4.3.3, §4.4.3.7, §6.1, §7.1, §7.2.2 to §7.2.4, §7.2.6, §7.2.8, §7.2.9, §7.4, §7.7 and §7.9; §4.3.1,
§4.3.2, §4.3.4, §6.2 and the `C4` rows of §4.4.1 and §4.4.2 from `pdftotext` of the stored file. The layout of PIN block
format 2 (§7.2.2) is a picture on page 54 that no text extraction shows; it was read from the image in the stored file.

The emulated card takes these from the text, the first where it says two things:

- GET DATA of a constructed object answers without the object's own tag and length, as the example of §7.2.6 does;
  `7F49` has them.
- §4.3.4 gives the resetting code at least 8 characters, so the card refuses a shorter one. In a PIN block that is 8
  digits.
- A PIN block of format 2 is 8 bytes: the half byte `2`, the number of digits (4 to 12), the digits (0 to 9), then `F`
  to the end (§7.2.2, taken there from `ISO 9564-3`, which was not read). CHANGE REFERENCE DATA and RESET RETRY
  COUNTER take two blocks side by side (§7.2.3, §7.2.4). The minimum digits are those of the password (§4.3.3).
- Bit 8 of the second and fourth byte of `C4` chooses the format, and the maximum lengths there do not change
  (§4.4.2).
- A chain is commands with class `10` and a last one with `00`, all with the same instruction and parameter bytes; the
  card joins their data and runs the command at the last (§7.4, §7.7).
- `00CB 2F01 02 5C00 00` reads all of `EF.ATR/INFO` (§4.1.3): `7F66`, and `7F74` since the card has a button.
- The historical bytes announce chaining, extended length and the information in `EF.ATR/INFO` (§6.1), and in the card
  service data that its objects are read with GET DATA as BER-TLV (§6.2).

Assumptions of the emulated card. The text does not settle these; each is a choice, not something a card was seen to do:

- Before SELECT, and after TERMINATE DF, every other command (ACTIVATE FILE excepted once terminated) answers `6985`.
  The one other exception is GET DATA with the odd instruction byte before a termination: `EF.ATR/INFO` is outside the
  application, so it is read with or without a selection, and reading it selects nothing.
- SELECT takes the application identifier or any prefix of it of at least 6 bytes, answers with no data and forgets
  every verification, also when it answers `6A82`.
- A wrong password, of whatever length, costs a try, answers `6982` and ends that verification; a password that blocks
  ends both uses of PW1. CHANGE REFERENCE DATA ends the verification of the password it names, and RESET RETRY COUNTER
  that of PW1. A correct old password with a new one of a wrong length answers `6A80` and leaves the counter at 3.
- A signature attempt that passes the access check uses up a single-use PW1 (`81`), whatever its outcome.
- A command of a wrong length or with data where none belongs answers `6700`, wrong parameter bytes `6B00`, data that
  does not fit `6A80`, an object, key or function the card does not have `6A88`, GET RESPONSE with nothing left and
  GET NEXT DATA without a current certificate `6985`.
- An answer is cut at the expected length and at 2046 bytes; the second byte of `61xx` is `00` when 256 bytes or more
  are left, and any other command drops them. Without an expected length nothing is sent but `61xx`.
- Other algorithm attributes remove the key of that reference; fingerprints and generation times stay.
- An imported key needs exactly the parts its attributes name, in the order of the tags. Only the public parts are kept.
  A point is `04`, x and y; the field sizes are read from the curve names of chapter 10.
- Deciphering with an ECDH key takes the cipher data object; internal authentication with one answers `6985`.
- The card announces no GET CHALLENGE (§4.4.3.7) and answers it as an instruction it does not have, `6D00`, whatever
  its state: §7.9 gives that status to an instruction that is not supported, and §7.2.15 calls the command optional
  without saying what a card without it answers.
- An enabled user interaction flag answers `6600`, since nobody presses the button. The second byte of a flag must be
  the button, `20`.
- The secure messaging keys and certificate are not there (`6A88`); of the AES key only its presence is kept.
- Any instruction may be chained, since no command block of §7.2 says which may. A command of a chain before the last
  answers `9000`, or what the card's state or an unknown instruction would answer the whole command; everything else is
  checked at the last. It may be of any length up to the card's maximum, also none.
- A command that does not carry a chain on answers `6883`, is not run, and the chain is dropped. A command that cannot
  be taken apart drops it too, as does a reset. The data of a chain is at most 65535 bytes, then `6700`.
- What the card keeps of a password is its characters. A PIN block is read as the characters of its digits, so a
  password of digits survives a change of format in either direction, and one with other characters, or more than 12,
  cannot be given in a block.
- Both bytes of `C4` must name the same format (§4.3.3 says it holds for all passwords); otherwise `6A80`.
- Where a PIN block is due, data that is none (wrong length, control half byte, digit count, digit or fill) answers
  `6A80` and costs no try; in VERIFY it ends that verification. A well formed block with other digits, too few for the
  password included, is a wrong password. A blocked password answers `6983` whatever it is given.
- The card does not refuse a PIN block format next to a KDF object, though a derived password is no string of digits.
- `EF.ATR/INFO` is read only whole: a data field other than `5C00` answers `6A80`, another file identifier, `EF.DIR`
  (`2F00`) included, `6A82`.

The card's own choices, within what the text allows: version 3.4, manufacturer `FFFF` (one of the two values reserved
for test purposes) and serial number `EMUL`; a button; commands and answers of at most 2048 bytes; certificates of at
most 2000 bytes; other objects without a length of their own at most 255; passwords at most 127; RSA with 2048 bits and
the six curves of chapter 10; extended capabilities with PIN block format 2 and without secure messaging and GET
CHALLENGE; command chaining, though it also takes extended length.
The staged public key of `EmulatedCard::stage_generated_key` is not in the specification: it stands in for the key
generation the card does not do.

Read for the registry, fingerprints and certificates, 2026-12-29: `RFC 9580` §3.2, §5.2.3.29, §5.5.2, §5.5.4, §5.5.5,
§9.1, §9.2, §9.3, §9.5, §11.2, §11.5, §11.5.1, appendix A.1 and A.3; card specification §4.4.2 and §4.4.3.9. The IANA
`OpenPGP` registry is not imported in `primarysource`; the tables of the RFCs were used.

Choices, where the text does not settle them:

- Which card key a key flag asks for follows from the card's operations: certifying and signing are signatures, either
  encryption flag is deciphering, authentication is internal authentication. No text ties the flags to the card.
- A card's point on a NIST or brainpool curve may be `x || y` (§7.2.14 gives `2z`), and one on a legacy curve 32 native
  bytes; `04` and `40` are added, the wire formats of `RFC 9580` §11.2. That the card means these forms by those lengths
  is an assumption: no card was read.
- Attribute identifier 22 (`EdDSALegacy`) is an `RFC 9580` identifier that the card specification does not describe.
- Test vectors: the two samples of appendix A, and 13 public keys that `pgpenv` generated with `GnuPG` 2.4.9
  (`tests/data/gnupg_keys.txt`), with the fingerprints `GnuPG` prints for them.
- Not built: the keygrip. The `GnuPG` manual says only that it is a SHA-1 over a canonical S-expression of the public
  key as `Libgcrypt` uses it, and no served source gives that layout.

Read for exporting a card's public key, 2026-12-29: `RFC 9580` §4.2, §5 (table 3), §5.2.1, §5.2.3 (with §5.2.3.2,
§5.2.3.3, §5.2.3.7, §5.2.3.32 and §5.2.3.35), §5.2.4, §5.5.1, §5.11, §6 (with §6.1 and §6.2) and appendix A.2; card
specification §7.2.8 and §7.2.10.

Choices and assumptions:

- The card answers an ECDSA signature as `r` then `s`, each as long as the field, and an EdDSA one as `R` then `S`. The
  served text of the card specification was not found to say so for ECDSA; no card was read.
- Signatures are version 4 with SHA2-256 for RSA and Ed25519, and for ECDSA the hash that covers the field
  (§5.2.3.2). The preferences in the certification (AES-256 and AES-128, SHA2-512 and SHA2-256, version 1 encrypted
  data) are this crate's choice.
- The armor carries the CRC24 although §6.1 discourages it: `GnuPG` 2.4.9 reported no valid data, with status 2, for a
  block whose length is a multiple of three without one, and accepted it with one.
- Test vectors: the digest of the sample signature of appendix A.2, and four exports (RSA, P-256, P-384, Ed25519) in
  `tests/data/card_exports.txt`. Throwaway `OpenSSL` 3.5.6 keys stood in for the card. `GnuPG` 2.4.9 imported each
  block, found both signatures good with `--check-signatures` and printed the same fingerprints.
  A fifth, of all three card keys (`tests/data/card_export_three_keys.txt`), passed the same way with its three
  signatures.

Read for a subkey that signs, 2027-01-01: `RFC 9580` §5.2.1.8, §5.2.1.9, §5.2.3.7, §5.2.3.9 to §5.2.3.11, §5.2.3.34,
§5.2.3.35, §5.2.4, §10.1.5 and §13.13; card specification §7.2.10, §7.2.13 and §7.2.18.

- The embedded signature goes in the hashed area. §5.2.1.8 asks for the subpacket and names no area; §13.13 says the
  unhashed one is not protected.
- The primary key binding carries the creation time and the issuer, and no key flags.
- PSO: COMPUTE DIGITAL SIGNATURE always uses the signature key (§7.2.10). That INTERNAL AUTHENTICATE (§7.2.13) could
  make the subkey's signature from the authentication slot is read from the text; no card was asked.
- Test vectors: three exports in `tests/data/card_exports_signing_subkey.txt` (P-256 with Ed25519, Ed25519 with P-384,
  RSA with RSA), throwaway `OpenSSL` 3.5.6 keys standing in for the signer. `GnuPG` 2.4.9 imported each, and verified a
  document signature by the subkey. With the subkey's signature made by the primary key instead, `--check-signatures`
  still reported good signatures, and `--verify` refused the subkey for an invalid cross-certification.

Read for the staged signatures of the emulated card, 2027-01-01: card specification §4.4.1, §4.4.3.6, §4.4.3.7,
§4.4.3.12, chapter 5, §7.2.2, §7.2.10, §7.2.13, §7.2.14, §7.8 and §7.9.

- PSO: CDS needs PW1 `81`, INTERNAL AUTHENTICATE PW1 `82` (§7.2.10, §7.2.13, chapter 5). A first PW status byte of
  `00` ends `81` with the command (§7.2.10).
- The signature counter counts the use of PSO: CDS (§4.4.1) and restarts when a signature key is generated (§7.2.14) or
  imported (§4.4.3.12).
- Assumptions: only a signature that is given counts, and INTERNAL AUTHENTICATE never does; the counter stops at
  `FFFFFF`; other algorithm attributes remove the signature key but leave the counter.
- The staged answers of `EmulatedCard::stage_signature` and `stage_authentication` are not in the specification: they
  stand in for the signing the card does not do. They are given as they are, with no check of length or content, and
  are not tied to a key.

The keygrip, searched 2027-01-01 and not built: the Libgcrypt manual (`gcry_pk_get_keygrip`) gives no layout. A post by
Werner Koch to gcrypt-devel of June 2013 (`lists.gnutls.org/pipermail/gcrypt-devel/2013-June/002205.html`) says that
for RSA it is the SHA-1 of the modulus. For elliptic curves a post of December 2017
(`lists.gnutls.org/pipermail/gnupg-devel/2017-December/033300.html`) speaks of an S-expression of all curve parameters
and does not list their order.

## A fourth entry in `C5`, `C6` and `CD` (2026-12-30)

Found on a card, not in a specification. `ApplicationRelatedData::parse` refused the application related data of a
`YubiKey` 5C NFC FIPS, firmware 5.4.3, with `ParseError::Length(0x00C5)`. The structure of the answer, tags and lengths
only, read with `GET DATA` of `6E` and nothing else (no PIN, no write):

- `C5` 80 bytes and `C6` 80 bytes, where section 4.4.1 fixes three 20-byte entries, 60 bytes.
- `CD` 16 bytes, where the specification has three 4-byte times, 12 bytes.
- `DA` 6 bytes and `D9` 2 bytes, which `yubico:pgp-attestation` (`77da864a47a8`) names as the attestation key's
  algorithm attributes and user interaction flag.
- No `DB`, `DC` or `DD`. The card specification 3.4.1 itself reserves them in section 4.4.1: `DB` 20 bytes, "Reserved
  for Fingerprint of Attestation key (Yubico)", `DC` 20 bytes, its CA fingerprint, and `DD` 4 bytes, its generation
  date/time. `yubico:pgp-attestation` lists the same three.
- All four fingerprints of `C5` were non-zero and different from each other; all four times of `CD` were non-zero;
  all of `C6` was zero.

What follows from that, and what does not:

- The first three entries of each object are the three keys, in the order of the specification. Not checked against
  the card's own key information beyond this card's fingerprints agreeing with what `gpg --card-status` printed.
- `yubico:openpgp-enhancements` (`d700f8246781`) says "A fourth key slot is reserved for an attestation key". Neither
  that page nor the card specification says the fourth entry of `C5`, `C6` and `CD` is that key's, and the
  specification puts the attestation key's fingerprint, CA fingerprint and date in `DB`, `DC` and `DD`, which this card
  does not send. So the fourth entry is **not** where the specification puts the attestation key, and what it is stays
  unknown. This crate does not guess: `ExtraEntry` holds it without saying what it is, and `ybkit` is where Yubico's
  meaning belongs (`PLAN.md`).
- Only 60 and 80 bytes are accepted for `C5` and `C6`, and 12 and 16 for `CD`. Any other length is still refused. A
  card that sends four in one object and three in another is accepted: no source says a card must be consistent.
- One card of one model. A card of another maker, or a `YubiKey` of another firmware, may differ.

Tests: `tests/objects.rs`, built from the observed structure with made-up values. Checked by breaking the code five ways
and watching the named test fail each time.
