# Sources

| Source | State |
|---|---|
| OpenPGP card specification, version 3.4.1 of 2020-03-18, `gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.pdf` | served by `primarysource` as `gnupg:openpgp-card`, fetched 2026-12-24 by its manifest, sha256 `2d2652a2bd69…`; read in part 2026-12-23 and 2026-12-24, see below |
| GnuPG manuals: `gnupg:agent-protocol`, `gnupg:scdaemon-protocol`, `gnupg:assuan` | served by `primarysource`; not read (ROADMAP G1) |
| `Rec. ITU-T X.690` (02/2021), BER | served by `primarysource`; §8.1.2.4, §8.1.2.4.1 and §8.1.2.4.2 read 2026-12-24 for two-byte tags |
| `RFC 9580`, OpenPGP | confirmed current through `primarysource` `rfc_search` 2026-12-23; not read |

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
  languages (pairs, at most 8 bytes; none is accepted, since PUT DATA can empty an object of variable length). The salts
  and hashes of the KDF object have no fixed length in the text and are not checked.
- `DE` is refused when a key reference repeats.
- Undefined values are refused for the RSA import format, the first password status byte and the last two bytes of
  `C0`; elsewhere they are kept in an `Other` case.
- A key derivation object without the algorithm byte is refused unless it is empty; the caller decides whether to fall
  back to the standard password format, as §4.3.2 describes for an invalid object.
- A public key template with both an RSA part and a point, or with neither, is refused.

Left out of the typed values on purpose: the tags and the instruction the specification reserves for Yubico's
attestation: Yubico's additions belong to `ybkit` (`PLAN.md`).
