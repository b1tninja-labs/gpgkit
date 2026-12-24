# Sources

| Source | State |
|---|---|
| OpenPGP card specification, version 3.4.1 of 2020-03-18, `gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.pdf` | served by `primarysource` as `gnupg:openpgp-card`, fetched 2026-12-24 by its manifest, sha256 `2d2652a2bd69…`; read in part 2026-12-23, see below |
| GnuPG manuals: `gnupg:agent-protocol`, `gnupg:scdaemon-protocol`, `gnupg:assuan` | served by `primarysource`; not read (ROADMAP G1) |
| `RFC 9580`, OpenPGP | confirmed current through `primarysource` `rfc_search` 2026-12-23; not read |

Read from the card specification: §4.2.1 (application identifier), §4.4.1 and §4.4.2 (data object tables), parts of
§4.4.3, §7.1 (commands), the command blocks of §7.2, §7.4 (class bytes) and §7.9 (status bytes).

The text `primarysource` serves for the §4.4 tables loses the order of the tag column, so the tags were read from
`pdftotext -raw` of the same stored file. No page text is kept in this repository.

Left out of the typed values on purpose: the tags and the instruction the specification reserves for Yubico's
attestation: Yubico's additions belong to `ybkit` (`PLAN.md`).
