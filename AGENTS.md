# Instructions for coding agents

`gpgkit` is a Rust workspace (edition 2024, MSRV 1.85). Read `docs/layout.md` before adding modules.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.

## This project

`PLAN.md` is the design and the ladder, `ROADMAP.md` the obligation matrix and the open owner decisions, `docs/sources.md`
the sources and what was read. Scaffolded 2026-12-23 at the owner's request; rungs 1 (typed identifiers) and 2 (command and answer framing, with the
gaps in `ROADMAP.md`) are built, with no I/O.

- Clean room: build from specifications served by `primarysource`. If one is not served, find where the standard is
  defined and add it there as a collection. Do not read implementation source code to fill a gap; downloading source
  is a last resort the owner approves.
- No layout, tag, application identifier, command code or status word from memory. Read it, cite it in `docs/sources.md`.
- Never open a real card in a test or a tool without the owner naming it; never send a command that can consume a PIN
  retry, write a key or reset a card.
- No secret material in the repository, a log, a test fixture or a commit message.
- An emulated card reports itself as emulated.
