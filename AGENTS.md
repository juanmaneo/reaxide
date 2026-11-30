# Agent Guidelines

`reaxide` ports REA to Rust. The local `upstream` branch is the behavioral oracle.

- Never contact or modify a Git remote. Commit completed work locally with a Conventional Commit subject; **never push**. Do not commit `target/`, binaries, credentials, or local planning artifacts.
- Port one capability end-to-end: preserve upstream contracts, include tests, compare with the oracle where feasible, and report verified and unverified parity. Check relevant upstream history locally.
- Fail closed when scope, authority, side effects, or required verification are unresolved. Preserve caller inputs and evidence.
- Use typed errors and `Result`; never panic on external input. Avoid `unsafe`; isolate required FFI and document each safety argument.
- Read upstream files with `git show upstream:PATH` and adapt them; do not copy wholesale. Run relevant `cargo xtask` checks, using `cargo xtask ci` for broad changes.
