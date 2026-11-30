# Agent Guidelines

`reaxide` is a Rust port of [REA](https://github.com/morluto/rea). Rust is the implementation; the local `upstream` branch is the behavioral reference. Maintainer decisions are in [.STATUS.md](.STATUS.md), and capability status is in [PORTING.md](PORTING.md).

- Never contact or modify a Git remote. Commit completed work locally with a Conventional Commit subject; **never push**. Do not commit `target/`, binaries, credentials, or local planning artifacts.
- Port one capability end-to-end. Preserve upstream contracts, include tests, compare with the oracle where feasible, and state what parity was and was not verified. Check local upstream history for relevant fixes.
- Fail closed when scope, authority, side effects, or required verification are unresolved. Preserve caller inputs and evidence. Read upstream material with `git show upstream:PATH`; adapt it rather than copying it wholesale.
- Follow the decisions in `.STATUS.md` and the architecture in `docs/architecture.mermaid`. Use typed errors and `Result`; never panic on external input. Avoid `unsafe` unless approved by the recorded FFI decision, and document its safety.
- Run relevant checks with `cargo xtask`; run `cargo xtask ci` for broad changes. Follow upstream `docs/tool-design.md` and `docs/testing.md` for tool and test work; apply lifecycle guidance when changing resource or process ownership.
