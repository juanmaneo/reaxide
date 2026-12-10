[![CI](https://github.com/juanmaneo/reaxide/actions/workflows/ci.yml/badge.svg?branch=trunk)](https://github.com/juanmaneo/reaxide/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

# reaxide: Reverse Engineer Anything, in Rust

### An independent Rust rewrite of [REA](https://github.com/morluto/rea): one local tool for reverse engineering across binaries, applications, and runtime behavior, shared by your terminal and your agent.

**See a feature you like. Understand how it works, down to the binary level.**

`reaxide` is a complete rewrite of REA's implementation in Rust—not a fork or
source mirror. It reimplements selected REA CLI and MCP workflows, targeting
observable compatibility for commands, flags, tool names, JSON Schemas, error
contracts, and Evidence shapes. Analysis runs locally; results carry the
relevant evidence and limitations behind each conclusion.

> [!IMPORTANT]
> This is an independent rewrite, not a fork or source mirror. Only part of
> REA's functionality is implemented today, and compatibility remains in
> progress; see [status](#status). The original project's public behavior and
> documentation are references, not source mirrored in this repository.

[Status](#status) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Design](#design) · [Development](#development) · [Documentation](#documentation)

## Status

Implemented local workflows (compatibility with REA is still incomplete):

| Capability | CLI | MCP | Current result and boundary |
| ---------- | --- | --- | --------------------------- |
| Apple crash reports | `rea inspect-apple-ips PATH` | `inspect_apple_ips` | ReportCrash-shaped `.ips` facts and artifact Evidence; no Mach-O/dSYM joins |
| ELF notes | `rea inspect-elf-notes PATH` | `inspect_elf_notes` | `PT_NOTE`/`SHT_NOTE` owners and types, GNU build-id and ABI-tag fields |
| Flattened devicetree | `rea inspect-devicetree PATH` | `inspect_devicetree` | FDT v16/v17 headers, reservations, nodes, bounded property previews and selected derivations; summary views are not exposed |
| Linux kernel modules | `rea inspect-kernel-module PATH` | `inspect_kernel_module` | `.modinfo`, `__versions`, `__ksymtab*`, init/exit text and appended signature trailer; compressed containers are recognized, not decoded |
| Native exports | `rea inspect-native-exports PATH` | `inspect_native_exports`, `inspect_analysis_view` | PE and ELF export tables, coverage and Evidence; MCP supports retained summaries and paged export/issue views (up to eight parents per session) |
| PE imports | `rea inspect-pe-imports PATH` | `inspect_pe_imports` | Standard and delay-load imports plus pefile-compatible imphash when coverage permits |
| PE load configuration | `rea inspect-pe-load-config PATH` | `inspect_pe_load_config` | TLS callbacks and sized load-config fields; complete output only |
| PE resources | `rea inspect-pe-resources PATH` | `inspect_pe_resources` | Bounded resource tree, payload ranges and hashes, and icon-group candidates |
| PE Authenticode certificates | `rea inspect-pe-certificates PATH` | `inspect_pe_certificates` | `WIN_CERTIFICATE` ranges, structural PKCS#7/X.509 identities; signatures and chains are not verified |
| Binary hardening | `rea inspect-binary-hardening PATH` | `inspect_binary_hardening` | ELF, PE, thin/universal Mach-O observations; protection claims remain evidence-limited |
| Byte entropy | `rea inspect-byte-entropy PATH` | `inspect_byte_entropy`, `inspect_analysis_view` | File and selected-window Shannon entropy; MCP summary returns the ten longest classified runs and retains the complete parent for same-session reprojection (up to eight parents) |
| Erlang BEAM | `rea inspect-erlang-beam PATH` | `inspect_erlang_beam`, `inspect_analysis_view` | Bounded IFF chunks and decoded tables; MCP supports retained summaries and paged atom, export, import, lambda and chunk views (up to eight parents per session) |
| Go metadata | `rea inspect-go-binary PATH` | `inspect_go_binary`, `inspect_analysis_view` | Embedded compiler, module and build settings; MCP supports retained summaries and paged dependency/settings views (up to eight parents per session) |
| Rust metadata | `rea inspect-rust-binary PATH` | `inspect_rust_binary` | Embedded cargo-auditable package metadata and dependency relationships |
| Kuna function decompile | `rea decompile PATH ADDRESS` | — | One Kuna pseudocode result bound to the input; numeric-address selector only, without project-export context |
| Kuna strings | `rea search PATH PATTERN --kind strings` | `list_strings`, `search_strings` | Bounded inventory, exact-address selection and literal/regex search |
| Kuna procedures | `rea search PATH PATTERN --kind procedures` | `list_procedures`, `search_procedures` | Bounded `kuna functions --json` inventory; search matches primary names and aliases |
| Electron fuses | `rea inspect-electron-fuses PATH` | `inspect_electron_fuses` | Packaged fuse wires and per-slice facts; no target execution or mutation |

The CLI currently exposes 17 non-MCP commands; the stdio server exposes 20
MCP tools. Both share the implemented inspection workflows. Evidence, stable
identity-checked reads, bounded input admission, Kuna process supervision, and
typed error projection are shared foundations. REA's full command catalog,
provider registry, general retained-analysis views beyond byte entropy, native
exports, Erlang BEAM and Go metadata, and side-effectful workflows are not yet implemented.

## Quick start

Build from source (Linux or FreeBSD, bring your own Rust toolchain as pinned in
[`rust-toolchain.toml`](rust-toolchain.toml)):

```bash
cargo build --release
```

Inspect the notes of an ELF binary:

```bash
./target/release/rea inspect-elf-notes /absolute/path/to/binary --json
```

Decompile one function with [Kuna](https://kuna.noelo.org/), the primary deep-analysis backend,
using an executable you provide locally:

```bash
REA_KUNA_COMMAND=/absolute/path/to/kuna \
  ./target/release/rea decompile /absolute/path/to/binary 0x401000 --json
```

The currently implemented `auto` route selects Kuna; it does not yet implement
REA's multi-provider availability/ambiguity selection. `--provider`
overrides `REA_ANALYSIS_PROVIDER`, and unsupported provider IDs fail closed.
`REA_KUNA_TIMEOUT_MS` sets the per-function deadline (default 120000 ms).
`REA_KUNA_PROJECT_TIMEOUT_MS` sets project-wide scans such as `strings` and
`functions` (default 1,800,000 ms). REA runs the caller-supplied local Kuna
executable; it does not contact the Kuna website as an API.

Search strings in a local binary:

```bash
REA_KUNA_COMMAND=/absolute/path/to/kuna \
  ./target/release/rea search /absolute/path/to/binary "authorization failed" --kind strings --mode literal --json
```

`--mode regex` selects regex matching and `--case-sensitive` enables exact
letter case. Procedure search accepts the same options and also matches Kuna's
reported aliases:

```bash
REA_KUNA_COMMAND=/absolute/path/to/kuna \
  ./target/release/rea search /absolute/path/to/binary "main|decrypt" --kind procedures --mode regex --json
```

Regex matching uses Rust's bounded-time engine; exact ECMAScript Unicode
case-folding parity has not been verified.

The result is Evidence JSON: the findings, their provenance, and the
limitations. Failure results are projected error JSON with exit code 1.

## How it works

You point `reaxide` at a local target. It returns observations, derivations,
unknowns and provenance for the selected workflow. The 15 static inspection
workflows are available through both CLI and MCP; Kuna string and procedure
inventories are also MCP tools, while function decompile remains CLI-only.

Static readers do not execute the target. Kuna commands run the caller-supplied
local executable against a private staged input, leaving the original artifact
untouched. MCP caches each Kuna inventory for one stdio session while the
selected path and stable input digest remain unchanged. Byte entropy supports a
same-session summary view, while native exports, Erlang BEAM and Go metadata support summary
and paged table views over retained parent Evidence; each family retains at most
eight parents per session. Other retained-view paging and side-effectful execution,
injection and mutation workflows are not yet implemented; target execution
remains gated on verified containment.

## Design

- **Rust rewrite.** The shipped runtime has no Node.js dependency or helper
  process. This is an independent Rust implementation, not a fork or source
  mirror. Code that must run inside a foreign host (Ghidra and JADX scripts,
  debugger plugins) stays in that host's language and stays minimal.
- **Local only.** Analysis runs on your machine. Caller-selected inputs and
  evidence are preserved; transport credentials are redacted.
- **Evidence over answers.** Observations, derivations, inferences, and
  unknowns are distinguished, and provenance survives both adapters.
- **Linux and FreeBSD.** These are the primary platforms for development and
  use. macOS and Windows hosts are a non-goal.
- **Bring your own tools.** Kuna, Ghidra, IDA, Hopper, debuggers, and the
  container engine are supplied by you. `reaxide` never installs or upgrades
  unrelated software.
- **Fail closed.** Capabilities with unresolved scope, authority, or
  side-effect questions are not integrated. Targets that cannot run in a
  matching container are refused, not guessed at.
- **Containment.** Target execution will run in a container built from a
  Containerfile kept in this repository: network off by default, least
  privilege, the target mounted read-only, root allowed inside the container
  but never on the host. No execution capability is implemented yet.

## Development

The workspace uses the cargo xtask pattern:

```bash
cargo xtask check      # type-check every workspace target
cargo xtask fmt        # format (--check to verify only)
cargo xtask clippy     # lints with -D warnings
cargo xtask test       # run tests (-p CRATE for one crate)
cargo xtask coverage   # tests under cargo-llvm-cov (bring your own)
cargo xtask doc        # build docs with -D warnings
cargo xtask ci         # the full gate
```

### Security checks

The GitHub `Security Check` workflow runs on every push and pull request, and
daily at 04:17 UTC. The versioned pre-push hook runs the same checks locally.
Install the pinned tools and enable the hook for this clone:

```sh
cargo install --locked --version 0.23.0 cargo-audit
cargo install --locked --version 0.20.2 cargo-deny
git config --local core.hooksPath .githooks
```

Run the checks manually with `./scripts/security-check.sh`. Set
`REA_SECURITY_CHECK_OFFLINE=1` to use cached advisory data without network
access. The hook blocks a push if either `cargo audit --deny warnings` or
`cargo deny --workspace --locked check` fails.

Shared binary fixtures live in the workspace's `tests/fixtures` crate and are
used only as development dependencies; production crates do not depend on test
fixture builders.

Crate dependencies flow inward: domain semantics and contracts, provider
adapters, shared application workflows, then the CLI and MCP adapters. See
[docs/architecture.mermaid](docs/architecture.mermaid) for the current
composition.

Contributions follow [AGENTS.md](AGENTS.md): reimplement capabilities with
tests, preserve documented compatibility targets, use Conventional Commit
subjects, and run `cargo xtask ci` before declaring a change done. AI-assisted
contributions are welcome; a human reviews and owns the final diff.

## Documentation

| Document | Contents |
| -------- | -------- |
| [AGENTS.md](AGENTS.md) | Repository rules for agents and contributors |
| [docs/architecture.mermaid](docs/architecture.mermaid) | The crate composition diagram |
| [docs/development-container.md](docs/development-container.md) | Rootless Podman environment for Rust development and compatibility work |
| [Original REA documentation](https://github.com/morluto/rea/tree/main/docs) | A public behavior and design reference |

## License

MIT. See [LICENSE](LICENSE) for the license terms and notices.
