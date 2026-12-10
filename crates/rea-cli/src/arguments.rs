//! Command-line grammar.
//!
//! Upstream reference: `upstream:src/cli/binaryDiagnosticsCommands.ts` and the
//! built-in output flags in `upstream:src/cliBuiltinArguments.ts`.

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Local-only reverse-engineering workflows with shared CLI and MCP contracts.
#[derive(Debug, Parser)]
#[command(name = "rea", version)]
pub struct Cli {
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
    /// Output controls shared by every command.
    #[command(flatten)]
    pub output: OutputOptions,
}

/// Commands ported so far.
#[derive(Debug, Subcommand)]
#[allow(
    clippy::enum_variant_names,
    reason = "inspect variants mirror the CLI command names, which share the inspect- prefix"
)]
pub enum Command {
    /// Decompile one function with the selected deep-analysis provider
    Decompile(DecompileArguments),
    /// Search strings in a local binary with Kuna
    Search(SearchArguments),
    /// Inspect Apple .ips crash reports without executing a target
    InspectAppleIps(InspectAppleIpsArguments),
    /// Inspect ELF PT_NOTE and SHT_NOTE identities without executing the image
    InspectElfNotes(InspectElfNotesArguments),
    /// Inspect flattened devicetree headers, nodes and properties without executing a target
    InspectDevicetree(InspectDevicetreeArguments),
    /// Inspect Electron fuse wires without modifying or launching the target
    InspectElectronFuses(InspectElectronFusesArguments),
    /// Inspect Linux kernel module metadata without executing the module
    InspectKernelModule(InspectKernelModuleArguments),
    /// Inspect a PE or ELF image's export table without executing it
    InspectNativeExports(InspectNativeExportsArguments),
    /// Inspect PE import and delay-load tables without executing the image
    InspectPeImports(InspectPeImportsArguments),
    /// Inspect PE TLS callbacks and load configuration without executing the image
    InspectPeLoadConfig(InspectPeLoadConfigArguments),
    /// Inspect PE resource identities, payload ranges, hashes and icon-group relationships
    InspectPeResources(InspectPeResourcesArguments),
    /// Inspect PE Authenticode certificate table identities without verifying signatures
    InspectPeCertificates(InspectPeCertificatesArguments),
    /// Inspect ELF hardening properties without executing the image
    InspectBinaryHardening(InspectBinaryHardeningArguments),
    /// Inspect file-wide and block byte entropy without executing the file
    InspectByteEntropy(InspectByteEntropyArguments),
    /// Inspect Erlang BEAM atoms, exports, imports and Code header without executing bytecode
    InspectErlangBeam(InspectErlangBeamArguments),
    /// Inspect embedded Go compiler and module build information
    InspectGoBinary(InspectGoBinaryArguments),
    /// Inspect embedded Rust cargo-auditable dependency metadata
    InspectRustBinary(InspectRustBinaryArguments),
    /// Serve the ported tools over MCP on stdin and stdout
    Mcp,
}

/// Arguments of `decompile`.
#[derive(Debug, Args)]
pub struct DecompileArguments {
    /// Local binary to decompile
    pub path: String,
    /// Function address in decimal or 0x-prefixed hexadecimal
    pub address: String,
    /// Deep-analysis provider ID (defaults to REA_ANALYSIS_PROVIDER or auto)
    #[arg(long)]
    pub provider: Option<String>,
}

/// Arguments of `search`.
#[derive(Debug, Args)]
pub struct SearchArguments {
    /// Local binary to search
    pub path: String,
    /// Positional literal text or regex pattern
    #[arg(value_name = "PATTERN")]
    pub positional_pattern: Option<String>,
    /// Named literal text or regex pattern; equal to the positional selector when both are supplied
    #[arg(long = "pattern")]
    pub named_pattern: Option<String>,
    /// Inventory kind to search: strings or procedures
    #[arg(long, default_value = "strings")]
    pub kind: String,
    /// Interpret the pattern as literal text or regex
    #[arg(long, default_value = "literal")]
    pub mode: String,
    /// Match with exact letter case
    #[arg(long)]
    pub case_sensitive: bool,
}

/// Arguments of `inspect-apple-ips`.
#[derive(Debug, Args)]
pub struct InspectAppleIpsArguments {
    /// Local Apple .ips crash report
    pub path: String,
    /// Maximum stable artifact bytes to read (default 1 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
    /// Maximum threads to examine (default 256)
    #[arg(long)]
    pub max_threads: Option<String>,
    /// Maximum frames across every thread (default 8192)
    #[arg(long)]
    pub max_frames: Option<String>,
    /// Maximum usedImages rows to examine (default 1024)
    #[arg(long)]
    pub max_images: Option<String>,
    /// Maximum threadState register slots across every thread (default 16384)
    #[arg(long)]
    pub max_registers: Option<String>,
    /// Maximum retained integer text in UTF-16 bytes (default 8 MiB)
    #[arg(long)]
    pub max_integer_text_bytes: Option<String>,
}

/// Arguments of `inspect-elf-notes`.
#[derive(Debug, Args)]
pub struct InspectElfNotesArguments {
    /// Local ELF32/ELF64 image
    pub path: String,
    /// Maximum stable artifact bytes to read (default 64 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
    /// Maximum note entries to examine across every table; exceeding the
    /// budget fails without partial success
    #[arg(long)]
    pub max_entries: Option<String>,
}

/// Arguments of `inspect-electron-fuses`.
#[derive(Debug, Args)]
pub struct InspectElectronFusesArguments {
    /// Local Electron executable, Electron Framework binary, or macOS .app bundle
    pub path: String,
}

/// Arguments of `inspect-devicetree`.
#[derive(Debug, Args)]
pub struct InspectDevicetreeArguments {
    /// Local FDT v16/v17 flattened devicetree blob
    pub path: String,
    /// Maximum stable artifact bytes to read (default 4 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
    /// Maximum FDT nodes to examine (default 8192)
    #[arg(long)]
    pub max_nodes: Option<String>,
    /// Maximum FDT properties and memory reservations to examine (default 32768)
    #[arg(long)]
    pub max_properties: Option<String>,
    /// Maximum node nesting depth (default 64)
    #[arg(long)]
    pub max_depth: Option<String>,
}

/// Arguments of `inspect-kernel-module`.
#[derive(Debug, Args)]
pub struct InspectKernelModuleArguments {
    /// Local ELF32/ELF64 kernel module or compressed .ko container
    pub path: String,
    /// Maximum stable artifact bytes to read (default 64 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
    /// Maximum .modinfo and __versions entries plus file-backed __ksymtab*
    /// sections to examine; exceeding the budget fails without partial success
    #[arg(long)]
    pub max_entries: Option<String>,
}

/// Arguments of `inspect-native-exports`.
#[derive(Debug, Args)]
pub struct InspectNativeExportsArguments {
    /// Local PE or ELF image
    pub path: String,
    /// Maximum stable artifact bytes to read (default 256 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
}

/// Arguments of `inspect-pe-imports`.
#[derive(Debug, Args)]
pub struct InspectPeImportsArguments {
    /// Local PE32/PE32+ image
    pub path: String,
    /// Maximum stable artifact bytes to read (default 64 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
    /// Maximum import and delay-load descriptors to examine (default 256)
    #[arg(long)]
    pub max_dlls: Option<String>,
    /// Maximum imported functions across every table (default 8192)
    #[arg(long)]
    pub max_functions: Option<String>,
}

/// Arguments of `inspect-pe-load-config`.
#[derive(Debug, Args)]
pub struct InspectPeLoadConfigArguments {
    /// Local PE32/PE32+ image
    pub path: String,
    /// Maximum stable artifact bytes to read (default 64 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
    /// Maximum non-null TLS callbacks to examine (default 64)
    #[arg(long)]
    pub max_callbacks: Option<String>,
}

/// Arguments of `inspect-pe-certificates`.
#[derive(Debug, Args)]
pub struct InspectPeCertificatesArguments {
    /// Local PE32/PE32+ image
    pub path: String,
    /// Maximum stable artifact bytes to read (default 64 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
    /// Maximum certificate table entries to examine; exceeding the budget
    /// fails without partial success (default 8)
    #[arg(long)]
    pub max_entries: Option<String>,
}

/// Arguments of `inspect-pe-resources`.
#[derive(Debug, Args)]
pub struct InspectPeResourcesArguments {
    /// Local PE32/PE32+ image
    pub path: String,
    /// Maximum stable artifact bytes to read (default 64 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
    /// Maximum resource directory entries to examine; exceeding the budget
    /// fails without partial success (default 16384)
    #[arg(long)]
    pub max_entries: Option<String>,
}

/// Arguments of `inspect-binary-hardening`.
#[derive(Debug, Args)]
pub struct InspectBinaryHardeningArguments {
    /// Local ELF32/ELF64 image
    pub path: String,
    /// Maximum stable artifact bytes to read (default 64 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
}

/// Arguments of `inspect-byte-entropy`.
#[derive(Debug, Args)]
pub struct InspectByteEntropyArguments {
    /// Local file
    pub path: String,
    /// Power-of-two block size from 256 to 65536 bytes (default 4096)
    #[arg(long)]
    pub block_size: Option<String>,
    /// Window start as a decimal file byte offset (default 0)
    #[arg(long)]
    pub offset: Option<String>,
    /// Window length in bytes; omit to extend through EOF
    #[arg(long)]
    pub length: Option<String>,
}

/// Arguments of `inspect-erlang-beam`.
#[derive(Debug, Args)]
pub struct InspectErlangBeamArguments {
    /// Local BEAM file
    pub path: String,
    /// Maximum stable artifact bytes to read (default 64 MiB)
    #[arg(long)]
    pub max_file_bytes: Option<String>,
    /// Maximum IFF chunks to examine; exceeding the budget fails without
    /// partial success
    #[arg(long)]
    pub max_chunks: Option<String>,
    /// Maximum atom-table entries to decode; exceeding the budget fails
    /// without partial success
    #[arg(long)]
    pub max_atoms: Option<String>,
}

/// Arguments of `inspect-go-binary`.
#[derive(Debug, Args)]
pub struct InspectGoBinaryArguments {
    /// Local ELF, PE, thin Mach-O or universal Mach-O image
    pub path: String,
    /// CPU family of the slice to read from a universal Mach-O
    #[arg(long)]
    pub architecture: Option<String>,
}

/// Arguments of `inspect-rust-binary`.
#[derive(Debug, Args)]
pub struct InspectRustBinaryArguments {
    /// Local ELF, PE, thin Mach-O or universal Mach-O image
    pub path: String,
    /// CPU family of the slice to read from a universal Mach-O
    #[arg(long)]
    pub architecture: Option<String>,
}

/// Output formats ported so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// One JSON document: indented on a terminal, compact when piped.
    Json,
}

/// Output flags, accepted before or after the command.
#[derive(Debug, Args)]
pub struct OutputOptions {
    /// Print the result as JSON
    #[arg(long, global = true)]
    json: bool,
    /// Output format (default: json)
    #[arg(long, global = true, value_enum)]
    format: Option<OutputFormat>,
    /// Write measured command timing to stderr
    #[arg(long, global = true)]
    timings: bool,
    /// Print the estimated token count of the result instead of the result
    #[arg(long, global = true)]
    token_count: bool,
    /// Wrap the result in `ok` and `meta`, with the result under `data`
    #[arg(long, global = true)]
    full_output: bool,
}

impl OutputOptions {
    /// The output controls the global flags select. Upstream defaults to
    /// `toon`, which is not ported; JSON is the default until it is.
    pub fn controls(&self) -> OutputControls {
        let format = if self.json {
            OutputFormat::Json
        } else {
            self.format.unwrap_or(OutputFormat::Json)
        };
        OutputControls {
            format,
            timings: self.timings,
            token_count: self.token_count,
            full_output: self.full_output,
        }
    }
}

/// Output controls resolved from the global flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputControls {
    /// The result format.
    pub format: OutputFormat,
    /// Whether to write measured command timing to stderr.
    pub timings: bool,
    /// Whether to print the estimated token count instead of the result.
    pub token_count: bool,
    /// Whether to wrap the result in an `ok` and `meta` envelope.
    pub full_output: bool,
}
