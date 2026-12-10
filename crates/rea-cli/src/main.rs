//! The `rea` command-line adapter.
//!
//! Each command runs one shared application workflow, binds the operator's
//! selection to the result, and writes one JSON document to stdout. A failure
//! is the projected analysis error on stdout with exit code 1.
//!
//! Upstream reference: `upstream:src/cli/` and `upstream:src/cliOutput.ts`.

mod arguments;
mod decompile;
mod evidence_command;
mod inspect_apple_ips;
mod inspect_binary_hardening;
mod inspect_byte_entropy;
mod inspect_devicetree;
mod inspect_electron_fuses;
mod inspect_elf_notes;
mod inspect_erlang_beam;
mod inspect_go_binary;
mod inspect_kernel_module;
mod inspect_native_exports;
mod inspect_pe_certificates;
mod inspect_pe_imports;
mod inspect_pe_load_config;
mod inspect_pe_resources;
mod inspect_rust_binary;
mod interrupt;
mod kuna_config;
mod mcp;
mod output;
mod process_start;
mod search;
mod token_count;

use std::process::ExitCode;
use std::time::Instant;

use arguments::{Cli, Command};
use clap::Parser;
use output::elapsed_ms;

fn main() -> ExitCode {
    let started = Instant::now();
    // Upstream refuses an invalid REA_LOG_LEVEL before argument or version
    // handling. Once `doctor` is ported it must keep running past this check.
    if let Some(message) = process_start::refusal(std::env::var_os("REA_LOG_LEVEL").as_deref()) {
        eprintln!("{message}");
        return ExitCode::FAILURE;
    }
    let cli = Cli::parse();
    let controls = cli.output.controls();
    let code = match cli.command {
        Command::Decompile(arguments) => decompile::run(&arguments, controls),
        Command::Search(arguments) => search::run(&arguments, controls),
        Command::InspectAppleIps(arguments) => inspect_apple_ips::run(&arguments, controls),
        Command::InspectElfNotes(arguments) => inspect_elf_notes::run(&arguments, controls),
        Command::InspectDevicetree(arguments) => inspect_devicetree::run(&arguments, controls),
        Command::InspectElectronFuses(arguments) => {
            inspect_electron_fuses::run(&arguments, controls)
        }
        Command::InspectKernelModule(arguments) => inspect_kernel_module::run(&arguments, controls),
        Command::InspectNativeExports(arguments) => {
            inspect_native_exports::run(&arguments, controls)
        }
        Command::InspectPeImports(arguments) => inspect_pe_imports::run(&arguments, controls),
        Command::InspectPeLoadConfig(arguments) => {
            inspect_pe_load_config::run(&arguments, controls)
        }
        Command::InspectPeResources(arguments) => inspect_pe_resources::run(&arguments, controls),
        Command::InspectPeCertificates(arguments) => {
            inspect_pe_certificates::run(&arguments, controls)
        }
        Command::InspectBinaryHardening(arguments) => {
            inspect_binary_hardening::run(&arguments, controls)
        }
        Command::InspectByteEntropy(arguments) => inspect_byte_entropy::run(&arguments, controls),
        Command::InspectErlangBeam(arguments) => inspect_erlang_beam::run(&arguments, controls),
        Command::InspectGoBinary(arguments) => inspect_go_binary::run(&arguments, controls),
        Command::InspectRustBinary(arguments) => inspect_rust_binary::run(&arguments, controls),
        Command::Mcp => mcp::run(),
    };
    if controls.timings {
        // Upstream's JSON.stringify writes these keys in this order.
        eprintln!(
            "{{\"rea_timings\":{{\"version\":1,\"command_ms\":{}}}}}",
            elapsed_ms(started)
        );
    }
    code
}
