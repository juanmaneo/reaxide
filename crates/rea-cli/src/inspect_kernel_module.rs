//! `rea inspect-kernel-module`.
//!
//! Upstream reference: the `inspectKernelModule` command in
//! `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::kernel_module::{KernelModuleService, OPERATION};
use rea_native::elf::KernelModuleProvider;

use crate::arguments::{InspectKernelModuleArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectKernelModuleArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-kernel-module",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[
            ("max_file_bytes", &arguments.max_file_bytes),
            ("max_entries", &arguments.max_entries),
        ],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        KernelModuleService::new(KernelModuleProvider).inspect(Some(raw), signal)
    })
}
