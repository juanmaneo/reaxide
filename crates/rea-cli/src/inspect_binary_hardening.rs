//! `rea inspect-binary-hardening`.
//!
//! Upstream reference: the `inspectBinaryHardening` command in
//! `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::hardening::{BinaryHardeningService, OPERATION};
use rea_native::elf::BinaryHardeningProvider;

use crate::arguments::{InspectBinaryHardeningArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectBinaryHardeningArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-binary-hardening",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[("max_file_bytes", &arguments.max_file_bytes)],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        BinaryHardeningService::new(BinaryHardeningProvider).inspect(Some(raw), signal)
    })
}
