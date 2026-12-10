//! `rea inspect-pe-imports`.
//!
//! Upstream reference: the `inspectPeImports` command in
//! `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::pe_imports::{OPERATION, PeImportsService};
use rea_native::pe::PeImportsProvider;

use crate::arguments::{InspectPeImportsArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectPeImportsArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-pe-imports",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[
            ("max_file_bytes", &arguments.max_file_bytes),
            ("max_dlls", &arguments.max_dlls),
            ("max_functions", &arguments.max_functions),
        ],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        PeImportsService::new(PeImportsProvider).inspect(Some(raw), signal)
    })
}
