//! `rea inspect-pe-resources`.
//!
//! Upstream reference: the `inspectPeResources` command in
//! `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::pe_resources::{OPERATION, PeResourcesService};
use rea_native::pe::PeResourcesProvider;

use crate::arguments::{InspectPeResourcesArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectPeResourcesArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-pe-resources",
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
        PeResourcesService::new(PeResourcesProvider).inspect(Some(raw), signal)
    })
}
