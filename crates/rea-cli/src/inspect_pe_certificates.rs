//! `rea inspect-pe-certificates`.
//!
//! Upstream reference: the `inspectPeCertificates` command in
//! `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::pe_certificates::{OPERATION, PeCertificatesService};
use rea_native::pe::PeCertificatesProvider;

use crate::arguments::{InspectPeCertificatesArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectPeCertificatesArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-pe-certificates",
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
        PeCertificatesService::new(PeCertificatesProvider).inspect(Some(raw), signal)
    })
}
