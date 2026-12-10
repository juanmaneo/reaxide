//! `rea inspect-pe-load-config`.
//!
//! Upstream reference: `inspectPeLoadConfig` in `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::pe_load_config::{OPERATION, PeLoadConfigService};
use rea_native::pe::PeLoadConfigProvider;

use crate::arguments::{InspectPeLoadConfigArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectPeLoadConfigArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-pe-load-config",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[
            ("max_file_bytes", &arguments.max_file_bytes),
            ("max_callbacks", &arguments.max_callbacks),
        ],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        PeLoadConfigService::new(PeLoadConfigProvider).inspect(Some(raw), signal)
    })
}
