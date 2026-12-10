//! `rea inspect-devicetree`.
//!
//! Upstream reference: `inspectDevicetree` in
//! `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::devicetree::{DevicetreeService, OPERATION};
use rea_native::devicetree::DevicetreeProvider;

use crate::arguments::{InspectDevicetreeArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectDevicetreeArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-devicetree",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[
            ("max_file_bytes", &arguments.max_file_bytes),
            ("max_nodes", &arguments.max_nodes),
            ("max_properties", &arguments.max_properties),
            ("max_depth", &arguments.max_depth),
        ],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        DevicetreeService::new(DevicetreeProvider).inspect(Some(raw), signal)
    })
}
