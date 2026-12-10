//! `rea inspect-native-exports`.
//!
//! Upstream reference: `inspectNativeExports` in `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::native_exports::{NativeExportsService, OPERATION};
use rea_native::NativeExportsProvider;

use crate::arguments::{InspectNativeExportsArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectNativeExportsArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-native-exports",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[("max_file_bytes", &arguments.max_file_bytes)],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        NativeExportsService::new(NativeExportsProvider).inspect(Some(raw), signal)
    })
}
