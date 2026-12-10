//! `rea inspect-electron-fuses`.
//!
//! Upstream reference: `inspectElectronFuses` in
//! `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::electron_fuses::{ElectronFuseService, OPERATION};
use rea_native::ElectronFuseProvider;

use crate::arguments::{InspectElectronFusesArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectElectronFusesArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-electron-fuses",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        ElectronFuseService::new(ElectronFuseProvider).inspect(Some(raw), signal)
    })
}
