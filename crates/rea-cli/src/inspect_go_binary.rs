//! `rea inspect-go-binary`.
//!
//! Upstream reference: the `inspectGoBinary` command in
//! `upstream:src/cli/goCommands.ts`.

use std::process::ExitCode;

use rea_application::go::binary::{GoBinaryService, OPERATION};
use rea_native::GoBinaryProvider;

use crate::arguments::{InspectGoBinaryArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectGoBinaryArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-go-binary",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[("architecture", &arguments.architecture)],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        GoBinaryService::new(GoBinaryProvider).inspect(Some(raw), signal)
    })
}
