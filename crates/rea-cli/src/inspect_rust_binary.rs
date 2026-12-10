//! `rea inspect-rust-binary`.
//!
//! Upstream reference: the `inspectRustBinary` command in
//! `upstream:src/cli/rustCommands.ts`.

use std::process::ExitCode;

use rea_application::rust::binary::{OPERATION, RustBinaryService};
use rea_native::RustBinaryProvider;

use crate::arguments::{InspectRustBinaryArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectRustBinaryArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-rust-binary",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[("architecture", &arguments.architecture)],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        RustBinaryService::new(RustBinaryProvider).inspect(Some(raw), signal)
    })
}
