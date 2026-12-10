//! `rea inspect-byte-entropy`.
//!
//! Upstream reference: the `inspectByteEntropy` command in
//! `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::byte_entropy::{ByteEntropyService, OPERATION};
use rea_native::byte_entropy::ByteEntropyProvider;

use crate::arguments::{InspectByteEntropyArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectByteEntropyArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-byte-entropy",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[
            ("block_size", &arguments.block_size),
            ("offset", &arguments.offset),
            ("length", &arguments.length),
        ],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        ByteEntropyService::new(ByteEntropyProvider).inspect(Some(raw), signal)
    })
}
