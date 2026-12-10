//! `rea inspect-apple-ips`.
//!
//! Upstream reference: `inspectAppleIps` in
//! `upstream:src/cli/binaryDiagnosticsCommands.ts`.

use std::process::ExitCode;

use rea_application::binary_diagnostics::apple_ips::{AppleIpsService, OPERATION};
use rea_native::apple_ips::AppleIpsProvider;

use crate::arguments::{InspectAppleIpsArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectAppleIpsArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-apple-ips",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[
            ("max_file_bytes", &arguments.max_file_bytes),
            ("max_threads", &arguments.max_threads),
            ("max_frames", &arguments.max_frames),
            ("max_images", &arguments.max_images),
            ("max_registers", &arguments.max_registers),
            ("max_integer_text_bytes", &arguments.max_integer_text_bytes),
        ],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        AppleIpsService::new(AppleIpsProvider).inspect(Some(raw), signal)
    })
}
