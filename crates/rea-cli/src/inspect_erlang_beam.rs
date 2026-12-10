//! `rea inspect-erlang-beam`.
//!
//! Upstream reference: the `inspectErlangBeam` command in
//! `upstream:src/cli/erlangCommands.ts`.

use std::process::ExitCode;

use rea_application::erlang::beam::{BeamService, OPERATION};
use rea_native::erlang::BeamProvider;

use crate::arguments::{InspectErlangBeamArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run the command and write its one result document.
pub fn run(arguments: &InspectErlangBeamArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "inspect-erlang-beam",
        operation: OPERATION,
        path: &arguments.path,
        text_options: &[],
        boolean_options: &[],
        options: &[
            ("max_file_bytes", &arguments.max_file_bytes),
            ("max_chunks", &arguments.max_chunks),
            ("max_atoms", &arguments.max_atoms),
        ],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        BeamService::new(BeamProvider).inspect(Some(raw), signal)
    })
}
