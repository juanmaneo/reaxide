//! `REA_LOG_LEVEL` refusal at process start through the compiled binary.
//!
//! Ported from upstream `scripts/rea.mjs` and `src/cliConfiguration.ts`: an
//! invalid level stops the command before argument or version handling.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::{Command, Output};

const REFUSAL: &str = "REA configuration is invalid: REA_LOG_LEVEL must be one of: trace, debug, info, warn, error, fatal, silent.\n";

fn run(log_level: Option<&str>, arguments: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rea"));
    command.env_remove("REA_LOG_LEVEL").args(arguments);
    if let Some(level) = log_level {
        command.env("REA_LOG_LEVEL", level);
    }
    command.output().unwrap()
}

#[test]
fn invalid_log_level_refuses_a_command_before_it_runs() {
    let output = run(
        Some("loud"),
        &["inspect-elf-notes", "missing.bin", "--json"],
    );

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert_eq!(String::from_utf8(output.stderr).unwrap(), REFUSAL);
}

#[test]
fn invalid_log_level_refuses_version_output() {
    let output = run(Some("loud"), &["--version"]);

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert_eq!(String::from_utf8(output.stderr).unwrap(), REFUSAL);
}

#[test]
fn valid_log_level_lets_version_output_run() {
    let output = run(Some("debug"), &["--version"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .starts_with("rea ")
    );
    assert_eq!(output.stderr, b"");
}

#[test]
fn unset_log_level_lets_version_output_run() {
    let output = run(None, &["--version"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .starts_with("rea ")
    );
}
