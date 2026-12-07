//! The `xtask` executable's usage text and its refusal of malformed arguments.
// Tests assert by panicking.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::{Command, Output};

const USAGE_HEADING: &str = "Usage: cargo xtask <TASK> [ARGS...]";

const TASKS: [&str; 7] = ["check", "fmt", "clippy", "test", "coverage", "doc", "ci"];

/// Run `xtask` with a `CARGO` that cannot start: a request that wrongly reaches
/// the cargo step then fails with a spawn error instead of starting real work.
fn xtask(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(arguments)
        .env("CARGO", "/nonexistent/rea-xtask-test-cargo")
        .output()
        .expect("the xtask executable should start")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout should be UTF-8")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr should be UTF-8")
}

fn assert_prints_usage_and_succeeds(flag: &str) {
    let output = xtask(&[flag]);

    assert_eq!(
        output.status.code(),
        Some(0),
        "`{flag}` should exit successfully; stderr: {}",
        stderr_of(&output)
    );
    assert!(
        stdout_of(&output).starts_with(USAGE_HEADING),
        "`{flag}` should print the usage text on stdout"
    );
    assert!(
        output.stderr.is_empty(),
        "`{flag}` should print nothing on stderr"
    );
}

fn assert_refused_with_usage(arguments: &[&str], message: &str) {
    let output = xtask(arguments);

    assert_eq!(
        output.status.code(),
        Some(2),
        "{arguments:?} should exit with the usage-error code; stderr: {}",
        stderr_of(&output)
    );
    assert!(
        stderr_of(&output).starts_with(&format!("xtask: {message}\n\n{USAGE_HEADING}")),
        "{arguments:?} should report `{message}` followed by the usage text; stderr: {}",
        stderr_of(&output)
    );
    assert!(
        output.stdout.is_empty(),
        "{arguments:?} should print nothing on stdout"
    );
}

#[test]
fn help_prints_the_usage_text() {
    assert_prints_usage_and_succeeds("help");
}

#[test]
fn the_short_help_flag_prints_the_usage_text() {
    assert_prints_usage_and_succeeds("-h");
}

#[test]
fn the_long_help_flag_prints_the_usage_text() {
    assert_prints_usage_and_succeeds("--help");
}

#[test]
fn the_usage_text_lists_every_task() {
    let output = xtask(&["help"]);
    let usage = stdout_of(&output);

    for task in TASKS {
        assert!(
            usage.contains(&format!("\n  {task} ")),
            "the usage text should list the `{task}` task"
        );
    }
}

#[test]
fn a_missing_task_is_a_usage_error() {
    assert_refused_with_usage(&[], "missing task");
}

#[test]
fn an_unknown_task_is_a_usage_error() {
    assert_refused_with_usage(&["bench"], "unknown task `bench`");
}

#[test]
fn ci_refuses_extra_arguments() {
    assert_refused_with_usage(&["ci", "--release"], "`ci` does not accept extra arguments");
}
