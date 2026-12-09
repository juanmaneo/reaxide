//! The one-shot output controls `--timings`, `--full-output`, and
//! `--token-count` through the compiled binary.
//!
//! Upstream reference: `upstream:src/cli.ts` (`--timings`) and
//! `upstream:src/cli/cliResultOutput.ts` (`--full-output`, `--token-count`).
//! The token estimator's parity with `tokenx` is checked by
//! `tests/token_count_parity.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use rea_test_fixtures::elf_notes::{ImageOptions, Ownership, elf_note_fixture};
use serde_json::Value;

fn rea(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rea"))
        .args(arguments)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}

fn stderr(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).unwrap()
}

fn program(dir: &Path) -> PathBuf {
    let path = dir.join("program");
    let bytes = elf_note_fixture(&ImageOptions {
        ownership: Ownership::Program,
        ..ImageOptions::default()
    });
    fs::write(&path, bytes).unwrap();
    path
}

fn not_an_image(dir: &Path) -> PathBuf {
    let path = dir.join("not-an-image");
    fs::write(&path, b"not an ELF image").unwrap();
    path
}

#[test]
fn timings_write_one_record_to_stderr_and_keep_the_result_on_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let path = program(dir.path());
    let selected_path = path.to_str().unwrap();

    let plain = rea(&["inspect-elf-notes", selected_path]);
    let timed = rea(&["inspect-elf-notes", selected_path, "--timings"]);

    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    assert_eq!(timed.status.code(), Some(0), "{}", stderr(&timed));
    assert_eq!(stderr(&plain), "");
    let lines: Vec<&str> = stderr(&timed).lines().collect();
    assert_eq!(lines.len(), 1, "stderr: {}", stderr(&timed));
    assert!(
        lines[0].starts_with("{\"rea_timings\":{\"version\":1,\"command_ms\":"),
        "{}",
        lines[0]
    );
    let record: Value = serde_json::from_str(lines[0]).unwrap();
    assert!(record["rea_timings"]["command_ms"].is_u64());
    let result: Value = serde_json::from_str(stdout(&timed)).unwrap();
    assert_eq!(result["operation"], "inspect_elf_notes");
}

#[test]
fn full_output_wraps_the_result_under_data_with_command_and_duration() {
    let dir = tempfile::tempdir().unwrap();
    let path = program(dir.path());

    let output = rea(&["inspect-elf-notes", program_str(&path), "--full-output"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let document: Value = serde_json::from_str(stdout(&output)).unwrap();
    let keys: Vec<&str> = document
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["ok", "data", "meta"]);
    assert_eq!(document["ok"], true);
    assert_eq!(document["data"]["operation"], "inspect_elf_notes");
    assert_eq!(document["meta"]["command"], "inspect-elf-notes");
    let duration = document["meta"]["duration"].as_str().unwrap();
    let digits = duration
        .strip_suffix("ms")
        .unwrap_or_else(|| panic!("duration has no millisecond suffix: {duration}"));
    let milliseconds = digits.parse::<u64>().unwrap_or_else(|error| {
        panic!("duration is not an unsigned integer ({error}): {duration}")
    });
    assert_eq!(milliseconds.to_string(), digits, "{duration}");
}

#[test]
fn full_output_wraps_a_failure_with_ok_false_and_the_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = not_an_image(dir.path());

    let output = rea(&["inspect-elf-notes", program_str(&path), "--full-output"]);

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let document: Value = serde_json::from_str(stdout(&output)).unwrap();
    assert_eq!(document["ok"], false);
    assert!(document["error"].is_object(), "{document}");
    assert_eq!(document["meta"]["command"], "inspect-elf-notes");
}

#[test]
fn token_count_prints_one_estimate_in_place_of_the_result() {
    let dir = tempfile::tempdir().unwrap();
    let path = program(dir.path());
    let selected_path = program_str(&path);

    let plain = rea(&["inspect-elf-notes", selected_path]);
    let counted = rea(&["inspect-elf-notes", selected_path, "--token-count"]);

    assert_eq!(counted.status.code(), Some(0), "{}", stderr(&counted));
    let text = stdout(&counted);
    assert_eq!(text.lines().count(), 1, "stdout: {text}");
    let count: u64 = text.trim_end().parse().unwrap();
    assert!(count > 0);
    assert!(
        count
            < u64::try_from(stdout(&plain).len())
                .expect("test output length fits the token counter's range"),
        "a token estimate is smaller than the JSON it counts"
    );
}

#[test]
fn token_count_applies_to_a_failure_too() {
    let dir = tempfile::tempdir().unwrap();
    let path = not_an_image(dir.path());

    let output = rea(&["inspect-elf-notes", program_str(&path), "--token-count"]);

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let text = stdout(&output);
    assert_eq!(text.lines().count(), 1, "stdout: {text}");
    let token_count = text
        .trim_end()
        .parse::<u64>()
        .unwrap_or_else(|error| panic!("token count is not an unsigned integer ({error}): {text}"));
    assert!(token_count > 0, "{text}");
}

fn program_str(path: &Path) -> &str {
    path.to_str().unwrap()
}
