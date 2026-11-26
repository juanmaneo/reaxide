//! The one-shot output controls `--timings`, `--full-output`, and
//! `--token-count` through the compiled binary.
//!
//! Upstream reference: `upstream:src/cli.ts` (`--timings`) and
//! `upstream:src/cli/cliResultOutput.ts` (`--full-output`, `--token-count`).
//! The token estimator's parity with `tokenx` is checked by the unit tests in
//! `src/token_count.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(dead_code)]

#[path = "../../rea-native/tests/elf_notes/fixture.rs"]
mod fixture;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fixture::{ImageOptions, Ownership, elf_note_fixture};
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
    let path = path.to_str().unwrap();

    let plain = rea(&["inspect-elf-notes", path]);
    let timed = rea(&["inspect-elf-notes", path, "--timings"]);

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
    assert!(
        duration
            .strip_suffix("ms")
            .is_some_and(|digits| digits.parse::<u64>().is_ok()),
        "{duration}"
    );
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
    let path = program_str(&path);

    let plain = rea(&["inspect-elf-notes", path]);
    let counted = rea(&["inspect-elf-notes", path, "--token-count"]);

    assert_eq!(counted.status.code(), Some(0), "{}", stderr(&counted));
    let text = stdout(&counted);
    assert_eq!(text.lines().count(), 1, "stdout: {text}");
    let count: u64 = text.trim_end().parse().unwrap();
    assert!(count > 0);
    assert!(
        count < stdout(&plain).len() as u64,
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
    assert!(text.trim_end().parse::<u64>().is_ok(), "{text}");
}

fn program_str(path: &Path) -> &str {
    path.to_str().unwrap()
}
