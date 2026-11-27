//! `rea inspect-binary-hardening` through the compiled binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(dead_code)]

#[path = "../../rea-native/tests/elf_notes/fixture.rs"]
mod fixture;
#[path = "../../rea-native/tests/pe_hardening/fixture.rs"]
mod pe_fixture;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use fixture::{ImageOptions, Ownership, elf_note_fixture};
use pe_fixture::pe_hardening_fixture;
use rea_domain::evidence::Evidence;
use serde_json::Value;

fn rea(arguments: &[&str], cwd: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rea"));
    command.args(arguments);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command.output().unwrap()
}

fn document(output: &Output, code: i32) -> Value {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "stderr: {stderr}");
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("stdout is not JSON ({error}); stderr: {stderr}"))
}

#[test]
fn reports_elf_hardening_through_the_public_cli() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("program");
    fs::write(
        &path,
        elf_note_fixture(&ImageOptions {
            ownership: Ownership::Program,
            ..ImageOptions::default()
        }),
    )
    .unwrap();
    let selected = path.to_str().unwrap();
    let output = rea(&["inspect-binary-hardening", selected, "--json"], None);
    let value = document(&output, 0);
    let evidence: Evidence = serde_json::from_value(value.clone()).unwrap();
    evidence.verify().unwrap();

    assert_eq!(value["operation"], "inspect_binary_hardening");
    assert_eq!(value["caller_input_path"], selected);
    assert_eq!(value["normalized_result"]["format"], "elf");
    assert_eq!(
        value["normalized_result"]["images"][0]["rows"]
            .as_array()
            .unwrap()
            .len(),
        10
    );
}

#[test]
fn reports_pe_hardening_through_the_public_cli() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("program.exe");
    fs::write(&path, pe_hardening_fixture(64, 0x4160, Some(0x500))).unwrap();
    let selected = path.to_str().unwrap();
    let output = rea(&["inspect-binary-hardening", selected, "--json"], None);
    let value = document(&output, 0);
    let evidence: Evidence = serde_json::from_value(value.clone()).unwrap();
    evidence.verify().unwrap();

    assert_eq!(value["operation"], "inspect_binary_hardening");
    assert_eq!(value["caller_input_path"], selected);
    assert_eq!(value["subject"]["format"], "pe");
    assert_eq!(value["normalized_result"]["format"], "pe");
    assert_eq!(
        value["normalized_result"]["images"][0]["rows"]
            .as_array()
            .unwrap()
            .len(),
        9
    );
}

#[test]
fn retains_the_oracle_parser_reason_on_malformed_elf_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not-elf");
    fs::write(&path, b"not an ELF image").unwrap();
    let output = rea(
        &["inspect-binary-hardening", path.to_str().unwrap(), "--json"],
        None,
    );
    let error = document(&output, 1);

    assert_eq!(error["code"], "invalid_request");
    assert_eq!(
        error["details"]["issues"][0]["message"],
        "Native directory range is truncated or outside the file"
    );
}

#[test]
fn rejects_a_read_budget_outside_the_shared_input_contract() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("program");
    fs::write(&path, b"not an elf").unwrap();
    let output = rea(
        &[
            "inspect-binary-hardening",
            path.to_str().unwrap(),
            "--max-file-bytes",
            "63",
            "--json",
        ],
        None,
    );
    let error = document(&output, 1);

    assert_eq!(error["code"], "invalid_request");
    assert_eq!(error["details"]["operation"], "inspect_binary_hardening");
    assert_eq!(
        error["details"]["issues"][0]["path"],
        serde_json::json!(["max_file_bytes"])
    );
}
