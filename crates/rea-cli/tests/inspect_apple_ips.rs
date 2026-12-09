//! `rea inspect-apple-ips` through the compiled binary.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::process::{Command, Output};

use rea_domain::evidence::Evidence;
use rea_test_fixtures::apple_ips as fixture;
use serde_json::Value;

fn rea(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rea"))
        .args(arguments)
        .output()
        .unwrap()
}

fn document(output: &Output, code: i32) -> Value {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "stderr: {stderr}");
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("stdout is not JSON ({error}); stderr: {stderr}"))
}

#[test]
fn reports_crash_facts_and_valid_evidence_through_the_public_cli() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.ips");
    fs::write(&path, fixture::apple_ips_fixture()).unwrap();
    let selected_path = path.to_str().unwrap();

    let output = rea(&["inspect-apple-ips", selected_path, "--json"]);
    let value = document(&output, 0);
    let evidence: Evidence = serde_json::from_value(value.clone()).unwrap();
    evidence.verify().unwrap();

    assert_eq!(value["operation"], "inspect_apple_ips");
    assert_eq!(value["normalized_result"]["metadata"]["bug_type"], "309");
    assert_eq!(
        value["normalized_result"]["classification"]["status"],
        "unclassified"
    );
    assert_eq!(value["subject"]["local_path"], selected_path);
}

#[test]
fn exposes_the_selected_integer_text_budget_failure() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.ips");
    fs::write(&path, fixture::apple_ips_fixture()).unwrap();

    let output = rea(&[
        "inspect-apple-ips",
        path.to_str().unwrap(),
        "--max-integer-text-bytes",
        "1",
        "--json",
    ]);
    let error = document(&output, 1);

    assert_eq!(error["code"], "resource_constraint");
    assert_eq!(error["details"]["operation"], "inspect_apple_ips");
    assert_eq!(
        error["details"]["reported_limits"]["boundary"],
        "integer_text"
    );
}
