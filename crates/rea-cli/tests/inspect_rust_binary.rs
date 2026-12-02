//! `rea inspect-rust-binary` through the compiled binary.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::process::{Command, Output};

use rea_domain::evidence::Evidence;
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

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn reports_stable_rust_metadata_through_the_public_cli() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("candidate");
    fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    let selected = path.to_str().unwrap();
    let output = rea(&["inspect-rust-binary", selected, "--json"]);
    let value = document(&output, 0);
    let evidence: Evidence = serde_json::from_value(value.clone()).unwrap();
    evidence.verify().unwrap();

    assert_eq!(value["operation"], "inspect_rust_binary");
    assert_eq!(value["caller_input_path"], selected);
    assert_eq!(value["normalized_result"]["format"], "elf");
    assert_eq!(value["normalized_result"]["artifact"]["path"], selected);
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn refuses_a_slice_architecture_for_a_thin_native_image() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("candidate");
    fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    let output = rea(&[
        "inspect-rust-binary",
        path.to_str().unwrap(),
        "--architecture",
        "arm64",
        "--json",
    ]);
    let error = document(&output, 1);

    assert_eq!(error["code"], "invalid_request");
    assert_eq!(error["details"]["operation"], "inspect_rust_binary");
    assert_eq!(
        error["details"]["issues"][0]["path"],
        serde_json::json!(["architecture"])
    );
}
