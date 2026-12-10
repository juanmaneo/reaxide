//! Kuna routing and configuration through the compiled public CLI.

#![cfg(unix)]
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;

use serde_json::Value;

mod support;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn executable(directory: &Path, name: &str) -> TestResult<PathBuf> {
    support::executable(
        directory,
        name,
        "#!/bin/sh\nprintf 'int answer(void) { return 42; }\\n'\n",
    )
}

fn rea(arguments: &[&str], settings: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rea"));
    command
        .env_remove("REA_LOG_LEVEL")
        .env_remove("REA_ANALYSIS_PROVIDER")
        .env_remove("REA_KUNA_COMMAND")
        .env_remove("REA_KUNA_TIMEOUT_MS")
        .env_remove("REA_KUNA_PROJECT_TIMEOUT_MS")
        .args(arguments);
    for (name, value) in settings {
        command.env(name, value);
    }
    command.output().expect("rea process should start")
}

fn document(output: &Output, expected_code: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(expected_code),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("rea should emit JSON")
}

#[test]
fn concurrent_fixture_creation_and_decompilation_succeeds() {
    let workers: Vec<_> = (0..8)
        .map(|_| {
            thread::spawn(|| {
                for _ in 0..20 {
                    let directory = tempfile::tempdir().expect("temporary directory");
                    let source = directory.path().join("sample.bin");
                    fs::write(&source, b"target").expect("source fixture");
                    let command = executable(directory.path(), "kuna").expect("Kuna fixture");
                    let output = rea(
                        &[
                            "decompile",
                            source.to_str().expect("source path should be UTF-8"),
                            "0x401000",
                            "--json",
                        ],
                        &[(
                            "REA_KUNA_COMMAND",
                            command.to_str().expect("command path should be UTF-8"),
                        )],
                    );
                    let evidence = document(&output, 0);
                    assert_eq!(
                        evidence["normalized_result"]["pseudocode"],
                        "int answer(void) { return 42; }\n",
                        "each concurrent fixture should execute successfully"
                    );
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().expect("fixture worker should not panic");
    }
}

#[test]
fn auto_routes_decompile_to_the_local_kuna_command() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(directory.path(), "kuna")?;
    let command_text = command.to_str().expect("temporary path should be UTF-8");
    let source_text = source.to_str().expect("temporary path should be UTF-8");

    let output = rea(
        &["decompile", source_text, "0x401000", "--json"],
        &[("REA_KUNA_COMMAND", command_text)],
    );
    let evidence = document(&output, 0);

    assert_eq!(evidence["operation"], "decompile_function");
    assert_eq!(evidence["provider"]["id"], "kuna");
    assert_eq!(
        evidence["normalized_result"]["pseudocode"],
        "int answer(void) { return 42; }\n"
    );
    Ok(())
}

#[test]
fn explicit_kuna_provider_overrides_the_environment_selector() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(directory.path(), "kuna")?;
    let command_text = command.to_str().expect("temporary path should be UTF-8");
    let source_text = source.to_str().expect("temporary path should be UTF-8");

    let output = rea(
        &[
            "decompile",
            source_text,
            "0x401000",
            "--provider",
            "kuna",
            "--json",
        ],
        &[
            ("REA_ANALYSIS_PROVIDER", "ghidra"),
            ("REA_KUNA_COMMAND", command_text),
        ],
    );
    let evidence = document(&output, 0);

    assert_eq!(evidence["provider"]["id"], "kuna");
    Ok(())
}

#[test]
fn refuses_an_unported_environment_provider_before_invoking_kuna() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    let marker = directory.path().join("invoked");
    fs::write(&source, b"target")?;
    let command = support::executable(
        directory.path(),
        "kuna",
        &format!("#!/bin/sh\nprintf invoked > '{}'\n", marker.display()),
    )?;
    let command_text = command.to_str().expect("temporary path should be UTF-8");
    let source_text = source.to_str().expect("temporary path should be UTF-8");

    let output = rea(
        &["decompile", source_text, "0x401000", "--json"],
        &[
            ("REA_ANALYSIS_PROVIDER", "ghidra"),
            ("REA_KUNA_COMMAND", command_text),
        ],
    );
    let error = document(&output, 1);

    assert_eq!(error["code"], "capability_unavailable");
    assert!(
        !marker.exists(),
        "unsupported provider must not launch Kuna"
    );
    Ok(())
}

#[test]
fn refuses_invalid_kuna_timeout_configuration() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(directory.path(), "kuna")?;
    let command_text = command.to_str().expect("temporary path should be UTF-8");
    let source_text = source.to_str().expect("temporary path should be UTF-8");

    let output = rea(
        &["decompile", source_text, "0x401000", "--json"],
        &[
            ("REA_KUNA_COMMAND", command_text),
            ("REA_KUNA_TIMEOUT_MS", "0"),
        ],
    );
    let error = document(&output, 1);

    assert_eq!(error["code"], "configuration_invalid");
    assert_eq!(
        error["details"]["settings"][0]["setting"],
        "REA_KUNA_TIMEOUT_MS"
    );
    Ok(())
}

#[test]
fn refuses_a_missing_kuna_command_setting() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let source_text = source.to_str().expect("temporary path should be UTF-8");

    let output = rea(&["decompile", source_text, "0x401000", "--json"], &[]);
    let error = document(&output, 1);

    assert_eq!(error["code"], "configuration_invalid");
    assert_eq!(
        error["details"]["settings"][0]["setting"],
        "REA_KUNA_COMMAND"
    );
    Ok(())
}
