//! Public CLI and MCP procedure workflows through the compiled `rea` binary.

#![cfg(unix)]
// These integration tests use expect/assert failures to identify contract violations.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "integration assertions must report violated public adapter contracts"
)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use rea_domain::digest::Sha256Digest;
use rea_domain::evidence::Evidence;
use serde_json::{Value, json};

const INVENTORY_JSON: &str = r#"{
    "binary": "sample.bin",
    "count": 2,
    "total": 2,
    "error": null,
    "functions": [
        {"name":"main","address":4198400,"address_hex":"0x401000","aliases":["entry"],"size":32},
        {"name":"helper","address":4198432,"address_hex":"0x401020","aliases":["utility"],"size":16}
    ]
}"#;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn executable(directory: &Path, name: &str) -> TestResult<PathBuf> {
    let path = directory.join(name);
    let script = format!(
        r#"#!/bin/sh
set -eu
[ "$1" = functions ]
[ "$3" = --json ]
[ -r "$2" ]
printf x >> "$0.calls"
cat <<'KUNA_JSON'
{INVENTORY_JSON}
KUNA_JSON
"#
    );
    fs::write(&path, script)?;
    let mut permissions = fs::metadata(&path)?.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&path, permissions)?;
    Ok(path)
}

fn configured_rea(settings: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rea"));
    command
        .env_remove("REA_LOG_LEVEL")
        .env_remove("REA_ANALYSIS_PROVIDER")
        .env_remove("REA_KUNA_COMMAND")
        .env_remove("REA_KUNA_TIMEOUT_MS")
        .env_remove("REA_KUNA_PROJECT_TIMEOUT_MS");
    for (name, value) in settings {
        command.env(name, value);
    }
    command
}

fn run_rea(arguments: &[&str], settings: &[(&str, &str)]) -> Output {
    configured_rea(settings)
        .args(arguments)
        .output()
        .expect("the REA CLI should emit a result")
}

fn run_mcp(requests: &[Value], settings: &[(&str, &str)]) -> TestResult<Output> {
    let mut command = configured_rea(settings);
    let mut child = command
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().expect("MCP stdin should be piped");
    for request in requests {
        serde_json::to_writer(&mut input, request)?;
        input.write_all(b"\n")?;
    }
    drop(input);
    Ok(child.wait_with_output()?)
}

fn document(output: &Output, expected_code: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(expected_code),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("REA should emit JSON")
}

fn mcp_responses(output: &Output) -> TestResult<Vec<Value>> {
    let output_text = String::from_utf8(output.stdout.clone())?;
    output_text
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}

#[test]
fn cli_search_routes_procedure_queries_to_kuna_and_binds_source_evidence() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    let source_bytes = b"procedure target";
    fs::write(&source, source_bytes)?;
    let command = executable(directory.path(), "kuna-cli-procedures")?;
    let source_text = source.to_str().expect("temporary path should be UTF-8");
    let command_text = command.to_str().expect("temporary path should be UTF-8");
    let output = run_rea(
        &[
            "search",
            source_text,
            "ENTRY",
            "--kind",
            "procedures",
            "--json",
        ],
        &[
            ("REA_KUNA_COMMAND", command_text),
            ("REA_KUNA_PROJECT_TIMEOUT_MS", "5000"),
        ],
    );
    let value = document(&output, 0);
    let evidence = serde_json::from_value::<Evidence>(value.clone())?;
    evidence.verify()?;

    assert_eq!(value["operation"], "search_procedures");
    assert_eq!(value["provider"]["id"], "kuna");
    assert_eq!(value["parameters"]["pattern"], "ENTRY");
    assert_eq!(value["parameters"]["mode"], "literal");
    assert_eq!(value["parameters"]["case_sensitive"], false);
    assert_eq!(
        value["normalized_result"],
        json!([
            {"address":"0x401000","value":"main","matched_aliases":["entry"]}
        ])
    );
    assert_eq!(
        value["subject"]["digest"]["sha256"],
        serde_json::to_value(Sha256Digest::of(source_bytes))?
    );
    assert_eq!(
        fs::read_to_string(format!("{}.calls", command.display()))?,
        "x",
        "the procedure CLI should invoke the configured executable exactly once"
    );
    Ok(())
}

#[test]
fn mcp_lists_and_searches_procedures_from_one_session_inventory() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"mcp procedure target")?;
    let command = executable(directory.path(), "kuna-mcp-procedures")?;
    let source_text = source.to_str().expect("temporary path should be UTF-8");
    let command_text = command.to_str().expect("temporary path should be UTF-8");
    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        json!({
            "jsonrpc":"2.0",
            "id":2,
            "method":"tools/call",
            "params":{"name":"list_procedures","arguments":{"path":source_text}}
        }),
        json!({
            "jsonrpc":"2.0",
            "id":3,
            "method":"tools/call",
            "params":{"name":"search_procedures","arguments":{"path":source_text,"pattern":"ENTRY"}}
        }),
    ];
    let output = run_mcp(
        &requests,
        &[
            ("REA_KUNA_COMMAND", command_text),
            ("REA_KUNA_PROJECT_TIMEOUT_MS", "5000"),
        ],
    )?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "the MCP server should finish successfully: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let responses = mcp_responses(&output)?;
    assert_eq!(responses.len(), 3);
    let names = responses[0]["result"]["tools"]
        .as_array()
        .expect("tools/list should return a catalog")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect::<Vec<_>>();
    assert!(names.contains(&"list_procedures"));
    assert!(names.contains(&"search_procedures"));

    let listed = &responses[1]["result"]["structuredContent"];
    let searched = &responses[2]["result"]["structuredContent"];
    assert_eq!(listed["operation"], "list_procedures");
    assert_eq!(
        listed["normalized_result"],
        json!([
            {"address":"0x401000","value":"main"},
            {"address":"0x401020","value":"helper"}
        ])
    );
    assert_eq!(searched["operation"], "search_procedures");
    assert_eq!(
        searched["normalized_result"],
        json!([
            {"address":"0x401000","value":"main","matched_aliases":["entry"]}
        ])
    );
    serde_json::from_value::<Evidence>(listed.clone())?.verify()?;
    serde_json::from_value::<Evidence>(searched.clone())?.verify()?;
    assert_eq!(
        fs::read_to_string(format!("{}.calls", command.display()))?,
        "x",
        "MCP listing and search should reuse one validated inventory per session"
    );
    Ok(())
}
