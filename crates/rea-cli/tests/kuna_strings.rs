//! Kuna `search` and MCP string tools through the compiled public binary.

#![cfg(unix)]
// Integration assertions use `expect` and `panic` to identify violated contracts.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use rea_domain::evidence::Evidence;
use serde_json::{Value, json};

const ROWS: &str = r#"[
    {"address":16,"address_hex":"0x10","text":"alpha","length":5,"byte_length":6,"nul_terminated":true,"encoding":"ascii","section":null,"xrefs_count":0,"functions":[]},
    {"address":2,"address_hex":"0x2","text":"Beta!","length":5,"byte_length":5,"nul_terminated":false,"encoding":"utf8","section":".rodata","xrefs_count":0,"functions":[]}
]"#;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn executable(directory: &Path, name: &str, record_calls: bool) -> TestResult<PathBuf> {
    let call_record = if record_calls {
        "printf x >> \"$0.calls\"\n"
    } else {
        ""
    };
    let script = format!(
        r#"#!/bin/sh
set -eu
[ "$1" = "strings" ]
[ "$3" = "--json" ]
[ "$4" = "--encoding" ]
[ "$5" = "all" ]
[ "$6" = "--min-length" ]
[ "$7" = "5" ]
[ "$8" = "--termination" ]
[ "$9" = "any" ]
[ "${{10}}" = "--no-xrefs" ]
{call_record}printf '{{"binary":"%s","encoding":"all","min_length":5,"filter":null,"section":null,"termination":"any","scanned":"sections","xrefs":false,"count":2,"strings":{ROWS}}}\n' "$2"
"#
    );
    let path = directory.join(name);
    fs::write(&path, script)?;
    let mut permissions = fs::metadata(&path)?.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&path, permissions)?;
    Ok(path)
}

fn configured_command(settings: &[(&str, &str)]) -> Command {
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
    let mut command = configured_command(settings);
    command
        .args(arguments)
        .output()
        .expect("the REA CLI should emit a result")
}

fn run_mcp(requests: &[Value], settings: &[(&str, &str)]) -> TestResult<Output> {
    let mut command = configured_command(settings);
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

#[test]
fn search_command_routes_string_queries_to_kuna_and_verifies_evidence() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(directory.path(), "kuna-search", true)?;
    let source_text = source.to_str().expect("temporary path should be UTF-8");
    let command_text = command.to_str().expect("temporary path should be UTF-8");
    let output = run_rea(
        &["search", source_text, "beta", "--json"],
        &[
            ("REA_KUNA_COMMAND", command_text),
            ("REA_KUNA_PROJECT_TIMEOUT_MS", "5000"),
        ],
    );
    let value = document(&output, 0);
    let evidence = serde_json::from_value::<Evidence>(value.clone())?;
    evidence.verify()?;

    assert_eq!(
        value["operation"], "search_strings",
        "search should expose the string operation"
    );
    assert_eq!(
        value["provider"]["id"], "kuna",
        "search should identify Kuna as its provider"
    );
    assert_eq!(
        value["parameters"]["mode"], "literal",
        "the CLI should default to literal matching"
    );
    assert_eq!(
        value["parameters"]["case_sensitive"], false,
        "the CLI should default to case-insensitive matching"
    );
    assert_eq!(
        value["normalized_result"][0]["value"], "Beta!",
        "the CLI should return the matching native string"
    );
    assert_eq!(
        fs::read_to_string(format!("{}.calls", command.display()))?,
        "x",
        "the command should invoke Kuna once"
    );
    Ok(())
}

#[test]
fn search_command_accepts_named_patterns_and_rejects_unsupported_kinds() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(directory.path(), "kuna-search-kind", true)?;
    let source_text = source.to_str().expect("temporary path should be UTF-8");
    let command_text = command.to_str().expect("temporary path should be UTF-8");
    let settings = [
        ("REA_KUNA_COMMAND", command_text),
        ("REA_KUNA_PROJECT_TIMEOUT_MS", "5000"),
    ];

    let named_output = run_rea(
        &[
            "search",
            source_text,
            "--pattern",
            "beta",
            "--case-sensitive",
            "--json",
        ],
        &settings,
    );
    let named_value = document(&named_output, 0);
    assert_eq!(
        named_value["normalized_result"],
        json!([]),
        "case-sensitive named search should not fold letter case"
    );

    let unsupported_output = run_rea(
        &["search", source_text, "beta", "--kind", "unknown", "--json"],
        &settings,
    );
    let unsupported_error = document(&unsupported_output, 1);
    assert_eq!(
        unsupported_error["code"], "invalid_request",
        "unsupported inventory kinds should be refused as caller input"
    );

    let conflict_output = run_rea(
        &[
            "search",
            source_text,
            "beta",
            "--pattern",
            "alpha",
            "--json",
        ],
        &settings,
    );
    let conflict_error = document(&conflict_output, 1);
    assert_eq!(
        conflict_error["code"], "invalid_request",
        "conflicting pattern selectors should be refused"
    );
    assert_eq!(
        fs::read_to_string(format!("{}.calls", command.display()))?,
        "x",
        "refused queries should not invoke Kuna"
    );
    Ok(())
}

#[test]
fn mcp_string_tools_share_one_verified_inventory_for_the_stdio_session() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(directory.path(), "kuna-mcp", true)?;
    let source_text = source.to_str().expect("temporary path should be UTF-8");
    let command_text = command.to_str().expect("temporary path should be UTF-8");
    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "list_strings", "arguments": {"path": source_text}},
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "search_strings", "arguments": {"path": source_text, "pattern": "beta"}},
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
        "the MCP server should finish successfully"
    );
    let output_text = String::from_utf8(output.stdout)?;
    let responses = output_text
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        responses.len(),
        2,
        "each MCP tool call should receive one response"
    );
    let listed = &responses[0]["result"]["structuredContent"];
    let searched = &responses[1]["result"]["structuredContent"];
    assert_eq!(
        listed["operation"], "list_strings",
        "MCP listing should return its Evidence operation"
    );
    assert_eq!(
        listed["provider"]["id"], "kuna",
        "MCP listing should name Kuna"
    );
    assert_eq!(
        searched["operation"], "search_strings",
        "MCP search should return its Evidence operation"
    );
    assert_eq!(
        searched["normalized_result"][0]["value"], "Beta!",
        "MCP search should return the selected string"
    );
    let listed_evidence = serde_json::from_value::<Evidence>(listed.clone())?;
    let searched_evidence = serde_json::from_value::<Evidence>(searched.clone())?;
    listed_evidence.verify()?;
    searched_evidence.verify()?;
    assert_eq!(
        fs::read_to_string(format!("{}.calls", command.display()))?,
        "x",
        "list and search should reuse the same MCP-session inventory"
    );
    Ok(())
}

#[test]
fn mcp_refuses_invalid_kuna_configuration_before_launching_the_command() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(directory.path(), "kuna-invalid-config", true)?;
    let source_text = source.to_str().expect("temporary path should be UTF-8");
    let command_text = command.to_str().expect("temporary path should be UTF-8");
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "list_strings", "arguments": {"path": source_text}},
    });
    let output = run_mcp(
        &[request],
        &[
            ("REA_KUNA_COMMAND", command_text),
            ("REA_KUNA_PROJECT_TIMEOUT_MS", "0"),
        ],
    )?;
    let responses = String::from_utf8(output.stdout)?;
    let response = serde_json::from_str::<Value>(
        responses
            .lines()
            .next()
            .expect("MCP should return one response"),
    )?;
    let structured = &response["result"]["structuredContent"];

    assert_eq!(
        response["result"]["isError"], true,
        "invalid MCP configuration should be a tool error"
    );
    assert_eq!(
        structured["error"]["code"], "configuration_invalid",
        "the invalid deadline should retain its typed configuration code"
    );
    assert!(
        !PathBuf::from(format!("{}.calls", command.display())).exists(),
        "invalid configuration should not launch Kuna"
    );
    Ok(())
}
