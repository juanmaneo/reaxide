//! `rea mcp` through the compiled binary: stdin carries requests, stdout carries
//! responses, and the server exits 0 when stdin ends.
//!
//! Protocol behavior is covered by `rea-mcp`'s own tests. Fixtures are shared
//! with the ELF note parser tests in `rea-native`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(dead_code)]

#[path = "../../rea-native/tests/elf_notes/fixture.rs"]
mod fixture;

use std::io::Write;
use std::process::{Command, Output, Stdio};

use fixture::{DEFAULT_BUILD_ID, ImageOptions, Ownership, elf_note_fixture};
use serde_json::{Value, json};

/// Run `rea mcp` with `requests` on stdin, then close stdin.
fn serve(requests: &[Value]) -> (Output, Vec<Value>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rea"))
        .arg("mcp")
        .env_remove("REA_LOG_LEVEL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for request in requests {
            writeln!(stdin, "{request}").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    let responses = String::from_utf8(output.stdout.clone())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (output, responses)
}

#[test]
fn answers_the_handshake_and_lists_tools_until_stdin_ends() {
    let (output, responses) = serve(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    ]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    assert_eq!(responses.len(), 2, "{responses:?}");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "rea");
    assert_eq!(
        responses[1]["result"]["tools"][0]["name"],
        "inspect_elf_notes"
    );
}

#[test]
fn inspects_an_absolute_path_through_the_tool_call() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("program");
    std::fs::write(
        &path,
        elf_note_fixture(&ImageOptions {
            ownership: Ownership::Program,
            ..ImageOptions::default()
        }),
    )
    .unwrap();

    let (output, responses) = serve(&[json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "inspect_elf_notes",
            "arguments": {"path": path.to_str().unwrap()},
        },
    })]);

    assert_eq!(output.status.code(), Some(0));
    let result = &responses[0]["result"];
    assert!(result.get("isError").is_none(), "{result}");
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_elf_notes");
    let evidence: rea_domain::evidence::Evidence =
        serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();
    assert!(
        structured["normalized_result"]["entries"]
            .to_string()
            .contains(DEFAULT_BUILD_ID)
    );
}
