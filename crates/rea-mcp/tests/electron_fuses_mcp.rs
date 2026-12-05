//! Public MCP catalog and handler contract for Electron fuse inspection.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::Cursor;

use rea_mcp::serve;
use serde_json::{Value, json};

#[test]
fn advertises_and_runs_inspect_electron_fuses() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("electron");
    let mut bytes = vec![0_u8; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes.extend_from_slice(b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
    bytes.extend_from_slice(&[1, 1, b'1']);
    fs::write(&path, bytes).unwrap();
    let requests = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "inspect_electron_fuses",
                "arguments": {"path": path.to_str().unwrap()}
            }
        }),
    ];
    let input = format!("{}\n{}\n", requests[0], requests[1]);
    let mut output = Vec::new();
    serve(Cursor::new(input.into_bytes()), &mut output).unwrap();
    let responses: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();

    let tool = responses[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "inspect_electron_fuses")
        .expect("fuse tool should be registered");
    assert_eq!(tool["inputSchema"]["required"], json!(["path"]));
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);

    let structured = &responses[1]["result"]["structuredContent"];
    assert_ne!(structured["evidence_id"], Value::Null);
    assert_eq!(structured["operation"], "inspect_electron_fuses");
    assert_eq!(
        structured["normalized_result"]["slices"][0]["sentinel_count"],
        1
    );
}
