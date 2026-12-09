//! `inspect_devicetree` through the public MCP stdio transport.

// Tests assert by panicking.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;

use rea_domain::evidence::Evidence;
use rea_mcp::serve;
use rea_test_fixtures::devicetree::{devicetree_fixture, sample_tree};
use serde_json::{Value, json};

fn exchange_one(request: Value) -> Value {
    let input = format!("{}\n", request);
    let mut output = Vec::new();
    serve(Cursor::new(input.into_bytes()), &mut output)
        .expect("MCP should serve one request and EOF");
    let response_text = String::from_utf8(output).expect("MCP response should be UTF-8");
    serde_json::from_str(response_text.trim_end()).expect("MCP response should be JSON")
}

fn call(arguments: Value) -> Value {
    exchange_one(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "inspect_devicetree",
            "arguments": arguments,
        },
    }))
}

#[test]
fn returns_complete_inline_artifact_bound_evidence() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("board.dtb");
    let bytes = devicetree_fixture(&sample_tree(), 17)?;
    fs::write(&path, bytes)?;
    let selected = path.to_str().expect("temporary path should be UTF-8");

    let response = call(json!({"path": selected}));
    let result = &response["result"];
    let evidence = &result["structuredContent"];

    assert_eq!(evidence["operation"], "inspect_devicetree");
    assert_eq!(evidence["provider"]["id"], "rea-devicetree");
    assert_eq!(evidence["parameters"]["max_file_bytes"], 4_194_304);
    assert_eq!(evidence["parameters"]["max_nodes"], 8_192);
    assert_eq!(
        evidence["normalized_result"]["summary"]["model"],
        "Test board"
    );
    assert_eq!(
        evidence["normalized_result"]["coverage"]["status"],
        "complete"
    );
    assert_eq!(result["_meta"]["provenance"]["untrusted_content"], true);
    let parsed: Evidence = serde_json::from_value(evidence.clone())?;
    parsed.verify()?;
    Ok(())
}

#[test]
fn refuses_unported_summary_detail_and_malformed_input() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("board.dtb");
    let bytes = devicetree_fixture(&sample_tree(), 17)?;
    fs::write(&path, bytes)?;
    let selected = path.to_str().expect("temporary path should be UTF-8");

    let summary = call(json!({"path": selected, "detail": "summary"}));
    let summary_error = &summary["result"]["structuredContent"]["error"];
    assert_eq!(summary_error["code"], "invalid_request");
    assert_eq!(summary_error["details"]["operation"], "inspect_devicetree");
    assert_eq!(summary["result"]["isError"], true);

    let malformed_path = directory.path().join("malformed.dtb");
    fs::write(&malformed_path, [0_u8; 40])?;
    let malformed_selected = malformed_path
        .to_str()
        .expect("temporary path should be UTF-8");
    let malformed = call(json!({"path": malformed_selected}));
    let malformed_error = &malformed["result"]["structuredContent"]["error"];
    assert_eq!(malformed_error["code"], "unsupported_target");
    assert_eq!(
        malformed_error["details"]["operation"],
        "inspect_devicetree"
    );
    Ok(())
}
