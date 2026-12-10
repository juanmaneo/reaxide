//! The MCP stdio adapter through `serve`, one request stream at a time.
//!
//! Upstream reference: `upstream:tests/boundary/mcp/elfNotesMcp.test.ts` for
//! the tool results. Fixtures are shared with the ELF note parser tests in
//! `rea-native`.

// The integration assertions panic when a public response violates its contract.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;

use rea_domain::evidence::Evidence;
use rea_mcp::serve;
use rea_test_fixtures::elf_notes::{DEFAULT_BUILD_ID, ImageOptions, Ownership, elf_note_fixture};
use rea_test_fixtures::{
    apple_ips as apple_ips_fixture, erlang_beam as beam_fixture,
    pe_load_config as pe_load_config_fixture, pe_resources as pe_resources_fixture,
};
use serde_json::{Value, json};

/// Serve `requests` as newline-delimited messages and parse every response.
fn exchange(requests: &[Value]) -> Vec<Value> {
    let mut input = String::new();
    for request in requests {
        input.push_str(&request.to_string());
        input.push('\n');
    }
    responses_to(input.as_bytes())
}

fn responses_to(input: &[u8]) -> Vec<Value> {
    let mut output = Vec::new();
    serve(Cursor::new(input.to_vec()), &mut output).unwrap();
    String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn exchange_one(request: Value) -> Value {
    let mut responses = exchange(&[request]);
    assert_eq!(responses.len(), 1, "{responses:?}");
    responses.remove(0)
}

fn call(id: u64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
}

/// The `result` of a successful JSON-RPC response.
fn result_of(response: &Value) -> &Value {
    assert!(response.get("error").is_none(), "{response}");
    &response["result"]
}

/// The `error` of a JSON-RPC error response.
fn rpc_error_of(response: &Value) -> &Value {
    assert!(response.get("result").is_none(), "{response}");
    &response["error"]
}

fn write_fixture(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    let bytes = elf_note_fixture(&ImageOptions {
        ownership: Ownership::Program,
        ..ImageOptions::default()
    });
    std::fs::write(&path, bytes).unwrap();
    (dir, path)
}

#[test]
fn initialize_answers_the_supported_revision_with_tools_and_server_identity() {
    let response = exchange_one(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    }));

    let result = result_of(&response);
    assert_eq!(response["id"], 1);
    assert_eq!(result["protocolVersion"], "2025-11-25");
    assert_eq!(
        result["capabilities"],
        json!({"tools": {"listChanged": false}})
    );
    assert_eq!(result["serverInfo"]["name"], "rea");
    assert!(
        result["instructions"]
            .as_str()
            .unwrap()
            .contains("_meta.provenance.untrusted_content"),
        "{result}"
    );
}

#[test]
fn initialize_without_a_protocol_version_is_invalid_params() {
    let response = exchange_one(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {},
    }));

    assert_eq!(rpc_error_of(&response)["code"], -32602);
}

#[test]
fn ping_returns_an_empty_result() {
    let response = exchange_one(json!({"jsonrpc": "2.0", "id": "p", "method": "ping"}));

    assert_eq!(response["id"], "p");
    assert_eq!(result_of(&response), &json!({}));
}

#[test]
fn notifications_and_client_responses_get_no_reply() {
    let responses = exchange(&[
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "method": "notifications/unknown", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 9, "result": {}}),
    ]);

    assert!(responses.is_empty(), "{responses:?}");
}

#[test]
fn unknown_methods_and_malformed_messages_get_json_rpc_errors() {
    let responses = responses_to(
        b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"resources/list\"}\n\
          not json\n\
          []\n\
          {\"jsonrpc\":\"1.0\",\"id\":8,\"method\":\"ping\"}\n\
          {\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"ping\"}\n",
    );

    let codes: Vec<(&Value, i64)> = responses
        .iter()
        .map(|response| {
            (
                &response["id"],
                rpc_error_of(response)["code"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        codes,
        [
            (&json!(7), -32601),
            (&Value::Null, -32700),
            (&Value::Null, -32600),
            (&json!(8), -32600),
            (&Value::Null, -32600),
        ]
    );
    assert_eq!(
        rpc_error_of(&responses[0])["message"],
        "Method not found: resources/list"
    );
}

#[test]
fn an_oversized_message_is_refused_and_the_session_continues() {
    let mut input = vec![b'a'; 10 * 1024 * 1024 + 1];
    input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n");

    let responses = responses_to(&input);

    assert_eq!(responses.len(), 2, "{responses:?}");
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(rpc_error_of(&responses[0])["code"], -32600);
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(result_of(&responses[1]), &json!({}));
}

#[test]
fn tools_list_advertises_all_tools_with_derived_annotations() {
    let response = exchange_one(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));

    let tools = result_of(&response)["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "inspect_elf_notes",
            "inspect_apple_ips",
            "inspect_kernel_module",
            "inspect_binary_hardening",
            "inspect_byte_entropy",
            "inspect_erlang_beam",
            "inspect_pe_imports",
            "inspect_pe_load_config",
            "inspect_pe_resources",
            "inspect_pe_certificates",
            "inspect_native_exports",
            "inspect_electron_fuses",
            "inspect_go_binary",
            "inspect_rust_binary",
            "inspect_devicetree",
            "list_strings",
            "search_strings",
            "list_procedures",
            "search_procedures",
        ]
    );
    for tool in tools {
        assert_eq!(
            tool["annotations"],
            json!({
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false,
            })
        );
        let schema = &tool["inputSchema"];
        let required = if matches!(
            tool["name"].as_str(),
            Some("search_strings" | "search_procedures")
        ) {
            json!(["path", "pattern"])
        } else {
            json!(["path"])
        };
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], required);
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(schema["properties"]["path"]["minLength"], 1);
        assert_eq!(schema["properties"]["path"]["pattern"], "^[^\\x00]*$");
        if !matches!(
            tool["name"].as_str(),
            Some(
                "inspect_apple_ips"
                    | "inspect_go_binary"
                    | "inspect_rust_binary"
                    | "inspect_byte_entropy"
                    | "inspect_native_exports"
                    | "inspect_electron_fuses"
                    | "inspect_devicetree"
                    | "list_strings"
                    | "search_strings"
                    | "list_procedures"
                    | "search_procedures"
            )
        ) {
            assert_eq!(
                schema["properties"]["max_file_bytes"]["default"],
                67_108_864
            );
        }
    }
    let list_strings = tools
        .iter()
        .find(|tool| tool["name"] == "list_strings")
        .expect("list_strings should be advertised");
    assert_eq!(list_strings["title"], "List Strings");
    assert_eq!(
        list_strings["inputSchema"]["properties"]["address"]["pattern"],
        "^0[xX]0*[0-9a-fA-F]{1,16}$"
    );
    let search_strings = tools
        .iter()
        .find(|tool| tool["name"] == "search_strings")
        .expect("search_strings should be advertised");
    assert_eq!(search_strings["title"], "Search Strings");
    assert_eq!(
        search_strings["inputSchema"]["properties"]["mode"]["enum"],
        json!(["literal", "regex"])
    );
    assert_eq!(
        search_strings["inputSchema"]["properties"]["case_sensitive"]["default"],
        false
    );
    let list_procedures = tools
        .iter()
        .find(|tool| tool["name"] == "list_procedures")
        .expect("list_procedures should be advertised");
    assert_eq!(list_procedures["title"], "List Procedures");
    let search_procedures = tools
        .iter()
        .find(|tool| tool["name"] == "search_procedures")
        .expect("search_procedures should be advertised");
    assert_eq!(search_procedures["title"], "Search Procedures");
    assert_eq!(
        search_procedures["inputSchema"]["properties"]["mode"]["enum"],
        json!(["literal", "regex"])
    );
    assert_eq!(
        search_procedures["inputSchema"]["properties"]["case_sensitive"]["default"],
        false
    );
    assert_eq!(tools[0]["title"], "Inspect Elf Notes");
    assert_eq!(
        tools[0]["inputSchema"]["properties"]["max_entries"]["maximum"],
        256
    );
    assert_eq!(tools[1]["title"], "Inspect Apple Ips");
    assert_eq!(
        tools[1]["inputSchema"]["properties"]["max_file_bytes"]["minimum"],
        2
    );
    assert_eq!(tools[8]["title"], "Inspect Pe Resources");
    assert_eq!(tools[9]["title"], "Inspect Pe Certificates");
    assert_eq!(
        tools[9]["inputSchema"]["properties"]["max_entries"]["maximum"],
        64
    );
    assert_eq!(
        tools[9]["inputSchema"]["properties"]["max_entries"]["default"],
        8
    );
    assert_eq!(tools[10]["title"], "Inspect Native Exports");
    assert_eq!(
        tools[10]["inputSchema"]["properties"]["max_file_bytes"]["minimum"],
        64
    );
    assert_eq!(
        tools[10]["inputSchema"]["properties"]["max_file_bytes"]["maximum"],
        536_870_912
    );
    assert_eq!(
        tools[10]["inputSchema"]["properties"]["max_file_bytes"]["default"],
        268_435_456
    );
    assert_eq!(
        tools[10]["inputSchema"]["properties"]
            .as_object()
            .expect("schema properties should be an object")
            .len(),
        2
    );
    assert_eq!(tools[11]["title"], "Inspect Electron Fuses");
    assert_eq!(tools[12]["title"], "Inspect Go Binary");
    assert_eq!(tools[13]["title"], "Inspect Rust Binary");
    assert_eq!(
        tools[13]["inputSchema"]["properties"]["architecture"]["enum"],
        json!(["x86", "x86_64", "arm", "arm64"])
    );
    assert!(tools[13]["inputSchema"]["properties"]["detail"].is_null());
    assert!(tools[13]["inputSchema"]["properties"]["view"].is_null());
    assert_eq!(tools[14]["title"], "Inspect Devicetree");
    assert_eq!(
        tools[14]["inputSchema"]["properties"]["max_file_bytes"]["minimum"],
        40
    );
    assert_eq!(
        tools[14]["inputSchema"]["properties"]["max_file_bytes"]["default"],
        4_194_304
    );
    assert_eq!(
        tools[14]["inputSchema"]["properties"]["max_nodes"]["maximum"],
        65_536
    );
    assert_eq!(
        tools[14]["inputSchema"]["properties"]["max_properties"]["default"],
        32_768
    );
    assert_eq!(
        tools[14]["inputSchema"]["properties"]["max_depth"]["maximum"],
        256
    );
    assert!(tools[14]["inputSchema"]["properties"]["detail"].is_null());
    assert_eq!(
        tools[1]["inputSchema"]["properties"]["max_threads"]["default"],
        256
    );
    assert_eq!(
        tools[1]["inputSchema"]["properties"]["max_integer_text_bytes"]["default"],
        8_388_608
    );
    assert_eq!(tools[2]["title"], "Inspect Kernel Module");
    assert_eq!(
        tools[2]["inputSchema"]["properties"]["max_entries"]["maximum"],
        65_536
    );
    assert_eq!(tools[3]["title"], "Inspect Binary Hardening");
    assert_eq!(
        tools[3]["inputSchema"]["properties"]["max_file_bytes"]["maximum"],
        536_870_912
    );
    assert!(
        tools[3]["inputSchema"]["properties"]
            .get("max_entries")
            .is_none()
    );
    assert_eq!(tools[4]["title"], "Inspect Byte Entropy");
    assert_eq!(tools[5]["title"], "Inspect Erlang Beam");
    assert_eq!(tools[6]["title"], "Inspect Pe Imports");
    assert_eq!(
        tools[6]["inputSchema"]["properties"]["max_file_bytes"]["minimum"],
        64
    );
    assert_eq!(
        tools[6]["inputSchema"]["properties"]["max_file_bytes"]["maximum"],
        536_870_912
    );
    assert_eq!(
        tools[6]["inputSchema"]["properties"]["max_dlls"]["default"],
        256
    );
    assert_eq!(
        tools[6]["inputSchema"]["properties"]["max_dlls"]["maximum"],
        4096
    );
    assert_eq!(
        tools[6]["inputSchema"]["properties"]["max_functions"]["default"],
        8192
    );
    assert_eq!(
        tools[6]["inputSchema"]["properties"]["max_functions"]["maximum"],
        262_144
    );
    assert!(
        tools[6]["inputSchema"]["properties"]
            .get("detail")
            .is_none()
    );
    assert_eq!(tools[7]["title"], "Inspect Pe Load Config");
    assert_eq!(
        tools[7]["inputSchema"]["properties"]["max_file_bytes"]["minimum"],
        64
    );
    assert_eq!(
        tools[7]["inputSchema"]["properties"]["max_file_bytes"]["maximum"],
        536_870_912
    );
    assert_eq!(
        tools[7]["inputSchema"]["properties"]["max_file_bytes"]["default"],
        67_108_864
    );
    assert_eq!(
        tools[7]["inputSchema"]["properties"]["max_callbacks"]["minimum"],
        1
    );
    assert_eq!(
        tools[7]["inputSchema"]["properties"]["max_callbacks"]["default"],
        64
    );
    assert_eq!(
        tools[7]["inputSchema"]["properties"]["max_callbacks"]["maximum"],
        4096
    );
    assert!(
        tools[7]["inputSchema"]["properties"]
            .get("detail")
            .is_none()
    );
    assert_eq!(
        tools[8]["inputSchema"],
        json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "pattern": "^[^\\x00]*$",
                    "description": "Absolute filesystem path to a PE32/PE32+ image"
                },
                "max_file_bytes": {
                    "type": "integer",
                    "minimum": 64,
                    "maximum": 536_870_912,
                    "default": 67_108_864,
                    "description": "Maximum stable artifact bytes to read (default 64 MiB)"
                },
                "max_entries": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 65_536,
                    "default": 16_384,
                    "description": "Maximum resource directory entries to examine; exceeding the budget fails without partial success"
                }
            },
            "required": ["path"],
            "additionalProperties": false
        })
    );
    assert_eq!(
        tools[12]["inputSchema"]["properties"]["architecture"]["enum"],
        json!(["x86", "x86_64", "arm", "arm64"])
    );
    assert!(
        tools[12]["inputSchema"]["properties"]
            .get("max_file_bytes")
            .is_none()
    );
}

#[test]
fn tools_call_returns_apple_ips_evidence_and_resource_failures() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.ips");
    std::fs::write(&path, apple_ips_fixture::apple_ips_fixture()).unwrap();

    let constrained = exchange_one(call(
        19,
        "inspect_apple_ips",
        json!({"path": path.to_str().unwrap(), "max_integer_text_bytes": 1}),
    ));
    let constrained_result = result_of(&constrained);
    assert_eq!(constrained_result["isError"], true);
    assert_eq!(
        constrained_result["structuredContent"]["error"]["code"],
        "resource_constraint"
    );
    assert_eq!(
        constrained_result["structuredContent"]["error"]["details"]["reported_limits"]["boundary"],
        "integer_text"
    );

    let response = exchange_one(call(
        20,
        "inspect_apple_ips",
        json!({"path": path.to_str().unwrap()}),
    ));
    let result = result_of(&response);
    assert!(result.get("isError").is_none(), "{result}");
    assert_eq!(
        result["_meta"],
        json!({"provenance": {"untrusted_content": true, "source": "analysis_target"}})
    );
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_apple_ips");
    assert_eq!(
        structured["normalized_result"]["threads"][0]["registers"][0]["value"]["decimal"],
        "9594637537912899908"
    );
    let evidence: Evidence = serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();
}

#[test]
fn tools_call_returns_binary_hardening_evidence_inline() {
    let (_dir, path) = write_fixture("program");

    let response = exchange_one(call(
        3,
        "inspect_binary_hardening",
        json!({"path": path.to_str().unwrap()}),
    ));

    let result = result_of(&response);
    assert!(result.get("isError").is_none(), "{result}");
    assert_eq!(
        result["_meta"],
        json!({"provenance": {"untrusted_content": true, "source": "analysis_target"}})
    );
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_binary_hardening");
    assert_eq!(
        structured["normalized_result"]["images"][0]["rows"]
            .as_array()
            .unwrap()
            .len(),
        10
    );
    let evidence: Evidence = serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();
}

#[test]
fn tools_call_inspects_go_binary_and_returns_artifact_bound_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("go-candidate");
    std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();

    let response = exchange_one(call(
        4,
        "inspect_go_binary",
        json!({"path": path.to_str().unwrap()}),
    ));

    let result = result_of(&response);
    assert!(result.get("isError").is_none(), "{result}");
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_go_binary");
    assert_eq!(structured["normalized_result"]["format"], "elf");
    let evidence: Evidence = serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn tools_call_inspects_rust_binary_and_returns_artifact_bound_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rust-candidate");
    std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();

    let response = exchange_one(call(
        5,
        "inspect_rust_binary",
        json!({"path": path.to_str().unwrap()}),
    ));

    let result = result_of(&response);
    assert!(result.get("isError").is_none(), "{result}");
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_rust_binary");
    assert_eq!(structured["normalized_result"]["format"], "elf");
    let evidence: Evidence = serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();
}

#[test]
fn tools_call_returns_inline_evidence_with_the_untrusted_content_marker() {
    let (_dir, path) = write_fixture("program");

    let response = exchange_one(call(
        3,
        "inspect_elf_notes",
        json!({"path": path.to_str().unwrap()}),
    ));

    let result = result_of(&response);
    assert!(result.get("isError").is_none(), "{result}");
    assert_eq!(
        result["_meta"],
        json!({"provenance": {"untrusted_content": true, "source": "analysis_target"}})
    );
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_elf_notes");
    assert_eq!(
        structured["normalized_result"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["type_name"] == "gnu_build_id")
            .map(|entry| &entry["gnu"]["build_id_hex"]),
        Some(&json!(DEFAULT_BUILD_ID))
    );
    assert!(structured.get("caller_input_path").is_none());
    let text = result["content"][0]["text"].as_str().unwrap();
    assert_eq!(serde_json::from_str::<Value>(text).unwrap(), *structured);
    let evidence: Evidence = serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();
}

#[test]
fn tools_call_refuses_a_relative_path_as_a_tool_error() {
    let response = exchange_one(call(4, "inspect_elf_notes", json!({"path": "program"})));

    let result = result_of(&response);
    assert_eq!(result["isError"], true);
    assert_eq!(result["_meta"]["provenance"]["source"], "analysis_target");
    let error = &result["structuredContent"]["error"];
    assert_eq!(error["code"], "invalid_request");
    assert_eq!(error["details"]["operation"], "inspect_elf_notes");
}

#[test]
fn tools_call_reports_a_missing_artifact_by_its_errno() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing");

    let response = exchange_one(call(
        5,
        "inspect_elf_notes",
        json!({"path": path.to_str().unwrap()}),
    ));

    let error = &result_of(&response)["structuredContent"]["error"];
    assert_eq!(error["code"], "invalid_request");
    assert_eq!(
        error["details"]["issues"][0]["message"],
        format!(
            "Selected ELF image could not be read (ENOENT): {}.",
            path.display()
        )
    );
}

#[test]
fn tools_call_applies_the_shared_budget_admission() {
    let (_dir, path) = write_fixture("program");

    let response = exchange_one(call(
        6,
        "inspect_elf_notes",
        json!({"path": path.to_str().unwrap(), "max_entries": 0}),
    ));

    let error = &result_of(&response)["structuredContent"]["error"];
    assert_eq!(error["code"], "invalid_request");
    assert_eq!(
        error["details"]["issues"][0]["path"],
        json!(["max_entries"])
    );
}

#[test]
fn tools_call_routes_the_kernel_module_tool_to_its_own_workflow() {
    let response = exchange_one(call(
        7,
        "inspect_kernel_module",
        json!({"path": "module.ko"}),
    ));

    let error = &result_of(&response)["structuredContent"]["error"];
    assert_eq!(result_of(&response)["isError"], true);
    assert_eq!(error["code"], "invalid_request");
    assert_eq!(error["details"]["operation"], "inspect_kernel_module");
}

#[test]
fn tools_call_routes_the_pe_certificates_tool_to_its_own_workflow() {
    let response = exchange_one(call(
        22,
        "inspect_pe_certificates",
        json!({"path": "image.exe"}),
    ));

    let error = &result_of(&response)["structuredContent"]["error"];
    assert_eq!(result_of(&response)["isError"], true);
    assert_eq!(error["code"], "invalid_request");
    assert_eq!(error["details"]["operation"], "inspect_pe_certificates");
}

#[test]
fn tools_call_rejects_unknown_tools_and_malformed_parameters_as_invalid_params() {
    let responses = exchange(&[
        call(8, "inspect_nothing", json!({})),
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call"}),
    ]);

    let codes: Vec<i64> = responses
        .iter()
        .map(|response| rpc_error_of(response)["code"].as_i64().unwrap())
        .collect();
    assert_eq!(codes, [-32602, -32602, -32602]);
    assert_eq!(
        rpc_error_of(&responses[0])["message"],
        "Invalid params: unknown tool: inspect_nothing"
    );
}

#[test]
fn tools_list_advertises_byte_entropy_and_beam_members_with_their_admitted_ranges() {
    let response = exchange_one(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
    let tools = result_of(&response)["tools"].as_array().unwrap();
    let properties = |name: &str| {
        tools
            .iter()
            .find(|tool| tool["name"] == name)
            .map(|tool| tool["inputSchema"]["properties"].clone())
            .unwrap()
    };

    let entropy = properties("inspect_byte_entropy");
    assert_eq!(
        entropy["block_size"],
        json!({
            "type": "integer",
            "minimum": 256,
            "maximum": 65536,
            "default": 4096,
            "description": "Bytes per block within the selected window; must be a power of two",
        })
    );
    assert_eq!(entropy["offset"]["default"], 0);
    assert!(entropy["length"].get("default").is_none(), "{entropy}");
    assert!(entropy.get("max_file_bytes").is_none(), "{entropy}");

    let beam = properties("inspect_erlang_beam");
    assert_eq!(beam["max_file_bytes"]["minimum"], 16);
    assert_eq!(beam["max_chunks"]["maximum"], 256);
    assert_eq!(beam["max_chunks"]["default"], 64);
    assert_eq!(beam["max_atoms"]["maximum"], 65_536);
    assert_eq!(beam["max_atoms"]["default"], 4096);
}

#[test]
fn tools_call_profiles_byte_entropy_and_returns_artifact_bound_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("blob");
    let bytes: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
    std::fs::write(&path, bytes).unwrap();

    let response = exchange_one(call(
        11,
        "inspect_byte_entropy",
        json!({"path": path.to_str().unwrap(), "block_size": 256}),
    ));

    let result = result_of(&response);
    assert!(result.get("isError").is_none(), "{result}");
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_byte_entropy");
    assert_eq!(structured["normalized_result"]["block_size"], 256);
    assert_eq!(
        structured["normalized_result"]["blocks"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    let evidence: Evidence = serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();
}

#[test]
fn tools_call_refuses_summary_detail_until_retention_is_ported() {
    let (_dir, path) = write_fixture("program");
    let entropy = exchange_one(call(
        12,
        "inspect_byte_entropy",
        json!({"path": path.to_str().unwrap(), "detail": "summary"}),
    ));
    let beam = exchange_one(call(
        13,
        "inspect_erlang_beam",
        json!({"path": path.to_str().unwrap(), "detail": "summary"}),
    ));
    let pe_imports = exchange_one(call(
        15,
        "inspect_pe_imports",
        json!({"path": path.to_str().unwrap(), "detail": "summary"}),
    ));
    let pe_load_config = exchange_one(call(
        16,
        "inspect_pe_load_config",
        json!({"path": path.to_str().unwrap(), "detail": "summary"}),
    ));
    let rust_binary = exchange_one(call(
        18,
        "inspect_rust_binary",
        json!({"path": path.to_str().unwrap(), "detail": "summary"}),
    ));

    for (response, operation) in [
        (&entropy, "inspect_byte_entropy"),
        (&beam, "inspect_erlang_beam"),
        (&pe_imports, "inspect_pe_imports"),
        (&pe_load_config, "inspect_pe_load_config"),
        (&rust_binary, "inspect_rust_binary"),
    ] {
        let result = result_of(response);
        assert_eq!(result["isError"], true, "{result}");
        let error = &result["structuredContent"]["error"];
        assert_eq!(error["code"], "invalid_request");
        assert_eq!(error["details"]["operation"], operation);
        assert_eq!(error["details"]["issues"][0]["path"], json!(["detail"]));
    }
}

#[test]
fn tools_call_returns_pe_load_config_evidence_inline() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("program.exe");
    std::fs::write(&path, pe_load_config_fixture::image(64)).unwrap();
    let response = exchange_one(call(
        17,
        "inspect_pe_load_config",
        json!({"path": path.to_str().unwrap()}),
    ));
    let result = result_of(&response);
    assert!(result.get("isError").is_none(), "{result}");
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_pe_load_config");
    assert_eq!(structured["normalized_result"]["examined_callbacks"], 3);
    let evidence: Evidence = serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();
}

#[test]
fn tools_call_returns_pe_resources_evidence_inline_and_errors_as_tool_results() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("resources.exe");
    let fixture = pe_resources_fixture::pe_resource_fixture(true, None);
    std::fs::write(&path, fixture.bytes).unwrap();

    let response = exchange_one(call(
        21,
        "inspect_pe_resources",
        json!({"path": path.to_str().unwrap()}),
    ));

    let result = result_of(&response);
    assert!(result.get("isError").is_none(), "{result}");
    assert_eq!(
        result["_meta"],
        json!({"provenance": {"untrusted_content": true, "source": "analysis_target"}})
    );
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_pe_resources");
    assert_eq!(structured["parameters"]["max_file_bytes"], 67_108_864);
    assert_eq!(structured["parameters"]["max_entries"], 16_384);
    assert_eq!(structured["normalized_result"]["format"], "pe32-plus");
    assert_eq!(
        structured["normalized_result"]["resources"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(
        structured["normalized_result"]["coverage"]["status"],
        "complete"
    );
    let inline: Value =
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inline, *structured);
    let evidence: Evidence = serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();

    let invalid_path = directory.path().join("invalid.exe");
    std::fs::write(&invalid_path, b"not a PE image").unwrap();
    let failed = exchange_one(call(
        22,
        "inspect_pe_resources",
        json!({"path": invalid_path.to_str().unwrap()}),
    ));
    let failed_result = result_of(&failed);
    assert_eq!(failed_result["isError"], true, "{failed_result}");
    assert_eq!(
        failed_result["structuredContent"]["error"]["details"]["operation"],
        "inspect_pe_resources"
    );
}

#[test]
fn tools_call_decodes_an_erlang_beam_module_inline() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("app.beam");
    std::fs::write(&path, beam_fixture::erlang_beam_fixture("mcp_mod")).unwrap();

    let response = exchange_one(call(
        14,
        "inspect_erlang_beam",
        json!({"path": path.to_str().unwrap()}),
    ));

    let result = result_of(&response);
    assert!(result.get("isError").is_none(), "{result}");
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_erlang_beam");
    assert_eq!(structured["normalized_result"]["module"], "mcp_mod");
    assert_eq!(structured["normalized_result"]["atom_encoding"], "utf8");
    let evidence: Evidence = serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();
}

#[test]
fn tools_call_returns_native_exports_evidence_inline_and_errors_as_tool_results() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("exports.exe");
    std::fs::write(
        &path,
        pe_resources_fixture::pe_resource_fixture(false, None).bytes,
    )
    .unwrap();

    let response = exchange_one(call(
        30,
        "inspect_native_exports",
        json!({"path": path.to_str().unwrap()}),
    ));

    let result = result_of(&response);
    assert!(result.get("isError").is_none(), "{result}");
    let structured = &result["structuredContent"];
    assert_eq!(structured["operation"], "inspect_native_exports");
    assert_eq!(structured["parameters"]["max_file_bytes"], 268_435_456);
    let inline: Value =
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inline, *structured);
    let evidence: Evidence = serde_json::from_value(structured.clone()).unwrap();
    evidence.verify().unwrap();

    let invalid_path = directory.path().join("invalid.bin");
    std::fs::write(&invalid_path, b"not an image").unwrap();
    for arguments in [
        json!({"path": invalid_path.to_str().unwrap()}),
        json!({"path": path.to_str().unwrap(), "detail": "summary"}),
    ] {
        let failed = exchange_one(call(31, "inspect_native_exports", arguments));
        let failed_result = result_of(&failed);
        assert_eq!(failed_result["isError"], true, "{failed_result}");
        assert_eq!(
            failed_result["structuredContent"]["error"]["details"]["operation"],
            "inspect_native_exports"
        );
    }
}
