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
            "inspect_analysis_view",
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
        let required = match tool["name"].as_str() {
            Some("inspect_analysis_view") => json!(["source", "view"]),
            Some("search_strings" | "search_procedures") => json!(["path", "pattern"]),
            _ => json!(["path"]),
        };
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], required);
        assert_eq!(schema["additionalProperties"], false);
        if tool["name"] != "inspect_analysis_view" {
            assert_eq!(schema["properties"]["path"]["minLength"], 1);
            assert_eq!(schema["properties"]["path"]["pattern"], "^[^\\x00]*$");
        }
        if !matches!(
            tool["name"].as_str(),
            Some(
                "inspect_analysis_view"
                    | "inspect_apple_ips"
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
    let entropy = tools
        .iter()
        .find(|tool| tool["name"] == "inspect_byte_entropy")
        .expect("inspect_byte_entropy should be advertised");
    assert_eq!(
        entropy["inputSchema"]["properties"]["detail"],
        json!({
            "type": "string",
            "enum": ["complete", "summary"],
            "default": "complete",
            "description": "Complete returns all Evidence inline; summary retains the complete parent in this session and returns its ten longest classified runs",
        })
    );
    let view_tool = tools
        .iter()
        .find(|tool| tool["name"] == "inspect_analysis_view")
        .expect("inspect_analysis_view should be advertised");
    assert_eq!(
        view_tool["inputSchema"]["properties"]["source"]["properties"]["kind"]["enum"],
        json!(["retained-evidence"])
    );
    let view_schema = view_tool["inputSchema"]["properties"]["view"].clone();
    assert_eq!(
        view_schema["anyOf"][0],
        rea_domain::native_exports_view::NativeExportsView::schema()["anyOf"][0]
    );
    assert_eq!(
        view_schema["anyOf"][1],
        rea_domain::native_exports_view::NativeExportsView::schema()["anyOf"][1]
    );
    assert_eq!(
        view_schema["anyOf"][2],
        rea_domain::native_exports_view::NativeExportsView::schema()["anyOf"][2]
    );

    let beam_variants: Vec<&Value> = view_schema["anyOf"]
        .as_array()
        .expect("view schema should have variants")
        .iter()
        .filter(|variant| variant["properties"]["kind"]["const"] == "beam")
        .collect();
    assert_eq!(
        beam_variants.len(),
        5,
        "all BEAM collections should be advertised"
    );
    for collection in ["atoms", "exports", "imports", "lambdas", "chunks"] {
        let variant = beam_variants
            .iter()
            .find(|variant| variant["properties"]["collection"]["const"] == collection)
            .expect("BEAM collection should be advertised");
        assert_eq!(
            variant["additionalProperties"], false,
            "BEAM selectors should be strict"
        );
        assert_eq!(
            variant["properties"]["modules"].is_object(),
            collection == "imports",
            "module filters are limited to imports"
        );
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
    let find_tool = |name: &str| {
        tools
            .iter()
            .find(|candidate| candidate["name"] == name)
            .expect("the selected tool should be advertised")
    };
    let elf_notes = find_tool("inspect_elf_notes");
    assert_eq!(elf_notes["title"], "Inspect Elf Notes");
    assert_eq!(
        elf_notes["inputSchema"]["properties"]["max_entries"]["maximum"],
        256
    );

    let apple_ips = find_tool("inspect_apple_ips");
    assert_eq!(apple_ips["title"], "Inspect Apple Ips");
    assert_eq!(
        apple_ips["inputSchema"]["properties"]["max_file_bytes"]["minimum"],
        2
    );
    assert_eq!(
        apple_ips["inputSchema"]["properties"]["max_threads"]["default"],
        256
    );
    assert_eq!(
        apple_ips["inputSchema"]["properties"]["max_integer_text_bytes"]["default"],
        8_388_608
    );

    let kernel_module = find_tool("inspect_kernel_module");
    assert_eq!(kernel_module["title"], "Inspect Kernel Module");
    assert_eq!(
        kernel_module["inputSchema"]["properties"]["max_entries"]["maximum"],
        65_536
    );

    let hardening = find_tool("inspect_binary_hardening");
    assert_eq!(hardening["title"], "Inspect Binary Hardening");
    assert_eq!(
        hardening["inputSchema"]["properties"]["max_file_bytes"]["maximum"],
        536_870_912
    );
    assert!(
        hardening["inputSchema"]["properties"]
            .get("max_entries")
            .is_none()
    );

    assert_eq!(entropy["title"], "Inspect Byte Entropy");
    assert_eq!(view_tool["title"], "Inspect Analysis View");

    let erlang_beam = find_tool("inspect_erlang_beam");
    assert_eq!(erlang_beam["title"], "Inspect Erlang Beam");
    let beam_schema = &erlang_beam["inputSchema"];
    let variants = beam_schema["properties"]["view"]["anyOf"]
        .as_array()
        .expect("initial view variants should be advertised");
    assert_eq!(
        variants.len(),
        5,
        "only BEAM table selectors should be advertised"
    );
    assert!(
        variants
            .iter()
            .all(|variant| variant["properties"]["kind"]["const"] == "beam"),
        "initial selectors must be BEAM tables"
    );
    assert_eq!(
        beam_schema["allOf"][0]["then"]["properties"]["detail"]["const"], "summary",
        "a view requires summary detail"
    );
    assert_eq!(
        beam_schema["allOf"][0]["then"]["required"],
        json!(["detail"]),
        "a view must explicitly request summary detail"
    );

    let pe_imports = find_tool("inspect_pe_imports");
    assert_eq!(pe_imports["title"], "Inspect Pe Imports");
    assert_eq!(
        pe_imports["inputSchema"]["properties"]["max_file_bytes"]["minimum"],
        64
    );
    assert_eq!(
        pe_imports["inputSchema"]["properties"]["max_file_bytes"]["maximum"],
        536_870_912
    );
    assert_eq!(
        pe_imports["inputSchema"]["properties"]["max_dlls"]["default"],
        256
    );
    assert_eq!(
        pe_imports["inputSchema"]["properties"]["max_dlls"]["maximum"],
        4096
    );
    assert_eq!(
        pe_imports["inputSchema"]["properties"]["max_functions"]["default"],
        8192
    );
    assert_eq!(
        pe_imports["inputSchema"]["properties"]["max_functions"]["maximum"],
        262_144
    );
    assert!(
        pe_imports["inputSchema"]["properties"]
            .get("detail")
            .is_none()
    );

    let pe_load_config = find_tool("inspect_pe_load_config");
    assert_eq!(pe_load_config["title"], "Inspect Pe Load Config");
    assert_eq!(
        pe_load_config["inputSchema"]["properties"]["max_file_bytes"]["minimum"],
        64
    );
    assert_eq!(
        pe_load_config["inputSchema"]["properties"]["max_file_bytes"]["maximum"],
        536_870_912
    );
    assert_eq!(
        pe_load_config["inputSchema"]["properties"]["max_file_bytes"]["default"],
        67_108_864
    );
    assert_eq!(
        pe_load_config["inputSchema"]["properties"]["max_callbacks"]["minimum"],
        1
    );
    assert_eq!(
        pe_load_config["inputSchema"]["properties"]["max_callbacks"]["default"],
        64
    );
    assert_eq!(
        pe_load_config["inputSchema"]["properties"]["max_callbacks"]["maximum"],
        4096
    );
    assert!(
        pe_load_config["inputSchema"]["properties"]
            .get("detail")
            .is_none()
    );

    let pe_resources = find_tool("inspect_pe_resources");
    assert_eq!(pe_resources["title"], "Inspect Pe Resources");
    assert_eq!(
        pe_resources["inputSchema"],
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

    let pe_certificates = find_tool("inspect_pe_certificates");
    assert_eq!(pe_certificates["title"], "Inspect Pe Certificates");
    assert_eq!(
        pe_certificates["inputSchema"]["properties"]["max_entries"]["maximum"],
        64
    );
    assert_eq!(
        pe_certificates["inputSchema"]["properties"]["max_entries"]["default"],
        8
    );

    let native_exports = find_tool("inspect_native_exports");
    assert_eq!(native_exports["title"], "Inspect Native Exports");
    assert_eq!(
        native_exports["inputSchema"]["properties"]["max_file_bytes"]["minimum"],
        64
    );
    assert_eq!(
        native_exports["inputSchema"]["properties"]["max_file_bytes"]["maximum"],
        536_870_912
    );
    assert_eq!(
        native_exports["inputSchema"]["properties"]["max_file_bytes"]["default"],
        268_435_456
    );
    assert_eq!(
        native_exports["inputSchema"]["properties"]
            .as_object()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        native_exports["inputSchema"]["properties"]["detail"]["enum"],
        json!(["complete", "summary"])
    );

    let electron_fuses = find_tool("inspect_electron_fuses");
    assert_eq!(electron_fuses["title"], "Inspect Electron Fuses");
    assert!(
        electron_fuses["inputSchema"]["properties"]
            .get("max_file_bytes")
            .is_none()
    );

    let go_binary = find_tool("inspect_go_binary");
    assert_eq!(go_binary["title"], "Inspect Go Binary");
    assert_eq!(
        go_binary["inputSchema"]["properties"]["architecture"]["enum"],
        json!(["x86", "x86_64", "arm", "arm64"])
    );

    let rust_binary = find_tool("inspect_rust_binary");
    assert_eq!(rust_binary["title"], "Inspect Rust Binary");
    assert_eq!(
        rust_binary["inputSchema"]["properties"]["architecture"]["enum"],
        json!(["x86", "x86_64", "arm", "arm64"])
    );
    assert!(rust_binary["inputSchema"]["properties"]["detail"].is_null());
    assert!(rust_binary["inputSchema"]["properties"]["view"].is_null());

    let devicetree = find_tool("inspect_devicetree");
    assert_eq!(devicetree["title"], "Inspect Devicetree");
    assert_eq!(
        devicetree["inputSchema"]["properties"]["max_file_bytes"]["minimum"],
        40
    );
    assert_eq!(
        devicetree["inputSchema"]["properties"]["max_file_bytes"]["default"],
        4_194_304
    );
    assert_eq!(
        devicetree["inputSchema"]["properties"]["max_nodes"]["maximum"],
        65_536
    );
    assert_eq!(
        devicetree["inputSchema"]["properties"]["max_properties"]["default"],
        32_768
    );
    assert_eq!(
        devicetree["inputSchema"]["properties"]["max_depth"]["maximum"],
        256
    );
    assert!(devicetree["inputSchema"]["properties"]["detail"].is_null());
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
    assert_eq!(beam["detail"]["enum"], json!(["complete", "summary"]));
}

#[test]
fn go_retained_views_are_advertised_and_projected() {
    let catalog = exchange_one(json!({"jsonrpc":"2.0", "id":1, "method":"tools/list"}));
    let tools = catalog["result"]["tools"].as_array().unwrap();
    let go = tools
        .iter()
        .find(|tool| tool["name"] == "inspect_go_binary")
        .unwrap();
    assert_eq!(
        go["inputSchema"]["properties"]["detail"]["enum"],
        json!(["complete", "summary"])
    );
    let views = tools
        .iter()
        .find(|tool| tool["name"] == "inspect_analysis_view")
        .unwrap();
    let variants = views["inputSchema"]["properties"]["view"]["anyOf"]
        .as_array()
        .unwrap();
    for collection in ["dependencies", "settings"] {
        assert!(
            variants
                .iter()
                .any(|v| v["properties"]["kind"]["const"] == "go"
                    && v["properties"]["collection"]["const"] == collection)
        );
    }

    let (_dir, path) = write_fixture("go-image");
    let path = path.to_str().unwrap();
    let complete = exchange_one(call(1, "inspect_go_binary", json!({"path": path})));
    let parent = &result_of(&complete)["structuredContent"];
    assert_eq!(parent["operation"], "inspect_go_binary", "{complete}");
    let source = json!({"kind":"retained-evidence", "evidence_id":parent["evidence_id"]});
    let responses = exchange(&[
        call(
            2,
            "inspect_go_binary",
            json!({"path":path,"detail":"summary"}),
        ),
        call(
            3,
            "inspect_analysis_view",
            json!({"source":source,"view":{"kind":"summary"}}),
        ),
        call(
            4,
            "inspect_analysis_view",
            json!({"source":source,"view":{"kind":"go","collection":"dependencies","paths":[],"fields":[]}}),
        ),
        call(
            5,
            "inspect_analysis_view",
            json!({"source":source,"view":{"kind":"go","collection":"settings","keys":[],"fields":["value"]}}),
        ),
        call(
            6,
            "inspect_analysis_view",
            json!({"source":source,"view":{"kind":"go","collection":"settings","fields":["bad"]}}),
        ),
    ]);
    for response in &responses[..4] {
        let result = result_of(response);
        assert!(result.get("isError").is_none(), "{result}");
        let evidence: Evidence =
            serde_json::from_value(result["structuredContent"].clone()).unwrap();
        evidence.verify().unwrap();
        assert_eq!(
            evidence.normalized_result["parent_evidence_id"],
            parent["evidence_id"]
        );
    }
    let summary = &result_of(&responses[0])["structuredContent"]["normalized_result"];
    assert_eq!(summary["summary"]["build_info"], Value::Null);
    assert_eq!(
        summary["source_coverage"],
        json!({
            "build_info_available": false,
            "module_parse_complete": null,
            "runtime_dependencies": "unknown",
        })
    );
    for response in &responses[2..4] {
        assert_eq!(
            result_of(response)["structuredContent"]["normalized_result"]["page"]["rows"],
            json!([])
        );
    }
    assert_eq!(result_of(&responses[4])["isError"], true);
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
fn tools_call_returns_entropy_summary_and_reuses_its_retained_parent() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("entropy");
    std::fs::write(&path, vec![0_u8; 65_536]).unwrap();
    let path_text = path.to_str().unwrap();
    let selected_input = json!({
        "path": path_text,
        "block_size": 256,
        "offset": 7,
        "length": 32_769,
    });
    let complete_response = exchange_one(call(11, "inspect_byte_entropy", selected_input));
    let complete_result = result_of(&complete_response);
    assert!(
        complete_result.get("isError").is_none(),
        "{complete_result}"
    );
    let complete_evidence: Evidence =
        serde_json::from_value(complete_result["structuredContent"].clone()).unwrap();
    let parent_id = complete_evidence.evidence_id.to_string();
    let unknown_id = format!("ev_{}", "0".repeat(64));
    let responses = exchange(&[
        call(
            12,
            "inspect_byte_entropy",
            json!({
                "path": path_text,
                "block_size": 256,
                "offset": 7,
                "length": 32_769,
                "detail": "summary",
            }),
        ),
        call(
            13,
            "inspect_analysis_view",
            json!({
                "source": {"kind": "retained-evidence", "evidence_id": parent_id},
                "view": {"kind": "summary"},
            }),
        ),
        call(
            14,
            "inspect_analysis_view",
            json!({
                "source": {"kind": "retained-evidence", "evidence_id": parent_id},
                "view": {"kind": "page"},
            }),
        ),
        call(
            15,
            "inspect_analysis_view",
            json!({
                "source": {"kind": "retained-evidence", "evidence_id": unknown_id},
                "view": {"kind": "summary"},
            }),
        ),
    ]);

    let summary_result = result_of(&responses[0]);
    assert!(summary_result.get("isError").is_none(), "{summary_result}");
    let summary_evidence: Evidence =
        serde_json::from_value(summary_result["structuredContent"].clone()).unwrap();
    assert_eq!(summary_evidence.operation, "inspect_analysis_view");
    assert_eq!(
        summary_evidence.normalized_result["parent_evidence_id"],
        complete_evidence.evidence_id.to_string()
    );
    assert_eq!(
        summary_evidence.normalized_result["summary"]["file_entropy"],
        0.0
    );
    assert_eq!(
        summary_evidence.normalized_result["summary"]["block_count"],
        129
    );
    assert_eq!(
        summary_evidence.normalized_result["summary"]["run_count"],
        1
    );
    assert_eq!(
        summary_evidence.normalized_result["summary"]["top_runs"],
        json!([{"offset": 7, "length": 32_769, "classification": "low"}])
    );
    assert!(
        summary_result["content"][0]["text"].as_str().unwrap().len()
            < complete_result["content"][0]["text"]
                .as_str()
                .unwrap()
                .len(),
        "summary detail should be smaller than the complete report"
    );

    let retained_result = result_of(&responses[1]);
    assert!(
        retained_result.get("isError").is_none(),
        "{retained_result}"
    );
    let retained_evidence: Evidence =
        serde_json::from_value(retained_result["structuredContent"].clone()).unwrap();
    assert_eq!(
        retained_evidence.normalized_result, summary_evidence.normalized_result,
        "the retained parent should reproduce the same summary view"
    );
    assert_eq!(retained_evidence.evidence_id, summary_evidence.evidence_id);

    for response in [&responses[2], &responses[3]] {
        let result = result_of(response);
        assert_eq!(result["isError"], true, "{result}");
        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "invalid_request"
        );
    }
    assert_eq!(
        result_of(&responses[2])["structuredContent"]["error"]["details"]["issues"][0]["path"],
        json!(["view", "kind"])
    );
    assert_eq!(
        result_of(&responses[3])["structuredContent"]["error"]["details"]["issues"][0]["path"],
        json!(["source", "evidence_id"])
    );
}

#[test]
fn tools_call_rejects_invalid_byte_entropy_detail_before_opening_the_target() {
    let directory = tempfile::tempdir().unwrap();
    let missing_path = directory.path().join("does-not-exist");
    let missing_path_text = missing_path.to_str().unwrap();
    let responses = exchange(&[
        call(
            1,
            "inspect_byte_entropy",
            json!({"path": missing_path_text, "detail": "brief"}),
        ),
        call(
            2,
            "inspect_byte_entropy",
            json!({"path": missing_path_text, "detail": 1}),
        ),
    ]);

    assert_eq!(
        responses.len(),
        2,
        "both invalid detail calls should respond"
    );
    for (response, expected_reason) in responses.iter().zip(["invalid_value", "invalid_type"]) {
        let result = result_of(response);
        assert_eq!(result["isError"], true, "invalid detail should fail");
        let issue = &result["structuredContent"]["error"]["details"]["issues"][0];
        assert_eq!(issue["path"], json!(["detail"]));
        assert_eq!(issue["reason"], expected_reason);
        assert_eq!(issue["expected"], json!(["complete", "summary"]));
    }
}

#[test]
fn tools_call_bounds_retained_byte_entropy_parents_before_inspection() {
    let directory = tempfile::tempdir().unwrap();
    let mut requests = Vec::new();
    for index in 0..8_u64 {
        let path = directory.path().join(format!("entropy-{index}"));
        std::fs::write(&path, [0_u8]).unwrap();
        requests.push(call(
            index + 1,
            "inspect_byte_entropy",
            json!({"path": path.to_str().unwrap(), "detail": "summary"}),
        ));
    }

    let missing_path = directory.path().join("ninth-parent-does-not-exist");
    requests.push(call(
        9,
        "inspect_byte_entropy",
        json!({"path": missing_path.to_str().unwrap(), "detail": "summary"}),
    ));
    let complete_path = directory.path().join("complete-after-cap");
    std::fs::write(&complete_path, [1_u8]).unwrap();
    requests.push(call(
        10,
        "inspect_byte_entropy",
        json!({"path": complete_path.to_str().unwrap(), "detail": "complete"}),
    ));

    let responses = exchange(&requests);

    assert_eq!(
        responses.len(),
        10,
        "every request should receive a response"
    );
    for response in responses.iter().take(8) {
        let result = result_of(response);
        assert!(
            result.get("isError").is_none(),
            "summary should fit: {result}"
        );
        assert_eq!(
            result["structuredContent"]["operation"],
            "inspect_analysis_view"
        );
    }
    let refused_result = result_of(&responses[8]);
    assert_eq!(
        refused_result["isError"], true,
        "the ninth parent should fail"
    );
    assert_eq!(
        refused_result["structuredContent"]["error"]["code"],
        "resource_constraint"
    );
    assert_eq!(
        refused_result["structuredContent"]["error"]["details"]["resource"],
        "capacity"
    );
    assert_eq!(
        refused_result["structuredContent"]["error"]["details"]["operation"],
        "inspect_byte_entropy"
    );

    let complete_result = result_of(&responses[9]);
    assert!(
        complete_result.get("isError").is_none(),
        "complete detail should remain available at the retention limit"
    );
    assert_eq!(
        complete_result["structuredContent"]["operation"],
        "inspect_byte_entropy"
    );
}

#[test]
fn tools_call_refuses_summary_detail_for_workflows_without_retention() {
    let (_dir, path) = write_fixture("program");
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
fn beam_summary_retains_parent_for_table_views() {
    let directory = tempfile::tempdir().expect("temporary directory should be created");
    let path = directory.path().join("app.beam");
    std::fs::write(&path, beam_fixture::erlang_beam_fixture("mcp_mod"))
        .expect("fixture should be written");
    let complete = exchange_one(call(1, "inspect_erlang_beam", json!({"path": path})));
    let parent: Evidence =
        serde_json::from_value(result_of(&complete)["structuredContent"].clone())
            .expect("complete inspection should return evidence");
    let parent_id = parent.evidence_id.to_string();
    let source = json!({"kind":"retained-evidence", "evidence_id":parent_id});
    let responses = exchange(&[
        call(
            2,
            "inspect_erlang_beam",
            json!({"path":path, "detail":"summary"}),
        ),
        call(
            3,
            "inspect_analysis_view",
            json!({"source":source, "view":{"kind":"summary"}}),
        ),
        call(
            4,
            "inspect_analysis_view",
            json!({"source":source, "view":{"kind":"beam", "collection":"atoms", "names":["mcp_mod"], "fields":["name"]}}),
        ),
        call(
            5,
            "inspect_analysis_view",
            json!({"source":source, "view":{"kind":"beam", "collection":"atoms", "fields":["invalid"]}}),
        ),
        call(
            6,
            "inspect_erlang_beam",
            json!({"path":path, "detail":"summary", "view":{"kind":"beam", "collection":"exports", "limit":1}}),
        ),
    ]);
    for response in [&responses[0], &responses[1], &responses[2], &responses[4]] {
        let result = result_of(response);
        assert!(
            result.get("isError").is_none(),
            "BEAM view should succeed: {result}"
        );
        let evidence: Evidence = serde_json::from_value(result["structuredContent"].clone())
            .expect("view should be evidence");
        evidence.verify().expect("view evidence should verify");
        assert_eq!(
            evidence.evidence_links.as_slice(),
            &[parent.evidence_id],
            "view should link to parent"
        );
    }
    assert_eq!(
        result_of(&responses[0])["structuredContent"],
        result_of(&responses[1])["structuredContent"],
        "summary should be reproducible"
    );
    assert_eq!(
        result_of(&responses[2])["structuredContent"]["normalized_result"]["page"]["items"],
        json!([{"name":"mcp_mod", "source_index":0}]),
        "filtered atoms should be returned"
    );
    assert_eq!(
        result_of(&responses[3])["isError"],
        true,
        "invalid fields should be rejected"
    );
    assert_eq!(
        result_of(&responses[4])["structuredContent"]["normalized_result"]["view"]["collection"],
        "exports",
        "an initial selector should be applied to the retained parent"
    );
    let invalid_initial_view = exchange_one(call(
        8,
        "inspect_erlang_beam",
        json!({"path":path, "detail":"summary", "view":{"kind":"beam", "collection":"atoms", "fields":["invalid"]}}),
    ));
    assert_eq!(
        result_of(&invalid_initial_view)["isError"],
        true,
        "an invalid initial selector should be refused"
    );
    let separate = exchange_one(call(
        7,
        "inspect_analysis_view",
        json!({"source":source, "view":{"kind":"summary"}}),
    ));
    assert_eq!(
        result_of(&separate)["isError"],
        true,
        "parents must not cross sessions"
    );
}

#[test]
fn beam_initial_summary_view_is_rejected() {
    let directory = tempfile::tempdir().expect("temporary directory should be created");
    let path = directory.path().join("app.beam");
    std::fs::write(&path, beam_fixture::erlang_beam_fixture("module"))
        .expect("fixture should be written");
    let response = exchange_one(call(
        1,
        "inspect_erlang_beam",
        json!({"path": path, "detail": "summary", "view": {"kind": "summary"}}),
    ));
    let result = result_of(&response);
    assert_eq!(
        result["isError"], true,
        "initial summary selector must be rejected: {result}"
    );
    assert_eq!(
        result["structuredContent"]["error"]["code"], "invalid_request",
        "invalid selector must report an input error: {result}"
    );
}

#[test]
fn beam_view_without_summary_detail_is_rejected() {
    let directory = tempfile::tempdir().expect("temporary directory should be created");
    let path = directory.path().join("app.beam");
    std::fs::write(&path, beam_fixture::erlang_beam_fixture("module"))
        .expect("fixture should be written");
    let response = exchange_one(call(
        1,
        "inspect_erlang_beam",
        json!({"path": path, "view": {"kind": "beam", "collection": "atoms"}}),
    ));
    let result = result_of(&response);
    assert_eq!(
        result["isError"], true,
        "a view requires detail summary: {result}"
    );
    assert_eq!(
        result["structuredContent"]["error"]["code"], "invalid_request",
        "complete detail must refuse a view as an input error: {result}"
    );
}

#[test]
fn beam_summary_capacity_does_not_block_complete_detail() {
    let directory = tempfile::tempdir().expect("temporary directory should be created");
    let mut requests = Vec::new();
    for index in 0..9_u64 {
        let path = directory.path().join(format!("{index}.beam"));
        std::fs::write(
            &path,
            beam_fixture::erlang_beam_fixture(&format!("module_{index}")),
        )
        .expect("fixture should be written");
        requests.push(call(
            index,
            "inspect_erlang_beam",
            json!({"path":path, "detail":"summary"}),
        ));
    }
    requests.push(call(
        9,
        "inspect_erlang_beam",
        json!({"path":directory.path().join("8.beam"), "detail":"complete"}),
    ));
    let responses = exchange(&requests);
    for response in &responses[..8] {
        assert!(
            result_of(response).get("isError").is_none(),
            "first eight summaries should succeed: {response}"
        );
    }
    assert_eq!(
        result_of(&responses[8])["isError"],
        true,
        "ninth summary should exceed capacity"
    );
    assert!(
        result_of(&responses[9]).get("isError").is_none(),
        "complete inspection should remain available"
    );
}

#[test]
fn native_exports_summary_retains_parent_for_pages() {
    let directory = tempfile::tempdir().expect("temporary directory should be created");
    let path = directory.path().join("exports.exe");
    std::fs::write(
        &path,
        pe_resources_fixture::pe_resource_fixture(false, None).bytes,
    )
    .expect("fixture should be written");
    let path_text = path.to_str().expect("fixture path should be UTF-8");
    let complete = exchange_one(call(
        1,
        "inspect_native_exports",
        json!({"path": path_text}),
    ));
    let parent = &result_of(&complete)["structuredContent"];
    let parent_id = parent["evidence_id"]
        .as_str()
        .expect("parent should have an id");
    let responses = exchange(&[
        call(
            2,
            "inspect_native_exports",
            json!({"path": path_text, "detail": "summary"}),
        ),
        call(
            3,
            "inspect_analysis_view",
            json!({"source": {"kind": "retained-evidence", "evidence_id": parent_id}, "view": {"kind": "summary"}}),
        ),
        call(
            4,
            "inspect_analysis_view",
            json!({"source": {"kind": "retained-evidence", "evidence_id": parent_id}, "view": {"kind": "native-exports", "collection": "exports", "offset": 0, "limit": 1}}),
        ),
        call(
            5,
            "inspect_analysis_view",
            json!({"source": {"kind": "retained-evidence", "evidence_id": parent_id}, "view": {"kind": "native-exports", "collection": "issues", "limit": 1}}),
        ),
    ]);
    for response in &responses {
        assert!(
            result_of(response).get("isError").is_none(),
            "retained views should succeed: {response}"
        );
        let evidence: Evidence =
            serde_json::from_value(result_of(response)["structuredContent"].clone())
                .expect("view should be evidence");
        evidence.verify().expect("view evidence should verify");
        assert_eq!(
            evidence.normalized_result["parent_evidence_id"], parent_id,
            "view should link to complete parent"
        );
    }
    assert_eq!(
        result_of(&responses[0])["structuredContent"],
        result_of(&responses[1])["structuredContent"],
        "summary should be reproducible"
    );
    assert_eq!(
        result_of(&responses[2])["structuredContent"]["normalized_result"]["items"]
            .as_array()
            .expect("page should have items")
            .len(),
        0,
        "fixture has no exports"
    );
    assert_eq!(
        result_of(&responses[3])["structuredContent"]["normalized_result"]["view"]["collection"],
        "issues",
        "issues page should be selectable"
    );
    let separate = exchange_one(call(
        6,
        "inspect_analysis_view",
        json!({"source": {"kind": "retained-evidence", "evidence_id": parent_id}, "view": {"kind": "summary"}}),
    ));
    assert_eq!(
        result_of(&separate)["isError"],
        true,
        "parents should not cross sessions"
    );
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
        json!({"path": path.to_str().unwrap(), "detail": "invalid"}),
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
