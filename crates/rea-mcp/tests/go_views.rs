//! Retained Go MCP contracts, adapted from local upstream
//! `tests/boundary/mcp/goBinaryViews.test.ts` (history: c2858d2aa).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{self, Cursor, Write};
use std::path::PathBuf;

use rea_domain::evidence::Evidence;
use rea_mcp::serve;
use rea_test_fixtures::pe_hardening::pe_hardening_fixture;
use serde_json::{Value, json};

fn call(name: &str, arguments: Value) -> Value {
    json!({"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":name,"arguments":arguments}})
}

fn exchange(requests: &[Value]) -> Vec<Value> {
    exchange_removing(requests, None)
}

// `serve` flushes a response before reading the next request. Remove the source
// at that boundary to prove subsequent views use only retained Evidence.
fn exchange_removing(requests: &[Value], remove: Option<PathBuf>) -> Vec<Value> {
    struct Output {
        bytes: Vec<u8>,
        remove: Option<PathBuf>,
    }
    impl Write for Output {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            if let Some(path) = self.remove.take() {
                std::fs::remove_file(path)?;
            }
            Ok(())
        }
    }
    let input = requests
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();
    let mut output = Output {
        bytes: Vec::new(),
        remove,
    };
    serve(Cursor::new(input), &mut output).unwrap();
    String::from_utf8(output.bytes)
        .unwrap()
        .lines()
        .map(|line| {
            let response: Value = serde_json::from_str(line).unwrap();
            assert!(response.get("error").is_none(), "{response}");
            response["result"].clone()
        })
        .collect()
}

fn evidence(result: &Value) -> Evidence {
    assert!(result.get("isError").is_none(), "{result}");
    assert_eq!(result["_meta"]["provenance"]["untrusted_content"], true);
    assert_eq!(
        serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
        result["structuredContent"]
    );
    let evidence: Evidence = serde_json::from_value(result["structuredContent"].clone()).unwrap();
    evidence.verify().unwrap();
    evidence
}

fn go_image() -> Vec<u8> {
    let mut bytes = pe_hardening_fixture(64, 0, None);
    bytes[428..432].copy_from_slice(&0xc000_0040_u32.to_le_bytes());
    bytes[512..544].fill(0);
    bytes[512..526].copy_from_slice(b"\xff Go buildinf:");
    bytes[526] = 8;
    bytes[527] = 2;
    let text = b"path\texample.com/demo\nmod\texample.com/demo\tv1.0.0\t\ndep\texample.com/dep\tv1.2.3\th1:first\ndep\texample.com/dep\tv2.0.0\th1:second\nbuild\tGOOS=linux\nbuild\tGOARCH=amd64\nfuture\tunknown\n";
    let mut module = vec![
        0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18,
        0xe6,
    ];
    module.extend_from_slice(text);
    module.extend_from_slice(&[
        0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8,
        0xf2,
    ]);
    let mut payload = vec![8];
    payload.extend_from_slice(b"go1.26.0");
    let mut length = module.len();
    while length >= 128 {
        payload.push(u8::try_from(length & 127).unwrap() | 128);
        length >>= 7;
    }
    payload.push(u8::try_from(length).unwrap());
    payload.extend_from_slice(&module);
    bytes[544..544 + payload.len()].copy_from_slice(&payload);
    bytes
}

#[test]
fn go_pages_preserve_identity_filters_and_coverage_after_source_removal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("go.exe");
    let bytes = go_image();
    std::fs::write(&path, &bytes).unwrap();
    let complete = evidence(&exchange(&[call("inspect_go_binary", json!({"path":path}))])[0]);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let source =
        json!({"kind":"retained-evidence", "evidence_id":complete.evidence_id.to_string()});
    let mut requests = vec![call(
        "inspect_go_binary",
        json!({"path":path,"detail":"summary"}),
    )];
    let views = [
        json!({"kind":"summary"}),
        json!({"kind":"go","collection":"dependencies","paths":["example.com/dep"],"fields":["version","replacement"],"limit":1}),
        json!({"kind":"go","collection":"dependencies","paths":["example.com/dep"],"fields":["version"],"offset":1,"limit":1}),
        json!({"kind":"go","collection":"dependencies","indices":[1],"paths":["example.com/dep"],"fields":[]}),
        json!({"kind":"go","collection":"settings","keys":["GOOS"],"fields":["value"]}),
        json!({"kind":"go","collection":"dependencies","paths":[]}),
        json!({"kind":"go","collection":"settings","indices":[]}),
        json!({"kind":"go","collection":"dependencies","indices":[1],"paths":["other"]}),
        json!({"kind":"go","collection":"dependencies","offset":99}),
    ];
    requests.extend(views.iter().map(|view| {
        call(
            "inspect_analysis_view",
            json!({"source":source,"view":view}),
        )
    }));
    let results = exchange_removing(&requests, Some(path.clone()));
    assert!(!path.exists());
    let projected: Vec<Evidence> = results.iter().map(evidence).collect();
    for view in &projected {
        assert_eq!(view.operation, "inspect_analysis_view");
        assert_eq!(view.evidence_links, vec![complete.evidence_id]);
        assert_eq!(view.subject, complete.subject);
        assert_eq!(
            view.normalized_result["parent_evidence_id"],
            complete.evidence_id.to_string()
        );
        assert_eq!(
            view.normalized_result["source_coverage"]["runtime_dependencies"],
            "unknown"
        );
        assert_eq!(
            view.normalized_result["source_coverage"]["module_parse_complete"],
            false
        );
    }
    assert_eq!(projected[0], projected[1]);
    assert_eq!(
        projected[0].normalized_result["summary"]["build_info"]["module"]["available_counts"]["dependencies"],
        2
    );
    assert_eq!(
        projected[2].normalized_result["page"]["rows"],
        json!([{"index":0,"version":"v1.2.3","replacement":null}])
    );
    assert_eq!(projected[2].normalized_result["coverage"]["total"], 2);
    assert_eq!(projected[2].normalized_result["coverage"]["next_offset"], 1);
    assert_eq!(
        projected[3].normalized_result["page"]["rows"],
        json!([{"index":1,"version":"v2.0.0"}])
    );
    assert_eq!(
        projected[4].normalized_result["page"]["rows"],
        json!([{"index":1}])
    );
    assert_eq!(
        projected[5].normalized_result["page"]["rows"],
        json!([{"index":0,"value":"linux"}])
    );
    for view in &projected[6..] {
        assert_eq!(view.normalized_result["page"]["rows"], json!([]));
        assert_eq!(view.normalized_result["coverage"]["exhausted"], true);
    }
    let fresh = exchange(&[call(
        "inspect_analysis_view",
        json!({"source":source,"view":{"kind":"summary"}}),
    )]);
    assert_eq!(fresh[0]["isError"], true, "retention is session-local");
}

#[test]
fn go_retention_is_bounded_without_blocking_complete_detail() {
    let dir = tempfile::tempdir().unwrap();
    let mut requests = Vec::new();
    let mut last_path = dir.path().join("unused");
    for index in 0..8 {
        last_path = dir.path().join(format!("go-{index}.exe"));
        std::fs::write(&last_path, go_image()).unwrap();
        requests.push(call(
            "inspect_go_binary",
            json!({"path":last_path,"detail":"summary"}),
        ));
    }
    requests.push(call(
        "inspect_go_binary",
        json!({"path":dir.path().join("missing"),"detail":"summary"}),
    ));
    requests.push(call(
        "inspect_go_binary",
        json!({"path":last_path,"detail":"complete"}),
    ));
    let results = exchange(&requests);
    for result in &results[..8] {
        assert_eq!(evidence(result).operation, "inspect_analysis_view");
    }
    let error = &results[8]["structuredContent"]["error"];
    assert_eq!(error["code"], "resource_constraint");
    assert_eq!(error["details"]["resource"], "capacity");
    assert_eq!(error["details"]["operation"], "inspect_go_binary");
    assert_eq!(evidence(&results[9]).operation, "inspect_go_binary");
}

#[test]
fn go_detail_and_selectors_fail_closed_and_session_continues() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("go.exe");
    std::fs::write(&path, go_image()).unwrap();
    let mut requests = Vec::new();
    for detail in [json!("brief"), json!(1), Value::Null] {
        requests.push(call(
            "inspect_go_binary",
            json!({"path":dir.path().join("missing"),"detail":detail}),
        ));
    }
    let complete = evidence(&exchange(&[call("inspect_go_binary", json!({"path":path}))])[0]);
    let source = json!({"kind":"retained-evidence","evidence_id":complete.evidence_id.to_string()});
    requests.push(call(
        "inspect_go_binary",
        json!({"path":path,"detail":"summary"}),
    ));
    for view in [
        json!({"kind":"go","collection":"dependencies","fields":["module_bytes_base64"]}),
        json!({"kind":"go","collection":"settings","paths":[]}),
        json!({"kind":"go","collection":"dependencies","limit":0}),
        json!({"kind":"go","collection":"dependencies","indices":[-1]}),
        json!({"kind":"beam","collection":"atoms"}),
    ] {
        requests.push(call(
            "inspect_analysis_view",
            json!({"source":source,"view":view}),
        ));
    }
    requests.push(call(
        "inspect_analysis_view",
        json!({"source":source,"view":{"kind":"summary"}}),
    ));
    let results = exchange(&requests);
    for result in results[..3].iter().chain(&results[4..9]) {
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "invalid_request"
        );
    }
    for result in &results[..3] {
        assert_eq!(
            result["structuredContent"]["error"]["details"]["issues"][0]["path"],
            json!(["detail"])
        );
    }
    assert_eq!(
        evidence(results.last().unwrap()).operation,
        "inspect_analysis_view"
    );
}
