//! Kuna string inventory and search through the public application API.

#![cfg(unix)]
// Integration assertions use `expect` and `panic` to identify violated contracts.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use rea_application::kuna::strings::KunaStringService;
use rea_config::KunaSettings;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::AnalysisErrorKind;
use rea_domain::evidence::Evidence;
use serde_json::{Value, json};

const VALID_ROWS: &str = r#"[
    {"address":16,"address_hex":"0x10","text":"alpha","length":5,"byte_length":6,"nul_terminated":true,"encoding":"ascii","section":null,"xrefs_count":0,"functions":[]},
    {"address":2,"address_hex":"0x2","text":"Beta!","length":5,"byte_length":5,"nul_terminated":false,"encoding":"utf8","section":".rodata","xrefs_count":0,"functions":[]},
    {"address":32,"address_hex":"0x20","text":"HELLO","length":5,"byte_length":10,"nul_terminated":false,"encoding":"utf16","section":null,"xrefs_count":0,"functions":[]}
]"#;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn executable(directory: &Path, name: &str, script: &str) -> TestResult<PathBuf> {
    let path = directory.join(name);
    fs::write(&path, script)?;
    let mut permissions = fs::metadata(&path)?.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&path, permissions)?;
    Ok(path)
}

fn configured_service(command: PathBuf, project_timeout_ms: u64) -> KunaStringService {
    KunaStringService::new(KunaSettings {
        command,
        timeout_ms: 120_000,
        project_timeout_ms,
    })
}

fn inventory_script(scanned: &str, rows: &str, count: u64, record_calls: bool) -> String {
    let call_record = if record_calls {
        "printf x >> \"$0.calls\"\n"
    } else {
        ""
    };
    format!(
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
[ "$(cat "$2")" = "target" ]
{call_record}printf '{{"binary":"%s","encoding":"all","min_length":5,"filter":null,"section":null,"termination":"any","scanned":"{scanned}","xrefs":false,"count":{count},"strings":{rows}}}\n' "$2"
"#
    )
}

fn raw_path(path: &Path) -> Value {
    json!({"path": path.to_str().expect("temporary path should be UTF-8")})
}

fn evidence_value(evidence: Evidence) -> TestResult<Value> {
    let value = serde_json::to_value(evidence)?;
    let parsed = serde_json::from_value::<Evidence>(value.clone())?;
    parsed.verify()?;
    Ok(value)
}

#[test]
fn lists_sorted_native_string_facts_and_caches_one_inventory_per_service() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-strings",
        &inventory_script("sections", VALID_ROWS, 3, true),
    )?;
    let mut service = configured_service(command.clone(), 5_000);
    let raw = raw_path(&source);

    let listed = service.list(Some(&raw), &CancellationSignal::new())?;
    let listed_value = evidence_value(listed)?;
    let search_raw = json!({"path": source, "pattern": "beta"});
    let searched = service.search(Some(&search_raw), &CancellationSignal::new())?;
    let searched_value = evidence_value(searched)?;
    let call_record = PathBuf::from(format!("{}.calls", command.display()));

    assert_eq!(
        listed_value["operation"], "list_strings",
        "listing should retain its public operation name"
    );
    assert_eq!(
        listed_value["provider"]["id"], "kuna",
        "string evidence should name the primary provider"
    );
    assert_eq!(
        listed_value["normalized_result"],
        json!([
            {"address":"0x2","value":"Beta!","string":{"encoding":"utf8","encoding_status":"observed","termination":"missing","byte_length":5}},
            {"address":"0x10","value":"alpha","string":{"encoding":"ascii","encoding_status":"observed","termination":"present_or_not_required","byte_length":6}},
            {"address":"0x20","value":"HELLO","string":{"encoding":"utf16","encoding_status":"observed","termination":"missing","byte_length":10}}
        ]),
        "the full inventory should be sorted numerically and preserve encoding facts"
    );
    assert_eq!(
        listed_value["subject"]["digest"]["sha256"],
        serde_json::to_value(Sha256Digest::of(b"target"))?,
        "Evidence should bind the stable input digest"
    );
    assert_eq!(
        listed_value["raw_result"]["strings"]["scanned"], "sections",
        "the scan scope should be retained"
    );
    assert_eq!(
        listed_value["raw_result"]["strings"]["inventory_count"], 3,
        "the complete inventory count should be retained"
    );
    assert_eq!(
        searched_value["normalized_result"].as_array().map(Vec::len),
        Some(1),
        "literal search should select one case-insensitive match"
    );
    assert_eq!(
        fs::read_to_string(call_record)?,
        "x",
        "list and search should share the service inventory"
    );
    Ok(())
}

#[test]
fn filters_a_canonical_exact_address_and_accepts_the_u64_upper_bound() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-address",
        &inventory_script("segments", VALID_ROWS, 3, false),
    )?;
    let mut service = configured_service(command, 5_000);

    let mut selected_raw = raw_path(&source);
    selected_raw["address"] = json!("0X0000000000000010");
    let selected = service.list(Some(&selected_raw), &CancellationSignal::new())?;
    let selected_value = evidence_value(selected)?;
    assert_eq!(
        selected_value["normalized_result"].as_array().map(Vec::len),
        Some(1),
        "a normalized exact address should select one row"
    );
    assert_eq!(
        selected_value["normalized_result"][0]["address"], "0x10",
        "the address result should use its canonical form"
    );
    assert_eq!(
        selected_value["locations"][1]["address"], "0x10",
        "address provenance should use the canonical form"
    );

    selected_raw["address"] = json!("0xffffffffffffffff");
    let upper_bound = service.list(Some(&selected_raw), &CancellationSignal::new())?;
    let upper_bound_value = evidence_value(upper_bound)?;
    assert_eq!(
        upper_bound_value["normalized_result"],
        json!([]),
        "the largest u64 selector should be valid even when no row matches"
    );
    assert_eq!(
        upper_bound_value["locations"][1]["address"], "0xffffffffffffffff",
        "the u64 upper-bound location should remain exact"
    );
    Ok(())
}

#[test]
fn searches_literal_and_regex_patterns_with_explicit_case_semantics() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-search",
        &inventory_script("sections", VALID_ROWS, 3, false),
    )?;
    let mut service = configured_service(command, 5_000);

    let literal_raw = json!({"path": source, "pattern": "beta"});
    let literal = service.search(Some(&literal_raw), &CancellationSignal::new())?;
    let literal_value = evidence_value(literal)?;
    assert_eq!(
        literal_value["parameters"]["mode"], "literal",
        "search should default to literal matching"
    );
    assert_eq!(
        literal_value["parameters"]["case_sensitive"], false,
        "search should default to case-insensitive matching"
    );
    assert_eq!(
        literal_value["normalized_result"][0]["value"], "Beta!",
        "literal matching should be case-insensitive by default"
    );

    let regex_raw =
        json!({"path": source, "pattern": "^H.*O$", "mode": "regex", "case_sensitive": true});
    let regex = service.search(Some(&regex_raw), &CancellationSignal::new())?;
    let regex_value = evidence_value(regex)?;
    assert_eq!(
        regex_value["parameters"]["mode"], "regex",
        "the selected regex mode should be retained"
    );
    assert_eq!(
        regex_value["parameters"]["case_sensitive"], true,
        "the selected case policy should be retained"
    );
    assert_eq!(
        regex_value["normalized_result"][0]["value"], "HELLO",
        "case-sensitive regex should select the matching row"
    );
    Ok(())
}

#[test]
fn refuses_invalid_paths_addresses_and_patterns_before_launching_kuna() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-should-not-run",
        &inventory_script("sections", VALID_ROWS, 3, true),
    )?;
    let mut service = configured_service(command.clone(), 5_000);
    let relative_path = json!({"path":"relative.bin"});
    let invalid_path = service
        .list(Some(&relative_path), &CancellationSignal::new())
        .expect_err("a relative path should be rejected before invoking Kuna");
    assert!(
        matches!(invalid_path.kind(), AnalysisErrorKind::Input(_)),
        "a relative path should be a typed input error"
    );

    let mut invalid_address = raw_path(&source);
    invalid_address["address"] = json!("0x10000000000000000");
    let refused_address = service
        .list(Some(&invalid_address), &CancellationSignal::new())
        .expect_err("an address wider than u64 should be refused");
    assert!(
        matches!(refused_address.kind(), AnalysisErrorKind::Input(_)),
        "an out-of-range address should be a typed input error"
    );

    let invalid_pattern = json!({"path": source, "pattern": "[", "mode": "regex"});
    let refused_pattern = service
        .search(Some(&invalid_pattern), &CancellationSignal::new())
        .expect_err("an invalid regex should be refused");
    assert!(
        matches!(refused_pattern.kind(), AnalysisErrorKind::Input(_)),
        "an invalid regex should be a typed input error"
    );

    let call_record = PathBuf::from(format!("{}.calls", command.display()));
    assert!(
        !call_record.exists(),
        "invalid caller input should not launch Kuna"
    );

    Ok(())
}

#[test]
fn rejects_malformed_json_and_a_scan_header_that_does_not_match_the_request() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;

    let malformed_command = executable(
        directory.path(),
        "kuna-malformed-json",
        "#!/bin/sh\nprintf 'not json\\n'\n",
    )?;
    let malformed_raw = raw_path(&source);
    let malformed_error = configured_service(malformed_command, 5_000)
        .list(Some(&malformed_raw), &CancellationSignal::new())
        .expect_err("malformed Kuna JSON should fail closed");
    assert!(
        matches!(malformed_error.kind(), AnalysisErrorKind::Output(_)),
        "malformed JSON should be a typed output error, received {malformed_error:?}"
    );

    let invalid_header_script = inventory_script("sections", VALID_ROWS, 3, false)
        .replace("\"encoding\":\"all\"", "\"encoding\":\"ascii\"");
    let invalid_header_command = executable(
        directory.path(),
        "kuna-wrong-header",
        &invalid_header_script,
    )?;
    let invalid_header_error = configured_service(invalid_header_command, 5_000)
        .list(Some(&malformed_raw), &CancellationSignal::new())
        .expect_err("a partial scan header should fail closed");
    assert!(
        matches!(invalid_header_error.kind(), AnalysisErrorKind::Output(_)),
        "a mismatched scan header should be a typed output error"
    );
    Ok(())
}

#[test]
fn rejects_duplicate_string_identities_and_malformed_row_facts() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let duplicate_rows = r#"[
        {"address":16,"address_hex":"0x10","text":"alpha","length":5,"byte_length":6,"nul_terminated":true,"encoding":"ascii","section":null,"xrefs_count":0,"functions":[]},
        {"address":16,"address_hex":"0x10","text":"other","length":5,"byte_length":6,"nul_terminated":true,"encoding":"ascii","section":null,"xrefs_count":0,"functions":[]}
    ]"#;
    let duplicate_command = executable(
        directory.path(),
        "kuna-duplicate-rows",
        &inventory_script("sections", duplicate_rows, 2, false),
    )?;
    let raw = raw_path(&source);
    let duplicate_error = configured_service(duplicate_command, 5_000)
        .list(Some(&raw), &CancellationSignal::new())
        .expect_err("repeated address/encoding identities should be refused");
    assert!(
        matches!(duplicate_error.kind(), AnalysisErrorKind::Output(_)),
        "duplicate identities should be a typed output error"
    );

    let malformed_rows = VALID_ROWS.replace("\"byte_length\":6", "\"byte_length\":5");
    let malformed_row_command = executable(
        directory.path(),
        "kuna-invalid-row",
        &inventory_script("sections", &malformed_rows, 3, false),
    )?;
    let malformed_row_error = configured_service(malformed_row_command, 5_000)
        .list(Some(&raw), &CancellationSignal::new())
        .expect_err("inconsistent encoded string lengths should be refused");
    assert!(
        matches!(malformed_row_error.kind(), AnalysisErrorKind::Output(_)),
        "malformed row facts should be a typed output error"
    );
    Ok(())
}

#[test]
fn preserves_captured_output_when_kuna_exits_unsuccessfully() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-failure",
        "#!/bin/sh\nprintf 'partial result'\nprintf 'diagnostic' >&2\nexit 7\n",
    )?;
    let raw = raw_path(&source);

    let failure = configured_service(command, 5_000)
        .list(Some(&raw), &CancellationSignal::new())
        .expect_err("a nonzero Kuna exit should fail");
    let captured = failure
        .captured_output()
        .expect("the provider failure should retain its bounded output");
    assert!(
        matches!(failure.kind(), AnalysisErrorKind::ProviderAdapter(_)),
        "a nonzero process should be a provider adapter error"
    );
    assert_eq!(
        captured.stdout, "partial result",
        "stdout should remain available to the caller"
    );
    assert_eq!(
        captured.stderr, "diagnostic",
        "stderr should remain available to the caller"
    );
    assert_eq!(
        captured.exit_code,
        Some(Some(7)),
        "the process exit code should be retained"
    );
    Ok(())
}

#[test]
fn enforces_project_timeout_and_caller_cancellation() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let slow_command = executable(directory.path(), "kuna-slow", "#!/bin/sh\nsleep 30\n")?;
    let raw = raw_path(&source);

    let timeout_error = configured_service(slow_command.clone(), 50)
        .list(Some(&raw), &CancellationSignal::new())
        .expect_err("the configured project-wide deadline should stop Kuna");
    assert!(
        matches!(timeout_error.kind(), AnalysisErrorKind::Timeout(_)),
        "an expired project deadline should be a typed timeout"
    );

    let service = configured_service(slow_command, 10_000);
    let worker_source = source.clone();
    let signal = CancellationSignal::new();
    let worker_signal = signal.clone();
    let worker = thread::spawn(move || {
        let mut worker_service = service;
        let worker_raw = raw_path(&worker_source);
        worker_service.list(Some(&worker_raw), &worker_signal)
    });
    thread::sleep(Duration::from_millis(50));
    signal.cancel();
    let cancelled_error = worker
        .join()
        .expect("the Kuna string worker should join")
        .expect_err("caller cancellation should stop the Kuna process");
    assert!(
        matches!(cancelled_error.kind(), AnalysisErrorKind::Cancelled(_)),
        "caller cancellation should be a typed cancellation"
    );
    Ok(())
}

#[test]
fn enforces_the_bounded_stdout_limit() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-output-limit",
        "#!/bin/sh\nexec dd if=/dev/zero bs=1048576 2>/dev/null\n",
    )?;
    let raw = raw_path(&source);

    let failure = configured_service(command, 240_000)
        .list(Some(&raw), &CancellationSignal::new())
        .expect_err("stdout larger than the bounded scan budget should fail");

    assert!(
        matches!(failure.kind(), AnalysisErrorKind::ResourceConstraint(_)),
        "excess scan output should be a typed resource error"
    );
    assert!(
        failure
            .captured_output()
            .is_some_and(|captured| captured.truncated),
        "the output-limit failure should retain truncation evidence"
    );
    Ok(())
}
