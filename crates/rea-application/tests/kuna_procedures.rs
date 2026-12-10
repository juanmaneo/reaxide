//! Public Kuna procedure workflows through caller-supplied executables.

#![cfg(unix)]
// These integration tests use expect/assert failures to identify contract violations.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "integration assertions must report violated public workflow contracts"
)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use rea_application::kuna::procedures::{
    KunaProcedureService, LIST_PROCEDURES_OPERATION, MAX_FUNCTION_INVENTORY_OUTPUT_BYTES,
    SEARCH_PROCEDURES_OPERATION,
};
use rea_config::KunaSettings;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::AnalysisErrorKind;
use rea_domain::evidence::Evidence;
use serde_json::{Value, json};

const INVENTORY_JSON: &str = r#"{
    "binary": "sample.bin",
    "count": 3,
    "total": 3,
    "error": null,
    "functions": [
        {"name":"_start","address":4096,"address_hex":"0x1000","aliases":["start","_start","start"],"size":16},
        {"name":"puts","address":8192,"address_hex":"0x2000","aliases":["start","c_puts"],"size":0},
        {"name":"Σigma","address":12288,"address_hex":"0x3000","aliases":["ς","ς","Σigma"],"size":9007199254740991}
    ]
}"#;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn executable(directory: &Path, name: &str, script: &str) -> TestResult<PathBuf> {
    let path = directory.join(name);
    fs::write(&path, script)?;
    let mut permissions = fs::metadata(&path)?.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&path, permissions)?;
    Ok(path)
}

fn inventory_script(document: &str, record_call: bool) -> String {
    let call_record = if record_call {
        "printf x >> \"$0.calls\"\n"
    } else {
        ""
    };
    format!(
        r#"#!/bin/sh
set -eu
[ "$1" = functions ]
[ "$3" = --json ]
[ -r "$2" ]
{call_record}cat <<'KUNA_JSON'
{document}
KUNA_JSON
"#
    )
}

fn configured_service(
    command: PathBuf,
    timeout_ms: u64,
    project_timeout_ms: u64,
) -> KunaProcedureService {
    KunaProcedureService::new(KunaSettings {
        command,
        timeout_ms,
        project_timeout_ms,
    })
}

fn raw_path(source: &Path) -> Value {
    json!({
        "path": source.to_str().expect("temporary path should be UTF-8"),
    })
}

fn raw_search(source: &Path, pattern: &str) -> Value {
    json!({
        "path": source.to_str().expect("temporary path should be UTF-8"),
        "pattern": pattern,
    })
}

fn evidence_value(evidence: Evidence) -> TestResult<Value> {
    Ok(serde_json::to_value(evidence)?)
}

#[test]
fn lists_primary_names_and_searches_aliases_with_upstream_case_semantics() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    let source_bytes = b"target bytes";
    fs::write(&source, source_bytes)?;
    let command = executable(
        directory.path(),
        "kuna-procedures",
        &inventory_script(INVENTORY_JSON, true),
    )?;
    let call_record = PathBuf::from(format!("{}.calls", command.display()));
    let mut service = configured_service(command, 1, 5_000);

    let listing = service.list(Some(&raw_path(&source)), &CancellationSignal::new())?;
    listing.verify()?;
    let listing_value = evidence_value(listing)?;
    assert_eq!(listing_value["operation"], LIST_PROCEDURES_OPERATION);
    assert_eq!(
        listing_value["normalized_result"],
        json!([
            {"address":"0x1000","value":"_start"},
            {"address":"0x2000","value":"puts"},
            {"address":"0x3000","value":"Σigma"}
        ]),
        "a listing should retain one row per address under each primary name"
    );
    assert_eq!(
        listing_value["subject"]["digest"]["sha256"],
        serde_json::to_value(Sha256Digest::of(source_bytes))?,
        "Evidence should bind the stable input digest rather than the staged path"
    );

    let alias_query = raw_search(&source, "START");
    let alias_evidence = service.search(Some(&alias_query), &CancellationSignal::new())?;
    alias_evidence.verify()?;
    let alias_value = evidence_value(alias_evidence)?;
    assert_eq!(alias_value["operation"], SEARCH_PROCEDURES_OPERATION);
    assert_eq!(alias_value["parameters"]["mode"], "literal");
    assert_eq!(alias_value["parameters"]["case_sensitive"], false);
    assert_eq!(
        alias_value["normalized_result"],
        json!([
            {"address":"0x1000","value":"_start","matched_aliases":["start"]},
            {"address":"0x2000","value":"puts","matched_aliases":["start"]}
        ]),
        "shared aliases should select each owning entry once under its primary name"
    );

    let regex_query = json!({
        "path": source.to_str().expect("temporary path should be UTF-8"),
        "pattern": "^σ$",
        "mode": "regex",
    });
    let regex_evidence = service.search(Some(&regex_query), &CancellationSignal::new())?;
    let regex_value = evidence_value(regex_evidence)?;
    assert_eq!(regex_value["parameters"]["mode"], "regex");
    assert_eq!(
        regex_value["normalized_result"],
        json!([
            {"address":"0x3000","value":"Σigma","matched_aliases":["ς"]}
        ]),
        "Unicode case-insensitive regex matching should fold Greek sigma variants"
    );

    let case_sensitive_query = json!({
        "path": source.to_str().expect("temporary path should be UTF-8"),
        "pattern": "START",
        "case_sensitive": true,
    });
    let case_sensitive = service.search(Some(&case_sensitive_query), &CancellationSignal::new())?;
    assert_eq!(
        serde_json::to_value(case_sensitive)?["normalized_result"],
        json!([]),
        "case-sensitive matching should preserve exact case"
    );
    assert_eq!(
        fs::read_to_string(call_record)?,
        "x",
        "listing and search should share one validated inventory for unchanged input"
    );
    assert_eq!(
        MAX_FUNCTION_INVENTORY_OUTPUT_BYTES,
        128 * 1024 * 1024,
        "the inventory output bound should match Kuna's upstream admission limit"
    );
    Ok(())
}

#[test]
fn rejects_malformed_inventory_rows_identities_counts_and_sizes() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let malformed_documents = [
        ("not-json", "functions: 1"),
        (
            "missing-aliases",
            r#"{"count":1,"total":1,"functions":[{"name":"main","address":4096,"address_hex":"0x1000","size":1}]}"#,
        ),
        (
            "bad-alias-type",
            r#"{"count":1,"total":1,"functions":[{"name":"main","address":4096,"address_hex":"0x1000","aliases":[1],"size":1}]}"#,
        ),
        (
            "bad-address",
            r#"{"count":1,"total":1,"functions":[{"name":"main","address":4096,"address_hex":"0x100g","aliases":[],"size":1}]}"#,
        ),
        (
            "mismatched-address-identity",
            r#"{"count":1,"total":1,"functions":[{"name":"main","address":4097,"address_hex":"0x1000","aliases":[],"size":1}]}"#,
        ),
        (
            "mismatched-count",
            r#"{"count":2,"total":1,"functions":[{"name":"main","address":4096,"address_hex":"0x1000","aliases":[],"size":1}]}"#,
        ),
        (
            "mismatched-total",
            r#"{"count":1,"total":2,"functions":[{"name":"main","address":4096,"address_hex":"0x1000","aliases":[],"size":1}]}"#,
        ),
        (
            "unsafe-count",
            r#"{"count":9007199254740992,"functions":[]}"#,
        ),
        (
            "unsafe-size",
            r#"{"count":1,"total":1,"functions":[{"name":"main","address":4096,"address_hex":"0x1000","aliases":[],"size":9007199254740992}]}"#,
        ),
    ];
    for (case_name, document) in malformed_documents {
        let command = executable(
            directory.path(),
            &format!("kuna-{case_name}"),
            &inventory_script(document, false),
        )?;
        let mut service = configured_service(command, 5_000, 5_000);
        let error = service
            .list(Some(&raw_path(&source)), &CancellationSignal::new())
            .expect_err("malformed Kuna inventory output must not become an empty listing");
        assert!(
            matches!(error.kind(), AnalysisErrorKind::Output(_)),
            "{case_name} should be a typed output error, got {:?}",
            error.kind()
        );
    }
    Ok(())
}

#[test]
fn rejects_invalid_paths_queries_and_extra_members_before_launching_kuna() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-input-rejection",
        &inventory_script(INVENTORY_JSON, true),
    )?;
    let call_record = PathBuf::from(format!("{}.calls", command.display()));
    let mut service = configured_service(command, 5_000, 5_000);
    let source_text = source.to_str().expect("temporary path should be UTF-8");
    let rejected_queries = [
        json!({"path":"relative.bin","pattern":"main"}),
        json!({"path":source_text}),
        json!({"path":source_text,"pattern":""}),
        json!({"path":source_text,"pattern":"main","mode":"wildcard"}),
        json!({"path":source_text,"pattern":"[","mode":"regex"}),
        json!({"path":source_text,"pattern":"main","unexpected":true}),
    ];
    for query in &rejected_queries {
        let error = service
            .search(Some(query), &CancellationSignal::new())
            .expect_err("invalid procedure search input must be rejected");
        assert!(
            matches!(error.kind(), AnalysisErrorKind::Input(_)),
            "invalid query should be a typed input error, got {:?}",
            error.kind()
        );
    }
    let invalid_listing = json!({"path":source_text,"unexpected":true});
    let listing_error = service
        .list(Some(&invalid_listing), &CancellationSignal::new())
        .expect_err("unknown listing members must be rejected");
    assert!(matches!(listing_error.kind(), AnalysisErrorKind::Input(_)));
    assert!(
        !call_record.exists(),
        "rejected inputs must not invoke Kuna"
    );
    Ok(())
}

#[test]
fn applies_the_project_timeout_to_the_inventory_process() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-timeout",
        "#!/bin/sh\nset -eu\n[ \"$1\" = functions ]\nprintf started > \"$0.started\"\nexec sleep 30\n",
    )?;
    let mut service = configured_service(command, 5_000, 100);
    let started_at = Instant::now();
    let error = service
        .list(Some(&raw_path(&source)), &CancellationSignal::new())
        .expect_err("a Kuna inventory beyond the project timeout must fail");
    assert!(matches!(error.kind(), AnalysisErrorKind::Timeout(_)));
    assert!(
        started_at.elapsed() < Duration::from_secs(3),
        "procedure inventory should use project_timeout_ms instead of timeout_ms"
    );
    Ok(())
}

#[test]
fn cancellation_stops_the_running_inventory_process() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-cancel",
        "#!/bin/sh\nset -eu\n[ \"$1\" = functions ]\nprintf started > \"$0.started\"\nexec sleep 30\n",
    )?;
    let started_marker = PathBuf::from(format!("{}.started", command.display()));
    let source_text = source
        .to_str()
        .expect("temporary path should be UTF-8")
        .to_owned();
    let worker_signal = CancellationSignal::new();
    let cancellation = worker_signal.clone();
    let service_settings = KunaSettings {
        command,
        timeout_ms: 10_000,
        project_timeout_ms: 10_000,
    };
    let worker = thread::spawn(move || {
        let mut service = KunaProcedureService::new(service_settings);
        let raw = json!({"path":source_text});
        service.list(Some(&raw), &cancellation)
    });
    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while !started_marker.exists() && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    worker_signal.cancel();
    let outcome = worker.join().expect("the workflow thread should join");
    assert!(
        started_marker.exists(),
        "the fake Kuna process should start"
    );
    let error = outcome.expect_err("caller cancellation should stop Kuna");
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    Ok(())
}

#[test]
fn preserves_provider_exit_output_and_reports_a_missing_executable() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let failing_command = executable(
        directory.path(),
        "kuna-nonzero",
        "#!/bin/sh\nprintf 'partial output'\nprintf 'provider diagnostic' >&2\nexit 7\n",
    )?;
    let nonzero_error = configured_service(failing_command, 5_000, 5_000)
        .list(Some(&raw_path(&source)), &CancellationSignal::new())
        .expect_err("a nonzero Kuna exit must fail");
    assert!(matches!(
        nonzero_error.kind(),
        AnalysisErrorKind::ProviderAdapter(_)
    ));
    let captured = nonzero_error
        .captured_output()
        .expect("provider failures should retain bounded output");
    assert_eq!(captured.stdout, "partial output");
    assert_eq!(captured.stderr, "provider diagnostic");
    assert_eq!(captured.exit_code, Some(Some(7)));

    let missing_command = directory.path().join("missing-kuna");
    let missing_error = configured_service(missing_command, 5_000, 5_000)
        .list(Some(&raw_path(&source)), &CancellationSignal::new())
        .expect_err("a missing caller-supplied executable must fail");
    assert!(matches!(
        missing_error.kind(),
        AnalysisErrorKind::ProviderAdapter(_)
    ));
    assert!(missing_error.captured_output().is_some());
    Ok(())
}
