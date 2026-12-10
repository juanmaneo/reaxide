//! The public Kuna decompile workflow through caller-supplied local executables.

#![cfg(unix)]
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use rea_application::kuna::decompile::KunaDecompileService;
use rea_config::KunaSettings;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::AnalysisErrorKind;
use serde_json::{Value, json};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

mod support;

use support::executable;

fn configured_service(command: PathBuf, timeout_ms: u64) -> KunaDecompileService {
    KunaDecompileService::new(KunaSettings {
        command,
        timeout_ms,
        project_timeout_ms: 1_800_000,
    })
}

fn run(service: &KunaDecompileService, path: &Path, signal: &CancellationSignal) -> Value {
    let raw = json!({
        "path": path.to_str().expect("temporary path should be UTF-8"),
        "address": "0x401000",
    });
    serde_json::to_value(
        service
            .decompile(Some(&raw), signal)
            .expect("the Kuna workflow should complete"),
    )
    .expect("Evidence should serialize")
}

fn fixture_rounds() -> TestResult<()> {
    for _ in 0..20 {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("sample.bin");
        fs::write(&source, b"target")?;
        let command = executable(
            directory.path(),
            "kuna",
            "#!/bin/sh\nprintf 'concurrent\\n'\n",
        )?;
        let evidence = run(
            &configured_service(command, 5_000),
            &source,
            &CancellationSignal::new(),
        );
        assert_eq!(
            evidence["normalized_result"]["pseudocode"], "concurrent\n",
            "each concurrent fixture should execute successfully"
        );
    }
    Ok(())
}

#[test]
fn concurrent_fixture_creation_and_decompilation_succeeds() {
    let workers: Vec<_> = (0..8)
        .map(|_| {
            thread::spawn(|| fixture_rounds().expect("concurrent fixture rounds should succeed"))
        })
        .collect();
    for worker in workers {
        worker.join().expect("fixture worker should not panic");
    }
}

#[test]
fn decompiles_one_function_and_binds_source_digest_and_provider_provenance() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    let source_bytes = b"target bytes";
    fs::write(&source, source_bytes)?;
    let command = executable(
        directory.path(),
        "kuna-success",
        "#!/bin/sh\nset -eu\n[ \"$1\" = decompile ]\n[ \"$3\" = 0x401000 ]\n[ \"$4\" = --addr ]\n[ \"$(cat \"$2\")\" = 'target bytes' ]\nprintf 'int answer(void) { return 42; }\\n'\nprintf 'provider note\\n' >&2\n",
    )?;

    let evidence = run(
        &configured_service(command, 1_000),
        &source,
        &CancellationSignal::new(),
    );
    let parsed: rea_domain::evidence::Evidence = serde_json::from_value(evidence.clone())?;
    parsed.verify()?;

    assert_eq!(evidence["operation"], "decompile_function");
    assert_eq!(evidence["provider"]["id"], "kuna");
    assert_eq!(evidence["parameters"]["address"], "0x401000");
    assert_eq!(
        evidence["normalized_result"]["pseudocode"],
        "int answer(void) { return 42; }\n"
    );
    assert_eq!(
        evidence["subject"]["digest"]["sha256"],
        serde_json::to_value(Sha256Digest::of(source_bytes))?
    );
    assert_eq!(evidence["limitations"].as_array().map(Vec::len), Some(1));
    Ok(())
}

#[test]
fn accepts_decimal_and_bounded_hexadecimal_function_addresses() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-addresses",
        "#!/bin/sh\nprintf '%s' \"$3\"\n",
    )?;
    let service_under_test = configured_service(command, 1_000);

    for (address, expected) in [
        (json!("4198400"), "4198400"),
        (json!("0x401000"), "0x401000"),
        (json!("0X401000"), "0X401000"),
        (json!(u64::MAX), "18446744073709551615"),
        (json!(4_198_400), "4198400"),
    ] {
        let raw = json!({
            "path": source.to_str().expect("temporary path should be UTF-8"),
            "address": address,
        });
        let evidence = service_under_test.decompile(Some(&raw), &CancellationSignal::new())?;
        let value = serde_json::to_value(evidence)?;
        assert_eq!(value["parameters"]["address"], expected);
        assert_eq!(value["normalized_result"]["pseudocode"], expected);
    }
    Ok(())
}

#[test]
fn refuses_invalid_and_out_of_range_addresses_before_invoking_kuna() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-invalid-address",
        "#!/bin/sh\nexit 7\n",
    )?;
    let service_under_test = configured_service(command, 1_000);

    for address in ["0x", "-1", "18446744073709551616", "0x10000000000000000"] {
        let raw = json!({
            "path": source.to_str().expect("temporary path should be UTF-8"),
            "address": address,
        });
        let error = service_under_test
            .decompile(Some(&raw), &CancellationSignal::new())
            .expect_err("invalid function addresses must be rejected before process launch");
        assert!(
            matches!(error.kind(), AnalysisErrorKind::Input(_)),
            "address {address} should be a typed input error, got {:?}",
            error.kind()
        );
    }
    Ok(())
}

#[test]
fn refuses_a_missing_kuna_executable_as_a_provider_failure() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let service = configured_service(directory.path().join("missing-kuna"), 1_000);
    let raw = json!({"path": source, "address": "0x401000"});

    let error = service
        .decompile(Some(&raw), &CancellationSignal::new())
        .expect_err("a missing caller-supplied executable must fail");

    assert!(matches!(
        error.kind(),
        AnalysisErrorKind::ProviderAdapter(_)
    ));
    assert!(error.captured_output().is_some());
    Ok(())
}

#[test]
fn retains_bounded_stdout_and_stderr_when_kuna_exits_unsuccessfully() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-failure",
        "#!/bin/sh\nprintf 'partial result'\nprintf 'diagnostic' >&2\nexit 7\n",
    )?;
    let raw = json!({"path": source, "address": "0x401000"});

    let error = configured_service(command, 5_000)
        .decompile(Some(&raw), &CancellationSignal::new())
        .expect_err("a nonzero Kuna exit must fail");
    let captured = error
        .captured_output()
        .expect("provider failure should retain captured output");

    assert!(matches!(
        error.kind(),
        AnalysisErrorKind::ProviderAdapter(_)
    ));
    assert_eq!(captured.stdout, "partial result");
    assert_eq!(captured.stderr, "diagnostic");
    assert_eq!(captured.exit_code, Some(Some(7)));
    Ok(())
}

#[test]
fn terminates_kuna_when_output_exceeds_the_shared_retention_limit() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(
        directory.path(),
        "kuna-output-limit",
        "#!/bin/sh\ndd if=/dev/zero bs=16777217 count=1 2>/dev/null\n",
    )?;
    let raw = json!({"path": source, "address": "0x401000"});

    // Keep the deadline well beyond the expected write so host load cannot turn
    // this output-limit assertion into a timeout assertion.
    let error = configured_service(command, 30_000)
        .decompile(Some(&raw), &CancellationSignal::new())
        .expect_err("output beyond the configured retention budget must fail");

    assert!(
        matches!(error.kind(), AnalysisErrorKind::ResourceConstraint(_)),
        "expected output overflow, got {:?}",
        error.kind()
    );
    assert!(
        error
            .captured_output()
            .is_some_and(|captured| captured.truncated),
        "output overflow should retain truncation evidence; kind: {:?}, captured: {:?}",
        error.kind(),
        error.captured_output()
    );
    Ok(())
}

#[test]
fn kills_the_kuna_process_group_when_the_deadline_expires() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(directory.path(), "kuna-timeout", "#!/bin/sh\nsleep 30\n")?;
    let raw = json!({"path": source, "address": "0x401000"});

    let error = configured_service(command, 40)
        .decompile(Some(&raw), &CancellationSignal::new())
        .expect_err("the configured Kuna deadline must be enforced");

    assert!(matches!(error.kind(), AnalysisErrorKind::Timeout(_)));
    assert!(
        error
            .captured_output()
            .is_some_and(|captured| captured.exit_code == Some(None))
    );
    Ok(())
}

#[test]
fn kills_the_kuna_process_group_when_the_caller_cancels() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("sample.bin");
    fs::write(&source, b"target")?;
    let command = executable(directory.path(), "kuna-cancel", "#!/bin/sh\nsleep 30\n")?;
    let service_under_test = configured_service(command, 5_000);
    let path = source.clone();
    let signal = CancellationSignal::new();
    let worker_signal = signal.clone();
    let worker = thread::spawn(move || {
        let raw = json!({
            "path": path.to_str().expect("temporary path should be UTF-8"),
            "address": "0x401000",
        });
        service_under_test.decompile(Some(&raw), &worker_signal)
    });
    thread::sleep(Duration::from_millis(40));
    signal.cancel();
    let error = worker
        .join()
        .expect("decompile worker should join")
        .expect_err("caller cancellation must stop the Kuna process");

    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    Ok(())
}
