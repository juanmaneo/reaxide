//! Public service workflow for Apple .ips crash reports.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

#[path = "../../rea-native/tests/apple_ips/fixture.rs"]
mod fixture;

use std::fs;

use rea_application::binary_diagnostics::apple_ips::AppleIpsService;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisErrorKind, CallerLifetime};
use rea_native::apple_ips::AppleIpsProvider;
use serde_json::{Value, json};

#[test]
fn records_report_crash_facts_and_artifact_provenance() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.ips");
    fs::write(&path, fixture::apple_ips_fixture()).unwrap();
    let path = path.to_str().unwrap();

    let evidence = AppleIpsService::new(AppleIpsProvider)
        .inspect(Some(&json!({"path": path})), &CancellationSignal::new())
        .unwrap();
    evidence.verify().unwrap();
    let value = serde_json::to_value(evidence).unwrap();

    assert_eq!(value["operation"], "inspect_apple_ips");
    assert_eq!(value["confidence"], "observed");
    assert_eq!(value["subject"]["format"], "file");
    assert_eq!(value["normalized_result"]["metadata"]["bug_type"], "309");
    assert_eq!(
        value["normalized_result"]["exception"]["type"],
        "EXC_BAD_ACCESS"
    );
    assert_eq!(
        value["normalized_result"]["threads"][0]["registers"][0]["value"]["decimal"],
        "9594637537912899908"
    );
    assert_eq!(
        value["normalized_result"]["images"][0]["uuid"],
        "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"
    );
    assert_eq!(value["locations"][0]["path"], path);
}

#[test]
fn reports_integer_text_budget_exhaustion_as_a_resource_constraint() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("report.ips");
    fs::write(&path, fixture::apple_ips_fixture()).unwrap();

    let error = AppleIpsService::new(AppleIpsProvider)
        .inspect(
            Some(&json!({"path": path.to_str().unwrap(), "max_integer_text_bytes": 1})),
            &CancellationSignal::new(),
        )
        .unwrap_err();

    assert!(matches!(
        error.kind(),
        AnalysisErrorKind::ResourceConstraint(_)
    ));
    let projected: Value = error.project(CallerLifetime::Invocation).to_value();
    assert_eq!(
        projected["details"]["reported_limits"]["boundary"],
        "integer_text"
    );
    assert_eq!(projected["details"]["reported_limits"]["maximum"], 1);
}
