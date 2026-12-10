//! `inspect_erlang_beam` through the shared service.
//!
//! Fake-provider cases follow `upstream:src/application/erlang/BeamService.test.ts`;
//! real-provider cases follow `upstream:tests/boundary/filesystem/erlangBeam.test.ts`.
//! Fixtures are shared with the parser tests in `rea-native`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::fs;
use std::path::Path;

use rea_application::erlang::beam::{BeamPort, BeamService, project_view, summarize_retained};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::erlang::beam::{ErlangBeam, InspectErlangBeamInput};
use rea_domain::error::{AnalysisError, AnalysisErrorKind, CallerLifetime};
use rea_domain::evidence::Evidence;
use rea_domain::providers::ProviderIdentity;
use rea_native::erlang::BeamProvider;
use rea_test_fixtures::erlang_beam::erlang_beam_fixture;
use serde_json::{Value, json};

/// Returns `report` for any admitted input and counts the calls.
struct FakeProvider {
    report: ErlangBeam,
    calls: Cell<usize>,
}

impl FakeProvider {
    fn new(report: ErlangBeam) -> Self {
        Self {
            report,
            calls: Cell::new(0),
        }
    }
}

impl BeamPort for &FakeProvider {
    fn identity(&self) -> ProviderIdentity {
        BeamProvider::IDENTITY
    }

    fn inspect(
        &self,
        _input: &InspectErlangBeamInput,
        _signal: &CancellationSignal,
    ) -> Result<ErlangBeam, AnalysisError> {
        self.calls.set(self.calls.get() + 1);
        Ok(self.report.clone())
    }
}

fn real_run(arguments: &Value, signal: &CancellationSignal) -> Result<Evidence, AnalysisError> {
    BeamService::new(BeamProvider).inspect(Some(arguments), signal)
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

/// The provider's report for a fixture file written to `dir`.
fn fixture_report(dir: &Path) -> (String, ErlangBeam) {
    let path = write(dir, "app.beam", &erlang_beam_fixture("beam_fixture"));
    let report = BeamProvider
        .inspect(
            &InspectErlangBeamInput::new(path.clone()),
            &CancellationSignal::new(),
        )
        .unwrap();
    (path, report)
}

fn projected(error: &AnalysisError) -> Value {
    error.project(CallerLifetime::Invocation).to_value()
}

#[test]
fn retained_summary_and_pages_are_linked_and_do_not_reopen_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let (path, report) = fixture_report(dir.path());
    let provider = FakeProvider::new(report);
    let signal = CancellationSignal::new();
    let summary = BeamService::new(&provider)
        .inspect_summary(Some(&json!({"path": path})), &signal)
        .unwrap();
    fs::write(&path, b"changed after inspection").unwrap();
    assert_eq!(provider.calls.get(), 1);
    summary.parent.verify().unwrap();
    summary.view.verify().unwrap();
    assert_eq!(summary.view.operation, "inspect_analysis_view");
    assert_eq!(
        summary.view.evidence_links.as_slice(),
        &[summary.parent.evidence_id]
    );
    assert_eq!(
        summary.view.normalized_result["summary"]["module"],
        "beam_fixture"
    );
    let mut result = summary.view.normalized_result.clone();
    let digest = result
        .as_object_mut()
        .unwrap()
        .remove("view_digest")
        .unwrap();
    assert_eq!(
        digest,
        rea_domain::json::canonical_digest(&result).to_string()
    );
    let page = project_view(
        &summary.parent,
        &json!({"kind":"beam", "collection":"atoms", "names":["beam_fixture"], "fields":["name"]}),
        &signal,
    )
    .unwrap();
    page.verify().unwrap();
    assert_eq!(
        page.evidence_links.as_slice(),
        &[summary.parent.evidence_id]
    );
    assert_eq!(
        page.normalized_result["page"]["items"],
        json!([{"name":"beam_fixture", "source_index":0}])
    );
    assert_eq!(page.normalized_result["view"]["limit"], 64);
    assert_eq!(provider.calls.get(), 1);
    assert_eq!(
        summarize_retained(summary.parent.clone(), &signal)
            .unwrap()
            .view
            .normalized_result,
        summary.view.normalized_result
    );
}

#[test]
fn projection_rejects_invalid_input_and_preserves_parent_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (path, report) = fixture_report(dir.path());
    let signal = CancellationSignal::new();
    let provider = FakeProvider::new(report);
    let parent = BeamService::new(&provider)
        .inspect(Some(&json!({"path":path})), &signal)
        .unwrap();
    for selector in [
        json!({"kind":"summary", "extra":true}),
        json!({"kind":"beam", "collection":"atoms", "fields":["bad"]}),
    ] {
        assert!(matches!(
            project_view(&parent, &selector, &signal)
                .unwrap_err()
                .kind(),
            AnalysisErrorKind::Input(_)
        ));
    }
    let mut tampered = parent.clone();
    tampered.normalized_result["module"] = json!("tampered");
    assert!(matches!(
        project_view(&tampered, &json!({"kind":"summary"}), &signal)
            .unwrap_err()
            .kind(),
        AnalysisErrorKind::Input(_)
    ));
    let error = summarize_retained(tampered.clone(), &signal).unwrap_err();
    assert_eq!(
        error.partial_observation(),
        Some(&serde_json::to_value(tampered).unwrap())
    );
    signal.cancel();
    assert!(matches!(
        project_view(&parent, &json!({"kind":"summary"}), &signal)
            .unwrap_err()
            .kind(),
        AnalysisErrorKind::Cancelled(_)
    ));
    let error = summarize_retained(parent.clone(), &signal).unwrap_err();
    assert_eq!(
        error.partial_observation(),
        Some(&serde_json::to_value(parent).unwrap())
    );
}

#[test]
fn rejects_a_relative_path_and_extra_arguments_before_reading() {
    let dir = tempfile::tempdir().unwrap();
    let (_, report) = fixture_report(dir.path());
    let provider = FakeProvider::new(report);
    let service = BeamService::new(&provider);
    let signal = CancellationSignal::new();

    let relative = service
        .inspect(Some(&json!({ "path": "app.beam" })), &signal)
        .unwrap_err();
    let extra = service
        .inspect(
            Some(&json!({ "path": "/artifacts/app.beam", "extra": true })),
            &signal,
        )
        .unwrap_err();

    assert!(matches!(relative.kind(), AnalysisErrorKind::Input(_)));
    assert!(matches!(extra.kind(), AnalysisErrorKind::Input(_)));
    assert_eq!(provider.calls.get(), 0);
}

#[test]
fn records_the_artifact_path_and_the_form_range_as_locations() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = erlang_beam_fixture("beam_fixture");
    let path = write(dir.path(), "app.beam", &bytes);

    let evidence = real_run(&json!({ "path": path }), &CancellationSignal::new()).unwrap();
    let value = serde_json::to_value(&evidence).unwrap();

    assert_eq!(value["operation"], "inspect_erlang_beam");
    assert_eq!(value["confidence"], "observed");
    assert_eq!(value["subject"]["format"], "file");
    assert_eq!(value["normalized_result"]["module"], "beam_fixture");
    assert_eq!(
        value["locations"],
        json!([
            { "kind": "artifact-path", "path": path },
            { "kind": "file-offset-range", "start": 0, "end": bytes.len() }
        ])
    );
}

#[test]
fn refuses_a_cancelled_signal_before_reading() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "app.beam", &erlang_beam_fixture("beam_fixture"));
    let signal = CancellationSignal::new();
    signal.cancel();

    let error = real_run(&json!({ "path": path }), &signal).unwrap_err();

    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
}

#[test]
fn rejects_provider_output_that_disagrees_with_the_admitted_input() {
    let dir = tempfile::tempdir().unwrap();
    let (path, report) = fixture_report(dir.path());
    let mut other_path = report.clone();
    other_path.artifact.path = "/elsewhere/app.beam".into();
    let mut form_past_artifact = report.clone();
    form_past_artifact.form.location.bytes = report.artifact.bytes + 1;
    let mut too_many_chunks = report.clone();
    too_many_chunks.coverage.examined_chunks = 1_000;

    for (case, tampered) in [
        ("other path", other_path),
        ("form past artifact", form_past_artifact),
        ("chunks over budget", too_many_chunks),
    ] {
        let provider = FakeProvider::new(tampered);
        let error = BeamService::new(&provider)
            .inspect(Some(&json!({ "path": path })), &CancellationSignal::new())
            .unwrap_err();
        assert!(
            matches!(error.kind(), AnalysisErrorKind::Output(_)),
            "{case}: {error:?}"
        );
    }
}

#[test]
fn returns_typed_resource_failures_for_caller_selected_budgets() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "app.beam", &erlang_beam_fixture("beam_fixture"));
    let signal = CancellationSignal::new();

    let too_small = real_run(&json!({ "path": path, "max_file_bytes": 16 }), &signal);
    let too_many_chunks = real_run(&json!({ "path": path, "max_chunks": 1 }), &signal);

    assert!(matches!(
        too_small.unwrap_err().kind(),
        AnalysisErrorKind::ResourceConstraint(_)
    ));
    assert!(matches!(
        too_many_chunks.unwrap_err().kind(),
        AnalysisErrorKind::ResourceConstraint(_)
    ));
}

#[test]
fn reports_a_non_beam_file_as_a_caller_input_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "app.beam", b"not a beam file at all");

    let error = real_run(&json!({ "path": path }), &CancellationSignal::new()).unwrap_err();

    assert!(matches!(error.kind(), AnalysisErrorKind::Input(_)));
    let projected = projected(&error);
    assert_eq!(projected["details"]["operation"], "inspect_erlang_beam");
    let issues = projected["details"]["issues"].as_array().unwrap();
    assert_eq!(issues.len(), 1, "{projected}");
    assert_eq!(issues[0]["path"], json!(["path"]));
    assert_eq!(issues[0]["reason"], "invalid_format", "{projected}");
}
