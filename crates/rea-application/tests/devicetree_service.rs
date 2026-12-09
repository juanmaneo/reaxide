//! `inspect_devicetree` through the shared application service.

// Tests assert by panicking.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::cell::Cell;
use std::fs;

use rea_application::binary_diagnostics::devicetree::{DevicetreePort, DevicetreeService};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::evidence::Evidence;
use rea_domain::firmware::devicetree::{Devicetree, InspectDevicetreeInput};
use rea_domain::providers::{DEVICETREE_PROVIDER, ProviderIdentity};
use rea_native::devicetree::DevicetreeProvider;
use rea_test_fixtures::devicetree::{devicetree_fixture, sample_tree};
use serde_json::{Value, json};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

struct Context {
    _directory: tempfile::TempDir,
    path: String,
    report: Devicetree,
}

fn context() -> TestResult<Context> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("board.dtb");
    let bytes = devicetree_fixture(&sample_tree(), 17)?;
    fs::write(&path, &bytes)?;
    let selected = path.to_string_lossy().into_owned();
    let input = InspectDevicetreeInput::new(selected.clone());
    let report = DevicetreeProvider.inspect(&input, &CancellationSignal::new())?;
    assert_eq!(report.artifact.sha256, Sha256Digest::of(&bytes));
    Ok(Context {
        _directory: directory,
        path: selected,
        report,
    })
}

struct FakeProvider {
    report: Devicetree,
    calls: Cell<usize>,
    cancel_after_inspect: bool,
}

impl FakeProvider {
    fn new(report: Devicetree) -> Self {
        Self {
            report,
            calls: Cell::new(0),
            cancel_after_inspect: false,
        }
    }
}

impl DevicetreePort for &FakeProvider {
    fn identity(&self) -> ProviderIdentity {
        DEVICETREE_PROVIDER
    }

    fn inspect(
        &self,
        _input: &InspectDevicetreeInput,
        signal: &CancellationSignal,
    ) -> Result<Devicetree, AnalysisError> {
        self.calls.set(self.calls.get() + 1);
        if self.cancel_after_inspect {
            signal.cancel();
        }
        Ok(self.report.clone())
    }
}

fn run(
    provider: &FakeProvider,
    path: &str,
    signal: &CancellationSignal,
) -> Result<Evidence, AnalysisError> {
    let arguments = json!({"path": path});
    DevicetreeService::new(provider).inspect(Some(&arguments), signal)
}

#[test]
fn validates_raw_input_and_absolute_paths_before_invoking_the_provider() -> TestResult<()> {
    let context = context()?;
    let provider = FakeProvider::new(context.report.clone());
    let relative = run(&provider, "board.dtb", &CancellationSignal::new())
        .expect_err("relative paths must be refused");
    assert!(matches!(relative.kind(), AnalysisErrorKind::Input(_)));

    let extra_arguments = json!({"path": context.path, "detail": "summary"});
    let extra = DevicetreeService::new(&provider)
        .inspect(Some(&extra_arguments), &CancellationSignal::new())
        .expect_err("unported summary detail must be rejected, not ignored");
    assert!(matches!(extra.kind(), AnalysisErrorKind::Input(_)));
    assert_eq!(
        provider.calls.get(),
        0,
        "invalid input must not call a provider"
    );
    Ok(())
}

#[test]
fn records_complete_artifact_bound_evidence_and_default_budgets() -> TestResult<()> {
    let context = context()?;
    let provider = FakeProvider::new(context.report.clone());
    let evidence = run(&provider, &context.path, &CancellationSignal::new())
        .expect("a complete report should become Evidence");
    evidence.verify()?;
    let value = serde_json::to_value(&evidence)?;

    assert_eq!(value["operation"], "inspect_devicetree");
    assert_eq!(value["provider"]["id"], DEVICETREE_PROVIDER.id);
    assert_eq!(value["subject"]["format"], "file");
    assert_eq!(value["subject"]["architecture"], Value::Null);
    assert_eq!(value["parameters"]["path"], context.path);
    assert_eq!(value["parameters"]["max_file_bytes"], 4_194_304);
    assert_eq!(value["parameters"]["max_nodes"], 8_192);
    assert_eq!(value["parameters"]["max_properties"], 32_768);
    assert_eq!(value["parameters"]["max_depth"], 64);
    assert_eq!(value["normalized_result"]["coverage"]["status"], "complete");
    assert_eq!(value["normalized_result"]["summary"]["model"], "Test board");
    Ok(())
}

#[test]
fn rejects_provider_reports_with_changed_identity_bad_coverage_or_invalid_ranges() -> TestResult<()>
{
    let context = context()?;
    let mut changed_path = context.report.clone();
    changed_path.artifact.path = "/another/board.dtb".to_owned();
    let mut bad_coverage = context.report.clone();
    bad_coverage.coverage.examined_nodes = 1;
    let mut outside_property = context.report.clone();
    outside_property.nodes[0].properties[0].offset = outside_property.header.totalsize;
    let mut self_parent = context.report.clone();
    self_parent.nodes[0].parent = Some("/".to_owned());
    let mut uppercase_hex = context.report.clone();
    uppercase_hex.nodes[0].properties[0]
        .hex
        .replace_range(0..1, "A");

    for report in [
        changed_path,
        bad_coverage,
        outside_property,
        self_parent,
        uppercase_hex,
    ] {
        let provider = FakeProvider::new(report);
        let error = run(&provider, &context.path, &CancellationSignal::new())
            .expect_err("malformed provider output must be refused");
        assert!(matches!(error.kind(), AnalysisErrorKind::Output(_)));
    }
    Ok(())
}

#[test]
fn preserves_completed_evidence_if_cancellation_arrives_after_provider_output() -> TestResult<()> {
    let context = context()?;
    let mut provider = FakeProvider::new(context.report.clone());
    provider.cancel_after_inspect = true;

    let error = run(&provider, &context.path, &CancellationSignal::new())
        .expect_err("late cancellation must be reported");
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    let observation = error
        .partial_observation()
        .expect("completed report should be retained as a partial observation");
    let evidence: Evidence = serde_json::from_value(observation.clone())?;
    evidence.verify()?;
    assert_eq!(observation["operation"], "inspect_devicetree");
    assert_eq!(
        observation["normalized_result"]["coverage"]["examined_nodes"],
        5
    );
    Ok(())
}
