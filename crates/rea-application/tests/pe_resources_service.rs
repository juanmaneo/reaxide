//! `inspect_pe_resources` through the shared application service.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

#[allow(dead_code, clippy::too_many_arguments)]
#[path = "../../rea-native/tests/pe_resources/fixture.rs"]
mod fixture;

use std::cell::Cell;

use fixture::pe_resource_fixture;
use rea_application::binary_diagnostics::pe_resources::{PeResourcesPort, PeResourcesService};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::evidence::Evidence;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_resources::{InspectPeResourcesInput, PeResources};
use rea_domain::providers::{PE_RESOURCES_PROVIDER, ProviderIdentity};
use rea_native::pe::parse_pe_resources;
use serde_json::{Value, json};

const PATH: &str = "/fixtures/example.exe";

fn report() -> PeResources {
    let fixture = pe_resource_fixture(false, None);
    let input = InspectPeResourcesInput::new(PATH);
    parse_pe_resources(
        &fixture.bytes,
        InspectedArtifact {
            path: PATH.to_owned(),
            sha256: Sha256Digest::of(&fixture.bytes),
            bytes: u32::try_from(fixture.bytes.len()).expect("fixture is bounded"),
        },
        &input,
        &CancellationSignal::new(),
    )
    .expect("fixture parses")
}

struct FakeProvider {
    report: PeResources,
    calls: Cell<usize>,
    cancel_after_inspect: bool,
}

impl FakeProvider {
    fn new(report: PeResources) -> Self {
        Self {
            report,
            calls: Cell::new(0),
            cancel_after_inspect: false,
        }
    }
}

impl PeResourcesPort for &FakeProvider {
    fn identity(&self) -> ProviderIdentity {
        PE_RESOURCES_PROVIDER
    }

    fn inspect(
        &self,
        _input: &InspectPeResourcesInput,
        signal: &CancellationSignal,
    ) -> Result<PeResources, AnalysisError> {
        self.calls.set(self.calls.get() + 1);
        if self.cancel_after_inspect {
            signal.cancel();
        }
        Ok(self.report.clone())
    }
}

fn fake_run(provider: &FakeProvider, arguments: &Value) -> Result<Evidence, AnalysisError> {
    PeResourcesService::new(provider).inspect(Some(arguments), &CancellationSignal::new())
}

#[test]
fn validates_absolute_strict_input_before_invoking_the_provider() {
    let provider = FakeProvider::new(report());
    let relative = fake_run(&provider, &json!({ "path": "example.exe" })).unwrap_err();
    let extra = fake_run(&provider, &json!({ "path": PATH, "detail": "summary" })).unwrap_err();
    assert!(matches!(relative.kind(), AnalysisErrorKind::Input(_)));
    assert!(matches!(extra.kind(), AnalysisErrorKind::Input(_)));
    assert_eq!(provider.calls.get(), 0);
}

#[test]
fn records_complete_resource_evidence_with_only_the_artifact_path_location() {
    let report = report();
    let provider = FakeProvider::new(report.clone());
    let evidence = fake_run(&provider, &json!({ "path": PATH })).unwrap();
    let value = serde_json::to_value(&evidence).unwrap();

    assert_eq!(value["operation"], "inspect_pe_resources");
    assert_eq!(value["confidence"], "observed");
    assert_eq!(value["provider"]["id"], PE_RESOURCES_PROVIDER.id);
    assert_eq!(value["subject"]["format"], "pe");
    assert_eq!(value["subject"]["architecture"], "x86");
    assert_eq!(
        value["locations"],
        json!([{ "kind": "artifact-path", "path": PATH }])
    );
    assert_eq!(
        value["normalized_result"],
        serde_json::to_value(&report).unwrap()
    );
}

#[test]
fn reports_architecture_only_for_direct_machines_with_matching_bitness() {
    for (machine, format, expected) in [
        (0x014c, "pe32", json!("x86")),
        (0x8664, "pe32-plus", json!("x86_64")),
        (0x01c0, "pe32", json!("arm")),
        (0x01c2, "pe32", json!("arm")),
        (0x01c4, "pe32", json!("arm")),
        (0xaa64, "pe32-plus", json!("arm64")),
        (0x8664, "pe32", Value::Null),
        (0x014c, "pe32-plus", Value::Null),
        (0xfd1d, "pe32-plus", Value::Null),
        (0x01f0, "pe32", Value::Null),
    ] {
        let mut report = report();
        report.machine = machine;
        report.format = format.to_owned();
        let evidence =
            fake_run(&FakeProvider::new(report), &json!({ "path": PATH })).expect("valid report");
        let value = serde_json::to_value(evidence).unwrap();
        assert_eq!(value["subject"]["architecture"], expected);
    }
}

#[test]
fn rejects_inconsistent_provider_reports_before_creating_evidence() {
    let mut bad_coverage = report();
    bad_coverage.coverage.resources = 99;
    let mut outside_range = report();
    outside_range.resources[0].payload.location.offset = outside_range.artifact.bytes;
    let mut bad_icon_reference = report();
    bad_icon_reference.icon_groups[0].images[0].candidate_resource_indices = vec![999];
    let mut bad_directory_path = report();
    bad_directory_path.directories[1].path.clear();

    for report in [
        bad_coverage,
        outside_range,
        bad_icon_reference,
        bad_directory_path,
    ] {
        let error = fake_run(&FakeProvider::new(report), &json!({ "path": PATH }))
            .expect_err("invalid provider output must be rejected");
        assert!(matches!(error.kind(), AnalysisErrorKind::Output(_)));
    }

    let mut wrong_path = report();
    wrong_path.artifact.path = "/other.exe".to_owned();
    let error = fake_run(&FakeProvider::new(wrong_path), &json!({ "path": PATH }))
        .expect_err("changed artifact identity must be rejected");
    assert!(matches!(error.kind(), AnalysisErrorKind::Output(_)));
}

#[test]
fn retains_completed_evidence_when_cancellation_arrives_after_provider_completion() {
    let report = report();
    let mut provider = FakeProvider::new(report.clone());
    provider.cancel_after_inspect = true;
    let error = fake_run(&provider, &json!({ "path": PATH })).unwrap_err();
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    let observation = error.partial_observation().expect("completed observation");
    let evidence: Evidence = serde_json::from_value(observation.clone()).unwrap();
    evidence.verify().unwrap();
    assert_eq!(observation["operation"], "inspect_pe_resources");
    assert_eq!(
        observation["normalized_result"],
        serde_json::to_value(report).unwrap()
    );
}
