//! `inspect_native_exports` through the shared application service.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::cell::Cell;

use rea_application::binary_diagnostics::native_exports::{
    NativeExportsPort, NativeExportsService, RetainedNativeExportsSummary, project_view,
    summarize_retained,
};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::evidence::{Evidence, EvidenceObservation};
use rea_domain::json::canonical_digest;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::native_exports::{
    ElfExport, InspectNativeExportsInput, NativeExports, NativeExportsCoverage,
    NativeExportsCoverageStatus, PeExport,
};
use rea_domain::providers::{ProviderIdentity, ProviderIdentity as Identity};
use serde_json::{Map, Value, json};

const PATH: &str = "/fixtures/library";
const TEST_PROVIDER: Identity = ProviderIdentity {
    id: "test-native-exports",
    name: "Test native exports",
    version: "1",
};

fn artifact() -> InspectedArtifact {
    InspectedArtifact {
        path: PATH.to_owned(),
        sha256: Sha256Digest::of(b"fixture"),
        bytes: 128,
    }
}

fn pe_report() -> NativeExports {
    NativeExports::Pe {
        artifact: artifact(),
        architecture: "amd64".to_owned(),
        bits: 64,
        export_directory: Some(rea_domain::native::native_exports::PeExportDirectory {
            rva: 4096,
            size: 40,
            dll_name: Some("library.dll".to_owned()),
            ordinal_base: 1,
            timestamp: 0,
        }),
        exports: vec![PeExport {
            name: Some("entry".to_owned()),
            ordinal: 1,
            address: Some("0x140001000".to_owned()),
            forwarder: None,
        }],
        coverage: NativeExportsCoverage {
            status: NativeExportsCoverageStatus::Complete,
            reason: None,
            examined_entries: 1,
            exports: 1,
        },
        issues: vec![],
        limitations: vec!["Static export inventory only.".to_owned()],
    }
}

fn elf_report() -> NativeExports {
    NativeExports::Elf {
        artifact: artifact(),
        architecture: "amd64".to_owned(),
        bits: 64,
        byte_order: "little".to_owned(),
        exports: vec![ElfExport {
            name: "entry".to_owned(),
            name_bytes_base64: None,
            name_utf8_decodable: true,
            value: "0x1000".to_owned(),
            size: "8".to_owned(),
            symbol_type: "function".to_owned(),
            binding: "global".to_owned(),
            visibility: "default".to_owned(),
            version: None,
        }],
        coverage: NativeExportsCoverage {
            status: NativeExportsCoverageStatus::Complete,
            reason: None,
            examined_entries: 1,
            exports: 1,
        },
        issues: vec![],
        limitations: vec!["Static export inventory only.".to_owned()],
    }
}

struct FakeProvider {
    report: NativeExports,
    calls: Cell<usize>,
    cancel_after_inspect: bool,
}

impl NativeExportsPort for &FakeProvider {
    fn identity(&self) -> ProviderIdentity {
        TEST_PROVIDER
    }

    fn inspect(
        &self,
        _input: &InspectNativeExportsInput,
        signal: &CancellationSignal,
    ) -> Result<NativeExports, AnalysisError> {
        self.calls.set(self.calls.get() + 1);
        if self.cancel_after_inspect {
            signal.cancel();
        }
        Ok(self.report.clone())
    }
}

fn run(provider: &FakeProvider, arguments: &Value) -> Result<Evidence, AnalysisError> {
    NativeExportsService::new(provider).inspect(Some(arguments), &CancellationSignal::new())
}

#[test]
fn records_pe_evidence_with_provider_identity_and_source_provenance() {
    let provider = FakeProvider {
        report: pe_report(),
        calls: Cell::new(0),
        cancel_after_inspect: false,
    };
    let evidence =
        run(&provider, &json!({"path": PATH})).expect("valid PE output should produce Evidence");
    evidence.verify().expect("Evidence should verify");
    let value = serde_json::to_value(evidence).expect("Evidence should serialize");
    assert_eq!(value["operation"], "inspect_native_exports");
    assert_eq!(value["provider"]["id"], TEST_PROVIDER.id);
    assert_eq!(value["subject"]["format"], "pe");
    assert_eq!(value["subject"]["architecture"], "x86_64");
    assert_eq!(
        value["locations"],
        json!([{"kind":"artifact-path", "path":PATH}])
    );
    assert_eq!(
        value["limitations"],
        json!(["Static export inventory only."])
    );
}

#[test]
fn records_valid_elf_exports() {
    let provider = FakeProvider {
        report: elf_report(),
        calls: Cell::new(0),
        cancel_after_inspect: false,
    };
    let evidence =
        run(&provider, &json!({"path": PATH})).expect("valid ELF output should produce Evidence");
    let value = serde_json::to_value(evidence).expect("Evidence should serialize");
    assert_eq!(value["subject"]["format"], "elf");
    assert_eq!(value["normalized_result"]["format"], "elf");
}

#[test]
fn rejects_non_absolute_or_non_strict_input_before_provider_call() {
    let provider = FakeProvider {
        report: pe_report(),
        calls: Cell::new(0),
        cancel_after_inspect: false,
    };
    let relative =
        run(&provider, &json!({"path":"library"})).expect_err("relative path should fail");
    let extra = run(&provider, &json!({"path":PATH, "detail":"summary"}))
        .expect_err("unknown field should fail");
    assert!(matches!(relative.kind(), AnalysisErrorKind::Input(_)));
    assert!(matches!(extra.kind(), AnalysisErrorKind::Input(_)));
    assert_eq!(
        provider.calls.get(),
        0,
        "invalid inputs should not reach provider"
    );
}

#[test]
fn cancelled_signal_prevents_provider_call() {
    let provider = FakeProvider {
        report: pe_report(),
        calls: Cell::new(0),
        cancel_after_inspect: false,
    };
    let signal = CancellationSignal::new();
    signal.cancel();
    let error = NativeExportsService::new(&provider)
        .inspect(Some(&json!({"path":PATH})), &signal)
        .expect_err("cancelled inspection should fail");
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    assert_eq!(
        provider.calls.get(),
        0,
        "cancelled input should not reach provider"
    );
}

#[test]
fn rejects_changed_identity_over_budget_and_bad_coverage() {
    let mut changed_path = pe_report();
    if let NativeExports::Pe { artifact, .. } = &mut changed_path {
        artifact.path = "/other".to_owned();
    }
    let mut bad_coverage = pe_report();
    if let NativeExports::Pe { coverage, .. } = &mut bad_coverage {
        coverage.exports = 2;
    }
    let mut oversized = pe_report();
    if let NativeExports::Pe { artifact, .. } = &mut oversized {
        artifact.bytes = 129;
    }
    for report in [changed_path, bad_coverage, oversized] {
        let provider = FakeProvider {
            report,
            calls: Cell::new(0),
            cancel_after_inspect: false,
        };
        let error = run(&provider, &json!({"path":PATH, "max_file_bytes":128}))
            .expect_err("malformed provider output should be rejected");
        assert!(matches!(error.kind(), AnalysisErrorKind::Output(_)));
    }
}

#[test]
fn rejects_elf_cross_field_inconsistency() {
    let mut report = elf_report();
    if let NativeExports::Elf { byte_order, .. } = &mut report {
        *byte_order = "middle".to_owned();
    }
    let provider = FakeProvider {
        report,
        calls: Cell::new(0),
        cancel_after_inspect: false,
    };
    let error =
        run(&provider, &json!({"path":PATH})).expect_err("invalid ELF metadata should be rejected");
    assert!(matches!(error.kind(), AnalysisErrorKind::Output(_)));
}

#[test]
fn preserves_completed_evidence_when_provider_cancels_late() {
    let provider = FakeProvider {
        report: pe_report(),
        calls: Cell::new(0),
        cancel_after_inspect: true,
    };
    let error =
        run(&provider, &json!({"path":PATH})).expect_err("late cancellation should be reported");
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    let observation = error
        .partial_observation()
        .expect("completed evidence should be retained");
    assert_eq!(observation["operation"], "inspect_native_exports");
}

fn assert_output_rejected(report: NativeExports, label: &str) {
    let provider = FakeProvider {
        report,
        calls: Cell::new(0),
        cancel_after_inspect: false,
    };
    let error = run(&provider, &json!({"path": PATH}))
        .expect_err(&format!("{label} should be rejected before Evidence"));
    assert!(
        matches!(error.kind(), AnalysisErrorKind::Output(_)),
        "{label} should be an output error"
    );
}

fn pe_with_export(mutate: impl FnOnce(&mut PeExport)) -> NativeExports {
    let mut report = pe_report();
    if let NativeExports::Pe { exports, .. } = &mut report {
        mutate(&mut exports[0]);
    }
    report
}

fn elf_with_export(mutate: impl FnOnce(&mut ElfExport)) -> NativeExports {
    let mut report = elf_report();
    if let NativeExports::Elf { exports, .. } = &mut report {
        mutate(&mut exports[0]);
    }
    report
}

#[test]
fn accepts_upstream_coverage_counts_above_the_output_row_limit() {
    let mut report = elf_report();
    if let NativeExports::Elf { coverage, .. } = &mut report {
        coverage.examined_entries = u32::MAX;
    }
    let provider = FakeProvider {
        report,
        calls: Cell::new(0),
        cancel_after_inspect: false,
    };
    run(&provider, &json!({"path": PATH}))
        .expect("upstream bounds retained rows, not the examined-entry count");
}

#[test]
fn rejects_malformed_pe_rows() {
    assert_output_rejected(pe_with_export(|e| e.ordinal = 0), "ordinal below base");
    assert_output_rejected(pe_with_export(|e| e.ordinal = 2), "ordinal beyond entries");
    assert_output_rejected(
        pe_with_export(|e| e.address = Some("140001000".to_owned())),
        "address without 0x",
    );
    assert_output_rejected(
        pe_with_export(|e| e.forwarder = Some("OTHER.func".to_owned())),
        "address and forwarder together",
    );
    assert_output_rejected(
        pe_with_export(|e| e.name = Some(String::new())),
        "empty name",
    );
}

#[test]
fn rejects_pe_coverage_issue_and_directory_inconsistency() {
    let mut partial = pe_report();
    if let NativeExports::Pe { coverage, .. } = &mut partial {
        coverage.status = NativeExportsCoverageStatus::Partial;
    }
    assert_output_rejected(partial, "partial without issues or reason");

    let mut no_directory = pe_report();
    if let NativeExports::Pe {
        export_directory, ..
    } = &mut no_directory
    {
        *export_directory = None;
    }
    assert_output_rejected(no_directory, "rows without export directory");
}

#[test]
fn rejects_malformed_elf_rows() {
    assert_output_rejected(elf_with_export(|e| e.name.clear()), "empty name");
    assert_output_rejected(
        elf_with_export(|e| e.value = "4096".to_owned()),
        "non-hex value",
    );
    assert_output_rejected(elf_with_export(|e| e.size = "-8".to_owned()), "signed size");
    assert_output_rejected(
        elf_with_export(|e| e.binding = "local".to_owned()),
        "unknown binding",
    );
    assert_output_rejected(
        elf_with_export(|e| e.name_bytes_base64 = Some("Y2Fmw6k=".to_owned())),
        "base64 not matching name",
    );
}

#[test]
fn elf_unsupported_coverage_requires_reason_and_no_rows() {
    let mut report = elf_report();
    if let NativeExports::Elf {
        exports, coverage, ..
    } = &mut report
    {
        exports.clear();
        coverage.status = NativeExportsCoverageStatus::Unsupported;
        coverage.reason = Some("No dynamic symbol table.".to_owned());
        coverage.examined_entries = 0;
        coverage.exports = 0;
    }
    let provider = FakeProvider {
        report: report.clone(),
        calls: Cell::new(0),
        cancel_after_inspect: false,
    };
    run(&provider, &json!({"path": PATH}))
        .expect("unsupported coverage with reason should produce Evidence")
        .verify()
        .expect("Evidence should verify");
    if let NativeExports::Elf { coverage, .. } = &mut report {
        coverage.reason = None;
    }
    assert_output_rejected(report, "unsupported coverage without reason");
}

#[test]
fn evidence_records_admitted_parameters_and_artifact_digest() {
    let provider = FakeProvider {
        report: pe_report(),
        calls: Cell::new(0),
        cancel_after_inspect: false,
    };
    let evidence = run(&provider, &json!({"path": PATH, "max_file_bytes": 128}))
        .expect("valid PE output should produce Evidence");
    let value = serde_json::to_value(&evidence).expect("Evidence should serialize");
    assert_eq!(value["parameters"]["path"], PATH);
    assert_eq!(value["parameters"]["max_file_bytes"], 128);
    assert_eq!(value["provider"]["version"], TEST_PROVIDER.version);
    assert_eq!(
        value["subject"]["digest"]["sha256"],
        serde_json::to_value(Sha256Digest::of(b"fixture")).expect("digest serializes")
    );
}

fn fake(report: NativeExports) -> FakeProvider {
    FakeProvider {
        report,
        calls: Cell::new(0),
        cancel_after_inspect: false,
    }
}

fn summarize(provider: &FakeProvider) -> RetainedNativeExportsSummary {
    NativeExportsService::new(provider)
        .inspect_summary(Some(&json!({"path": PATH})), &CancellationSignal::new())
        .expect("valid output should produce retained summary Evidence")
}

fn project(parent: &Evidence, view: &Value) -> Result<Evidence, AnalysisError> {
    project_view(parent, view, &CancellationSignal::new())
}

#[test]
fn summary_links_a_summary_view_to_one_complete_parent() {
    let provider = fake(pe_report());
    let summary = summarize(&provider);
    assert_eq!(provider.calls.get(), 1, "the provider should run only once");
    summary
        .parent
        .verify()
        .expect("parent Evidence should verify");
    summary.view.verify().expect("view Evidence should verify");
    assert_eq!(summary.parent.operation, "inspect_native_exports");
    assert_eq!(summary.view.operation, "inspect_analysis_view");
    assert_eq!(
        summary.view.evidence_links.as_slice(),
        &[summary.parent.evidence_id],
        "the summary view should link its complete parent"
    );
    let result = &summary.view.normalized_result;
    assert_eq!(result["kind"], "summary");
    assert_eq!(
        result["parent_evidence_id"],
        summary.parent.evidence_id.to_string()
    );
    assert_eq!(result["summary"]["format"], "pe");
    assert_eq!(result["summary"]["export_count"], 1);
    assert_eq!(result["coverage"]["total"], 1);
}

#[test]
fn summary_view_digest_seals_the_projected_result() {
    let summary = summarize(&fake(pe_report()));
    let mut result = summary.view.normalized_result.clone();
    let digest = result
        .as_object_mut()
        .expect("projection is an object")
        .remove("view_digest")
        .expect("projection carries a view_digest");
    assert_eq!(digest, canonical_digest(&result).to_string());
}

#[test]
fn summary_reports_the_elf_format_in_the_linked_view() {
    let summary = summarize(&fake(elf_report()));
    assert_eq!(summary.view.normalized_result["summary"]["format"], "elf");
}

#[test]
fn projection_returns_matching_rows_as_a_linked_view_of_the_retained_parent() {
    let summary = summarize(&fake(pe_report()));
    let view = project(
        &summary.parent,
        &json!({"kind": "native-exports", "collection": "exports", "names": ["entry"], "fields": ["name"]}),
    )
    .expect("valid selector should produce a projection");
    view.verify().expect("projection Evidence should verify");
    assert_eq!(view.operation, "inspect_analysis_view");
    assert_eq!(
        view.evidence_links.as_slice(),
        &[summary.parent.evidence_id],
        "the projection should link its complete parent"
    );
    let result = &view.normalized_result;
    assert_eq!(result["kind"], "native-exports");
    assert_eq!(
        result["items"],
        json!([{"name": "entry", "source_index": 0}])
    );
    assert_eq!(result["coverage"]["total"], 1);
    summary
        .parent
        .verify()
        .expect("the retained parent should still verify");
}

#[test]
fn different_selectors_produce_different_view_digests() {
    let summary = summarize(&fake(pe_report()));
    let all = project(
        &summary.parent,
        &json!({"kind": "native-exports", "collection": "exports"}),
    )
    .expect("full page should project");
    let none = project(
        &summary.parent,
        &json!({"kind": "native-exports", "collection": "exports", "names": []}),
    )
    .expect("empty name selection should project");
    assert_eq!(none.normalized_result["items"], json!([]));
    assert_ne!(
        all.normalized_result["view_digest"],
        none.normalized_result["view_digest"]
    );
}

#[test]
fn projection_rejects_invalid_selectors_and_foreign_parents() {
    let summary = summarize(&fake(pe_report()));
    for selector in [
        json!({"kind": "bogus"}),
        json!({"kind": "summary", "extra": true}),
        json!({"kind": "native-exports", "collection": "exports", "fields": ["value"]}),
    ] {
        let error =
            project(&summary.parent, &selector).expect_err("invalid selector should be rejected");
        assert!(
            matches!(error.kind(), AnalysisErrorKind::Input(_)),
            "{selector} should be an input error"
        );
    }
    let foreign = Evidence::create(
        None,
        &TEST_PROVIDER.to_evidence_provider(),
        EvidenceObservation::new("inspect_byte_entropy", Map::new(), json!({})),
    )
    .expect("foreign Evidence should build");
    let error = project(&foreign, &json!({"kind": "summary"}))
        .expect_err("a foreign parent should be rejected");
    assert!(matches!(error.kind(), AnalysisErrorKind::Input(_)));
}

#[test]
fn projection_rejects_a_retained_parent_without_a_native_export_report() {
    let parent = Evidence::create(
        None,
        &TEST_PROVIDER.to_evidence_provider(),
        EvidenceObservation::new("inspect_native_exports", Map::new(), json!({})),
    )
    .expect("malformed Evidence should build");
    let error = project(&parent, &json!({"kind": "summary"}))
        .expect_err("a parent without a report should be rejected");
    assert!(matches!(error.kind(), AnalysisErrorKind::Input(_)));
}

#[test]
fn cancelled_projection_is_refused_before_building_evidence() {
    let summary = summarize(&fake(pe_report()));
    let signal = CancellationSignal::new();
    signal.cancel();
    let error = project_view(&summary.parent, &json!({"kind": "summary"}), &signal)
        .expect_err("a cancelled projection should fail");
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
}

#[test]
fn cancellation_after_the_parent_is_built_keeps_the_complete_parent() {
    let parent = summarize(&fake(pe_report())).parent;
    let signal = CancellationSignal::new();
    signal.cancel();
    let error = summarize_retained(parent.clone(), &signal)
        .expect_err("cancellation before the view is built should be reported");
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    let observation = error
        .partial_observation()
        .expect("the complete parent should be retained as the partial observation");
    assert_eq!(
        observation,
        &serde_json::to_value(&parent).expect("parent serializes"),
        "the complete parent should be retained"
    );
}

#[test]
fn cancellation_racing_the_view_retains_the_parent_and_any_completed_view() {
    let parent = summarize(&fake(pe_report())).parent;
    let parent_value = serde_json::to_value(&parent).expect("parent serializes");
    for _ in 0..500 {
        let signal = CancellationSignal::new();
        let result = std::thread::scope(|scope| {
            let canceller = signal.clone();
            scope.spawn(move || canceller.cancel());
            summarize_retained(parent.clone(), &signal)
        });
        match result {
            Ok(summary) => summary.view.verify().expect("view Evidence should verify"),
            Err(error) => {
                assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
                let observation = error
                    .partial_observation()
                    .expect("the complete parent should always be retained");
                if let Some(view) = observation.get("view") {
                    assert_eq!(
                        observation["parent"], parent_value,
                        "the complete parent should accompany the view"
                    );
                    let evidence: Evidence = serde_json::from_value(view.clone())
                        .expect("the completed view should deserialize");
                    evidence.verify().expect("the completed view should verify");
                    assert_eq!(
                        evidence.evidence_links.as_slice(),
                        &[parent.evidence_id],
                        "the completed view should link the parent"
                    );
                } else {
                    assert_eq!(
                        observation, &parent_value,
                        "the complete parent should be retained when no view was completed"
                    );
                }
            }
        }
    }
}

#[test]
fn summarizing_a_retained_parent_matches_a_fresh_summary() {
    let fresh = summarize(&fake(pe_report()));
    let retained = summarize_retained(fresh.parent.clone(), &CancellationSignal::new())
        .expect("a retained parent should summarize");
    assert_eq!(retained.parent, fresh.parent);
    assert_eq!(
        retained.view.normalized_result,
        fresh.view.normalized_result
    );
}

#[test]
fn late_cancellation_during_summary_keeps_the_completed_parent() {
    let provider = FakeProvider {
        report: pe_report(),
        calls: Cell::new(0),
        cancel_after_inspect: true,
    };
    let signal = CancellationSignal::new();
    let error = NativeExportsService::new(&provider)
        .inspect_summary(Some(&json!({"path": PATH})), &signal)
        .expect_err("late cancellation should be reported");
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    let observation = error
        .partial_observation()
        .expect("completed parent Evidence should be retained");
    assert_eq!(observation["operation"], "inspect_native_exports");
    assert_eq!(provider.calls.get(), 1);
}
