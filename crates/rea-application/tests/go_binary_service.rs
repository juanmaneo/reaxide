//! `inspect_go_binary` through the shared service and stable-read provider.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::cell::Cell;
#[cfg(target_os = "linux")]
use std::fs;

use rea_application::go::binary::{
    GoBinaryPort, GoBinaryService, project_view, summarize_retained,
};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::evidence::Evidence;
use rea_domain::go::{GoBuildInfo, GoBuildInfoEncoding, GoModuleMetadata, GoStringLocation};
use rea_domain::go_binary::{
    GoBinary, GoBinaryByteOrder, GoBinaryFormat, GoBinarySelectedSlice, InspectGoBinaryInput,
};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::providers::{GO_BINARY_PROVIDER, ProviderIdentity};
#[cfg(target_os = "linux")]
use rea_native::GoBinaryProvider;
use serde_json::json;

#[test]
fn retained_go_summary_and_empty_pages_are_linked() {
    let fake = FakeProvider {
        report: report("/tmp/go-program"),
        calls: Cell::new(0),
        cancel_on_inspect: false,
    };
    let signal = CancellationSignal::new();
    let retained = GoBinaryService::new(&fake)
        .inspect_summary(Some(&json!({"path":"/tmp/go-program"})), &signal)
        .unwrap();
    retained.parent.verify().unwrap();
    retained.view.verify().unwrap();
    assert_eq!(
        retained.view.evidence_links,
        vec![retained.parent.evidence_id]
    );
    assert_eq!(
        retained.view.normalized_result["source_coverage"]["build_info_available"],
        false
    );
    let page = project_view(
        &retained.parent,
        &json!({"kind":"go", "collection":"settings"}),
        &signal,
    )
    .unwrap();
    page.verify().unwrap();
    assert_eq!(page.normalized_result["page"]["rows"], json!([]));
    assert_eq!(page.normalized_result["view"]["limit"], 64);
    assert!(
        project_view(
            &retained.parent,
            &json!({"kind":"go", "collection":"settings", "fields":["path"]}),
            &signal
        )
        .is_err()
    );
    for selector in [
        json!({"kind":"summary", "offset":0}),
        json!({"kind":"go", "collection":"settings", "limit":0}),
        json!({"kind":"go", "collection":"dependencies", "indices":[-1]}),
        json!({"kind":"go", "collection":"settings", "keys":null}),
    ] {
        assert!(matches!(
            project_view(&retained.parent, &selector, &signal)
                .unwrap_err()
                .kind(),
            AnalysisErrorKind::Input(_)
        ));
    }
    let mut tampered = retained.parent.clone();
    tampered.normalized_result["architecture"] = json!("arm64");
    assert!(project_view(&tampered, &json!({"kind":"summary"}), &signal).is_err());
    assert_eq!(fake.calls.get(), 1);
    signal.cancel();
    let error = summarize_retained(retained.parent.clone(), &signal).unwrap_err();
    assert_eq!(
        error.partial_observation().unwrap()["evidence_id"],
        retained.parent.evidence_id.to_string()
    );
}

fn valid_build_info() -> GoBuildInfo {
    GoBuildInfo {
        header_offset: 64,
        encoding: GoBuildInfoEncoding::Inline,
        go_version: Some("go1.26.0".to_owned()),
        go_version_bytes_base64: "Z28xLjI2LjA=".to_owned(),
        module_text: Some(String::new()),
        module_bytes_base64: String::new(),
        version_location: GoStringLocation {
            offset: 128,
            bytes: 8,
        },
        module_location: GoStringLocation {
            offset: 256,
            bytes: 0,
        },
        module: GoModuleMetadata {
            path: None,
            main: None,
            dependencies: vec![],
            settings: vec![],
            unparsed_lines: vec![],
            unparsed_line_bytes_base64: vec![],
            complete: true,
        },
    }
}

fn report(path: &str) -> GoBinary {
    GoBinary {
        artifact: InspectedArtifact {
            path: path.to_owned(),
            sha256: rea_domain::digest::Sha256Digest::of(b"go executable"),
            bytes: 1024,
        },
        format: GoBinaryFormat::Elf,
        architecture: "amd64".to_owned(),
        bits: 64,
        byte_order: GoBinaryByteOrder::Little,
        selected_slice: None,
        build_info: None,
        limitations: vec!["Build information unavailable.".to_owned()],
    }
}

struct FakeProvider {
    report: GoBinary,
    calls: Cell<usize>,
    cancel_on_inspect: bool,
}

impl GoBinaryPort for &FakeProvider {
    fn identity(&self) -> ProviderIdentity {
        GO_BINARY_PROVIDER
    }

    fn inspect(
        &self,
        _input: &InspectGoBinaryInput,
        signal: &CancellationSignal,
    ) -> Result<GoBinary, AnalysisError> {
        self.calls.set(self.calls.get() + 1);
        if self.cancel_on_inspect {
            signal.cancel();
        }
        Ok(self.report.clone())
    }
}

#[test]
fn validates_raw_arguments_and_absolute_paths_before_provider_calls() {
    let fake = FakeProvider {
        report: report("/tmp/go-program"),
        calls: Cell::new(0),
        cancel_on_inspect: false,
    };
    let service = GoBinaryService::new(&fake);
    for raw in [
        json!({"path": "relative"}),
        json!({"path": "/tmp/go-program", "architecture": "mips"}),
        json!({"path": "/tmp/go-program", "detail": "summary"}),
    ] {
        assert!(
            service
                .inspect(Some(&raw), &CancellationSignal::new())
                .is_err()
        );
    }
    assert_eq!(fake.calls.get(), 0);

    let cancelled = CancellationSignal::new();
    cancelled.cancel();
    let error = service
        .inspect(Some(&json!({"path": "/tmp/go-program"})), &cancelled)
        .unwrap_err();
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    assert_eq!(fake.calls.get(), 0);
}

#[test]
fn records_artifact_bound_evidence_with_provider_identity_and_go_architecture() {
    let mut observed = report("/tmp/go-program");
    observed.build_info = Some(valid_build_info());
    let fake = FakeProvider {
        report: observed,
        calls: Cell::new(0),
        cancel_on_inspect: false,
    };
    let evidence = GoBinaryService::new(&fake)
        .inspect(
            Some(&json!({"path": "/tmp/go-program"})),
            &CancellationSignal::new(),
        )
        .unwrap();

    evidence.verify().unwrap();
    assert_eq!(evidence.operation, "inspect_go_binary");
    assert_eq!(evidence.provider.id, GO_BINARY_PROVIDER.id);
    assert_eq!(
        serde_json::to_value(evidence.subject.as_ref().unwrap().format).unwrap(),
        "elf"
    );
    assert_eq!(
        evidence.subject.as_ref().unwrap().architecture,
        Some(rea_domain::evidence::BinaryArchitecture::X86_64)
    );
    assert_eq!(
        evidence.locations,
        vec![
            rea_domain::evidence::EvidenceLocation::ArtifactPath {
                path: "/tmp/go-program".to_owned()
            },
            rea_domain::evidence::EvidenceLocation::FileOffsetRange { start: 64, end: 96 },
        ]
    );
}

#[test]
fn rejects_artifact_path_changes_and_inconsistent_go_metadata_before_evidence() {
    let path = "/tmp/go-program";
    let mut malformed_artifact = report(path);
    malformed_artifact.artifact.path = "/tmp/other".to_owned();
    assert!(matches!(
        run_with_report(malformed_artifact).unwrap_err().kind(),
        AnalysisErrorKind::Output(_)
    ));

    let mut malformed_header_range = report(path);
    let mut invalid_header_info = valid_build_info();
    invalid_header_info.header_offset = 1000;
    malformed_header_range.build_info = Some(invalid_header_info);
    assert!(matches!(
        run_with_report(malformed_header_range).unwrap_err().kind(),
        AnalysisErrorKind::Output(_)
    ));

    let mut malformed_version_encoding = report(path);
    let mut invalid_version_info = valid_build_info();
    invalid_version_info.go_version_bytes_base64 = "not-base64".to_owned();
    malformed_version_encoding.build_info = Some(invalid_version_info);
    assert!(matches!(
        run_with_report(malformed_version_encoding)
            .unwrap_err()
            .kind(),
        AnalysisErrorKind::Output(_)
    ));

    let mut malformed_module_path = report(path);
    let mut invalid_module_info = valid_build_info();
    invalid_module_info.module.path = Some("provider-invented-module".to_owned());
    malformed_module_path.build_info = Some(invalid_module_info);
    assert!(matches!(
        run_with_report(malformed_module_path).unwrap_err().kind(),
        AnalysisErrorKind::Output(_)
    ));
}

fn run_with_report(report: GoBinary) -> Result<Evidence, AnalysisError> {
    let fake = FakeProvider {
        report,
        calls: Cell::new(0),
        cancel_on_inspect: false,
    };
    GoBinaryService::new(&fake).inspect(
        Some(&json!({"path": "/tmp/go-program"})),
        &CancellationSignal::new(),
    )
}

#[test]
fn accepts_a_validated_universal_slice_and_records_universal_subject_format() {
    let mut observed = report("/tmp/go-program");
    observed.format = GoBinaryFormat::Macho;
    observed.selected_slice = Some(GoBinarySelectedSlice {
        kind: "macho-selected-image-v1".to_owned(),
        container: "fat".to_owned(),
        offset: 64,
        byte_length: 128,
        cpu_type: 0x0100_0007,
        cpu_subtype: 3,
        container_table_sha256: "a".repeat(64),
    });
    let fake = FakeProvider {
        report: observed,
        calls: Cell::new(0),
        cancel_on_inspect: false,
    };
    let evidence = GoBinaryService::new(&fake)
        .inspect(
            Some(&json!({"path": "/tmp/go-program", "architecture": "x86_64"})),
            &CancellationSignal::new(),
        )
        .unwrap();

    evidence.verify().unwrap();
    assert_eq!(
        serde_json::to_value(evidence.subject.as_ref().unwrap().format).unwrap(),
        "mach-o-universal"
    );

    let mut malformed = report("/tmp/go-program");
    malformed.format = GoBinaryFormat::Macho;
    malformed.selected_slice = Some(GoBinarySelectedSlice {
        kind: "macho-selected-image-v1".to_owned(),
        container: "fat".to_owned(),
        offset: 64,
        byte_length: 128,
        cpu_type: 0x0100_0007,
        cpu_subtype: 3,
        container_table_sha256: "a".repeat(64),
    });
    malformed.architecture = "arm64".to_owned();
    assert!(matches!(
        run_with_input(
            malformed,
            json!({"path": "/tmp/go-program", "architecture": "x86_64"})
        )
        .unwrap_err()
        .kind(),
        AnalysisErrorKind::Output(_)
    ));
}

#[test]
fn rejects_selected_slice_ranges_and_container_digests_outside_the_contract() {
    let mut malformed = report("/tmp/go-program");
    malformed.format = GoBinaryFormat::Macho;
    malformed.selected_slice = Some(GoBinarySelectedSlice {
        kind: "macho-selected-image-v1".to_owned(),
        container: "fat".to_owned(),
        offset: 1000,
        byte_length: 64,
        cpu_type: 0x0100_0007,
        cpu_subtype: 3,
        container_table_sha256: "A".repeat(64),
    });
    assert!(matches!(
        run_with_input(
            malformed,
            json!({"path": "/tmp/go-program", "architecture": "x86_64"})
        )
        .unwrap_err()
        .kind(),
        AnalysisErrorKind::Output(_)
    ));
}

fn run_with_input(report: GoBinary, input: serde_json::Value) -> Result<Evidence, AnalysisError> {
    let fake = FakeProvider {
        report,
        calls: Cell::new(0),
        cancel_on_inspect: false,
    };
    GoBinaryService::new(&fake).inspect(Some(&input), &CancellationSignal::new())
}

#[test]
fn preserves_completed_evidence_when_cancellation_arrives_after_provider_output() {
    let fake = FakeProvider {
        report: report("/tmp/go-program"),
        calls: Cell::new(0),
        cancel_on_inspect: true,
    };
    let error = GoBinaryService::new(&fake)
        .inspect(
            Some(&json!({"path": "/tmp/go-program"})),
            &CancellationSignal::new(),
        )
        .unwrap_err();
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    let partial = error.partial_observation().unwrap().clone();
    assert_eq!(partial["operation"], "inspect_go_binary");
    assert_eq!(
        partial["normalized_result"]["artifact"]["path"],
        "/tmp/go-program"
    );
    assert_eq!(fake.calls.get(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn inspects_a_real_temporary_elf_artifact_without_modifying_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("real-elf");
    fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    let original_bytes = fs::read(&path).unwrap();
    let path_text = path.to_str().unwrap();

    let evidence = GoBinaryService::new(GoBinaryProvider)
        .inspect(
            Some(&json!({"path": path_text})),
            &CancellationSignal::new(),
        )
        .unwrap();

    evidence.verify().unwrap();
    assert_eq!(evidence.subject.as_ref().unwrap().local_path, path_text);
    assert_eq!(
        evidence.subject.as_ref().unwrap().digest.sha256,
        rea_domain::digest::Sha256Digest::of(&original_bytes)
    );
    assert_eq!(evidence.normalized_result["format"], "elf");
    assert_eq!(fs::read(path).unwrap(), original_bytes);
}
