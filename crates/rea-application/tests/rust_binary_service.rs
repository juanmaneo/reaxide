//! `inspect_rust_binary` through the shared service and stable-read provider.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::cell::Cell;
#[cfg(target_os = "linux")]
use std::fs;

use rea_application::rust::binary::{RustBinaryPort, RustBinaryService};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::evidence::{Evidence, EvidenceLocation, SubjectFormat};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::providers::{ProviderIdentity, RUST_BINARY_PROVIDER};
use rea_domain::rust_binary::{
    InspectRustBinaryInput, RustAuditableMetadata, RustBinary, RustBinaryByteOrder,
    RustBinaryFormat, RustBinarySelectedSlice, RustDependencyEdge,
};
#[cfg(target_os = "linux")]
use rea_native::RustBinaryProvider;
use serde_json::{Value, json};

fn report(path: &str) -> RustBinary {
    RustBinary {
        artifact: InspectedArtifact {
            path: path.to_owned(),
            sha256: rea_domain::digest::Sha256Digest::of(b"rust executable"),
            bytes: 2048,
        },
        format: RustBinaryFormat::Elf,
        architecture: "amd64".to_owned(),
        bits: 64,
        byte_order: RustBinaryByteOrder::Little,
        selected_slice: None,
        auditable_metadata: None,
        rustc_commit: None,
        limitations: vec![],
    }
}

fn metadata(offset: usize) -> RustAuditableMetadata {
    RustAuditableMetadata {
        section_name: ".dep-v0".to_owned(),
        file_offset: offset,
        section_bytes: 24,
        compressed_bytes: 18,
        uncompressed_bytes: 64,
        format_version: Some(8),
        packages: vec![],
        root_package_index: None,
        dependency_edges: Vec::<RustDependencyEdge>::new(),
        cyclic_dependency_indices: vec![],
    }
}

struct FakeProvider {
    report: RustBinary,
    calls: Cell<usize>,
    cancel_on_inspect: bool,
}

impl RustBinaryPort for &FakeProvider {
    fn identity(&self) -> ProviderIdentity {
        RUST_BINARY_PROVIDER
    }

    fn inspect(
        &self,
        _input: &InspectRustBinaryInput,
        signal: &CancellationSignal,
    ) -> Result<RustBinary, AnalysisError> {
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
        report: report("/tmp/rust-program"),
        calls: Cell::new(0),
        cancel_on_inspect: false,
    };
    let service = RustBinaryService::new(&fake);
    for raw in [
        json!({"path": "relative"}),
        json!({"path": "/tmp/rust-program", "architecture": "mips"}),
        json!({"path": "/tmp/rust-program", "detail": "summary"}),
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
        .inspect(Some(&json!({"path": "/tmp/rust-program"})), &cancelled)
        .unwrap_err();
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    assert_eq!(fake.calls.get(), 0);
}

#[test]
fn records_artifact_bound_evidence_with_metadata_section_location() {
    let mut observed = report("/tmp/rust-program");
    observed.auditable_metadata = Some(metadata(64));
    observed.limitations = vec!["Unknown cargo-auditable revision.".to_owned()];
    let fake = FakeProvider {
        report: observed,
        calls: Cell::new(0),
        cancel_on_inspect: false,
    };
    let evidence = RustBinaryService::new(&fake)
        .inspect(
            Some(&json!({"path": "/tmp/rust-program"})),
            &CancellationSignal::new(),
        )
        .unwrap();

    evidence.verify().unwrap();
    assert_eq!(evidence.operation, "inspect_rust_binary");
    assert_eq!(evidence.provider.id, RUST_BINARY_PROVIDER.id);
    assert_eq!(
        evidence.subject.as_ref().unwrap().format,
        SubjectFormat::Elf
    );
    assert_eq!(
        evidence.subject.as_ref().unwrap().architecture,
        Some(rea_domain::evidence::BinaryArchitecture::X86_64)
    );
    assert_eq!(
        evidence.locations,
        vec![
            EvidenceLocation::ArtifactPath {
                path: "/tmp/rust-program".to_owned()
            },
            EvidenceLocation::FileOffsetRange { start: 64, end: 88 },
        ]
    );
    assert_eq!(
        evidence.limitations,
        vec!["Unknown cargo-auditable revision."]
    );
}

#[test]
fn rejects_changed_artifact_identity_and_malformed_metadata() {
    let path = "/tmp/rust-program";
    let mut malformed = report(path);
    malformed.artifact.path = "/tmp/other".to_owned();
    assert!(matches!(
        run_with_report(malformed, json!({"path": path}))
            .unwrap_err()
            .kind(),
        AnalysisErrorKind::Output(_)
    ));

    let mut malformed_metadata = report(path);
    let mut invalid_section = metadata(2040);
    invalid_section.section_bytes = 24;
    malformed_metadata.auditable_metadata = Some(invalid_section);
    assert!(matches!(
        run_with_report(malformed_metadata, json!({"path": path}))
            .unwrap_err()
            .kind(),
        AnalysisErrorKind::Output(_)
    ));
}

#[test]
fn validates_selected_macho_architecture_and_keeps_evidence_ranges_inside_slice() {
    let path = "/tmp/rust-universal";
    let mut selected = report(path);
    selected.format = RustBinaryFormat::Macho;
    selected.selected_slice = Some(RustBinarySelectedSlice {
        kind: "macho-selected-image-v1".to_owned(),
        container: "fat".to_owned(),
        offset: 100,
        byte_length: 500,
        cpu_type: 0x0100_0007,
        cpu_subtype: 3,
        container_table_sha256: "a".repeat(64),
    });
    selected.auditable_metadata = Some(metadata(120));

    let fake = FakeProvider {
        report: selected.clone(),
        calls: Cell::new(0),
        cancel_on_inspect: false,
    };
    let evidence = RustBinaryService::new(&fake)
        .inspect(
            Some(&json!({"path": path, "architecture": "x86_64"})),
            &CancellationSignal::new(),
        )
        .unwrap();
    evidence.verify().unwrap();
    assert_eq!(
        evidence.subject.as_ref().unwrap().format,
        SubjectFormat::MachOUniversal
    );
    assert_eq!(
        evidence.locations.last(),
        Some(&EvidenceLocation::FileOffsetRange {
            start: 120,
            end: 144,
        })
    );

    assert!(matches!(
        run_with_report(
            selected.clone(),
            json!({"path": path, "architecture": "arm64"})
        )
        .unwrap_err()
        .kind(),
        AnalysisErrorKind::Output(_)
    ));

    let mut outside_slice = selected;
    outside_slice.auditable_metadata = Some(metadata(700));
    assert!(matches!(
        run_with_report(
            outside_slice,
            json!({"path": path, "architecture": "x86_64"})
        )
        .unwrap_err()
        .kind(),
        AnalysisErrorKind::Output(_)
    ));
}

#[test]
fn preserves_completed_evidence_when_cancellation_arrives_after_provider_output() {
    let fake = FakeProvider {
        report: report("/tmp/rust-program"),
        calls: Cell::new(0),
        cancel_on_inspect: true,
    };
    let error = RustBinaryService::new(&fake)
        .inspect(
            Some(&json!({"path": "/tmp/rust-program"})),
            &CancellationSignal::new(),
        )
        .unwrap_err();
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    let partial = error.partial_observation().unwrap();
    assert_eq!(partial["operation"], "inspect_rust_binary");
    assert_eq!(
        partial["normalized_result"]["artifact"]["path"],
        "/tmp/rust-program"
    );
    assert_eq!(fake.calls.get(), 1);
}

fn run_with_report(report: RustBinary, input: Value) -> Result<Evidence, AnalysisError> {
    let fake = FakeProvider {
        report,
        calls: Cell::new(0),
        cancel_on_inspect: false,
    };
    RustBinaryService::new(&fake).inspect(Some(&input), &CancellationSignal::new())
}

#[cfg(target_os = "linux")]
#[test]
fn inspects_a_real_temporary_elf_artifact_without_modifying_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("real-elf");
    fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    let original_bytes = fs::read(&path).unwrap();
    let path_text = path.to_str().unwrap();

    let evidence = RustBinaryService::new(RustBinaryProvider)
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

#[test]
fn requested_architecture_requires_a_matching_selected_slice() {
    let mut no_slice = report("/tmp/rust-program");
    no_slice.format = RustBinaryFormat::Macho;
    assert!(matches!(
        run_with_report(
            no_slice,
            json!({"path": "/tmp/rust-program", "architecture": "x86_64"})
        )
        .unwrap_err()
        .kind(),
        AnalysisErrorKind::Output(_)
    ));

    let mut selected = report("/tmp/rust-program");
    selected.format = RustBinaryFormat::Macho;
    selected.architecture = "amd64".to_owned();
    selected.selected_slice = Some(RustBinarySelectedSlice {
        kind: "macho-selected-image-v1".to_owned(),
        container: "fat".to_owned(),
        offset: 100,
        byte_length: 500,
        cpu_type: 0x0100_0007,
        cpu_subtype: 3,
        container_table_sha256: "a".repeat(64),
    });
    assert!(matches!(
        run_with_report(selected, json!({"path": "/tmp/rust-program"}))
            .unwrap_err()
            .kind(),
        AnalysisErrorKind::Output(_)
    ));
}
