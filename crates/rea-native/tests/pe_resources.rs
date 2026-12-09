//! Stable-read integration tests for the PE resource provider.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind, ResourceConstraintError, ResourceKind};
use rea_domain::native::pe_resources::{
    InspectPeResourcesInput, MAX_INSPECT_PE_DIRECTORY_ENTRIES, PE_RESOURCE_METADATA_BYTES,
};
use rea_native::pe::PeResourcesProvider;
use serde_json::Value;
use tempfile::TempDir;

use rea_test_fixtures::pe_resources::{Resource, pe_resource_fixture};

fn fixture_path(directory: &TempDir, bytes: &[u8]) -> String {
    let path = directory.path().join("resource.exe");
    fs::write(&path, bytes).expect("fixture write succeeds");
    path.to_string_lossy().into_owned()
}

fn resource_constraint(analysis_error: &AnalysisError) -> &ResourceConstraintError {
    match analysis_error.kind() {
        AnalysisErrorKind::ResourceConstraint(constraint) => constraint,
        other => panic!("expected a resource constraint, received {other:?}"),
    }
}

fn limit(
    input: &mut InspectPeResourcesInput,
    max_file_bytes: Option<u64>,
    max_entries: Option<u64>,
) {
    if let Some(file_byte_limit) = max_file_bytes {
        input.max_file_bytes = file_byte_limit;
    }
    if let Some(entry_limit) = max_entries {
        input.max_entries = entry_limit;
    }
}

#[test]
fn reads_once_and_returns_the_stable_artifact_identity() {
    let directory = TempDir::new().expect("temporary directory");
    let fixture = pe_resource_fixture(true, None);
    let bytes = fixture.bytes;
    let path = fixture_path(&directory, &bytes);
    let input = InspectPeResourcesInput::new(&path);
    let report = PeResourcesProvider
        .inspect(&input, &CancellationSignal::new())
        .expect("valid resource fixture");

    assert_eq!(PeResourcesProvider::IDENTITY.id, "rea-pe-resources");
    assert_eq!(report.artifact.path, path);
    assert_eq!(report.artifact.sha256, Sha256Digest::of(&bytes));
    assert_eq!(
        usize::try_from(report.artifact.bytes).expect("fixture artifact size fits usize"),
        bytes.len()
    );
    assert_eq!(report.format, "pe32-plus");
    assert_eq!(report.coverage.examined_entries, 12);
}

#[test]
fn maps_malformed_and_unsupported_images_to_typed_analysis_errors() {
    let directory = TempDir::new().expect("temporary directory");
    let malformed_path = fixture_path(&directory, b"not a PE image");
    let malformed = PeResourcesProvider
        .inspect(
            &InspectPeResourcesInput::new(&malformed_path),
            &CancellationSignal::new(),
        )
        .expect_err("malformed image is rejected");
    assert!(matches!(malformed.kind(), AnalysisErrorKind::Input(_)));

    let mut bytes = pe_resource_fixture(false, None).bytes;
    bytes[0x98..0x9a].copy_from_slice(&0x0107u16.to_le_bytes());
    let unsupported_path = fixture_path(&directory, &bytes);
    let unsupported = PeResourcesProvider
        .inspect(
            &InspectPeResourcesInput::new(&unsupported_path),
            &CancellationSignal::new(),
        )
        .expect_err("unsupported optional header is rejected");
    assert!(matches!(
        unsupported.kind(),
        AnalysisErrorKind::UnsupportedTarget(_)
    ));
}

#[test]
fn preserves_cancellation_as_a_typed_analysis_error() {
    let directory = TempDir::new().expect("temporary directory");
    let fixture = pe_resource_fixture(false, None);
    let path = fixture_path(&directory, &fixture.bytes);
    let input = InspectPeResourcesInput::new(path);
    let signal = CancellationSignal::new();
    signal.cancel();

    let error = PeResourcesProvider
        .inspect(&input, &signal)
        .expect_err("pre-cancelled inspection is refused");
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
}

#[test]
fn reports_file_size_and_entry_budgets_with_their_typed_resource_kinds() {
    let directory = TempDir::new().expect("temporary directory");
    let fixture = pe_resource_fixture(false, None);
    let path = fixture_path(&directory, &fixture.bytes);

    let mut file_size_input = InspectPeResourcesInput::new(&path);
    limit(&mut file_size_input, Some(64), None);
    let file_size_error = PeResourcesProvider
        .inspect(&file_size_input, &CancellationSignal::new())
        .expect_err("the stable read exceeds the selected byte budget");
    let file_size_constraint = resource_constraint(&file_size_error);
    assert_eq!(file_size_constraint.resource, ResourceKind::FileSize);
    assert_eq!(
        file_size_constraint
            .reported_limits
            .as_ref()
            .and_then(|limits| limits.get("max_file_bytes")),
        Some(&Value::from(64))
    );

    let mut entry_budget_input = InspectPeResourcesInput::new(&path);
    limit(&mut entry_budget_input, None, Some(1));
    let entry_budget_error = PeResourcesProvider
        .inspect(&entry_budget_input, &CancellationSignal::new())
        .expect_err("the tree exceeds the selected entry budget");
    let entry_budget_constraint = resource_constraint(&entry_budget_error);
    assert_eq!(entry_budget_constraint.resource, ResourceKind::Capacity);
    assert!(
        entry_budget_constraint
            .reason
            .contains("entry budget exceeded")
    );
    assert_eq!(entry_budget_constraint.recovery.retryable(), Some(false));
    assert!(
        entry_budget_constraint
            .recovery
            .remediation_action()
            .unwrap()
            .contains("max_entries")
    );
}

#[test]
fn reports_the_fixed_metadata_allowance_as_a_memory_constraint() {
    let directory = TempDir::new().expect("temporary directory");
    let mut fixture = pe_resource_fixture(
        false,
        Some(vec![Resource::leaf(14, 42, 1033, &[0, 0, 1, 0, 0, 0])]),
    );
    let count = u16::MAX;
    let mut icon_group = vec![0; 6 + usize::from(count) * 14];
    icon_group[2..4].copy_from_slice(&1u16.to_le_bytes());
    icon_group[4..6].copy_from_slice(&count.to_le_bytes());

    let payload_offset = fixture.bytes.len();
    let payload_rva = 0x2000u32
        .checked_add(u32::try_from(payload_offset - 0x400).expect("fixture offset fits"))
        .expect("fixture RVA fits");
    let data_entry = fixture.data_offsets[0];
    fixture.bytes[data_entry..data_entry + 4].copy_from_slice(&payload_rva.to_le_bytes());
    fixture.bytes[data_entry + 4..data_entry + 8].copy_from_slice(
        &u32::try_from(icon_group.len())
            .expect("icon group fits")
            .to_le_bytes(),
    );
    fixture.bytes.append(&mut icon_group);

    let raw_size = (fixture.bytes.len() - 0x400).div_ceil(512) * 512;
    fixture.bytes.resize(0x400 + raw_size, 0);
    fixture.bytes[fixture.section_offset + 8..fixture.section_offset + 12]
        .copy_from_slice(&u32::try_from(raw_size).expect("section fits").to_le_bytes());
    fixture.bytes[fixture.section_offset + 16..fixture.section_offset + 20]
        .copy_from_slice(&u32::try_from(raw_size).expect("section fits").to_le_bytes());

    let path = fixture_path(&directory, &fixture.bytes);
    let mut input = InspectPeResourcesInput::new(&path);
    input.max_entries = MAX_INSPECT_PE_DIRECTORY_ENTRIES;
    let error = PeResourcesProvider
        .inspect(&input, &CancellationSignal::new())
        .expect_err("icon metadata exceeds its fixed complete-result allowance");
    let constraint = resource_constraint(&error);
    assert_eq!(constraint.resource, ResourceKind::Memory);
    assert!(constraint.reason.contains("metadata exceeds the 8 MiB"));
    assert_eq!(
        constraint
            .reported_limits
            .as_ref()
            .and_then(|limits| limits.get("maximum_metadata_bytes")),
        Some(&Value::from(PE_RESOURCE_METADATA_BYTES))
    );
    assert_eq!(
        constraint
            .recovery
            .fixed_allowance()
            .map(|allowance| allowance.name.as_str()),
        Some("The PE resource metadata allowance")
    );
}
