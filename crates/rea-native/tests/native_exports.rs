//! Stable-read integration tests for the native export provider.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind, ResourceConstraintError, ResourceKind};
use rea_domain::native::native_exports::{InspectNativeExportsInput, NativeExports};
use rea_native::NativeExportsProvider;
use tempfile::TempDir;

fn write_image(directory: &TempDir, file_name: &str, bytes: &[u8]) -> String {
    let path = directory.path().join(file_name);
    fs::write(&path, bytes).expect("fixture write succeeds");
    path.to_string_lossy().into_owned()
}

const OPTIONAL_HEADER: usize = 0x98;
const EXPORT_ENTRY: usize = OPTIONAL_HEADER + 96;
const SECTION_OFFSET: u32 = 0x400;
const SECTION_RVA: u32 = 0x2000;
const SECTION_SIZE: u32 = 0x200;
const OPTIONAL_SIZE: u16 = 224;

fn empty_pe32() -> Vec<u8> {
    let mut bytes =
        vec![0; usize::try_from(SECTION_OFFSET + SECTION_SIZE).expect("fixture size fits")];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
    bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&OPTIONAL_SIZE.to_le_bytes());
    bytes[OPTIONAL_HEADER..OPTIONAL_HEADER + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    bytes[OPTIONAL_HEADER + 60..OPTIONAL_HEADER + 64]
        .copy_from_slice(&SECTION_OFFSET.to_le_bytes());
    bytes[EXPORT_ENTRY - 4..EXPORT_ENTRY].copy_from_slice(&16u32.to_le_bytes());
    let section = OPTIONAL_HEADER + usize::from(OPTIONAL_SIZE);
    bytes[section..section + 6].copy_from_slice(b".edata");
    bytes[section + 8..section + 12].copy_from_slice(&SECTION_SIZE.to_le_bytes());
    bytes[section + 12..section + 16].copy_from_slice(&SECTION_RVA.to_le_bytes());
    bytes[section + 16..section + 20].copy_from_slice(&SECTION_SIZE.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&SECTION_OFFSET.to_le_bytes());
    bytes
}

fn empty_elf64() -> Vec<u8> {
    let mut bytes = vec![0; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes
}

fn resource_constraint(analysis_error: &AnalysisError) -> &ResourceConstraintError {
    match analysis_error.kind() {
        AnalysisErrorKind::ResourceConstraint(constraint) => constraint,
        other => panic!("expected a resource constraint, received {other:?}"),
    }
}

#[test]
fn pe_dispatch_preserves_the_stable_read_identity() {
    let directory = TempDir::new().expect("temporary directory");
    let bytes = empty_pe32();
    let path = write_image(&directory, "exports.exe", &bytes);
    let report = NativeExportsProvider
        .inspect(
            &InspectNativeExportsInput::new(&path),
            &CancellationSignal::new(),
        )
        .expect("valid PE fixture");

    assert_eq!(NativeExportsProvider::IDENTITY.id, "rea-native-exports");
    let NativeExports::Pe {
        artifact,
        exports,
        coverage,
        ..
    } = report
    else {
        panic!("PE signature must dispatch to the PE parser");
    };
    assert_eq!(artifact.path, path);
    assert_eq!(artifact.sha256, Sha256Digest::of(&bytes));
    assert_eq!(
        artifact.bytes,
        u32::try_from(bytes.len()).expect("fixture artifact size fits u32")
    );
    assert!(exports.is_empty());
    assert_eq!(coverage.exports, 0);
}

#[test]
fn elf_dispatch_preserves_identity_and_returns_parser_coverage() {
    let directory = TempDir::new().expect("temporary directory");
    let bytes = empty_elf64();
    let path = write_image(&directory, "exports.elf", &bytes);
    let report = NativeExportsProvider
        .inspect(
            &InspectNativeExportsInput::new(&path),
            &CancellationSignal::new(),
        )
        .expect("valid ELF fixture");

    let NativeExports::Elf {
        artifact, coverage, ..
    } = report
    else {
        panic!("ELF signature must dispatch to the ELF parser");
    };
    assert_eq!(artifact.path, path);
    assert_eq!(artifact.sha256, Sha256Digest::of(&bytes));
    assert_eq!(
        artifact.bytes,
        u32::try_from(bytes.len()).expect("fixture artifact size fits u32")
    );
    assert_eq!(
        coverage.status,
        rea_domain::native::native_exports::NativeExportsCoverageStatus::Unsupported
    );
}

#[test]
fn malformed_and_non_native_signatures_are_typed_analysis_errors() {
    let directory = TempDir::new().expect("temporary directory");
    let malformed_path = write_image(&directory, "malformed.exe", b"MZ");
    let malformed = NativeExportsProvider
        .inspect(
            &InspectNativeExportsInput::new(&malformed_path),
            &CancellationSignal::new(),
        )
        .expect_err("truncated PE framing is rejected");
    assert!(matches!(malformed.kind(), AnalysisErrorKind::Input(_)));

    let unknown_path = write_image(&directory, "unknown.bin", b"not a PE or ELF image");
    let unknown = NativeExportsProvider
        .inspect(
            &InspectNativeExportsInput::new(&unknown_path),
            &CancellationSignal::new(),
        )
        .expect_err("unknown signatures are not dispatched to either parser");
    match unknown.kind() {
        AnalysisErrorKind::UnsupportedTarget(error) => assert_eq!(
            error.reason,
            "Only PE and ELF images are supported; inspect Mach-O exports with inspect_macho"
        ),
        other => panic!("expected unsupported target, got {other:?}"),
    }
}

#[test]
fn maps_pe_row_limit_to_upstream_capacity_refusal() {
    use rea_domain::native::native_exports::MAX_NATIVE_EXPORT_ROWS;

    let directory = TempDir::new().expect("temporary directory");
    let mut bytes = empty_pe32();
    bytes[EXPORT_ENTRY..EXPORT_ENTRY + 4].copy_from_slice(&SECTION_RVA.to_le_bytes());
    bytes[EXPORT_ENTRY + 4..EXPORT_ENTRY + 8].copy_from_slice(&40u32.to_le_bytes());
    let count = u32::try_from(MAX_NATIVE_EXPORT_ROWS + 1).expect("row limit fits a PE count");
    bytes[0x414..0x418].copy_from_slice(&count.to_le_bytes());
    let path = write_image(&directory, "too-many-exports.exe", &bytes);
    let error = NativeExportsProvider
        .inspect(
            &InspectNativeExportsInput::new(&path),
            &CancellationSignal::new(),
        )
        .expect_err("declared export rows above the limit must be refused");
    let constraint = resource_constraint(&error);
    assert_eq!(constraint.resource, ResourceKind::Capacity);
    assert_eq!(
        constraint.reported_limits,
        Some(serde_json::Map::from_iter([
            ("boundary".into(), serde_json::json!("structure")),
            ("maximum".into(), serde_json::json!(MAX_NATIVE_EXPORT_ROWS)),
        ]))
    );
    assert!(
        constraint
            .reason
            .starts_with(&format!("Selected artifact {path}: "))
    );
}

#[test]
fn maps_elf_row_limit_to_upstream_capacity_refusal() {
    use rea_domain::native::native_exports::MAX_NATIVE_EXPORT_ROWS;
    let directory = TempDir::new().expect("temporary directory");
    let mut bytes = empty_elf64();
    let count = MAX_NATIVE_EXPORT_ROWS + 1;
    let table_size = count * 24;
    let sections = 64 + table_size + 1;
    bytes[40..48].copy_from_slice(
        &u64::try_from(sections)
            .expect("section offset fits")
            .to_le_bytes(),
    );
    bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
    bytes.resize(sections + 3 * 64, 0);
    let dynsym = sections + 64;
    bytes[dynsym + 4..dynsym + 8].copy_from_slice(&11u32.to_le_bytes());
    bytes[dynsym + 24..dynsym + 32].copy_from_slice(&64u64.to_le_bytes());
    bytes[dynsym + 32..dynsym + 40].copy_from_slice(
        &u64::try_from(table_size)
            .expect("table size fits")
            .to_le_bytes(),
    );
    bytes[dynsym + 40..dynsym + 44].copy_from_slice(&2u32.to_le_bytes());
    bytes[dynsym + 56..dynsym + 64].copy_from_slice(&24u64.to_le_bytes());
    let strings = sections + 128;
    bytes[strings + 4..strings + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[strings + 24..strings + 32].copy_from_slice(
        &u64::try_from(64 + table_size)
            .expect("offset fits")
            .to_le_bytes(),
    );
    bytes[strings + 32..strings + 40].copy_from_slice(&1u64.to_le_bytes());
    let path = write_image(&directory, "too-many-exports.so", &bytes);
    let error = NativeExportsProvider
        .inspect(
            &InspectNativeExportsInput::new(&path),
            &CancellationSignal::new(),
        )
        .expect_err("ELF rows above the limit must be refused");
    let constraint = resource_constraint(&error);
    assert_eq!(constraint.resource, ResourceKind::Capacity);
    assert_eq!(
        constraint.reported_limits,
        Some(serde_json::Map::from_iter([
            ("boundary".into(), serde_json::json!("structure")),
            ("maximum".into(), serde_json::json!(MAX_NATIVE_EXPORT_ROWS)),
        ])),
        "ELF refusal must report the row maximum"
    );
}

#[test]
fn pe_unmapped_dll_name_reports_upstream_message() {
    let directory = TempDir::new().expect("temporary directory");
    let mut bytes = empty_pe32();
    bytes[EXPORT_ENTRY..EXPORT_ENTRY + 4].copy_from_slice(&SECTION_RVA.to_le_bytes());
    bytes[EXPORT_ENTRY + 4..EXPORT_ENTRY + 8].copy_from_slice(&40u32.to_le_bytes());
    bytes[0x40c..0x410].copy_from_slice(&0x9000u32.to_le_bytes());
    let path = write_image(&directory, "unmapped.exe", &bytes);
    let report = NativeExportsProvider
        .inspect(
            &InspectNativeExportsInput::new(path),
            &CancellationSignal::new(),
        )
        .expect("unmapped name produces partial report");
    let NativeExports::Pe { issues, .. } = report else {
        panic!("expected PE report")
    };
    assert_eq!(
        issues[0].message,
        "Export directory DLL name: String range is not file mapped"
    );
}

#[test]
fn maps_cancellation_and_file_size_refusals() {
    let directory = TempDir::new().expect("temporary directory");
    let bytes = empty_pe32();
    let path = write_image(&directory, "exports.exe", &bytes);

    let mut input = InspectNativeExportsInput::new(&path);
    input.max_file_bytes = 64;
    let file_size_error = NativeExportsProvider
        .inspect(&input, &CancellationSignal::new())
        .expect_err("the stable read exceeds the caller-selected bound");
    let file_size_constraint = resource_constraint(&file_size_error);
    assert_eq!(file_size_constraint.resource, ResourceKind::FileSize);
    assert_eq!(
        file_size_constraint
            .reported_limits
            .as_ref()
            .and_then(|limits| limits.get("max_file_bytes")),
        Some(&serde_json::Value::from(64))
    );

    let signal = CancellationSignal::new();
    signal.cancel();
    let cancellation_error = NativeExportsProvider
        .inspect(&InspectNativeExportsInput::new(path), &signal)
        .expect_err("a cancelled stable read is refused");
    assert!(matches!(
        cancellation_error.kind(),
        AnalysisErrorKind::Cancelled(_)
    ));
}

#[test]
fn elf_directory_limit_maps_to_structure_capacity_refusal() {
    const DIRECTORY_BYTES: usize = 16 * 1024 * 1024;
    let directory = TempDir::new().expect("temporary directory");
    let mut bytes = empty_elf64();
    let strings_at = 64 + 24;
    let sections = strings_at + DIRECTORY_BYTES + 1;
    bytes[40..48].copy_from_slice(&u64::try_from(sections).expect("offset fits").to_le_bytes());
    bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&2u16.to_le_bytes());
    bytes.resize(sections + 3 * 64, 0);
    let dynsym = sections + 64;
    bytes[dynsym + 4..dynsym + 8].copy_from_slice(&11u32.to_le_bytes());
    bytes[dynsym + 24..dynsym + 32].copy_from_slice(&64u64.to_le_bytes());
    bytes[dynsym + 32..dynsym + 40].copy_from_slice(&24u64.to_le_bytes());
    bytes[dynsym + 40..dynsym + 44].copy_from_slice(&2u32.to_le_bytes());
    bytes[dynsym + 56..dynsym + 64].copy_from_slice(&24u64.to_le_bytes());
    let strings = sections + 128;
    bytes[strings + 4..strings + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[strings + 24..strings + 32].copy_from_slice(
        &u64::try_from(strings_at)
            .expect("offset fits")
            .to_le_bytes(),
    );
    bytes[strings + 32..strings + 40].copy_from_slice(
        &u64::try_from(DIRECTORY_BYTES + 1)
            .expect("size fits")
            .to_le_bytes(),
    );
    let path = write_image(&directory, "directory-limit.so", &bytes);
    let error = NativeExportsProvider
        .inspect(
            &InspectNativeExportsInput::new(&path),
            &CancellationSignal::new(),
        )
        .expect_err("oversized section-name table must be refused");
    let constraint = resource_constraint(&error);
    assert_eq!(constraint.resource, ResourceKind::Capacity);
    assert_eq!(
        constraint.reported_limits,
        Some(serde_json::Map::from_iter([
            ("boundary".into(), serde_json::json!("structure")),
            ("maximum".into(), serde_json::json!(DIRECTORY_BYTES)),
        ])),
        "directory refusal must report the structure maximum"
    );
}
