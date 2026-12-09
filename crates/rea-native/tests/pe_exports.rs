//! Public-provider tests for PE export-table decoding and coverage.

#![allow(clippy::expect_used, clippy::panic)]

use std::fs;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, AnalysisErrorKind, ResourceKind};
use rea_domain::native::native_exports::{
    InspectNativeExportsInput, MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES, MAX_NATIVE_EXPORT_ROWS,
    NativeExports, NativeExportsCoverageStatus,
};
use rea_native::NativeExportsProvider;
use tempfile::TempDir;

const IMAGE_BASE: u64 = 0x1_8000_0000;
const SECTION_RVA: u32 = 0x1000;
const SECTION_OFFSET: usize = 0x400;
const SECTION_BYTES: usize = 0x400;
const EXPORT_RVA: u32 = 0x1000;
const EXPORT_SIZE: u32 = 0x200;

fn inspect_with_signal(
    directory: &TempDir,
    bytes: &[u8],
    signal: &CancellationSignal,
) -> Result<NativeExports, AnalysisError> {
    let fixture_path = directory.path().join("fixture.dll");
    fs::write(&fixture_path, bytes).expect("fixture write succeeds");
    let path_text = fixture_path.to_str().expect("temporary path is UTF-8");
    NativeExportsProvider.inspect(&InspectNativeExportsInput::new(path_text), signal)
}

fn inspect(bytes: &[u8]) -> Result<NativeExports, AnalysisError> {
    let directory = TempDir::new().expect("temporary directory");
    inspect_with_signal(&directory, bytes, &CancellationSignal::new())
}

fn fixture(
    bits: u8,
    functions: &[Option<u32>],
    names: &[(&str, u16)],
    in_headers: bool,
) -> Vec<u8> {
    let mut bytes = vec![0; SECTION_OFFSET + SECTION_BYTES];
    bytes[0..2].copy_from_slice(b"MZ");
    put_u32(&mut bytes, 0x3c, 0x80);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    let pe32_plus = bits == 64;
    put_u16(&mut bytes, 0x84, if pe32_plus { 0x8664 } else { 0x014c });
    put_u16(&mut bytes, 0x86, 1);
    let optional_offset = 0x98;
    let directory_offset = if pe32_plus { 112 } else { 96 };
    let optional_size = directory_offset + 16 * 8;
    put_u16(
        &mut bytes,
        0x94,
        u16::try_from(optional_size).expect("fixture optional header fits"),
    );
    put_u16(
        &mut bytes,
        optional_offset,
        if pe32_plus { 0x20b } else { 0x10b },
    );
    if pe32_plus {
        put_u64(&mut bytes, optional_offset + 24, IMAGE_BASE);
    } else {
        put_u32(&mut bytes, optional_offset + 28, 0x1000_0000);
    }
    put_u32(&mut bytes, optional_offset + directory_offset - 4, 16);
    put_u32(&mut bytes, optional_offset + 60, 0x400);
    let section_table = optional_offset + optional_size;
    write_section(
        &mut bytes,
        section_table,
        b".edata",
        SECTION_RVA,
        u32::try_from(SECTION_BYTES).expect("section size fits"),
        u32::try_from(SECTION_OFFSET).expect("section offset fits"),
    );

    let (directory_rva, function_rva, names_rva, ordinals_rva) = if in_headers {
        (0x200, 0x240, 0x280, 0x2c0)
    } else {
        (EXPORT_RVA, 0x1040, 0x1080, 0x10c0)
    };
    let directory_file_offset = rva_to_offset(directory_rva);
    put_u32(
        &mut bytes,
        optional_offset + directory_offset,
        directory_rva,
    );
    put_u32(
        &mut bytes,
        optional_offset + directory_offset + 4,
        EXPORT_SIZE,
    );
    put_u32(&mut bytes, directory_file_offset + 4, 0x05f5_e0ff);
    let dll_name_rva = if in_headers { 0x1000 } else { 0x1200 };
    put_u32(&mut bytes, directory_file_offset + 12, dll_name_rva);
    put_u32(&mut bytes, directory_file_offset + 16, 1);
    put_u32(
        &mut bytes,
        directory_file_offset + 20,
        u32::try_from(functions.len()).expect("fixture function count fits"),
    );
    put_u32(
        &mut bytes,
        directory_file_offset + 24,
        u32::try_from(names.len()).expect("fixture name count fits"),
    );
    put_u32(&mut bytes, directory_file_offset + 28, function_rva);
    put_u32(&mut bytes, directory_file_offset + 32, names_rva);
    put_u32(&mut bytes, directory_file_offset + 36, ordinals_rva);

    for (index, function) in functions.iter().enumerate() {
        put_u32(
            &mut bytes,
            rva_to_offset(function_rva) + index * 4,
            function.unwrap_or(0),
        );
    }
    let mut text_rva = if in_headers { 0x1010 } else { 0x1220 };
    for (index, (name, slot)) in names.iter().enumerate() {
        put_u32(&mut bytes, rva_to_offset(names_rva) + index * 4, text_rva);
        put_u16(&mut bytes, rva_to_offset(ordinals_rva) + index * 2, *slot);
        let text_offset = rva_to_offset(text_rva);
        let raw = name.as_bytes();
        bytes[text_offset..text_offset + raw.len()].copy_from_slice(raw);
        bytes[text_offset + raw.len()] = 0;
        text_rva = text_rva
            .saturating_add(u32::try_from(raw.len() + 1).expect("fixture string length fits RVA"));
    }
    let dll_offset = rva_to_offset(dll_name_rva);
    bytes[dll_offset..dll_offset + 11].copy_from_slice(b"fixture.dll");
    bytes[dll_offset + 11] = 0;
    bytes
}

fn section_boundary_fixture(conflict_rva: Option<u32>) -> Vec<u8> {
    let mut bytes = fixture(64, &[Some(0x2000)], &[("BoundaryName", 0)], false);
    let section_table = 0x98 + usize::from(u16::from_le_bytes([bytes[0x94], bytes[0x95]]));
    let section_count = if conflict_rva.is_some() { 3 } else { 2 };
    bytes.resize(if section_count == 3 { 0xb00 } else { 0xa00 }, 0);
    put_u16(
        &mut bytes,
        0x86,
        u16::try_from(section_count).expect("fixture section count fits"),
    );

    write_section(&mut bytes, section_table, b".edata", 0x1000, 0x200, 0x400);
    write_section(
        &mut bytes,
        section_table + 40,
        b".data",
        0x1200,
        0x200,
        0x800,
    );
    if let Some(alias_rva) = conflict_rva {
        write_section(
            &mut bytes,
            section_table + 80,
            b".alias",
            alias_rva,
            0x100,
            0xa00,
        );
    }

    let directory = rva_to_offset(EXPORT_RVA);
    put_u32(&mut bytes, directory + 12, 0x300);
    bytes[0x300..0x30b].copy_from_slice(b"fixture.dll");
    bytes[0x30b] = 0;
    put_u32(&mut bytes, rva_to_offset(0x1080), 0x11fc);
    let name = b"BoundaryName\0";
    bytes[0x5fc..0x600].copy_from_slice(&name[..4]);
    bytes[0x800..0x800 + name.len() - 4].copy_from_slice(&name[4..]);
    bytes
}

fn rva_to_offset(rva: u32) -> usize {
    if rva < 0x400 {
        usize::try_from(rva).expect("header RVA fits usize")
    } else {
        SECTION_OFFSET + usize::try_from(rva - SECTION_RVA).expect("section RVA fits usize")
    }
}

fn write_section(bytes: &mut [u8], at: usize, name: &[u8], rva: u32, size: u32, raw_offset: u32) {
    bytes[at..at + name.len()].copy_from_slice(name);
    put_u32(bytes, at + 8, size);
    put_u32(bytes, at + 12, rva);
    put_u32(bytes, at + 16, size);
    put_u32(bytes, at + 20, raw_offset);
    put_u32(bytes, at + 36, 0x4000_0040);
}

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn pe_exports(
    result: NativeExports,
) -> (
    Vec<rea_domain::native::native_exports::PeExport>,
    rea_domain::native::native_exports::NativeExportsCoverage,
    Vec<rea_domain::native::native_exports::NativeExportIssue>,
) {
    match result {
        NativeExports::Pe {
            exports,
            coverage,
            issues,
            ..
        } => (exports, coverage, issues),
        NativeExports::Elf { .. } => panic!("PE provider returned an ELF result"),
    }
}

#[test]
fn named_alias_ordinal_only_and_zero_slots_keep_upstream_ordering() {
    let mut bytes = fixture(
        64,
        &[Some(0x2000), Some(0), Some(0x2010), Some(0x1100)],
        &[
            ("Alias", 0),
            ("Forwarded", 3),
            ("Primary", 0),
            ("Unused", 1),
        ],
        false,
    );
    let directory = rva_to_offset(EXPORT_RVA);
    put_u32(&mut bytes, directory + 16, u32::MAX);
    bytes[rva_to_offset(0x1100)..rva_to_offset(0x1100) + 13].copy_from_slice(b"OTHER.Target\0");

    let result = inspect(&bytes).expect("valid export fixture");
    let (exports, coverage, issues) = pe_exports(result);
    assert_eq!(
        exports,
        vec![
            rea_domain::native::native_exports::PeExport {
                name: Some("Alias".to_owned()),
                ordinal: u64::from(u32::MAX),
                address: Some("0x180002000".to_owned()),
                forwarder: None,
            },
            rea_domain::native::native_exports::PeExport {
                name: Some("Primary".to_owned()),
                ordinal: u64::from(u32::MAX),
                address: Some("0x180002000".to_owned()),
                forwarder: None,
            },
            rea_domain::native::native_exports::PeExport {
                name: None,
                ordinal: u64::from(u32::MAX) + 2,
                address: Some("0x180002010".to_owned()),
                forwarder: None,
            },
            rea_domain::native::native_exports::PeExport {
                name: Some("Forwarded".to_owned()),
                ordinal: u64::from(u32::MAX) + 3,
                address: None,
                forwarder: Some("OTHER.Target".to_owned()),
            },
        ]
    );
    assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
    assert_eq!(coverage.examined_entries, 4);
    assert_eq!(coverage.exports, 4);
    assert!(issues.is_empty());
}

#[test]
fn header_tables_and_section_strings_are_mapped_independently() {
    let bytes = fixture(32, &[Some(0x2000)], &[("HeaderTable", 0)], true);
    let (exports, coverage, issues) = pe_exports(inspect(&bytes).expect("header fixture parses"));
    assert_eq!(exports[0].name.as_deref(), Some("HeaderTable"));
    assert_eq!(exports[0].address.as_deref(), Some("0x10002000"));
    assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
    assert!(issues.is_empty());
}

#[test]
fn strings_cross_adjacent_section_mappings_and_stop_before_later_conflicts() {
    let (exports, coverage, issues) = pe_exports(
        inspect(&section_boundary_fixture(None)).expect("adjacent section mappings parse"),
    );
    assert_eq!(exports[0].name.as_deref(), Some("BoundaryName"));
    assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
    assert!(issues.is_empty());

    let (conflicting_exports, conflicting_coverage, conflicting_issues) = pe_exports(
        inspect(&section_boundary_fixture(Some(0x1209)))
            .expect("conflict after the terminating byte is irrelevant"),
    );
    assert_eq!(conflicting_exports[0].name.as_deref(), Some("BoundaryName"));
    assert_eq!(
        conflicting_coverage.status,
        NativeExportsCoverageStatus::Complete
    );
    assert!(conflicting_issues.is_empty());
}

#[test]
fn conflicting_table_translations_take_precedence_over_a_gap() {
    let mut bytes = section_boundary_fixture(None);
    let section_table = 0x98 + usize::from(u16::from_le_bytes([bytes[0x94], bytes[0x95]]));
    put_u32(&mut bytes, section_table + 40 + 12, 0x1210);
    let export_directory_offset = rva_to_offset(EXPORT_RVA);
    put_u32(&mut bytes, export_directory_offset + 20, 8);
    put_u32(&mut bytes, export_directory_offset + 28, 0x11fc);

    let directory = TempDir::new().expect("temporary directory");
    let error = inspect_with_signal(&directory, &bytes, &CancellationSignal::new())
        .expect_err("conflicting mappings are rejected");
    assert!(matches!(error.kind(), AnalysisErrorKind::Input(_)));
}

#[test]
fn conflicting_section_mapping_inside_a_name_marks_coverage_partial() {
    let (exports, coverage, issues) = pe_exports(
        inspect(&section_boundary_fixture(Some(0x1204)))
            .expect("a recoverable name conflict produces partial coverage"),
    );
    assert!(exports.is_empty());
    assert_eq!(coverage.status, NativeExportsCoverageStatus::Partial);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].code, "name_unreadable");
}

#[test]
fn zero_sized_export_directory_keeps_non_forwarder_slots_as_addresses() {
    let mut bytes = fixture(64, &[Some(0x1100)], &[], false);
    put_u32(&mut bytes, 0x98 + 112 + 4, 0);
    let result = inspect(&bytes).expect("zero-sized directory remains parseable");
    assert!(matches!(
        &result,
        NativeExports::Pe {
            export_directory: Some(directory),
            ..
        } if directory.size == 0
    ));
    let (exports, coverage, issues) = pe_exports(result);
    assert_eq!(exports[0].address.as_deref(), Some("0x180001100"));
    assert_eq!(exports[0].forwarder, None);
    assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
    assert!(issues.is_empty());
}

#[test]
fn unreadable_and_out_of_range_names_mark_partial_without_fabricating_rows() {
    let mut bytes = fixture(
        64,
        &[Some(0x2000), Some(0x2010)],
        &[("Unreadable", 0), ("Stray", 9), ("Kept", 1)],
        false,
    );
    put_u32(&mut bytes, rva_to_offset(0x1080), 0x9000);
    let (exports, coverage, issues) =
        pe_exports(inspect(&bytes).expect("partial rows are reported"));
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0].name.as_deref(), Some("Kept"));
    assert_eq!(coverage.status, NativeExportsCoverageStatus::Partial);
    assert_eq!(coverage.examined_entries, 2);
    assert_eq!(coverage.exports, 1);
    assert_eq!(issues.len(), 2);
    assert_eq!(issues[0].code, "name_unreadable");
    assert_eq!(issues[0].location.as_deref(), Some("0x9000"));
    assert_eq!(issues[1].code, "malformed_entry");
}

#[test]
fn forwarder_nul_may_be_the_last_directory_byte_but_not_the_next_byte() {
    let mut accepted = fixture(64, &[Some(0x11f5)], &[], false);
    let forwarder = b"DLL.Target\0";
    accepted[rva_to_offset(0x11f5)..rva_to_offset(0x11f5) + forwarder.len()]
        .copy_from_slice(forwarder);
    let (exports, coverage, issues) = pe_exports(inspect(&accepted).expect("bounded forwarder"));
    assert_eq!(exports[0].forwarder.as_deref(), Some("DLL.Target"));
    assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
    assert!(issues.is_empty());

    let mut rejected = fixture(64, &[Some(0x11f6)], &[], false);
    let directory = rva_to_offset(EXPORT_RVA);
    put_u32(&mut rejected, directory + 12, 0x1300);
    let dll = b"fixture.dll\0";
    rejected[rva_to_offset(0x1300)..rva_to_offset(0x1300) + dll.len()].copy_from_slice(dll);
    rejected[rva_to_offset(0x11f6)..rva_to_offset(0x11f6) + forwarder.len()]
        .copy_from_slice(forwarder);
    let (rejected_exports, rejected_coverage, rejected_issues) =
        pe_exports(inspect(&rejected).expect("unterminated forwarder is a partial row"));
    assert!(rejected_exports.is_empty());
    assert_eq!(
        rejected_coverage.status,
        NativeExportsCoverageStatus::Partial
    );
    assert_eq!(rejected_issues[0].code, "malformed_entry");
    assert!(
        rejected_issues[0]
            .message
            .ends_with("String termination was not established within its 9-byte read allowance")
    );
}

fn alias_fixture(function_count: usize, name_count: usize, name: &[u8]) -> Vec<u8> {
    let function_rva = 0x1040u32;
    let function_table_bytes = function_count
        .checked_mul(4)
        .expect("function table size fits usize");
    let names_rva = function_rva
        .checked_add(u32::try_from(function_table_bytes).expect("function table fits RVA"))
        .expect("name table RVA fits");
    let name_table_bytes = name_count
        .checked_mul(4)
        .expect("name table size fits usize");
    let ordinals_rva = names_rva
        .checked_add(u32::try_from(name_table_bytes).expect("name table fits RVA"))
        .expect("ordinal table RVA fits");
    let ordinal_table_bytes = name_count
        .checked_mul(2)
        .expect("ordinal table size fits usize");
    let name_rva = ordinals_rva
        .checked_add(u32::try_from(ordinal_table_bytes).expect("ordinal table fits RVA"))
        .expect("shared name RVA fits");
    let section_end_rva = name_rva
        .checked_add(u32::try_from(name.len()).expect("shared name fits RVA"))
        .and_then(|end| end.checked_add(1))
        .expect("fixture section end RVA fits");
    let section_bytes =
        usize::try_from(section_end_rva - SECTION_RVA).expect("fixture section size fits usize");
    let mut bytes = fixture(64, &[Some(0x2000)], &[], false);
    bytes.resize(SECTION_OFFSET + section_bytes, 0);
    let section_table = 0x98 + usize::from(u16::from_le_bytes([bytes[0x94], bytes[0x95]]));
    let section_bytes_u32 = u32::try_from(section_bytes).expect("fixture section size fits RVA");
    write_section(
        &mut bytes,
        section_table,
        b".edata",
        SECTION_RVA,
        section_bytes_u32,
        u32::try_from(SECTION_OFFSET).expect("section offset fits"),
    );
    let directory = rva_to_offset(EXPORT_RVA);
    put_u32(&mut bytes, directory + 12, 0x1030);
    let dll_name_offset = rva_to_offset(0x1030);
    bytes[dll_name_offset..dll_name_offset + 11].copy_from_slice(b"fixture.dll");
    bytes[dll_name_offset + 11] = 0;
    put_u32(
        &mut bytes,
        directory + 20,
        u32::try_from(function_count).expect("function count fits"),
    );
    put_u32(
        &mut bytes,
        directory + 24,
        u32::try_from(name_count).expect("name count fits"),
    );
    put_u32(&mut bytes, directory + 28, function_rva);
    put_u32(&mut bytes, directory + 32, names_rva);
    put_u32(&mut bytes, directory + 36, ordinals_rva);

    let functions = rva_to_offset(function_rva);
    let names = rva_to_offset(names_rva);
    let ordinals = rva_to_offset(ordinals_rva);
    for index in 0..function_count {
        let offset = functions + index * 4;
        put_u32(&mut bytes, offset, 0x2000);
    }
    for index in 0..name_count {
        put_u32(&mut bytes, names + index * 4, name_rva);
        put_u16(&mut bytes, ordinals + index * 2, 0);
    }
    let name_offset = rva_to_offset(name_rva);
    bytes[name_offset..name_offset + name.len()].copy_from_slice(name);
    bytes[name_offset + name.len()] = 0;
    bytes
}

#[test]
fn rejects_declared_tables_above_the_row_budget_before_mapping_them() {
    let mut bytes = fixture(64, &[], &[], false);
    let declared = u32::try_from(MAX_NATIVE_EXPORT_ROWS + 1).expect("row budget fits");
    put_u32(&mut bytes, rva_to_offset(EXPORT_RVA) + 20, declared);
    let directory = TempDir::new().expect("temporary directory");
    let error = inspect_with_signal(&directory, &bytes, &CancellationSignal::new())
        .expect_err("declared row budget is refused");
    let AnalysisErrorKind::ResourceConstraint(constraint) = error.kind() else {
        panic!("row limit should be a typed resource constraint");
    };
    assert_eq!(constraint.resource, ResourceKind::Capacity);
    assert!(constraint.reason.contains("export inventory allowance"));
}

#[test]
fn output_alias_expansion_is_bounded_by_the_row_allowance() {
    let count = MAX_NATIVE_EXPORT_ROWS / 2 + 1;
    let bytes = alias_fixture(count, count, b"Alias");
    let directory = TempDir::new().expect("temporary directory");
    let error = inspect_with_signal(&directory, &bytes, &CancellationSignal::new())
        .expect_err("expanded aliases exceed the output row allowance");
    let AnalysisErrorKind::ResourceConstraint(constraint) = error.kind() else {
        panic!("row limit should be a typed resource constraint");
    };
    assert_eq!(constraint.resource, ResourceKind::Capacity);
    assert!(constraint.reason.contains("export inventory allowance"));
}

#[test]
fn retained_text_budget_counts_utf8_bytes_through_the_public_provider() {
    let count = MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES / 4095 + 2;
    let name = format!("{}x", "ÿ".repeat(2047));
    assert_eq!(name.len(), 4095);
    let bytes = alias_fixture(1, count, name.as_bytes());
    let directory = TempDir::new().expect("temporary directory");
    let error = inspect_with_signal(&directory, &bytes, &CancellationSignal::new())
        .expect_err("UTF-8 names exceed the retained text allowance");
    let AnalysisErrorKind::ResourceConstraint(constraint) = error.kind() else {
        panic!("retained text limit should be a typed resource constraint");
    };
    assert_eq!(constraint.resource, ResourceKind::Capacity);
    assert!(constraint.reason.contains("retained-text allowance"));
}

#[test]
fn caller_cancellation_is_not_discarded() {
    let bytes = fixture(64, &[], &[], false);
    let directory = TempDir::new().expect("temporary directory");
    let signal = CancellationSignal::new();
    signal.cancel();
    let error = inspect_with_signal(&directory, &bytes, &signal)
        .expect_err("pre-cancelled export inspection is rejected");
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
}

#[test]
fn malformed_images_are_rejected_through_the_provider_surface() {
    let error = inspect(b"MZ").expect_err("truncated PE image is malformed");
    assert!(matches!(error.kind(), AnalysisErrorKind::Input(_)));
}
