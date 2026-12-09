//! Public-API tests for PE standard imports, delay imports, and ordinal hashes.

#![allow(clippy::expect_used, clippy::panic)]

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_imports::{
    InspectPeImportsInput, PeImportCoverageStatus, PeImportFormat, PeImportIssueCode, PeImports,
};
use rea_native::pe::{PeImportsFailure, parse_pe_imports};

const FILE_OFFSET: usize = 0x400;
const SECTION_RVA: u32 = 0x1000;
const FILE_NAME: &str = "/fixtures/imports.exe";

fn fixture(bits: u8, delay: bool, imports: bool) -> Vec<u8> {
    let mut bytes = vec![0; FILE_OFFSET + 0x800];
    bytes[0..2].copy_from_slice(b"MZ");
    put_u32(&mut bytes, 60, 128);
    bytes[128..132].copy_from_slice(b"PE\0\0");
    let wide = bits == 64;
    put_u16(&mut bytes, 132, if wide { 0x8664 } else { 0x014c });
    put_u16(&mut bytes, 134, 1);
    let directories_at = if wide { 112 } else { 96 };
    let optional_size = directories_at + 16 * 8;
    put_u16(
        &mut bytes,
        148,
        u16::try_from(optional_size).expect("fixture optional header fits"),
    );
    let optional = 152;
    put_u16(&mut bytes, optional, if wide { 0x20b } else { 0x10b });
    if wide {
        bytes[optional + 24..optional + 32].copy_from_slice(&0x0001_8000_0000_u64.to_le_bytes());
    } else {
        put_u32(&mut bytes, optional + 28, 0x1000_0000);
    }
    put_u32(
        &mut bytes,
        optional + directories_at - 4,
        u32::try_from(16).expect("directory count fits"),
    );
    put_u32(
        &mut bytes,
        optional + 60,
        u32::try_from(FILE_OFFSET).expect("section offset fits"),
    );
    let section = optional + optional_size;
    bytes[section..section + 6].copy_from_slice(b".idata");
    put_u32(&mut bytes, section + 8, 0x800);
    put_u32(&mut bytes, section + 12, SECTION_RVA);
    put_u32(&mut bytes, section + 16, 0x800);
    put_u32(
        &mut bytes,
        section + 20,
        u32::try_from(FILE_OFFSET).expect("section offset fits"),
    );
    put_u32(&mut bytes, section + 36, 0x4000_0040);

    let optional_directories = optional + directories_at;
    if imports {
        put_u32(&mut bytes, optional_directories + 8, 0x1000);
        put_u32(&mut bytes, optional_directories + 12, 40);
        put_u32(&mut bytes, file_offset(0x1000), 0x1040);
        put_u32(&mut bytes, file_offset(0x1000) + 12, 0x10c0);
        put_u32(&mut bytes, file_offset(0x1000) + 16, 0x1060);
        put_thunk(&mut bytes, 0x1040, bits, 0x1080);
        put_thunk(&mut bytes, 0x1040 + u32::from(bits / 8), bits, 0x10a0);
        put_thunk(&mut bytes, 0x1060, bits, 0x1080);
        put_thunk(&mut bytes, 0x1060 + u32::from(bits / 8), bits, 0x10a0);
        put_u16(&mut bytes, file_offset(0x1080), 1);
        put_string(&mut bytes, 0x1082, "GetProcAddress");
        put_u16(&mut bytes, file_offset(0x10a0), 2);
        put_string(&mut bytes, 0x10a2, "ExitProcess");
        put_string(&mut bytes, 0x10c0, "KERNEL32.dll");
    }
    if delay {
        put_u32(&mut bytes, optional_directories + 13 * 8, 0x1100);
        put_u32(&mut bytes, optional_directories + 13 * 8 + 4, 64);
        let descriptor = file_offset(0x1100);
        put_u32(&mut bytes, descriptor, 1);
        put_u32(&mut bytes, descriptor + 4, 0x1190);
        put_u32(&mut bytes, descriptor + 12, 0x1220);
        put_u32(&mut bytes, descriptor + 16, 0x1200);
        put_thunk(&mut bytes, 0x1200, bits, 0x1240);
        put_thunk(&mut bytes, 0x1220, bits, 0x1240);
        put_u16(&mut bytes, file_offset(0x1240), 3);
        put_string(&mut bytes, 0x1242, "Sleep");
        put_string(&mut bytes, 0x1190, "KERNEL32.dll");
    }
    bytes
}

fn file_offset(rva: u32) -> usize {
    FILE_OFFSET + usize::try_from(rva - SECTION_RVA).expect("fixture RVA fits usize")
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_thunk(bytes: &mut [u8], rva: u32, bits: u8, value: u64) {
    let offset = file_offset(rva);
    if bits == 64 {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    } else {
        put_u32(
            bytes,
            offset,
            u32::try_from(value).expect("PE32 thunk values fit u32"),
        );
    }
}

fn put_string(bytes: &mut [u8], rva: u32, value: &str) {
    let offset = file_offset(rva);
    bytes[offset..offset + value.len()].copy_from_slice(value.as_bytes());
}

fn parse_with_signal(
    bytes: &[u8],
    input: &InspectPeImportsInput,
    signal: &CancellationSignal,
) -> Result<PeImports, PeImportsFailure> {
    parse_pe_imports(
        bytes,
        InspectedArtifact {
            path: input.path.clone(),
            sha256: Sha256Digest::of(bytes),
            bytes: u32::try_from(bytes.len()).expect("fixture is bounded"),
        },
        input,
        signal,
    )
}

fn parse(bytes: &[u8], input: &InspectPeImportsInput) -> Result<PeImports, PeImportsFailure> {
    parse_with_signal(bytes, input, &CancellationSignal::new())
}

#[test]
fn named_pe32_plus_imports_match_the_upstream_fixture_hash() {
    let bytes = fixture(64, false, true);
    let report =
        parse(&bytes, &InspectPeImportsInput::new(FILE_NAME)).expect("PE32+ imports parse");
    assert_eq!(report.format, PeImportFormat::Pe32Plus);
    assert_eq!(report.imports[0].name.as_deref(), Some("KERNEL32.dll"));
    assert_eq!(
        report.imports[0].functions[0].name.as_deref(),
        Some("GetProcAddress")
    );
    assert_eq!(
        report.imports[0].functions[1].name.as_deref(),
        Some("ExitProcess")
    );
    assert_eq!(
        report.imphash.md5.as_deref(),
        Some("92cef6cc91a85825f3c8a0516517c66f")
    );
    assert_eq!(report.coverage.status, PeImportCoverageStatus::Complete);
}

#[test]
fn named_pe32_imports_use_four_byte_thunks() {
    let bytes = fixture(32, false, true);
    let report = parse(&bytes, &InspectPeImportsInput::new(FILE_NAME)).expect("PE32 imports parse");
    assert_eq!(report.format, PeImportFormat::Pe32);
    assert_eq!(report.bits, 32);
    assert_eq!(report.imports[0].functions.len(), 2);
    assert_eq!(
        report.imphash.md5.as_deref(),
        Some("92cef6cc91a85825f3c8a0516517c66f")
    );
}

#[test]
fn ordinal_thunks_are_preserved_without_a_function_name() {
    let mut bytes = fixture(64, false, true);
    let table = file_offset(0x1040);
    bytes[table..table + 8].copy_from_slice(&(0x8000_0000_0000_0007u64).to_le_bytes());
    let report =
        parse(&bytes, &InspectPeImportsInput::new(FILE_NAME)).expect("ordinal imports parse");
    assert_eq!(report.imports[0].functions[0].ordinal, Some(7));
    assert_eq!(report.imports[0].functions[0].name, None);
    assert_eq!(report.imports[0].functions[0].thunk_hex, "8000000000000007");
}

#[test]
fn delay_load_rows_are_separate_from_the_standard_import_hash() {
    let bytes = fixture(64, true, true);
    let report =
        parse(&bytes, &InspectPeImportsInput::new(FILE_NAME)).expect("delay imports parse");
    assert_eq!(
        report.delay_imports[0].name.as_deref(),
        Some("KERNEL32.dll")
    );
    assert_eq!(
        report.delay_imports[0].functions[0].name.as_deref(),
        Some("Sleep")
    );
    assert_eq!(
        report.imphash.md5.as_deref(),
        Some("92cef6cc91a85825f3c8a0516517c66f")
    );
    assert_eq!(report.coverage.examined_dlls, 2);
}

#[test]
fn absent_import_directory_is_complete_but_has_no_hash() {
    let bytes = fixture(64, false, false);
    let report = parse(&bytes, &InspectPeImportsInput::new(FILE_NAME)).expect("empty import parse");
    assert!(report.import_directory.is_none());
    assert!(report.imports.is_empty());
    assert_eq!(report.coverage.status, PeImportCoverageStatus::Complete);
    assert!(report.imphash.md5.is_none());
}

#[test]
fn descriptor_and_function_allowances_fail_closed() {
    let bytes = fixture(64, true, true);
    let mut input = InspectPeImportsInput::new(FILE_NAME);
    input.max_dlls = 1;
    assert!(matches!(
        parse(&bytes, &input),
        Err(PeImportsFailure::Limit { .. })
    ));
    input.max_dlls = 256;
    input.max_functions = 1;
    assert!(matches!(
        parse(&bytes, &input),
        Err(PeImportsFailure::Limit { .. })
    ));
}

#[test]
fn descriptor_mapping_gaps_return_partial_coverage_with_retained_rows() {
    let source = fixture(64, false, true);
    let split_len = 0x1000 + (0x800 - 0x28);
    let mut split = vec![0xcc; split_len];
    split[..FILE_OFFSET + 20].copy_from_slice(&source[..FILE_OFFSET + 20]);
    split[0x1000..].copy_from_slice(&source[FILE_OFFSET + 0x28..]);
    let section = 152 + 240;
    put_u16(&mut split, 134, 2);
    put_u32(&mut split, section + 8, 20);
    put_u32(&mut split, section + 16, 20);
    let second = section + 40;
    split[second..second + 7].copy_from_slice(b".idata2");
    put_u32(&mut split, second + 8, 0x800 - 0x28);
    put_u32(&mut split, second + 12, 0x1028);
    put_u32(&mut split, second + 16, 0x800 - 0x28);
    put_u32(&mut split, second + 20, 0x1000);
    put_u32(&mut split, second + 36, 0x4000_0040);
    let report = parse(&split, &InspectPeImportsInput::new(FILE_NAME))
        .expect("partial descriptor coverage is retained");
    assert_eq!(report.imports.len(), 1);
    assert_eq!(
        report
            .import_directory
            .as_ref()
            .expect("directory exists")
            .locations
            .len(),
        1
    );
    assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
    assert!(
        report
            .issues
            .iter()
            .any(|issue| issue.code == PeImportIssueCode::DescriptorUnreadable)
    );
    assert!(report.imphash.md5.is_none());
}

#[test]
fn cancellation_is_checked_before_parsing() {
    let bytes = fixture(64, false, true);
    let signal = CancellationSignal::new();
    signal.cancel();
    assert_eq!(
        parse_with_signal(&bytes, &InspectPeImportsInput::new(FILE_NAME), &signal,),
        Err(PeImportsFailure::Cancelled)
    );
}

#[test]
fn unreadable_standard_names_and_thunks_reduce_coverage_and_withhold_hash() {
    let mut unreadable_name_bytes = fixture(64, false, true);
    put_u32(
        &mut unreadable_name_bytes,
        file_offset(0x1000) + 12,
        0x7fff_0000,
    );
    let unreadable_name_report = parse(
        &unreadable_name_bytes,
        &InspectPeImportsInput::new(FILE_NAME),
    )
    .expect("unreadable name retains partial metadata");
    assert_eq!(unreadable_name_report.imports[0].name, None);
    assert_eq!(
        unreadable_name_report.coverage.status,
        PeImportCoverageStatus::Partial
    );
    assert!(unreadable_name_report.imphash.md5.is_none());

    let mut unreadable_thunk_bytes = fixture(64, false, true);
    put_u32(
        &mut unreadable_thunk_bytes,
        file_offset(0x1000),
        0x7fff_0000,
    );
    let unreadable_thunk_report = parse(
        &unreadable_thunk_bytes,
        &InspectPeImportsInput::new(FILE_NAME),
    )
    .expect("unreadable thunk retains partial metadata");
    assert!(unreadable_thunk_report.imports[0].functions.is_empty());
    assert_eq!(
        unreadable_thunk_report.issues[0].code,
        PeImportIssueCode::ThunkUnreadable
    );
    assert_eq!(
        unreadable_thunk_report.coverage.status,
        PeImportCoverageStatus::Partial
    );
    assert!(unreadable_thunk_report.imphash.md5.is_none());
}

#[test]
fn zero_first_thunk_is_reported_as_partial_metadata() {
    let mut bytes = fixture(64, false, true);
    put_u32(&mut bytes, file_offset(0x1000) + 16, 0);
    let report =
        parse(&bytes, &InspectPeImportsInput::new(FILE_NAME)).expect("zero IAT is reported");
    assert_eq!(report.imports[0].name.as_deref(), Some("KERNEL32.dll"));
    assert!(report.imports[0].functions.is_empty());
    assert!(report.issues[0].message.contains("FirstThunk"));
    assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
    assert!(report.imphash.md5.is_none());
}

#[test]
fn ordinal_hash_uses_known_names_and_the_decimal_fallback() {
    let mut unknown_ordinal_bytes = fixture(32, false, true);
    let unknown_dll_name = file_offset(0x10c0);
    unknown_ordinal_bytes[unknown_dll_name..unknown_dll_name + 12].fill(0);
    unknown_ordinal_bytes[unknown_dll_name..unknown_dll_name + 10].copy_from_slice(b"USER32.dll");
    put_u32(&mut unknown_ordinal_bytes, file_offset(0x1040), 0x8000_002a);
    put_u32(&mut unknown_ordinal_bytes, file_offset(0x1044), 0);
    put_u32(&mut unknown_ordinal_bytes, file_offset(0x1064), 0);
    let unknown_ordinal_report = parse(
        &unknown_ordinal_bytes,
        &InspectPeImportsInput::new(FILE_NAME),
    )
    .expect("unknown ordinal uses decimal fallback");
    assert_eq!(
        unknown_ordinal_report.imports[0].functions[0].ordinal,
        Some(42)
    );
    assert_eq!(
        unknown_ordinal_report.imphash.md5.as_deref(),
        Some("f39f7ee67c122319a74d4270d3e5c36c")
    );

    let mut known_ordinal_bytes = fixture(32, false, true);
    let known_dll_name = file_offset(0x10c0);
    known_ordinal_bytes[known_dll_name..known_dll_name + 12].fill(0);
    known_ordinal_bytes[known_dll_name..known_dll_name + 12].copy_from_slice(b"OLEAUT32.dll");
    put_u32(&mut known_ordinal_bytes, file_offset(0x1040), 0x8000_0002);
    put_u32(&mut known_ordinal_bytes, file_offset(0x1044), 0);
    put_u32(&mut known_ordinal_bytes, file_offset(0x1064), 0);
    let known_ordinal_report = parse(&known_ordinal_bytes, &InspectPeImportsInput::new(FILE_NAME))
        .expect("known ordinal name contributes to imphash");
    assert_eq!(
        known_ordinal_report.imphash.md5.as_deref(),
        Some("3dc76082b322e4bf41120e4657c7f5c6")
    );

    for (fallback_dll, fallback_ordinal, expected_hash) in [
        ("OLEAUT32.dll", 999_u16, "ac4335c367c483416ad8947728b70e5d"),
        ("KERNEL32.dll", 2_u16, "5868397225224592018a825b5b6b6b02"),
    ] {
        let mut fallback_bytes = fixture(32, false, true);
        let fallback_name_offset = file_offset(0x10c0);
        fallback_bytes[fallback_name_offset..fallback_name_offset + 12].fill(0);
        fallback_bytes[fallback_name_offset..fallback_name_offset + fallback_dll.len()]
            .copy_from_slice(fallback_dll.as_bytes());
        put_u32(
            &mut fallback_bytes,
            file_offset(0x1040),
            0x8000_0000 | u32::from(fallback_ordinal),
        );
        put_u32(&mut fallback_bytes, file_offset(0x1044), 0);
        put_u32(&mut fallback_bytes, file_offset(0x1064), 0);

        let fallback_report = parse(&fallback_bytes, &InspectPeImportsInput::new(FILE_NAME))
            .expect("unmapped ordinal uses decimal fallback");
        assert_eq!(
            fallback_report.imphash.md5.as_deref(),
            Some(expected_hash),
            "{fallback_dll} ordinal {fallback_ordinal} should use its decimal fallback"
        );
    }
}

#[test]
fn delay_load_zero_tables_and_virtual_addresses_are_partial_without_changing_hash() {
    for field in [12, 16] {
        let mut bytes = fixture(64, true, true);
        put_u32(&mut bytes, file_offset(0x1100) + field, 0);
        let report = parse(&bytes, &InspectPeImportsInput::new(FILE_NAME))
            .expect("zero delay table is partial metadata");
        assert!(report.delay_imports[0].functions.is_empty());
        assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
        assert_eq!(
            report.imphash.md5.as_deref(),
            Some("92cef6cc91a85825f3c8a0516517c66f")
        );
    }

    let mut virtual_address_bytes = fixture(64, true, true);
    put_u32(&mut virtual_address_bytes, file_offset(0x1100), 0);
    let virtual_address_report = parse(
        &virtual_address_bytes,
        &InspectPeImportsInput::new(FILE_NAME),
    )
    .expect("virtual-address delay descriptor is reported");
    assert!(virtual_address_report.delay_imports.is_empty());
    assert_eq!(
        virtual_address_report.issues[0].code,
        PeImportIssueCode::UnsupportedForm
    );
    assert_eq!(
        virtual_address_report.imphash.md5.as_deref(),
        Some("92cef6cc91a85825f3c8a0516517c66f")
    );
}

#[test]
fn a_nonterminating_dll_name_cannot_cross_the_uint32_rva_end() {
    let mut bytes = fixture(64, false, true);
    let high_offset = 0xc00;
    bytes.resize(high_offset + 8, 0);
    let section = 152 + 240;
    put_u16(&mut bytes, 134, 2);
    let second = section + 40;
    bytes[second..second + 5].copy_from_slice(b".high");
    put_u32(&mut bytes, second + 8, 8);
    put_u32(&mut bytes, second + 12, 0xffff_fff8);
    put_u32(&mut bytes, second + 16, 8);
    put_u32(
        &mut bytes,
        second + 20,
        u32::try_from(high_offset).expect("fixture file offset fits"),
    );
    put_u32(&mut bytes, second + 36, 0x4000_0040);
    bytes[high_offset..high_offset + 8].copy_from_slice(b"KERNEL32");
    put_u32(&mut bytes, file_offset(0x1000) + 12, 0xffff_fff8);
    let report = parse(&bytes, &InspectPeImportsInput::new(FILE_NAME))
        .expect("nonterminating name is reported as partial");
    assert_eq!(report.imports[0].name, None);
    assert_eq!(report.issues[0].location.as_deref(), Some("0xfffffff8"));
    assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
    assert!(report.imphash.md5.is_none());
}

#[test]
fn iat_rva_overflow_retains_only_valid_rows() {
    let mut bytes = fixture(32, false, true);
    put_u32(&mut bytes, file_offset(0x1000) + 16, 0xffff_fffc);
    let report = parse(&bytes, &InspectPeImportsInput::new(FILE_NAME))
        .expect("IAT overflow retains earlier valid rows");
    assert_eq!(report.imports[0].functions.len(), 1);
    assert_eq!(report.imports[0].functions[0].iat_rva, 0xffff_fffc);
    assert!(
        report
            .issues
            .iter()
            .any(|issue| issue.location.as_deref() == Some("0x100000000"))
    );
    assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
    assert!(report.imphash.md5.is_none());
}

#[test]
fn an_unmapped_iat_tail_stops_replay_after_retaining_named_imports() {
    let mut bytes = fixture(64, false, true);
    let iat_rva = 0x17f0;
    put_u32(&mut bytes, file_offset(0x1000) + 16, iat_rva);
    put_thunk(&mut bytes, iat_rva, 64, 0x1080);
    put_thunk(&mut bytes, iat_rva + 8, 64, 0x10a0);

    let report = parse(&bytes, &InspectPeImportsInput::new(FILE_NAME))
        .expect("an unmapped IAT tail should stop replay without rejecting valid imports");

    assert_eq!(report.imports[0].functions.len(), 2);
    assert_eq!(report.coverage.status, PeImportCoverageStatus::Complete);
}

#[test]
fn conflicting_iat_mappings_are_rejected_as_malformed() {
    let mut bytes = fixture(64, false, true);
    let section = 152 + 240;
    put_u16(&mut bytes, 134, 2);
    let second = section + 40;
    bytes[second..second + 8].copy_from_slice(b".overlap");
    put_u32(&mut bytes, second + 8, 16);
    put_u32(&mut bytes, second + 12, 0x17f0);
    put_u32(&mut bytes, second + 16, 16);
    put_u32(&mut bytes, second + 20, 0x800);
    put_u32(&mut bytes, file_offset(0x1000) + 16, 0x17f0);

    let error = parse(&bytes, &InspectPeImportsInput::new(FILE_NAME))
        .expect_err("conflicting IAT mappings must fail closed");

    assert!(matches!(error, PeImportsFailure::Malformed(_)));
}
