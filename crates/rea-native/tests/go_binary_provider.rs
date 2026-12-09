//! Public-API integration tests for Go binary inspection and universal Mach-O selection.
#![allow(clippy::expect_used, clippy::indexing_slicing)]

use std::fs;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisErrorKind, InputIssueReason};
use rea_domain::go_binary::{
    GoBinaryArchitecture, GoBinaryByteOrder, GoBinaryFormat, InspectGoBinaryInput,
};
use rea_native::GoBinaryProvider;
use rea_test_fixtures::pe_hardening::pe_hardening_fixture;
use tempfile::TempDir;

const FAT_SLICE_OFFSET: usize = 64;
const THIN_HEADER_SIZE: usize = 32;
const GO_IMAGE_SIZE: usize = 2048;
const GO_HEADER_OFFSET: usize = 1024;
const GO_MODULE_TEXT: &[u8] = b"path\texample.com/demo\nmod\texample.com/demo\t(devel)\t\n";
const MODULE_START: &[u8; 16] = &[
    0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
];
const MODULE_END: &[u8; 16] = &[
    0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2,
];

fn inspect(
    bytes: &[u8],
    architecture: Option<GoBinaryArchitecture>,
    directory: &TempDir,
) -> Result<rea_domain::go_binary::GoBinary, rea_domain::error::AnalysisError> {
    let path = directory.path().join("subject");
    fs::write(&path, bytes).expect("write synthetic native image");
    let input = InspectGoBinaryInput {
        path: path
            .to_str()
            .expect("temporary artifact path is UTF-8")
            .to_owned(),
        architecture,
    };
    GoBinaryProvider.inspect(&input, &CancellationSignal::new())
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put32_be(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn elf_identity_fixture() -> Vec<u8> {
    let mut bytes = vec![0_u8; 512];
    bytes[..16].copy_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    put16(&mut bytes, 16, 2);
    put16(&mut bytes, 18, 62);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 32, 64);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 54, 56);
    put16(&mut bytes, 56, 1);
    put16(&mut bytes, 58, 64);
    put32(&mut bytes, 64, 1);
    put32(&mut bytes, 68, 6);
    put64(&mut bytes, 80, 0x400000);
    put64(&mut bytes, 88, 0x400000);
    put64(&mut bytes, 96, 512);
    put64(&mut bytes, 104, 512);
    put64(&mut bytes, 112, 4096);
    bytes
}

fn thin_macho(cpu_type: u32, cpu_subtype: u32) -> Vec<u8> {
    let mut bytes = vec![0_u8; THIN_HEADER_SIZE];
    bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    put32(&mut bytes, 4, cpu_type);
    put32(&mut bytes, 8, cpu_subtype);
    bytes
}

fn universal_macho(slices: &[(u32, u32)]) -> Vec<u8> {
    let table_end = 8 + slices.len() * 20;
    let mut bytes = vec![0_u8; 64 + slices.len() * 64];
    bytes[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    put32_be(
        &mut bytes,
        4,
        u32::try_from(slices.len()).expect("fixture slice count fits u32"),
    );
    for (index, &(cpu_type, cpu_subtype)) in slices.iter().enumerate() {
        let entry = 8 + index * 20;
        let offset = FAT_SLICE_OFFSET + index * 64;
        put32_be(&mut bytes, entry, cpu_type);
        put32_be(&mut bytes, entry + 4, cpu_subtype);
        put32_be(
            &mut bytes,
            entry + 8,
            u32::try_from(offset).expect("fixture slice offset fits u32"),
        );
        put32_be(&mut bytes, entry + 12, 32);
        put32_be(&mut bytes, entry + 16, 4);
        bytes[offset..offset + 4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        put32(&mut bytes, offset + 4, cpu_type);
        put32(&mut bytes, offset + 8, cpu_subtype);
    }
    assert!(
        table_end <= FAT_SLICE_OFFSET,
        "fixture slice table must fit before slice contents"
    );
    bytes
}

fn write_varint(bytes: &mut [u8], offset: usize, value: usize) -> usize {
    assert!(value < 128, "fixture varint must fit in one byte");
    bytes[offset] = u8::try_from(value).expect("fixture varint fits u8");
    offset + 1
}

fn macho_with_go_build_info() -> Vec<u8> {
    const BASE_ADDRESS: u64 = 0x100000000;
    const COMMAND_OFFSET: usize = 32;
    const SECTION_OFFSET: usize = COMMAND_OFFSET + 72;
    const GO_SECTION_SIZE: usize = 256;

    let mut bytes = vec![0_u8; GO_IMAGE_SIZE];
    bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    put32(&mut bytes, 4, 0x0100_0007);
    put32(&mut bytes, 8, 3);
    put32(&mut bytes, 16, 1);
    put32(&mut bytes, 20, 152);

    put32(&mut bytes, COMMAND_OFFSET, 0x19);
    put32(&mut bytes, COMMAND_OFFSET + 4, 152);
    bytes[COMMAND_OFFSET + 8..COMMAND_OFFSET + 14].copy_from_slice(b"__TEXT");
    put64(&mut bytes, COMMAND_OFFSET + 24, BASE_ADDRESS);
    put64(
        &mut bytes,
        COMMAND_OFFSET + 32,
        u64::try_from(GO_IMAGE_SIZE).expect("image size fits u64"),
    );
    put64(&mut bytes, COMMAND_OFFSET + 40, 0);
    put64(
        &mut bytes,
        COMMAND_OFFSET + 48,
        u64::try_from(GO_IMAGE_SIZE).expect("image size fits u64"),
    );
    put32(&mut bytes, COMMAND_OFFSET + 56, 3);
    put32(&mut bytes, COMMAND_OFFSET + 60, 3);
    put32(&mut bytes, COMMAND_OFFSET + 64, 1);

    bytes[SECTION_OFFSET..SECTION_OFFSET + 14].copy_from_slice(b"__go_buildinfo");
    bytes[SECTION_OFFSET + 16..SECTION_OFFSET + 22].copy_from_slice(b"__TEXT");
    put64(
        &mut bytes,
        SECTION_OFFSET + 32,
        BASE_ADDRESS + u64::try_from(GO_HEADER_OFFSET).expect("header offset fits u64"),
    );
    put64(
        &mut bytes,
        SECTION_OFFSET + 40,
        u64::try_from(GO_SECTION_SIZE).expect("section size fits u64"),
    );
    put32(
        &mut bytes,
        SECTION_OFFSET + 48,
        u32::try_from(GO_HEADER_OFFSET).expect("header offset fits u32"),
    );

    bytes[GO_HEADER_OFFSET..GO_HEADER_OFFSET + 14].copy_from_slice(b"\xff Go buildinf:");
    bytes[GO_HEADER_OFFSET + 14] = 8;
    bytes[GO_HEADER_OFFSET + 15] = 2;
    let mut cursor = GO_HEADER_OFFSET + 32;
    cursor = write_varint(&mut bytes, cursor, b"go1.26.0".len());
    bytes[cursor..cursor + b"go1.26.0".len()].copy_from_slice(b"go1.26.0");
    cursor += b"go1.26.0".len();
    let module_size = MODULE_START.len() + GO_MODULE_TEXT.len() + MODULE_END.len();
    cursor = write_varint(&mut bytes, cursor, module_size);
    bytes[cursor..cursor + MODULE_START.len()].copy_from_slice(MODULE_START);
    cursor += MODULE_START.len();
    bytes[cursor..cursor + GO_MODULE_TEXT.len()].copy_from_slice(GO_MODULE_TEXT);
    cursor += GO_MODULE_TEXT.len();
    bytes[cursor..cursor + MODULE_END.len()].copy_from_slice(MODULE_END);
    bytes
}

fn universal_macho_with_go_info() -> Vec<u8> {
    let image = macho_with_go_build_info();
    let offset = FAT_SLICE_OFFSET;
    let mut bytes = vec![0_u8; offset + image.len()];
    bytes[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    put32_be(&mut bytes, 4, 1);
    put32_be(&mut bytes, 8, 0x0100_0007);
    put32_be(&mut bytes, 12, 3);
    put32_be(
        &mut bytes,
        16,
        u32::try_from(offset).expect("fixture slice offset fits u32"),
    );
    put32_be(
        &mut bytes,
        20,
        u32::try_from(image.len()).expect("fixture image size fits u32"),
    );
    put32_be(&mut bytes, 24, 4);
    bytes[offset..offset + image.len()].copy_from_slice(&image);
    bytes
}

#[test]
fn provider_reports_identity_for_elf_pe_and_macho_images() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let elf = inspect(&elf_identity_fixture(), None, &directory)
        .expect("public provider should inspect a valid ELF identity fixture");
    assert_eq!(
        elf.format,
        GoBinaryFormat::Elf,
        "ELF identity should retain its native format"
    );
    assert_eq!(
        elf.architecture, "amd64",
        "ELF machine 62 should map to amd64"
    );
    assert_eq!(
        elf.bits, 64,
        "ELF class should determine 64-bit image width"
    );
    assert_eq!(
        elf.byte_order,
        GoBinaryByteOrder::Little,
        "ELF identification should report little-endian order"
    );

    let pe_bytes = pe_hardening_fixture(64, 0, None);
    let pe = inspect(&pe_bytes, None, &directory)
        .expect("public provider should inspect a valid PE identity fixture");
    assert_eq!(
        pe.format,
        GoBinaryFormat::Pe,
        "PE identity should retain its native format"
    );
    assert_eq!(
        pe.architecture, "amd64",
        "PE machine 0x8664 should map to amd64"
    );
    assert_eq!(
        pe.bits, 64,
        "PE optional-header magic should determine 64-bit width"
    );

    let macho_bytes = thin_macho(0x0100_0007, 3);
    let macho = inspect(&macho_bytes, None, &directory)
        .expect("public provider should inspect a valid thin Mach-O identity fixture");
    assert_eq!(
        macho.format,
        GoBinaryFormat::Macho,
        "Mach-O identity should retain its native format"
    );
    assert_eq!(
        macho.architecture, "amd64",
        "Mach-O CPU type should map to amd64"
    );
    assert_eq!(macho.bits, 64, "Mach-O magic should determine 64-bit width");
}

#[test]
fn provider_rejects_architecture_selection_for_a_non_universal_artifact() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let error = inspect(
        b"not a universal image",
        Some(GoBinaryArchitecture::Arm64),
        &directory,
    )
    .expect_err("a selector must not be ignored for a thin or invalid image");
    assert!(
        matches!(error.kind(), rea_domain::error::AnalysisErrorKind::Input(_)),
        "selecting an architecture for a non-universal artifact should be an input error",
    );
}

#[test]
fn provider_selects_one_requested_universal_macho_slice_and_retains_container_identity() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let bytes = universal_macho(&[(0x0100_0007, 3), (0x0100_000c, 0)]);
    let report = inspect(&bytes, Some(GoBinaryArchitecture::Arm64), &directory)
        .expect("public provider should inspect the caller-selected universal slice");
    assert_eq!(
        u64::from(report.artifact.bytes),
        u64::try_from(bytes.len()).expect("fixture size fits u64"),
        "artifact identity should describe the complete fat container"
    );
    assert_eq!(
        report.format,
        GoBinaryFormat::Macho,
        "selected image format should be Mach-O"
    );
    assert_eq!(
        report.architecture, "arm64",
        "selected slice architecture should be reported"
    );
    let selected = report
        .selected_slice
        .expect("the caller-selected slice identity should be retained");
    assert_eq!(
        selected.offset, 128,
        "the requested Arm64 slice should be selected at its declared offset"
    );
    assert_eq!(
        selected.byte_length, THIN_HEADER_SIZE,
        "selected slice length should match the fat table"
    );
    assert_eq!(
        selected.cpu_type, 0x0100_000c,
        "selected slice CPU type should be retained"
    );
    assert_eq!(
        selected.cpu_subtype, 0,
        "selected slice CPU subtype should be retained"
    );
    assert_eq!(
        selected.container_table_sha256.len(),
        64,
        "fat table identity should be a SHA-256 digest"
    );
    assert!(
        report.build_info.is_none(),
        "a slice without Go metadata should report no build-info record"
    );
}

#[test]
fn provider_requires_exactly_one_matching_fat_slice_and_a_consistent_thin_identity() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let valid = universal_macho(&[(0x0100_0007, 3), (0x0100_000c, 0)]);
    assert!(
        inspect(&valid, None, &directory).is_err(),
        "universal Mach-O inspection must require an explicit architecture",
    );
    assert!(
        inspect(&valid, Some(GoBinaryArchitecture::Arm), &directory).is_err(),
        "an unavailable architecture must not select a different slice",
    );

    let duplicate = universal_macho(&[(0x0100_0007, 3), (0x0100_0007, 8)]);
    assert!(
        inspect(&duplicate, Some(GoBinaryArchitecture::X86_64), &directory).is_err(),
        "multiple slices with the requested CPU type must be rejected as ambiguous",
    );

    let mut wrong_identity = universal_macho(&[(0x0100_0007, 3)]);
    put32(&mut wrong_identity, FAT_SLICE_OFFSET + 4, 0x0100_000c);
    assert!(
        inspect(
            &wrong_identity,
            Some(GoBinaryArchitecture::X86_64),
            &directory
        )
        .is_err(),
        "the selected thin Mach-O identity must agree with the fat table",
    );

    let mut invalid_range = universal_macho(&[(0x0100_0007, 3)]);
    put32_be(&mut invalid_range, 16, u32::MAX);
    assert!(
        inspect(
            &invalid_range,
            Some(GoBinaryArchitecture::X86_64),
            &directory
        )
        .is_err(),
        "a fat-table slice extending beyond the artifact must be rejected",
    );
}

#[test]
fn provider_relocates_go_build_info_ranges_to_the_original_fat_artifact() {
    let bytes = universal_macho_with_go_info();
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let report = inspect(&bytes, Some(GoBinaryArchitecture::X86_64), &directory)
        .expect("public provider should inspect Go metadata from the selected fat slice");
    let info = report
        .build_info
        .expect("selected Mach-O slice should contain Go build information");
    assert_eq!(
        info.header_offset,
        FAT_SLICE_OFFSET + GO_HEADER_OFFSET,
        "Go header offset should include its fat-container location"
    );
    assert_eq!(
        info.version_location.offset,
        FAT_SLICE_OFFSET + GO_HEADER_OFFSET + 33,
        "version source range should be relocated into the original artifact"
    );
    assert_eq!(
        info.module_location.offset,
        FAT_SLICE_OFFSET + GO_HEADER_OFFSET + 42,
        "module source range should be relocated into the original artifact"
    );
    assert_eq!(
        info.go_version.as_deref(),
        Some("go1.26.0"),
        "selected-slice Go version should be decoded"
    );
    assert_eq!(
        info.module.path.as_deref(),
        Some("example.com/demo"),
        "selected-slice Go module path should be decoded"
    );
}

#[test]
fn provider_inspects_one_stable_copy_of_the_current_executable() {
    let source = std::env::current_exe().expect("locate current integration-test executable");
    let bytes = fs::read(&source).expect("read current integration-test executable");
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let report = inspect(&bytes, None, &directory)
        .expect("public provider should inspect the copied current executable");
    let expected_path = directory.path().join("subject");
    assert_eq!(
        report.artifact.path,
        expected_path
            .to_str()
            .expect("temporary artifact path is UTF-8"),
        "stable artifact identity should retain the caller-selected path"
    );
    assert_eq!(
        u64::from(report.artifact.bytes),
        u64::try_from(bytes.len()).expect("executable size fits u64"),
        "stable artifact size should match the copied executable"
    );
    assert!(
        !report.architecture.is_empty(),
        "recognized executable should report an architecture"
    );
    assert!(
        report.limitations.iter().any(|limitation| {
            limitation == "Only Go build information is inspected; function names, source mappings, type metadata and decompiled code are not recovered."
        }),
        "provider report should disclose the scope of Go build-info inspection",
    );
}

#[test]
fn provider_rejects_malformed_fat_container_boundaries_as_input_errors() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let truncated_count = vec![0xca, 0xfe, 0xba, 0xbe];
    let excessive_count = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 129];
    let truncated_table = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1];
    let mut truncated_identity = vec![0_u8; 32];
    truncated_identity[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    put32_be(&mut truncated_identity, 4, 1);
    put32_be(&mut truncated_identity, 8, 0x0100_0007);
    put32_be(&mut truncated_identity, 12, 3);
    put32_be(&mut truncated_identity, 16, 28);
    put32_be(&mut truncated_identity, 20, 4);
    put32_be(&mut truncated_identity, 24, 0);
    truncated_identity[28..].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);

    for (bytes, expected_reason) in [
        (truncated_count, "truncated"),
        (excessive_count, "128-slice allowance"),
        (truncated_table, "architecture table is truncated"),
        (truncated_identity, "truncated"),
    ] {
        let error = inspect(&bytes, None, &directory)
            .expect_err("malformed universal Mach-O containers must be rejected");
        assert!(
            matches!(
                error.kind(),
                AnalysisErrorKind::Input(input)
                    if input.issues.iter().any(|issue| {
                        issue.reason == InputIssueReason::InvalidFormat
                            && issue
                                .message
                                .as_deref()
                                .is_some_and(|message| message.contains(expected_reason))
                    })
            ),
            "expected malformed container error containing {expected_reason:?}, got {:?}",
            error.kind()
        );
    }
}
