//! Behavioral tests for sectionless Go inline build-info in ELF mappings.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use rea_domain::go::GoBuildInfoEncoding;
use rea_native::elf::{GoBuildInfoFailure, parse_elf_go_build_info};

const HEADER_OFFSET: usize = 1024;
const BASE_ADDRESS: u64 = 0x10000;
const MODULE_START: &[u8; 16] = &[
    0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
];
const MODULE_END: &[u8; 16] = &[
    0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2,
];
const MODULE_TEXT: &[u8] = b"path\texample.com/demo\nmod\texample.com/demo\t(devel)\t\n";

fn sectionless_elf(header_offset: usize) -> Vec<u8> {
    let mut bytes = vec![0_u8; 4096];
    bytes[..16].copy_from_slice(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    put16(&mut bytes, 16, 2);
    put16(&mut bytes, 18, 62);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 32, 64);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 54, 56);
    put16(&mut bytes, 56, 1);
    put32(&mut bytes, 64, 1);
    put32(&mut bytes, 68, 6);
    put64(&mut bytes, 72, 0);
    put64(&mut bytes, 80, BASE_ADDRESS);
    put64(&mut bytes, 88, BASE_ADDRESS);
    let file_size = bytes.len() as u64;
    put64(&mut bytes, 96, file_size);
    put64(&mut bytes, 104, file_size);
    put64(&mut bytes, 112, 4096);
    write_inline_build_info(&mut bytes, header_offset);
    bytes
}

fn write_inline_build_info(bytes: &mut [u8], offset: usize) {
    bytes[offset..offset + 14].copy_from_slice(b"\xff Go buildinf:");
    bytes[offset + 14] = 8;
    bytes[offset + 15] = 2;
    let mut cursor = offset + 32;
    cursor = write_varint(bytes, cursor, b"go1.26.0".len());
    bytes[cursor..cursor + 8].copy_from_slice(b"go1.26.0");
    cursor += 8;
    let module_length = 32 + MODULE_TEXT.len();
    cursor = write_varint(bytes, cursor, module_length);
    bytes[cursor..cursor + 16].copy_from_slice(MODULE_START);
    cursor += 16;
    bytes[cursor..cursor + MODULE_TEXT.len()].copy_from_slice(MODULE_TEXT);
    cursor += MODULE_TEXT.len();
    bytes[cursor..cursor + 16].copy_from_slice(MODULE_END);
}

fn write_varint(bytes: &mut [u8], offset: usize, value: usize) -> usize {
    assert!(value < 128);
    bytes[offset] = value as u8;
    offset + 1
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn add_second_load(
    bytes: &mut [u8],
    flags: u32,
    offset: u64,
    address: u64,
    file_size: u64,
    memory_size: u64,
) {
    put16(bytes, 56, 2);
    put32(bytes, 120, 1);
    put32(bytes, 124, flags);
    put64(bytes, 128, offset);
    put64(bytes, 136, address);
    put64(bytes, 144, address);
    put64(bytes, 152, file_size);
    put64(bytes, 160, memory_size);
    put64(bytes, 168, 4096);
}

#[test]
fn reads_sectionless_inline_metadata_from_writable_load_mapping() {
    let bytes = sectionless_elf(HEADER_OFFSET);
    let info = parse_elf_go_build_info(&bytes).unwrap().unwrap();

    assert_eq!(info.header_offset, HEADER_OFFSET);
    assert_eq!(info.encoding, GoBuildInfoEncoding::Inline);
    assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
    assert_eq!(
        info.module_text.as_deref(),
        std::str::from_utf8(MODULE_TEXT).ok()
    );
    assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));
    assert_eq!(
        info.module
            .main
            .as_ref()
            .map(|module| module.version.as_str()),
        Some("(devel)")
    );
    assert!(info.module.complete);
    assert_eq!(info.version_location.offset, HEADER_OFFSET + 33);
    assert_eq!(info.version_location.bytes, 8);
    assert_eq!(info.module_location.offset, HEADER_OFFSET + 42);
    assert_eq!(info.module_location.bytes, 32 + MODULE_TEXT.len());
}

#[test]
fn ignores_code_overlay_decoys_and_unaligned_markers() {
    let mut code_only = sectionless_elf(HEADER_OFFSET);
    code_only[HEADER_OFFSET..HEADER_OFFSET + 256].fill(0);
    let mut expanded = vec![0_u8; 8192];
    expanded[..code_only.len()].copy_from_slice(&code_only);
    expanded[4096..4096 + 256]
        .copy_from_slice(&sectionless_elf(HEADER_OFFSET)[HEADER_OFFSET..HEADER_OFFSET + 256]);
    put16(&mut expanded, 56, 2);
    put32(&mut expanded, 120, 1);
    put32(&mut expanded, 124, 5);
    put64(&mut expanded, 128, 4096);
    put64(&mut expanded, 136, 0x11000);
    put64(&mut expanded, 144, 0x11000);
    put64(&mut expanded, 152, 4096);
    put64(&mut expanded, 160, 4096);
    put64(&mut expanded, 168, 4096);
    assert!(parse_elf_go_build_info(&expanded).unwrap().is_none());

    let unaligned = sectionless_elf(HEADER_OFFSET + 1);
    assert!(parse_elf_go_build_info(&unaligned).unwrap().is_none());
}

#[test]
fn rejects_ambiguous_file_aliases_and_zero_fill_overlaps() {
    let base = sectionless_elf(HEADER_OFFSET);
    let mut aliased = vec![0_u8; 8192];
    aliased[..base.len()].copy_from_slice(&base);
    add_second_load(&mut aliased, 4, 2048, BASE_ADDRESS, 4096, 4096);
    assert!(matches!(
        parse_elf_go_build_info(&aliased),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("ambiguous")
    ));

    let mut zero_fill = base;
    add_second_load(
        &mut zero_fill,
        4,
        0,
        BASE_ADDRESS + HEADER_OFFSET as u64,
        0,
        32,
    );
    assert!(matches!(
        parse_elf_go_build_info(&zero_fill),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("zero-fill")
    ));
}

#[test]
fn reports_named_build_info_sections_as_unsupported() {
    let mut bytes = sectionless_elf(HEADER_OFFSET);
    let section_headers = bytes.len();
    bytes.resize(section_headers + 3 * 64 + 15, 0);
    put64(&mut bytes, 40, section_headers as u64);
    put16(&mut bytes, 58, 64);
    put16(&mut bytes, 60, 3);
    put16(&mut bytes, 62, 1);

    let string_table = section_headers + 3 * 64;
    put32(&mut bytes, section_headers + 64 + 4, 3);
    put64(&mut bytes, section_headers + 64 + 24, string_table as u64);
    put64(&mut bytes, section_headers + 64 + 32, 15);
    put64(&mut bytes, section_headers + 64 + 48, 1);

    let build_info = section_headers + 2 * 64;
    put32(&mut bytes, build_info, 1);
    put32(&mut bytes, build_info + 4, 1);
    put64(
        &mut bytes,
        build_info + 16,
        BASE_ADDRESS + HEADER_OFFSET as u64,
    );
    put64(&mut bytes, build_info + 24, HEADER_OFFSET as u64);
    put64(&mut bytes, build_info + 32, 128);
    put64(&mut bytes, build_info + 48, 16);
    bytes[string_table..string_table + 15].copy_from_slice(b"\0.go.buildinfo\0");

    assert!(matches!(
        parse_elf_go_build_info(&bytes),
        Err(GoBuildInfoFailure::Unsupported(message)) if message.contains("named ELF")
    ));
}

#[test]
fn reports_pointer_encoding_as_unsupported_instead_of_absent() {
    let mut bytes = sectionless_elf(HEADER_OFFSET);
    bytes[HEADER_OFFSET + 15] = 0;
    assert!(matches!(
        parse_elf_go_build_info(&bytes),
        Err(GoBuildInfoFailure::Unsupported(message)) if message.contains("pointer-encoded")
    ));
}

#[test]
fn does_not_skip_an_earlier_malformed_header_for_a_later_valid_one() {
    let mut bytes = sectionless_elf(HEADER_OFFSET);
    bytes[HEADER_OFFSET + 15] = 0x80;
    write_inline_build_info(&mut bytes, 2048);
    assert!(matches!(
        parse_elf_go_build_info(&bytes),
        Err(GoBuildInfoFailure::Unsupported(message)) if message.contains("format bit")
    ));
}

#[test]
fn rejects_truncated_inline_strings_and_invalid_module_framing() {
    let mut truncated = sectionless_elf(HEADER_OFFSET);
    truncated[HEADER_OFFSET + 32..HEADER_OFFSET + 42].fill(0xff);
    assert!(matches!(
        parse_elf_go_build_info(&truncated),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("varint")
    ));

    let mut bad_module = sectionless_elf(HEADER_OFFSET);
    let module_start = HEADER_OFFSET + 42;
    bad_module[module_start] = 0;
    assert!(matches!(
        parse_elf_go_build_info(&bad_module),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("framing")
    ));
}
