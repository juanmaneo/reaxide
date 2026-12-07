//! Public-API tests for Go build-info discovery inside PE sections.

#![allow(clippy::expect_used, clippy::panic)]

use rea_domain::go::GoBuildInfo;
use rea_native::pe::parse_pe_go_build_info;
use rea_test_fixtures::pe_hardening::pe_hardening_fixture;

/// File offset of the fixture's single section data, at RVA 0x1000.
const SECTION_DATA: usize = 512;
/// Preferred image base of the PE32 fixture.
const IMAGE_BASE_32: u64 = 0x1000_0000;
/// Preferred image base of the PE32+ fixture.
const IMAGE_BASE_64: u64 = 0x0001_8000_0000;
/// RVA of the fixture's single section.
const SECTION_RVA: u64 = 0x1000;
/// File offset of the first section header of a PE32+ fixture.
const PE32_PLUS_SECTION_HEADER: usize = 392;
/// File offset of the first section header of a PE32 fixture.
const PE32_SECTION_HEADER: usize = 376;
/// Initialised-data, readable and writable section flags that Go linkers emit.
const GO_SECTION_CHARACTERISTICS: u32 = 0xc000_0040;
const MODULE_START: &[u8; 16] = &[
    0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
];
const MODULE_END: &[u8; 16] = &[
    0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2,
];
const MODULE_TEXT: &[u8] = b"path\texample.com/demo\nmod\texample.com/demo\t(devel)\t\n";
const BUILD_INFO_MAGIC: &[u8; 14] = b"\xff Go buildinf:";

/// A PE image whose only section qualifies as a Go data section.
fn go_pe(bits: u8) -> Vec<u8> {
    let section_header = if bits == 64 {
        PE32_PLUS_SECTION_HEADER
    } else {
        PE32_SECTION_HEADER
    };
    let mut bytes = pe_hardening_fixture(bits, 0, None);
    bytes[section_header + 36..section_header + 40]
        .copy_from_slice(&GO_SECTION_CHARACTERISTICS.to_le_bytes());
    bytes
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn address32(address: u64) -> u32 {
    u32::try_from(address).expect("PE32 fixture addresses fit 32 bits")
}

fn module_length() -> usize {
    MODULE_START.len() + MODULE_TEXT.len() + MODULE_END.len()
}

/// Write the inline-string build-info form (flags `2`) at `offset`.
fn write_inline(bytes: &mut [u8], offset: usize, pointer_size: u8) {
    bytes[offset..offset + BUILD_INFO_MAGIC.len()].copy_from_slice(BUILD_INFO_MAGIC);
    bytes[offset + 14] = pointer_size;
    bytes[offset + 15] = 2;
    let mut cursor = offset + 32;
    bytes[cursor] = u8::try_from(b"go1.26.0".len()).expect("version length fits one byte");
    cursor += 1;
    bytes[cursor..cursor + 8].copy_from_slice(b"go1.26.0");
    cursor += 8;
    bytes[cursor] = u8::try_from(module_length()).expect("module length fits one varint byte");
    cursor += 1;
    write_module_blob(bytes, cursor);
}

/// Write the sentinel-wrapped module text at `offset`.
fn write_module_blob(bytes: &mut [u8], offset: usize) {
    let text_start = offset + MODULE_START.len();
    let text_end = text_start + MODULE_TEXT.len();
    bytes[offset..text_start].copy_from_slice(MODULE_START);
    bytes[text_start..text_end].copy_from_slice(MODULE_TEXT);
    bytes[text_end..text_end + MODULE_END.len()].copy_from_slice(MODULE_END);
}

/// A PE32+ image whose build-info header points at string headers in the PE headers.
fn pe64_pointer_encoded() -> Vec<u8> {
    let mut bytes = go_pe(64);
    let section_address = IMAGE_BASE_64 + SECTION_RVA;
    bytes[SECTION_DATA..SECTION_DATA + 14].copy_from_slice(BUILD_INFO_MAGIC);
    bytes[SECTION_DATA + 14] = 8;
    put64(&mut bytes, SECTION_DATA + 16, IMAGE_BASE_64 + 448);
    put64(&mut bytes, SECTION_DATA + 24, IMAGE_BASE_64 + 464);
    put64(&mut bytes, 448, section_address + 256);
    put64(&mut bytes, 456, 8);
    put64(&mut bytes, 464, section_address + 300);
    put64(
        &mut bytes,
        472,
        u64::try_from(module_length()).expect("module length fits u64"),
    );
    bytes[SECTION_DATA + 256..SECTION_DATA + 264].copy_from_slice(b"go1.26.0");
    write_module_blob(&mut bytes, SECTION_DATA + 300);
    bytes
}

/// A PE32 image whose build-info header points at string headers in its section.
fn pe32_pointer_encoded() -> Vec<u8> {
    let mut bytes = go_pe(32);
    let section_address = IMAGE_BASE_32 + SECTION_RVA;
    bytes[SECTION_DATA..SECTION_DATA + 14].copy_from_slice(BUILD_INFO_MAGIC);
    bytes[SECTION_DATA + 14] = 4;
    put32(
        &mut bytes,
        SECTION_DATA + 16,
        address32(section_address + 128),
    );
    put32(
        &mut bytes,
        SECTION_DATA + 20,
        address32(section_address + 136),
    );
    put32(
        &mut bytes,
        SECTION_DATA + 128,
        address32(section_address + 256),
    );
    put32(&mut bytes, SECTION_DATA + 132, 8);
    put32(
        &mut bytes,
        SECTION_DATA + 136,
        address32(section_address + 300),
    );
    put32(
        &mut bytes,
        SECTION_DATA + 140,
        u32::try_from(module_length()).expect("module length fits u32"),
    );
    bytes[SECTION_DATA + 256..SECTION_DATA + 264].copy_from_slice(b"go1.26.0");
    write_module_blob(&mut bytes, SECTION_DATA + 300);
    bytes
}

fn found(bytes: &[u8]) -> GoBuildInfo {
    parse_pe_go_build_info(bytes)
        .expect("the synthetic PE image parses")
        .expect("the qualifying section holds Go build-info")
}

fn version_and_module(info: &GoBuildInfo) -> (Option<&str>, Option<&str>) {
    (info.go_version.as_deref(), info.module.path.as_deref())
}

const EXPECTED: (Option<&str>, Option<&str>) = (Some("go1.26.0"), Some("example.com/demo"));

#[test]
fn pe64_inline_build_info_is_read_from_the_qualifying_section() {
    let mut bytes = go_pe(64);
    write_inline(&mut bytes, SECTION_DATA, 8);

    assert_eq!(
        version_and_module(&found(&bytes)),
        EXPECTED,
        "inline Go version and module path should be decoded from a PE32+ section"
    );
}

#[test]
fn pe64_pointer_encoded_build_info_resolves_through_file_mappings() {
    assert_eq!(
        version_and_module(&found(&pe64_pointer_encoded())),
        EXPECTED,
        "pointer-encoded strings should resolve against PE32+ header and section mappings"
    );
}

#[test]
fn pe32_inline_build_info_is_read_from_the_qualifying_section() {
    let mut bytes = go_pe(32);
    write_inline(&mut bytes, SECTION_DATA, 4);

    assert_eq!(
        version_and_module(&found(&bytes)),
        EXPECTED,
        "inline Go version and module path should be decoded from a PE32 section"
    );
}

#[test]
fn pe32_pointer_encoded_build_info_resolves_through_file_mappings() {
    assert_eq!(
        version_and_module(&found(&pe32_pointer_encoded())),
        EXPECTED,
        "pointer-encoded strings should resolve against PE32 section mappings"
    );
}

#[test]
fn zero_virtual_size_searches_the_whole_raw_section() {
    let mut bytes = go_pe(64);
    bytes[PE32_PLUS_SECTION_HEADER + 8..PE32_PLUS_SECTION_HEADER + 12].fill(0);
    write_inline(&mut bytes, SECTION_DATA, 8);

    assert_eq!(
        version_and_module(&found(&bytes)),
        EXPECTED,
        "a zero VirtualSize should fall back to the raw size for marker discovery"
    );
}

#[test]
fn build_info_in_raw_padding_beyond_the_virtual_size_is_not_found() {
    let mut bytes = go_pe(64);
    bytes.resize(SECTION_DATA + 1024, 0);
    bytes[PE32_PLUS_SECTION_HEADER + 8..PE32_PLUS_SECTION_HEADER + 12]
        .copy_from_slice(&512_u32.to_le_bytes());
    bytes[PE32_PLUS_SECTION_HEADER + 16..PE32_PLUS_SECTION_HEADER + 20]
        .copy_from_slice(&1024_u32.to_le_bytes());
    write_inline(&mut bytes, SECTION_DATA + 512, 8);

    let result = parse_pe_go_build_info(&bytes).expect("the synthetic PE image parses");

    assert!(
        result.is_none(),
        "a marker in raw alignment padding past the section's virtual size should not be found"
    );
}
