//! Behavioral tests for named and sectionless Go build-info in ELF mappings.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use rea_domain::go::GoBuildInfoEncoding;
use rea_native::elf::{GoBuildInfoFailure, parse_elf_go_build_info};

const HEADER_OFFSET: usize = 1024;
const SECTION_HEADERS_OFFSET: usize = 4096;
const BASE_ADDRESS: u64 = 0x10000;
const MODULE_START: &[u8; 16] = &[
    0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
];
const MODULE_END: &[u8; 16] = &[
    0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2,
];
const MODULE_TEXT: &str = "path\texample.com/demo\nmod\texample.com/demo\t(devel)\t\n";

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
    let file_size =
        u64::try_from(bytes.len()).expect("ELF fixture length fits in an ELF64 size field");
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
    bytes[cursor..cursor + MODULE_TEXT.len()].copy_from_slice(MODULE_TEXT.as_bytes());
    cursor += MODULE_TEXT.len();
    bytes[cursor..cursor + 16].copy_from_slice(MODULE_END);
}

fn write_pointer_build_info(bytes: &mut [u8], header_offset: usize) {
    write_pointer_build_info_with(bytes, header_offset, 8, true);
}

fn write_pointer_build_info_with(
    bytes: &mut [u8],
    header_offset: usize,
    pointer_size: usize,
    little_endian: bool,
) {
    const VERSION_DESCRIPTOR: usize = 512;
    const MODULE_DESCRIPTOR: usize = 544;
    const VERSION_OFFSET: usize = 600;
    const MODULE_OFFSET: usize = 704;
    let version = b"go1.26.0";
    let module_length = 32 + MODULE_TEXT.len();
    let put_pointer = |target_bytes: &mut [u8], offset, value| {
        put_word(target_bytes, offset, pointer_size, value, little_endian);
    };

    bytes[header_offset + 14] =
        u8::try_from(pointer_size).expect("Go build-info pointer width fits in its byte field");
    bytes[header_offset + 15] = u8::from(!little_endian);
    put_pointer(
        bytes,
        header_offset + 16,
        BASE_ADDRESS
            + u64::try_from(VERSION_DESCRIPTOR)
                .expect("Go version descriptor offset fits in ELF64"),
    );
    put_pointer(
        bytes,
        header_offset + 16 + pointer_size,
        BASE_ADDRESS
            + u64::try_from(MODULE_DESCRIPTOR).expect("Go module descriptor offset fits in ELF64"),
    );
    put_pointer(
        bytes,
        VERSION_DESCRIPTOR,
        BASE_ADDRESS + u64::try_from(VERSION_OFFSET).expect("Go version offset fits in ELF64"),
    );
    put_pointer(
        bytes,
        VERSION_DESCRIPTOR + pointer_size,
        u64::try_from(version.len()).expect("Go version length fits in ELF64"),
    );
    put_pointer(
        bytes,
        MODULE_DESCRIPTOR,
        BASE_ADDRESS + u64::try_from(MODULE_OFFSET).expect("Go module offset fits in ELF64"),
    );
    put_pointer(
        bytes,
        MODULE_DESCRIPTOR + pointer_size,
        u64::try_from(module_length).expect("Go module length fits in ELF64"),
    );
    bytes[VERSION_OFFSET..VERSION_OFFSET + version.len()].copy_from_slice(version);
    bytes[MODULE_OFFSET..MODULE_OFFSET + 16].copy_from_slice(MODULE_START);
    bytes[MODULE_OFFSET + 16..MODULE_OFFSET + 16 + MODULE_TEXT.len()]
        .copy_from_slice(MODULE_TEXT.as_bytes());
    bytes[MODULE_OFFSET + 16 + MODULE_TEXT.len()..MODULE_OFFSET + module_length]
        .copy_from_slice(MODULE_END);
}

fn sectionless_elf32_big_endian_pointer() -> Vec<u8> {
    let base_address_32 = u32::try_from(BASE_ADDRESS)
        .expect("ELF32 fixture base address fits in a 32-bit address field");
    let mut bytes = vec![0_u8; 4096];
    bytes[..16].copy_from_slice(b"\x7fELF\x01\x02\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    put16_order(&mut bytes, 16, 2, false);
    put16_order(&mut bytes, 18, 3, false);
    put32_order(&mut bytes, 20, 1, false);
    put32_order(&mut bytes, 28, 52, false);
    put16_order(&mut bytes, 40, 52, false);
    put16_order(&mut bytes, 42, 32, false);
    put16_order(&mut bytes, 44, 1, false);
    put32_order(&mut bytes, 52, 1, false);
    put32_order(&mut bytes, 56, 0, false);
    put32_order(&mut bytes, 60, base_address_32, false);
    put32_order(&mut bytes, 64, base_address_32, false);
    put32_order(&mut bytes, 68, 4096, false);
    put32_order(&mut bytes, 72, 4096, false);
    put32_order(&mut bytes, 76, 6, false);
    put32_order(&mut bytes, 80, 4096, false);
    bytes[HEADER_OFFSET..HEADER_OFFSET + 14].copy_from_slice(b"\xff Go buildinf:");
    write_pointer_build_info_with(&mut bytes, HEADER_OFFSET, 4, false);
    bytes
}

fn write_varint(bytes: &mut [u8], offset: usize, value: usize) -> usize {
    assert!(value < 128);
    bytes[offset] = u8::try_from(value).expect("test varint value fits in the encoded byte");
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

fn put16_order(bytes: &mut [u8], offset: usize, value: u16, little: bool) {
    bytes[offset..offset + 2].copy_from_slice(&if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    });
}

fn put32_order(bytes: &mut [u8], offset: usize, value: u32, little: bool) {
    bytes[offset..offset + 4].copy_from_slice(&if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    });
}

fn put_word(bytes: &mut [u8], offset: usize, width: usize, value: u64, little: bool) {
    match width {
        4 => put32_order(
            bytes,
            offset,
            u32::try_from(value).expect("32-bit test pointer value fits in u32"),
            little,
        ),
        8 => bytes[offset..offset + 8].copy_from_slice(&if little {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        }),
        _ => panic!("test fixture pointer width must be 4 or 8"),
    }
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
    assert_eq!(info.module_text.as_deref(), Some(MODULE_TEXT));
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
        BASE_ADDRESS + u64::try_from(HEADER_OFFSET).expect("ELF header offset fits in ELF64"),
        0,
        32,
    );
    assert!(matches!(
        parse_elf_go_build_info(&zero_fill),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("zero-fill")
    ));
}

fn named_build_info_elf(named_offset: usize) -> Vec<u8> {
    let mut bytes = sectionless_elf(HEADER_OFFSET);
    if named_offset != HEADER_OFFSET {
        write_inline_build_info(&mut bytes, named_offset);
    }
    let section_headers = bytes.len();
    bytes.resize(section_headers + 4 * 64 + 15, 0);
    put64(
        &mut bytes,
        40,
        u64::try_from(section_headers).expect("ELF section-header offset fits in ELF64"),
    );
    put16(&mut bytes, 58, 64);
    put16(&mut bytes, 60, 3);
    put16(&mut bytes, 62, 1);

    let string_table = section_headers + 4 * 64;
    let named_offset_u64 =
        u64::try_from(named_offset).expect("named build-info offset fits in ELF64");
    put32(&mut bytes, section_headers + 64 + 4, 3);
    put64(
        &mut bytes,
        section_headers + 64 + 24,
        u64::try_from(string_table).expect("ELF string-table offset fits in ELF64"),
    );
    put64(&mut bytes, section_headers + 64 + 32, 15);
    put64(&mut bytes, section_headers + 64 + 48, 1);

    let build_info = section_headers + 2 * 64;
    put32(&mut bytes, build_info, 1);
    put32(&mut bytes, build_info + 4, 1);
    put64(&mut bytes, build_info + 16, BASE_ADDRESS + named_offset_u64);
    put64(&mut bytes, build_info + 24, named_offset_u64);
    put64(&mut bytes, build_info + 32, 128);
    put64(&mut bytes, build_info + 48, 16);
    bytes[string_table..string_table + 15].copy_from_slice(b"\0.go.buildinfo\0");
    bytes
}

#[test]
fn reads_named_build_info_sections_and_prefers_them_to_load_fallbacks() {
    let bytes = named_build_info_elf(1536);
    let info = parse_elf_go_build_info(&bytes).unwrap().unwrap();

    assert_eq!(info.header_offset, 1536);
    assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
    assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));
}

#[test]
fn reads_inline_payload_spilling_past_the_named_section_within_its_load_mapping() {
    let mut bytes = named_build_info_elf(1536);
    let build_info = SECTION_HEADERS_OFFSET + 2 * 64;
    put64(&mut bytes, build_info + 32, 32);

    let info = parse_elf_go_build_info(&bytes).unwrap().unwrap();
    assert_eq!(info.header_offset, 1536);
    assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
    assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));
}

#[test]
fn validates_named_build_info_section_contracts() {
    let mut wrong_type = named_build_info_elf(HEADER_OFFSET);
    let build_info = SECTION_HEADERS_OFFSET + 2 * 64;
    put32(&mut wrong_type, build_info + 4, 8);
    assert!(matches!(
        parse_elf_go_build_info(&wrong_type),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("not file-backed")
    ));

    let mut compressed = named_build_info_elf(HEADER_OFFSET);
    put64(&mut compressed, build_info + 8, 0x800);
    assert!(matches!(
        parse_elf_go_build_info(&compressed),
        Err(GoBuildInfoFailure::Unsupported(message)) if message.contains("Compressed ELF")
    ));

    let mut empty = named_build_info_elf(HEADER_OFFSET);
    put64(&mut empty, build_info + 32, 0);
    assert!(parse_elf_go_build_info(&empty).unwrap().is_none());

    let mut mismapped = named_build_info_elf(HEADER_OFFSET);
    put64(
        &mut mismapped,
        build_info + 16,
        BASE_ADDRESS + u64::try_from(HEADER_OFFSET).expect("ELF header offset fits in ELF64") + 1,
    );
    assert!(matches!(
        parse_elf_go_build_info(&mismapped),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("disagrees with its load mapping")
    ));
}

#[test]
fn rejects_ambiguous_named_build_info_sections() {
    let mut bytes = named_build_info_elf(HEADER_OFFSET);
    let section_headers = SECTION_HEADERS_OFFSET;
    let duplicate = section_headers + 3 * 64;
    bytes.copy_within(
        section_headers + 2 * 64..section_headers + 3 * 64,
        duplicate,
    );
    put16(&mut bytes, 60, 4);
    assert!(matches!(
        parse_elf_go_build_info(&bytes),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("ambiguous build-info")
    ));
}

#[test]
fn reads_pointer_encoded_strings_through_virtual_mappings() {
    let mut bytes = sectionless_elf(HEADER_OFFSET);
    write_pointer_build_info(&mut bytes, HEADER_OFFSET);
    let info = parse_elf_go_build_info(&bytes).unwrap().unwrap();

    assert_eq!(info.encoding, GoBuildInfoEncoding::Pointer);
    assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
    assert_eq!(info.version_location.offset, 600);
    assert_eq!(info.version_location.bytes, 8);
    assert_eq!(info.module_location.offset, 704);
    assert_eq!(info.module_location.bytes, 32 + MODULE_TEXT.len());
    assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));
}

#[test]
fn reads_pointer_descriptors_spanning_adjacent_load_mappings() {
    let mut bytes = sectionless_elf(HEADER_OFFSET);
    write_pointer_build_info(&mut bytes, HEADER_OFFSET);
    put64(&mut bytes, 96, 2048);
    put64(&mut bytes, 104, 2048);
    add_second_load(&mut bytes, 6, 2048, BASE_ADDRESS + 2048, 2048, 2048);
    put64(&mut bytes, HEADER_OFFSET + 16, BASE_ADDRESS + 2040);
    put64(&mut bytes, 2040, BASE_ADDRESS + 3000);
    put64(&mut bytes, 2048, 8);
    bytes.copy_within(600..608, 3000);

    let info = parse_elf_go_build_info(&bytes).unwrap().unwrap();
    assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
    assert_eq!(info.version_location.offset, 3000);
}

#[test]
fn reads_32_bit_big_endian_pointer_metadata() {
    let bytes = sectionless_elf32_big_endian_pointer();
    let info = parse_elf_go_build_info(&bytes).unwrap().unwrap();

    assert_eq!(info.encoding, GoBuildInfoEncoding::Pointer);
    assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
    assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));
}

#[test]
fn reads_32_bit_pointer_metadata_in_a_64_bit_elf_image() {
    let mut bytes = sectionless_elf(HEADER_OFFSET);
    write_pointer_build_info_with(&mut bytes, HEADER_OFFSET, 4, true);

    let info = parse_elf_go_build_info(&bytes).unwrap().unwrap();
    assert_eq!(info.encoding, GoBuildInfoEncoding::Pointer);
    assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
    assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));
}

#[test]
fn accepts_a_zero_filled_optional_module_descriptor() {
    let mut bytes = sectionless_elf(HEADER_OFFSET);
    write_pointer_build_info(&mut bytes, HEADER_OFFSET);
    let file_size =
        u64::try_from(bytes.len()).expect("ELF fixture length fits in an ELF64 size field");
    put64(&mut bytes, HEADER_OFFSET + 24, BASE_ADDRESS + file_size);
    put64(&mut bytes, 104, file_size + 16);

    let info = parse_elf_go_build_info(&bytes).unwrap().unwrap();
    assert_eq!(info.module_text.as_deref(), Some(""));
    assert_eq!(info.module_location.offset, HEADER_OFFSET + 24);
    assert_eq!(info.module_location.bytes, 0);
}

#[test]
fn rejects_invalid_pointer_width_and_image_endianness() {
    let mut invalid_width = sectionless_elf(HEADER_OFFSET);
    write_pointer_build_info(&mut invalid_width, HEADER_OFFSET);
    invalid_width[HEADER_OFFSET + 14] = 16;
    assert!(matches!(
        parse_elf_go_build_info(&invalid_width),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("pointer width")
    ));

    let mut invalid_endian = sectionless_elf(HEADER_OFFSET);
    write_pointer_build_info(&mut invalid_endian, HEADER_OFFSET);
    invalid_endian[HEADER_OFFSET + 15] = 1;
    assert!(matches!(
        parse_elf_go_build_info(&invalid_endian),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("byte order")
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
