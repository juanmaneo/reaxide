//! Behavioral tests for Go build-info discovery in thin Mach-O images.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use rea_domain::go::GoBuildInfoEncoding;
use rea_native::{elf::GoBuildInfoFailure, parse_macho_go_build_info};

const IMAGE_SIZE: usize = 4096;
const BASE: u64 = 0x10000;
const HEADER: usize = 1024;
const MODULE_TEXT: &[u8] = b"path\texample.com/demo\nmod\texample.com/demo\t(devel)\t\n";
const MODULE_START: &[u8; 16] = &[
    0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
];
const MODULE_END: &[u8; 16] = &[
    0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2,
];

#[derive(Clone, Copy)]
struct SegmentSpec {
    name: &'static [u8],
    address: u64,
    file_offset: u32,
    file_size: u32,
    memory_size: u32,
    protection: u32,
    maximum_protection: u32,
    section: bool,
}

fn fixture(bits: u8, little: bool, segments: &[SegmentSpec]) -> Vec<u8> {
    let wide = bits == 64;
    let header_size = if wide { 32 } else { 28 };
    let segment_size = if wide { 72 } else { 56 };
    let section_size = if wide { 80 } else { 68 };
    let command_bytes = segments
        .iter()
        .map(|segment| segment_size + usize::from(segment.section) * section_size)
        .sum::<usize>();
    let mut bytes = vec![0_u8; IMAGE_SIZE];
    bytes[..4].copy_from_slice(match (wide, little) {
        (false, true) => &[0xce, 0xfa, 0xed, 0xfe],
        (true, true) => &[0xcf, 0xfa, 0xed, 0xfe],
        (false, false) => &[0xfe, 0xed, 0xfa, 0xce],
        (true, false) => &[0xfe, 0xed, 0xfa, 0xcf],
    });
    put32(
        &mut bytes,
        16,
        u32::try_from(segments.len()).expect("fixture segment count fits u32"),
        little,
    );
    put32(
        &mut bytes,
        20,
        u32::try_from(command_bytes).expect("fixture command bytes fit u32"),
        little,
    );

    let mut command_offset = header_size;
    for segment in segments {
        let command_size = segment_size + usize::from(segment.section) * section_size;
        put32(
            &mut bytes,
            command_offset,
            if wide { 0x19 } else { 1 },
            little,
        );
        put32(
            &mut bytes,
            command_offset + 4,
            u32::try_from(command_size).expect("fixture command size fits u32"),
            little,
        );
        write_name(&mut bytes, command_offset + 8, segment.name);
        if wide {
            put64(&mut bytes, command_offset + 24, segment.address, little);
            put64(
                &mut bytes,
                command_offset + 32,
                u64::from(segment.memory_size),
                little,
            );
            put64(
                &mut bytes,
                command_offset + 40,
                u64::from(segment.file_offset),
                little,
            );
            put64(
                &mut bytes,
                command_offset + 48,
                u64::from(segment.file_size),
                little,
            );
            put32(
                &mut bytes,
                command_offset + 56,
                segment.maximum_protection,
                little,
            );
            put32(&mut bytes, command_offset + 60, segment.protection, little);
            put32(
                &mut bytes,
                command_offset + 64,
                u32::from(segment.section),
                little,
            );
        } else {
            put32(
                &mut bytes,
                command_offset + 24,
                u32::try_from(segment.address).expect("32-bit fixture segment address fits u32"),
                little,
            );
            put32(&mut bytes, command_offset + 28, segment.memory_size, little);
            put32(&mut bytes, command_offset + 32, segment.file_offset, little);
            put32(&mut bytes, command_offset + 36, segment.file_size, little);
            put32(
                &mut bytes,
                command_offset + 40,
                segment.maximum_protection,
                little,
            );
            put32(&mut bytes, command_offset + 44, segment.protection, little);
            put32(
                &mut bytes,
                command_offset + 48,
                u32::from(segment.section),
                little,
            );
        }
        if segment.section {
            let section = command_offset + segment_size;
            write_name(&mut bytes, section, b"__go_buildinfo");
            write_name(&mut bytes, section + 16, segment.name);
            if wide {
                put64(&mut bytes, section + 32, segment.address + 1024, little);
                put64(&mut bytes, section + 40, 32, little);
                put32(&mut bytes, section + 48, 1024, little);
                put32(&mut bytes, section + 64, 0, little);
            } else {
                put32(
                    &mut bytes,
                    section + 32,
                    u32::try_from(
                        segment
                            .address
                            .checked_add(1024)
                            .expect("fixture section address fits u64"),
                    )
                    .expect("32-bit fixture section address fits u32"),
                    little,
                );
                put32(&mut bytes, section + 36, 32, little);
                put32(&mut bytes, section + 40, 1024, little);
                put32(&mut bytes, section + 56, 0, little);
            }
        }
        command_offset += command_size;
    }
    bytes
}

fn default_segment(section: bool) -> SegmentSpec {
    let image_size = u32::try_from(IMAGE_SIZE).expect("fixture image size fits u32");
    SegmentSpec {
        name: b"__DATA",
        address: BASE,
        file_offset: 0,
        file_size: image_size,
        memory_size: image_size,
        protection: 3,
        maximum_protection: 3,
        section,
    }
}

fn write_inline(bytes: &mut [u8]) {
    bytes[HEADER..HEADER + 14].copy_from_slice(b"\xff Go buildinf:");
    bytes[HEADER + 14] = 8;
    bytes[HEADER + 15] = 2;
    let mut cursor = HEADER + 32;
    cursor = write_varint(bytes, cursor, 8);
    bytes[cursor..cursor + 8].copy_from_slice(b"go1.26.0");
    cursor += 8;
    cursor = write_varint(bytes, cursor, 32 + MODULE_TEXT.len());
    bytes[cursor..cursor + 16].copy_from_slice(MODULE_START);
    cursor += 16;
    bytes[cursor..cursor + MODULE_TEXT.len()].copy_from_slice(MODULE_TEXT);
    cursor += MODULE_TEXT.len();
    bytes[cursor..cursor + 16].copy_from_slice(MODULE_END);
}

fn write_pointer(bytes: &mut [u8], bits: u8, little: bool) {
    let width = usize::from(bits / 8);
    bytes[HEADER..HEADER + 14].copy_from_slice(b"\xff Go buildinf:");
    bytes[HEADER + 14] = bits / 8;
    bytes[HEADER + 15] = u8::from(!little);
    write_word(bytes, HEADER + 16, width, BASE + 512, little);
    write_word(bytes, HEADER + 16 + width, width, BASE + 544, little);
    write_word(bytes, 512, width, BASE + 600, little);
    write_word(bytes, 512 + width, width, 8, little);
    write_word(bytes, 544, width, BASE + 704, little);
    write_word(
        bytes,
        544 + width,
        width,
        u64::try_from(32 + MODULE_TEXT.len()).expect("fixture module descriptor size fits u64"),
        little,
    );
    bytes[600..608].copy_from_slice(b"go1.26.0");
    bytes[704..720].copy_from_slice(MODULE_START);
    bytes[720..720 + MODULE_TEXT.len()].copy_from_slice(MODULE_TEXT);
    bytes[720 + MODULE_TEXT.len()..736 + MODULE_TEXT.len()].copy_from_slice(MODULE_END);
}

fn write_varint(bytes: &mut [u8], offset: usize, value: usize) -> usize {
    assert!(value < 128);
    bytes[offset] = u8::try_from(value).expect("varint value fits one byte");
    offset + 1
}

fn write_name(bytes: &mut [u8], offset: usize, name: &[u8]) {
    bytes[offset..offset + name.len()].copy_from_slice(name);
}

fn put32(bytes: &mut [u8], offset: usize, value: u32, little: bool) {
    bytes[offset..offset + 4].copy_from_slice(&if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    });
}

fn put64(bytes: &mut [u8], offset: usize, value: u64, little: bool) {
    bytes[offset..offset + 8].copy_from_slice(&if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    });
}

fn write_word(bytes: &mut [u8], offset: usize, width: usize, value: u64, little: bool) {
    if width == 4 {
        put32(
            bytes,
            offset,
            u32::try_from(value).expect("32-bit fixture word fits u32"),
            little,
        );
    } else {
        put64(bytes, offset, value, little);
    }
}

#[test]
fn decodes_inline_named_sections_for_both_widths_and_byte_orders() {
    for bits in [32, 64] {
        for little in [false, true] {
            let mut bytes = fixture(bits, little, &[default_segment(true)]);
            write_inline(&mut bytes);
            let info = parse_macho_go_build_info(&bytes).unwrap().unwrap();
            assert_eq!(info.header_offset, HEADER);
            assert_eq!(info.encoding, GoBuildInfoEncoding::Inline);
            assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
            assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));
        }
    }
}

#[test]
fn decodes_pointer_metadata_for_both_widths_and_byte_orders() {
    for bits in [32, 64] {
        for little in [false, true] {
            let mut bytes = fixture(bits, little, &[default_segment(true)]);
            write_pointer(&mut bytes, bits, little);
            let info = parse_macho_go_build_info(&bytes).unwrap().unwrap();
            assert_eq!(info.encoding, GoBuildInfoEncoding::Pointer);
            assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
            assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));
        }
    }
}

#[test]
fn named_section_search_spills_into_its_file_backed_segment() {
    let mut bytes = fixture(64, true, &[default_segment(true)]);
    write_inline(&mut bytes);
    assert!(parse_macho_go_build_info(&bytes).unwrap().is_some());
}

#[test]
fn fallback_requires_exact_protection_masks_and_only_uses_first_eligible_segment() {
    let mut ineligible = default_segment(false);
    ineligible.protection = 11;
    ineligible.maximum_protection = 11;
    let mut eligible = default_segment(false);
    eligible.address = 0x20000;
    let mut eligible_segment_bytes = fixture(64, true, &[ineligible, eligible]);
    write_inline(&mut eligible_segment_bytes);
    let info = parse_macho_go_build_info(&eligible_segment_bytes)
        .unwrap()
        .unwrap();
    assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));

    let mut first = default_segment(false);
    first.file_size = 512;
    first.memory_size = 512;
    let second = SegmentSpec {
        address: 0x20000,
        file_offset: 1024,
        file_size: u32::try_from(IMAGE_SIZE).expect("fixture image size fits u32") - 1024,
        memory_size: u32::try_from(IMAGE_SIZE).expect("fixture image size fits u32") - 1024,
        ..default_segment(false)
    };
    let mut two_segment_bytes = fixture(64, true, &[first, second]);
    write_inline(&mut two_segment_bytes);
    assert!(
        parse_macho_go_build_info(&two_segment_bytes)
            .unwrap()
            .is_none()
    );
}

#[test]
fn rejects_zero_fill_and_ambiguous_named_build_info_sections() {
    let mut zero_fill = fixture(64, true, &[default_segment(true)]);
    write_inline(&mut zero_fill);
    let zero_fill_command = 32;
    let zero_fill_section = zero_fill_command + 72;
    put32(&mut zero_fill, zero_fill_section + 64, 1, true);
    assert!(matches!(
        parse_macho_go_build_info(&zero_fill),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("zero-fill")
    ));

    let mut ambiguous = fixture(64, true, &[default_segment(true)]);
    let second_command_size = 72 + 80;
    put32(&mut ambiguous, 16, 2, true);
    put32(
        &mut ambiguous,
        20,
        u32::try_from(second_command_size * 2).expect("fixture command bytes fit u32"),
        true,
    );
    let ambiguous_command = 32 + second_command_size;
    put32(&mut ambiguous, ambiguous_command, 0x19, true);
    put32(
        &mut ambiguous,
        ambiguous_command + 4,
        u32::try_from(second_command_size).expect("fixture command size fits u32"),
        true,
    );
    write_name(&mut ambiguous, ambiguous_command + 8, b"__DATA2");
    put64(&mut ambiguous, ambiguous_command + 24, 0x20000, true);
    put64(
        &mut ambiguous,
        ambiguous_command + 32,
        u64::try_from(IMAGE_SIZE).expect("fixture image size fits u64"),
        true,
    );
    put64(&mut ambiguous, ambiguous_command + 40, 0, true);
    put64(
        &mut ambiguous,
        ambiguous_command + 48,
        u64::try_from(IMAGE_SIZE).expect("fixture image size fits u64"),
        true,
    );
    put32(&mut ambiguous, ambiguous_command + 56, 3, true);
    put32(&mut ambiguous, ambiguous_command + 60, 3, true);
    put32(&mut ambiguous, ambiguous_command + 64, 1, true);
    let ambiguous_section = ambiguous_command + 72;
    write_name(&mut ambiguous, ambiguous_section, b"__go_buildinfo");
    write_name(&mut ambiguous, ambiguous_section + 16, b"__DATA2");
    put64(&mut ambiguous, ambiguous_section + 32, 0x20400, true);
    put64(&mut ambiguous, ambiguous_section + 40, 32, true);
    put32(&mut ambiguous, ambiguous_section + 48, 1024, true);
    assert!(matches!(
        parse_macho_go_build_info(&ambiguous),
        Err(GoBuildInfoFailure::Malformed(message)) if message.contains("ambiguous")
    ));
}

#[test]
fn refuses_fat_and_truncated_macho_inputs() {
    for magic in [
        [0xca, 0xfe, 0xba, 0xbe],
        [0xbe, 0xba, 0xfe, 0xca],
        [0xca, 0xfe, 0xba, 0xbf],
        [0xbf, 0xba, 0xfe, 0xca],
    ] {
        assert!(matches!(
            parse_macho_go_build_info(&magic),
            Err(GoBuildInfoFailure::Unsupported(message)) if message.contains("thin slice")
        ));
    }
    assert!(matches!(
        parse_macho_go_build_info(&[0xcf, 0xfa, 0xed, 0xfe]),
        Err(GoBuildInfoFailure::Malformed(_))
    ));
}
