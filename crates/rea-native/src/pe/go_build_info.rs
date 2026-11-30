//! Go build-info discovery in PE sections.
//!
//! Upstream references: `upstream:src/go/GoBuildInfoSearch.ts` and
//! `upstream:src/go/GoBinaryImage.ts`.

use rea_domain::cancellation::CancellationSignal;
use rea_domain::go::GoBuildInfo;

use crate::elf::{
    GoBuildInfoFailure, GoFileMapping, GoSearchRange, GoZeroFill, parse_go_build_info,
};

use super::hardening::{PeHardeningFailure, read_pe_image};

const GO_SECTION_CHARACTERISTICS: u32 = 0xc000_0040;
const GO_SECTION_MASK: u32 = !0x0060_0000;

/// Read Go build-info from the first qualifying file-backed PE section.
///
/// PE section content, rather than raw alignment padding, bounds marker
/// discovery. Pointer targets are resolved against all file-backed PE mappings,
/// including the headers. No code is loaded or executed.
pub fn parse_pe_go_build_info(bytes: &[u8]) -> Result<Option<GoBuildInfo>, GoBuildInfoFailure> {
    let signal = CancellationSignal::new();
    let image = read_pe_image(bytes, &signal).map_err(map_pe_failure)?;
    let Some(section) = image.sections.iter().find(|section| {
        section.virtual_address != 0
            && section.raw_size != 0
            && section.characteristics & GO_SECTION_MASK == GO_SECTION_CHARACTERISTICS
    }) else {
        return Ok(None);
    };

    let content_size = if section.virtual_size == 0 {
        section.raw_size
    } else {
        section.virtual_size.min(section.raw_size)
    };
    let offset = usize::try_from(section.raw_offset).map_err(|_| {
        GoBuildInfoFailure::Malformed("PE Go build-info section offset is invalid".to_owned())
    })?;
    let size = usize::try_from(content_size).map_err(|_| {
        GoBuildInfoFailure::Malformed("PE Go build-info section size is invalid".to_owned())
    })?;
    let address = image
        .image_base
        .checked_add(u64::from(section.virtual_address))
        .ok_or_else(|| {
            GoBuildInfoFailure::Malformed("PE Go build-info section address overflows".to_owned())
        })?;
    let mappings = image
        .mappings
        .iter()
        .map(|mapping| {
            Ok(GoFileMapping {
                address: mapping.address,
                offset: u64::try_from(mapping.offset).map_err(|_| {
                    GoBuildInfoFailure::Malformed("PE mapping offset is invalid".to_owned())
                })?,
                size: u64::try_from(mapping.size).map_err(|_| {
                    GoBuildInfoFailure::Malformed("PE mapping size is invalid".to_owned())
                })?,
            })
        })
        .collect::<Result<Vec<_>, GoBuildInfoFailure>>()?;
    let zero_fills = image
        .zero_fills
        .iter()
        .map(|zero_fill| {
            Ok(GoZeroFill {
                address: zero_fill.address,
                size: u64::try_from(zero_fill.size).map_err(|_| {
                    GoBuildInfoFailure::Malformed("PE zero-fill size is invalid".to_owned())
                })?,
            })
        })
        .collect::<Result<Vec<_>, GoBuildInfoFailure>>()?;

    parse_go_build_info(
        bytes,
        &mappings,
        &zero_fills,
        vec![GoSearchRange {
            address,
            offset,
            size,
        }],
        true,
    )
}

fn map_pe_failure(failure: PeHardeningFailure) -> GoBuildInfoFailure {
    match failure {
        PeHardeningFailure::Malformed(message) => GoBuildInfoFailure::Malformed(message),
        PeHardeningFailure::Unsupported(message) => GoBuildInfoFailure::Unsupported(message),
        PeHardeningFailure::Unmapped(message) | PeHardeningFailure::Ambiguous(message) => {
            GoBuildInfoFailure::Malformed(message)
        }
        PeHardeningFailure::Cancelled => GoBuildInfoFailure::ResourceLimit(
            "PE Go build-info inspection was cancelled".to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::hardening::fixture::pe_hardening_fixture;
    use super::*;

    const SECTION_DATA: usize = 512;
    const IMAGE_BASE_32: u64 = 0x1000_0000;
    const IMAGE_BASE_64: u64 = 0x0001_8000_0000;
    const MODULE_START: &[u8; 16] = &[
        0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18,
        0xe6,
    ];
    const MODULE_END: &[u8; 16] = &[
        0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8,
        0xf2,
    ];
    const MODULE_TEXT: &[u8] = b"path\texample.com/demo\nmod\texample.com/demo\t(devel)\t\n";

    fn fixture(bits: u8) -> Vec<u8> {
        let section_header = if bits == 64 { 392 } else { 376 };
        let mut bytes = pe_hardening_fixture(bits, 0, None);
        bytes[section_header + 36..section_header + 40]
            .copy_from_slice(&GO_SECTION_CHARACTERISTICS.to_le_bytes());
        bytes
    }

    fn write_inline(bytes: &mut [u8], offset: usize, pointer_size: u8) {
        bytes[offset..offset + 14].copy_from_slice(b"\xff Go buildinf:");
        bytes[offset + 14] = pointer_size;
        bytes[offset + 15] = 2;
        let mut cursor = offset + 32;
        bytes[cursor] = 8;
        cursor += 1;
        bytes[cursor..cursor + 8].copy_from_slice(b"go1.26.0");
        cursor += 8;
        let module_size = 32 + MODULE_TEXT.len();
        bytes[cursor] = module_size as u8;
        cursor += 1;
        bytes[cursor..cursor + 16].copy_from_slice(MODULE_START);
        cursor += 16;
        bytes[cursor..cursor + MODULE_TEXT.len()].copy_from_slice(MODULE_TEXT);
        cursor += MODULE_TEXT.len();
        bytes[cursor..cursor + 16].copy_from_slice(MODULE_END);
    }

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn reads_inline_and_pointer_metadata_from_the_qualifying_section() {
        let mut inline = fixture(64);
        write_inline(&mut inline, SECTION_DATA, 8);
        let info = parse_pe_go_build_info(&inline).unwrap().unwrap();
        assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
        assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));

        let mut pointer = fixture(64);
        let section_address = IMAGE_BASE_64 + 0x1000;
        pointer[SECTION_DATA..SECTION_DATA + 14].copy_from_slice(b"\xff Go buildinf:");
        pointer[SECTION_DATA + 14] = 8;
        put64(&mut pointer, SECTION_DATA + 16, IMAGE_BASE_64 + 448);
        put64(&mut pointer, SECTION_DATA + 24, IMAGE_BASE_64 + 464);
        put64(&mut pointer, 448, section_address + 256);
        put64(&mut pointer, 456, 8);
        put64(&mut pointer, 464, section_address + 300);
        put64(&mut pointer, 472, (32 + MODULE_TEXT.len()) as u64);
        pointer[SECTION_DATA + 256..SECTION_DATA + 264].copy_from_slice(b"go1.26.0");
        let module = SECTION_DATA + 300;
        pointer[module..module + 16].copy_from_slice(MODULE_START);
        pointer[module + 16..module + 16 + MODULE_TEXT.len()].copy_from_slice(MODULE_TEXT);
        pointer[module + 16 + MODULE_TEXT.len()..module + 32 + MODULE_TEXT.len()]
            .copy_from_slice(MODULE_END);
        let info = parse_pe_go_build_info(&pointer).unwrap().unwrap();
        assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
        assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));
    }

    #[test]
    fn reads_pe32_inline_and_pointer_metadata() {
        let mut inline = fixture(32);
        write_inline(&mut inline, SECTION_DATA, 4);
        assert_eq!(
            parse_pe_go_build_info(&inline)
                .unwrap()
                .unwrap()
                .go_version
                .as_deref(),
            Some("go1.26.0")
        );

        let mut pointer = fixture(32);
        let section_address = IMAGE_BASE_32 + 0x1000;
        pointer[SECTION_DATA..SECTION_DATA + 14].copy_from_slice(b"\xff Go buildinf:");
        pointer[SECTION_DATA + 14] = 4;
        put32(
            &mut pointer,
            SECTION_DATA + 16,
            (section_address + 128) as u32,
        );
        put32(
            &mut pointer,
            SECTION_DATA + 20,
            (section_address + 136) as u32,
        );
        put32(
            &mut pointer,
            SECTION_DATA + 128,
            (section_address + 256) as u32,
        );
        put32(&mut pointer, SECTION_DATA + 132, 8);
        put32(
            &mut pointer,
            SECTION_DATA + 136,
            (section_address + 300) as u32,
        );
        put32(
            &mut pointer,
            SECTION_DATA + 140,
            (32 + MODULE_TEXT.len()) as u32,
        );
        pointer[SECTION_DATA + 256..SECTION_DATA + 264].copy_from_slice(b"go1.26.0");
        let module = SECTION_DATA + 300;
        pointer[module..module + 16].copy_from_slice(MODULE_START);
        pointer[module + 16..module + 16 + MODULE_TEXT.len()].copy_from_slice(MODULE_TEXT);
        pointer[module + 16 + MODULE_TEXT.len()..module + 32 + MODULE_TEXT.len()]
            .copy_from_slice(MODULE_END);
        let info = parse_pe_go_build_info(&pointer).unwrap().unwrap();
        assert_eq!(info.go_version.as_deref(), Some("go1.26.0"));
        assert_eq!(info.module.path.as_deref(), Some("example.com/demo"));
    }

    #[test]
    fn bounds_search_to_content_and_uses_raw_size_when_virtual_size_is_zero() {
        let mut raw_fallback = fixture(64);
        raw_fallback[392 + 8..392 + 12].fill(0);
        write_inline(&mut raw_fallback, SECTION_DATA, 8);
        assert!(parse_pe_go_build_info(&raw_fallback).unwrap().is_some());

        let mut raw_padding = fixture(64);
        raw_padding.resize(SECTION_DATA + 1024, 0);
        raw_padding[392 + 8..392 + 12].copy_from_slice(&512_u32.to_le_bytes());
        raw_padding[392 + 16..392 + 20].copy_from_slice(&1024_u32.to_le_bytes());
        write_inline(&mut raw_padding, SECTION_DATA + 512, 8);
        assert!(parse_pe_go_build_info(&raw_padding).unwrap().is_none());
    }
}
