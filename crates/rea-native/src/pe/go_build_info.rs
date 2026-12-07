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
        PeHardeningFailure::Cancelled => GoBuildInfoFailure::Cancelled,
    }
}
