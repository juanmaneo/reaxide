//! Go build-info discovery in thin Mach-O images.
//!
//! Upstream references: `upstream:src/go/GoBuildInfoSearch.ts`,
//! `upstream:src/go/GoBinaryImage.ts`, and `upstream:src/native/metadata/MachoImage.ts`.

use rea_domain::go::GoBuildInfo;

use crate::elf::{
    GoBuildInfoFailure, GoFileMapping, GoSearchRange, GoZeroFill, parse_go_build_info,
};

const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;
const MAX_LOAD_COMMAND_BYTES: usize = 16 * 1024 * 1024;
const ZERO_FILL_SECTION_TYPES: [u32; 3] = [0x1, 0xc, 0x12];

#[derive(Debug, Clone, Copy)]
struct Header {
    wide: bool,
    little: bool,
    size: usize,
    commands: u32,
    command_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
struct Mapping {
    address: u64,
    offset: u64,
    size: u64,
}

#[derive(Debug, Clone, Copy)]
struct Section {
    name: [u8; 16],
    address: u64,
    size: u64,
    offset: u32,
    kind: u32,
}

#[derive(Debug)]
struct Segment {
    name: [u8; 16],
    mapping: Option<Mapping>,
    address: u64,
    memory_size: u64,
    file_size: u64,
    protection: u32,
    maximum_protection: u32,
    sections: Vec<Section>,
}

/// Read Go build-info from a validated named section or selected Mach-O data segment.
///
/// Only thin Mach-O images are accepted. The reader inspects bytes without loading
/// or executing code; `Ok(None)` means no aligned Go marker was observed in the
/// selected search range, not that the image is not Go software.
pub fn parse_macho_go_build_info(bytes: &[u8]) -> Result<Option<GoBuildInfo>, GoBuildInfoFailure> {
    let header = read_header(bytes)?;
    let segments = read_segments(bytes, header)?;

    let mut mappings = Vec::new();
    let mut zero_fills: Vec<GoZeroFill> = Vec::new();
    for segment in &segments {
        if let Some(mapping) = segment.mapping {
            mappings.push(GoFileMapping {
                address: u128::from(mapping.address),
                offset: mapping.offset,
                size: mapping.size,
            });
        }
        if !name_is(&segment.name, b"__PAGEZERO") && segment.memory_size > segment.file_size {
            zero_fills.push(GoZeroFill {
                address: u128::from(segment.address) + u128::from(segment.file_size),
                size: segment.memory_size - segment.file_size,
            });
        }
    }

    let mut named: Option<GoSearchRange> = None;
    for segment in &segments {
        for section in &segment.sections {
            if !name_is(&section.name, b"__go_buildinfo") {
                continue;
            }
            if named.is_some() {
                return Err(malformed("Mach-O has ambiguous build-info sections"));
            }
            if segment.mapping.is_none() {
                return Err(malformed("Mach-O build-info section is not file mapped"));
            }
            if ZERO_FILL_SECTION_TYPES.contains(&(section.kind & 0xff)) {
                return Err(malformed("Mach-O build-info section is zero-fill data"));
            }
            let mapping = segment
                .mapping
                .ok_or_else(|| malformed("Mach-O build-info section is not file mapped"))?;
            let offset = usize::try_from(section.offset)
                .map_err(|_| malformed("Mach-O build-info section offset is invalid"))?;
            let size = usize::try_from(section.size)
                .map_err(|_| malformed("Mach-O build-info section size is invalid"))?;
            let mapped = mapped_offset(mapping, section.address, size)?;
            if mapped != offset {
                return Err(malformed(
                    "Mach-O build-info section disagrees with its segment",
                ));
            }
            named = Some(GoSearchRange {
                address: section.address,
                offset,
                size,
            });
        }
    }

    let search = if let Some(named_range) = named {
        vec![named_range]
    } else {
        let mut selected: Option<GoSearchRange> = None;
        for segment in &segments {
            let Some(mapping) = segment.mapping else {
                continue;
            };
            if segment.address == 0 || segment.protection != 3 || segment.maximum_protection != 3 {
                continue;
            }
            selected = Some(GoSearchRange {
                address: mapping.address,
                offset: usize::try_from(mapping.offset)
                    .map_err(|_| malformed("Mach-O search offset is invalid"))?,
                size: usize::try_from(mapping.size)
                    .map_err(|_| malformed("Mach-O search size is invalid"))?,
            });
            break;
        }
        selected.into_iter().collect()
    };
    parse_go_build_info(bytes, &mappings, &zero_fills, search, header.little)
}

fn read_header(bytes: &[u8]) -> Result<Header, GoBuildInfoFailure> {
    let magic = bytes
        .get(..4)
        .ok_or_else(|| malformed("Mach-O header is truncated"))?;
    let (wide, little) = match magic {
        [0xce, 0xfa, 0xed, 0xfe] => (false, true),
        [0xcf, 0xfa, 0xed, 0xfe] => (true, true),
        [0xfe, 0xed, 0xfa, 0xce] => (false, false),
        [0xfe, 0xed, 0xfa, 0xcf] => (true, false),
        [0xca, 0xfe, 0xba, 0xbe]
        | [0xbe, 0xba, 0xfe, 0xca]
        | [0xca, 0xfe, 0xba, 0xbf]
        | [0xbf, 0xba, 0xfe, 0xca] => {
            return Err(GoBuildInfoFailure::Unsupported(
                "fat Mach-O containers require selecting a thin slice".to_owned(),
            ));
        }
        _ => {
            return Err(GoBuildInfoFailure::Unsupported(
                "Only ELF, PE, and thin Mach-O native images are supported".to_owned(),
            ));
        }
    };
    let size = if wide { 32 } else { 28 };
    if bytes.len() < size {
        return Err(malformed("Mach-O header is truncated"));
    }
    let command_bytes = usize::try_from(read_u32(bytes, 20, little)?)
        .map_err(|_| malformed("Mach-O load-command size is invalid"))?;
    if command_bytes > MAX_LOAD_COMMAND_BYTES {
        return Err(GoBuildInfoFailure::ResourceLimit {
            boundary: crate::elf::GoBuildInfoResourceBoundary::Structure,
            message: format!("Mach-O load commands exceed the {MAX_LOAD_COMMAND_BYTES}-byte limit"),
        });
    }
    let command_end = size
        .checked_add(command_bytes)
        .ok_or_else(|| malformed("Mach-O load-command range overflows"))?;
    if command_end > bytes.len() {
        return Err(malformed("Mach-O load commands extend beyond the file"));
    }
    Ok(Header {
        wide,
        little,
        size,
        commands: read_u32(bytes, 16, little)?,
        command_bytes,
    })
}

fn read_segments(bytes: &[u8], header: Header) -> Result<Vec<Segment>, GoBuildInfoFailure> {
    let start = header.size;
    let end = start
        .checked_add(header.command_bytes)
        .ok_or_else(|| malformed("Mach-O load-command range overflows"))?;
    let alignment = if header.wide { 8 } else { 4 };
    let mut cursor = start;
    let mut segments = Vec::new();
    for index in 0..header.commands {
        let frame_end = cursor
            .checked_add(8)
            .ok_or_else(|| malformed("Mach-O load-command offset overflows"))?;
        if frame_end > end {
            return Err(malformed(format!(
                "Mach-O load command {index} starts beyond its declared table"
            )));
        }
        let command = read_u32(bytes, cursor, header.little)?;
        let command_size = usize::try_from(read_u32(bytes, cursor + 4, header.little)?)
            .map_err(|_| malformed("Mach-O load-command size is invalid"))?;
        let command_end = cursor
            .checked_add(command_size)
            .ok_or_else(|| malformed("Mach-O load-command range overflows"))?;
        if command_size < 8 || !command_size.is_multiple_of(alignment) || command_end > end {
            return Err(malformed(format!(
                "Mach-O load command {index} has invalid cmdsize {command_size}"
            )));
        }
        if command == LC_SEGMENT || command == LC_SEGMENT_64 {
            if (command == LC_SEGMENT_64) != header.wide {
                return Err(malformed(
                    "Mach-O segment command width does not match the header",
                ));
            }
            segments.push(read_segment(
                &bytes[cursor..command_end],
                header,
                bytes.len(),
            )?);
        }
        cursor = command_end;
    }
    if cursor != end {
        return Err(malformed(format!(
            "Mach-O declares {} load commands but {} bytes remain",
            header.commands,
            end - cursor
        )));
    }
    Ok(segments)
}

fn read_segment(
    command: &[u8],
    header: Header,
    input_image_size: usize,
) -> Result<Segment, GoBuildInfoFailure> {
    let (base_size, section_size) = if header.wide { (72, 80) } else { (56, 68) };
    if command.len() < base_size {
        return Err(malformed("Mach-O segment command is truncated"));
    }
    let mut name = [0_u8; 16];
    name.copy_from_slice(&command[8..24]);
    let (address, memory_size, file_offset, file_size, maximum_protection, protection, count) =
        if header.wide {
            (
                read_u64(command, 24, header.little)?,
                read_u64(command, 32, header.little)?,
                read_u64(command, 40, header.little)?,
                read_u64(command, 48, header.little)?,
                read_u32(command, 56, header.little)?,
                read_u32(command, 60, header.little)?,
                read_u32(command, 64, header.little)?,
            )
        } else {
            (
                u64::from(read_u32(command, 24, header.little)?),
                u64::from(read_u32(command, 28, header.little)?),
                u64::from(read_u32(command, 32, header.little)?),
                u64::from(read_u32(command, 36, header.little)?),
                read_u32(command, 40, header.little)?,
                read_u32(command, 44, header.little)?,
                read_u32(command, 48, header.little)?,
            )
        };
    let unmapped = memory_size == 0 && protection == 0;
    if (!unmapped && file_size > memory_size)
        || u128::from(address) + u128::from(memory_size)
            > (1_u128 << if header.wide { 64 } else { 32 })
    {
        return Err(malformed("Mach-O segment addresses or sizes are invalid"));
    }
    let section_count =
        usize::try_from(count).map_err(|_| malformed("Mach-O section count is invalid"))?;
    let declared_section_bytes = section_count
        .checked_mul(section_size)
        .ok_or_else(|| malformed("Mach-O section table size overflows"))?;
    if declared_section_bytes > command.len() - base_size {
        return Err(malformed(
            "Mach-O section table exceeds its segment command",
        ));
    }
    let file_end = file_offset
        .checked_add(file_size)
        .ok_or_else(|| malformed("Mach-O segment file range overflows"))?;
    let image_size_u64 = u64::try_from(input_image_size)
        .map_err(|_| malformed("Mach-O file size cannot be represented"))?;
    if file_size != 0 && file_end > image_size_u64 {
        return Err(malformed("Mach-O segment range is outside the file"));
    }
    let mapping = if unmapped || file_size == 0 || name_is(&name, b"__PAGEZERO") {
        None
    } else {
        Some(Mapping {
            address,
            offset: file_offset,
            size: file_size,
        })
    };
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let offset = base_size + index * section_size;
        let raw = &command[offset..offset + section_size];
        let mut section_name = [0_u8; 16];
        section_name.copy_from_slice(&raw[..16]);
        let (section_address, section_size_bytes, section_file_offset, flags) = if header.wide {
            (
                read_u64(raw, 32, header.little)?,
                read_u64(raw, 40, header.little)?,
                read_u32(raw, 48, header.little)?,
                read_u32(raw, 64, header.little)?,
            )
        } else {
            (
                u64::from(read_u32(raw, 32, header.little)?),
                u64::from(read_u32(raw, 36, header.little)?),
                read_u32(raw, 40, header.little)?,
                read_u32(raw, 56, header.little)?,
            )
        };
        sections.push(Section {
            name: section_name,
            address: section_address,
            size: section_size_bytes,
            offset: section_file_offset,
            kind: flags,
        });
    }
    Ok(Segment {
        name,
        mapping,
        address,
        memory_size,
        file_size,
        protection,
        maximum_protection,
        sections,
    })
}

fn mapped_offset(mapping: Mapping, address: u64, size: usize) -> Result<usize, GoBuildInfoFailure> {
    let delta = address
        .checked_sub(mapping.address)
        .ok_or_else(|| malformed("Mach-O build-info section disagrees with its segment"))?;
    let size_u64 =
        u64::try_from(size).map_err(|_| malformed("Mach-O build-info section size is invalid"))?;
    if delta > mapping.size || size_u64 > mapping.size - delta {
        return Err(malformed(
            "Mach-O build-info section disagrees with its segment",
        ));
    }
    let offset = mapping
        .offset
        .checked_add(delta)
        .ok_or_else(|| malformed("Mach-O build-info section offset overflows"))?;
    usize::try_from(offset).map_err(|_| malformed("Mach-O build-info section offset is invalid"))
}

fn name_is(field: &[u8; 16], expected: &[u8]) -> bool {
    field.get(..expected.len()) == Some(expected)
        && field
            .get(expected.len())
            .is_some_and(|terminator| *terminator == 0)
}

fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Result<u32, GoBuildInfoFailure> {
    let raw = bytes
        .get(offset..offset.saturating_add(4))
        .ok_or_else(|| malformed("Mach-O structure is truncated"))?;
    let array: [u8; 4] = raw
        .try_into()
        .map_err(|_| malformed("Mach-O structure is truncated"))?;
    Ok(if little {
        u32::from_le_bytes(array)
    } else {
        u32::from_be_bytes(array)
    })
}

fn read_u64(bytes: &[u8], offset: usize, little: bool) -> Result<u64, GoBuildInfoFailure> {
    let raw = bytes
        .get(offset..offset.saturating_add(8))
        .ok_or_else(|| malformed("Mach-O structure is truncated"))?;
    let array: [u8; 8] = raw
        .try_into()
        .map_err(|_| malformed("Mach-O structure is truncated"))?;
    Ok(if little {
        u64::from_le_bytes(array)
    } else {
        u64::from_be_bytes(array)
    })
}

fn malformed(message: impl Into<String>) -> GoBuildInfoFailure {
    GoBuildInfoFailure::Malformed(message.into())
}
