//! Go build-info discovery in ELF named sections and writable data mappings.
//!
//! Upstream references: `upstream:src/go/GoBuildInfoSearch.ts` and
//! `upstream:src/go/GoBinaryImage.ts`.

use rea_domain::go::{
    GoBuildInfo, GoBuildInfoEncoding, GoStringLocation, encode_go_bytes_base64,
    parse_go_module_bytes,
};
use thiserror::Error;

use super::header::Endian;
use super::image::{ElfImageFailure, PT_LOAD, admit_load_sizes, file_range, read_elf_directory};

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const SHT_PROGBITS: u32 = 1;
const SHF_COMPRESSED: u64 = 0x800;
const INLINE_FLAG: u8 = 2;
const MAGIC: &[u8; 14] = b"\xff Go buildinf:";
const MODULE_START: &[u8; 16] = &[
    0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
];
const MODULE_END: &[u8; 16] = &[
    0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2,
];
const MAX_BUILD_INFO_BYTES: u64 = 1024 * 1024;
const MAX_HEADER_SEARCH_BYTES: u64 = 256 * 1024 * 1024;

/// Resource boundary that refused Go build-info decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoBuildInfoResourceBoundary {
    /// Cumulative native-image range scanning.
    Search,
    /// Embedded Go build-info strings.
    BuildInfo,
    /// Native-image structural tables and commands.
    Structure,
}

impl GoBuildInfoResourceBoundary {
    /// The fixed byte allowance for this boundary.
    pub const fn maximum_bytes(self) -> u64 {
        match self {
            Self::Search => 256 * 1024 * 1024,
            Self::BuildInfo => 1024 * 1024,
            Self::Structure => 16 * 1024 * 1024,
        }
    }

    /// Stable machine-readable boundary name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::BuildInfo => "build-info",
            Self::Structure => "structure",
        }
    }
}

/// Why Go build-info could not be read from an ELF image.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GoBuildInfoFailure {
    /// The image or embedded metadata violates its declared format.
    #[error("{0}")]
    Malformed(String),
    /// The image uses a valid build-info feature not implemented by this reader.
    #[error("{0}")]
    Unsupported(String),
    /// A fixed parser or input-work budget was exhausted.
    #[error("{message}")]
    ResourceLimit {
        /// The boundary that refused decoding.
        boundary: GoBuildInfoResourceBoundary,
        /// Caller-facing refusal detail.
        message: String,
    },
    /// Parsing was cancelled before producing a report.
    #[error("Go build-info inspection was cancelled")]
    Cancelled,
}

impl From<ElfImageFailure> for GoBuildInfoFailure {
    fn from(failure: ElfImageFailure) -> Self {
        match failure {
            ElfImageFailure::Malformed(message) => Self::Malformed(message),
            ElfImageFailure::Structure(message) => Self::ResourceLimit {
                boundary: GoBuildInfoResourceBoundary::Structure,
                message,
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SearchRange {
    pub(crate) address: u64,
    pub(crate) offset: usize,
    pub(crate) size: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FileMapping {
    pub(crate) address: u128,
    pub(crate) offset: u64,
    pub(crate) size: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ZeroFill {
    pub(crate) address: u128,
    pub(crate) size: u64,
}

#[derive(Debug, Clone)]
struct InlineExtent {
    location: GoStringLocation,
    next: usize,
}

/// Read Go build-info from a validated named section or writable, non-executable ELF load.
///
/// No code is loaded or executed. `Ok(None)` means no aligned Go marker was
/// observed in the selected range; it is not a verdict that the image is not Go
/// software.
pub fn parse_elf_go_build_info(bytes: &[u8]) -> Result<Option<GoBuildInfo>, GoBuildInfoFailure> {
    let directory = read_elf_directory(bytes)?;

    let mut mappings = Vec::new();
    let mut zero_fills = Vec::new();
    let mut search_ranges = Vec::new();
    for program in &directory.programs {
        let segment = program.header;
        if segment.program_type != PT_LOAD {
            continue;
        }
        admit_load_sizes(&segment, directory.class)?;
        if segment.file_size != 0 {
            let range =
                file_range(bytes.len(), segment.offset, segment.file_size).ok_or_else(|| {
                    GoBuildInfoFailure::Malformed(
                        "ELF load segment range is outside the file".to_owned(),
                    )
                })?;
            mappings.push(FileMapping {
                address: u128::from(segment.virtual_address),
                offset: segment.offset,
                size: segment.file_size,
            });
            if segment.flags & PF_W != 0 && segment.flags & PF_X == 0 {
                search_ranges.push(SearchRange {
                    address: segment.virtual_address,
                    offset: range.start,
                    size: range.len(),
                });
            }
        }
        if segment.memory_size > segment.file_size {
            zero_fills.push(ZeroFill {
                address: u128::from(segment.virtual_address) + u128::from(segment.file_size),
                size: segment.memory_size - segment.file_size,
            });
        }
    }

    let mut named_section = None;
    for section in &directory.sections {
        if section
            .name
            .as_ref()
            .and_then(|name| directory.names.get(name.clone()))
            != Some(b".go.buildinfo")
        {
            continue;
        }
        if named_section.is_some() {
            return Err(GoBuildInfoFailure::Malformed(
                "ELF contains ambiguous build-info sections".to_owned(),
            ));
        }
        named_section = Some(section);
    }
    if let Some(section) = named_section {
        let header = section.header;
        if header.section_type != SHT_PROGBITS {
            return Err(GoBuildInfoFailure::Malformed(
                "ELF build-info section is not file-backed data".to_owned(),
            ));
        }
        if header.flags & SHF_COMPRESSED != 0 {
            return Err(GoBuildInfoFailure::Unsupported(
                "Compressed ELF build-info sections are unsupported".to_owned(),
            ));
        }
        let file_range = file_range(bytes.len(), header.offset, header.size).ok_or_else(|| {
            GoBuildInfoFailure::Malformed("ELF build-info section is outside the file".to_owned())
        })?;
        let offset = mapped_file_offset(&mappings, &zero_fills, header.address, file_range.len())?;
        if offset != file_range.start {
            return Err(GoBuildInfoFailure::Malformed(
                "ELF build-info section disagrees with its load mapping".to_owned(),
            ));
        }
        search_ranges.clear();
        search_ranges.push(SearchRange {
            address: header.address,
            offset: file_range.start,
            size: file_range.len(),
        });
    }

    parse_go_build_info(
        bytes,
        &mappings,
        &zero_fills,
        search_ranges,
        directory.endian.little,
    )
}

pub(crate) fn parse_go_build_info(
    bytes: &[u8],
    mappings: &[FileMapping],
    zero_fills: &[ZeroFill],
    search_ranges: Vec<SearchRange>,
    little_endian: bool,
) -> Result<Option<GoBuildInfo>, GoBuildInfoFailure> {
    let endian = Endian {
        little: little_endian,
    };
    let mut remaining_search_bytes = MAX_HEADER_SEARCH_BYTES;
    let mut searched = std::collections::HashSet::new();
    for search in search_ranges {
        let identity = (search.offset, search.size, search.address % 16);
        if !searched.insert(identity) {
            continue;
        }
        let size = u64::try_from(search.size).map_err(|_| GoBuildInfoFailure::ResourceLimit {
            boundary: GoBuildInfoResourceBoundary::Search,
            message: "Go build-info discovery exceeds the cumulative 256 MiB header-search budget"
                .to_owned(),
        })?;
        if size > remaining_search_bytes {
            return Err(GoBuildInfoFailure::ResourceLimit {
                boundary: GoBuildInfoResourceBoundary::Search,
                message:
                    "Go build-info discovery exceeds the cumulative 256 MiB header-search budget"
                        .to_owned(),
            });
        }
        remaining_search_bytes -= size;

        let Some(header) = find_header(bytes, search)? else {
            continue;
        };
        let relative_offset = header.checked_sub(search.offset).ok_or_else(|| {
            GoBuildInfoFailure::Malformed("Go header offset precedes its search range".to_owned())
        })?;
        let relative_address = u64::try_from(relative_offset).map_err(|_| {
            GoBuildInfoFailure::Malformed(
                "Go header relative offset exceeds address precision".to_owned(),
            )
        })?;
        let address = search
            .address
            .checked_add(relative_address)
            .ok_or_else(|| {
                GoBuildInfoFailure::Malformed("Go header address overflows".to_owned())
            })?;
        verify_mapping(mappings, zero_fills, address, header, 32)?;
        return parse_build_info(bytes, search, header, address, mappings, zero_fills, endian)
            .map(Some);
    }

    Ok(None)
}

fn find_header(bytes: &[u8], search: SearchRange) -> Result<Option<usize>, GoBuildInfoFailure> {
    let end = search.offset.checked_add(search.size).ok_or_else(|| {
        GoBuildInfoFailure::Malformed("Go build-info search range overflows".to_owned())
    })?;
    let mapping = bytes.get(search.offset..end).ok_or_else(|| {
        GoBuildInfoFailure::Malformed("Go build-info search range is outside the file".to_owned())
    })?;
    let initial = usize::try_from((16 - (search.address % 16)) % 16).map_err(|_| {
        GoBuildInfoFailure::Malformed(
            "Go header alignment offset exceeds host precision".to_owned(),
        )
    })?;
    for (relative, candidate) in mapping.windows(MAGIC.len()).enumerate().skip(initial) {
        if candidate != MAGIC {
            continue;
        }
        let relative_address = u64::try_from(relative).map_err(|_| {
            GoBuildInfoFailure::Malformed(
                "Go header relative offset exceeds address precision".to_owned(),
            )
        })?;
        let address = search
            .address
            .checked_add(relative_address)
            .ok_or_else(|| {
                GoBuildInfoFailure::Malformed("Go header address overflows".to_owned())
            })?;
        if address % 16 != 0 {
            continue;
        }
        let offset = search.offset.checked_add(relative).ok_or_else(|| {
            GoBuildInfoFailure::Malformed("Go header offset overflows".to_owned())
        })?;
        if end.saturating_sub(offset) < 32 {
            return Err(GoBuildInfoFailure::Malformed(
                "Go build-info header is truncated".to_owned(),
            ));
        }
        return Ok(Some(offset));
    }
    Ok(None)
}

fn parse_build_info(
    bytes: &[u8],
    search: SearchRange,
    header: usize,
    header_address: u64,
    mappings: &[FileMapping],
    zero_fills: &[ZeroFill],
    endian: Endian,
) -> Result<GoBuildInfo, GoBuildInfoFailure> {
    let header_end = header
        .checked_add(32)
        .ok_or_else(|| GoBuildInfoFailure::Malformed("Go header range overflows".to_owned()))?;
    let header_bytes = bytes.get(header..header_end).ok_or_else(|| {
        GoBuildInfoFailure::Malformed("Go build-info header is truncated".to_owned())
    })?;
    if header_bytes.get(..MAGIC.len()) != Some(MAGIC.as_slice()) {
        return Err(GoBuildInfoFailure::Malformed(
            "Go build-info header mapping is inconsistent".to_owned(),
        ));
    }
    let flags = header_bytes[15];
    if flags & !3 != 0 {
        return Err(GoBuildInfoFailure::Unsupported(
            "Go build-info flags contain an unsupported format bit".to_owned(),
        ));
    }

    let (encoding, version_extent, module_extent) = if flags & INLINE_FLAG != 0 {
        let search_end = inline_data_end(search, header, header_address, mappings)?;
        let version = read_inline_extent(bytes, header_end, search_end)?;
        let module = read_inline_extent(bytes, version.next, search_end)?;
        let mapped_size = module.next.checked_sub(header).ok_or_else(|| {
            GoBuildInfoFailure::Malformed("Go build-info extent precedes its header".to_owned())
        })?;
        verify_mapping(mappings, zero_fills, header_address, header, mapped_size)?;
        (GoBuildInfoEncoding::Inline, version, module)
    } else {
        let pointer_size = usize::from(header_bytes[14]);
        if pointer_size != 4 && pointer_size != 8 {
            return Err(GoBuildInfoFailure::Malformed(
                "Go build-info pointer width must be 4 or 8".to_owned(),
            ));
        }
        if (flags & 1 != 0) != !endian.little {
            return Err(GoBuildInfoFailure::Malformed(
                "Go build-info byte order disagrees with the image".to_owned(),
            ));
        }
        let version_pointer = read_pointer_word(header_bytes, 16, pointer_size, endian)?;
        let module_field = header.checked_add(16 + pointer_size).ok_or_else(|| {
            GoBuildInfoFailure::Malformed("Go module pointer overflows".to_owned())
        })?;
        let module_pointer =
            read_pointer_word(header_bytes, 16 + pointer_size, pointer_size, endian)?;
        let version = read_pointer_extent(
            bytes,
            mappings,
            zero_fills,
            version_pointer,
            pointer_size,
            endian,
        )?;
        let module = read_optional_pointer_extent(
            bytes,
            mappings,
            zero_fills,
            module_pointer,
            pointer_size,
            module_field,
            endian,
        )?;
        (GoBuildInfoEncoding::Pointer, version, module)
    };

    if version_extent.location.bytes == 0 {
        return Err(GoBuildInfoFailure::Malformed(
            "Go build-info compiler version is empty".to_owned(),
        ));
    }
    let max_build_info_bytes = usize::try_from(MAX_BUILD_INFO_BYTES).map_err(|_| {
        GoBuildInfoFailure::Malformed("Go build-info byte limit exceeds host precision".to_owned())
    })?;
    if version_extent
        .location
        .bytes
        .checked_add(module_extent.location.bytes)
        .is_none_or(|total| total > max_build_info_bytes)
    {
        return Err(GoBuildInfoFailure::ResourceLimit {
            boundary: GoBuildInfoResourceBoundary::BuildInfo,
            message: "Go build-info strings exceed the aggregate 1 MiB limit".to_owned(),
        });
    }

    let version_end = version_extent
        .location
        .offset
        .checked_add(version_extent.location.bytes)
        .ok_or_else(|| GoBuildInfoFailure::Malformed("Go version range overflows".to_owned()))?;
    let module_end = module_extent
        .location
        .offset
        .checked_add(module_extent.location.bytes)
        .ok_or_else(|| GoBuildInfoFailure::Malformed("Go module range overflows".to_owned()))?;
    let version_bytes = bytes
        .get(version_extent.location.offset..version_end)
        .ok_or_else(|| GoBuildInfoFailure::Malformed("Go version range is truncated".to_owned()))?;
    let module_bytes = bytes
        .get(module_extent.location.offset..module_end)
        .ok_or_else(|| GoBuildInfoFailure::Malformed("Go module range is truncated".to_owned()))?;
    let module_body = if module_bytes.is_empty() {
        module_bytes
    } else {
        if module_bytes.len() < 33
            || module_bytes.get(..16) != Some(MODULE_START.as_slice())
            || module_bytes.get(module_bytes.len() - 16..) != Some(MODULE_END.as_slice())
            || module_bytes.get(module_bytes.len() - 17) != Some(&b'\n')
        {
            return Err(GoBuildInfoFailure::Malformed(
                "Go module string framing is invalid".to_owned(),
            ));
        }
        &module_bytes[16..module_bytes.len() - 16]
    };

    let go_version = match std::str::from_utf8(version_bytes) {
        Ok(version) => Some(version.to_owned()),
        Err(_) => None,
    };
    let module_text = match std::str::from_utf8(module_body) {
        Ok(text) => Some(text.to_owned()),
        Err(_) => None,
    };
    Ok(GoBuildInfo {
        header_offset: header,
        encoding,
        go_version,
        go_version_bytes_base64: encode_go_bytes_base64(version_bytes),
        module_text,
        module_bytes_base64: encode_go_bytes_base64(module_bytes),
        version_location: version_extent.location,
        module_location: module_extent.location,
        module: parse_go_module_bytes(module_body),
    })
}

fn inline_data_end(
    search: SearchRange,
    header: usize,
    header_address: u64,
    mappings: &[FileMapping],
) -> Result<usize, GoBuildInfoFailure> {
    let mut end = search.offset.checked_add(search.size).ok_or_else(|| {
        GoBuildInfoFailure::Malformed("Go build-info search range overflows".to_owned())
    })?;
    let address = u128::from(header_address);
    let header_file_offset = u128::try_from(header).map_err(|_| {
        GoBuildInfoFailure::Malformed("Go header offset exceeds address precision".to_owned())
    })?;
    for mapping in mappings {
        let Some(delta) = address.checked_sub(mapping.address) else {
            continue;
        };
        if delta >= u128::from(mapping.size) {
            continue;
        }
        let Some(file_offset) = u128::from(mapping.offset).checked_add(delta) else {
            continue;
        };
        if file_offset == header_file_offset {
            let mapping_end = u128::from(mapping.offset) + u128::from(mapping.size);
            let host_mapping_end = usize::try_from(mapping_end).map_err(|_| {
                GoBuildInfoFailure::Malformed(
                    "Go build-info mapping range exceeds host precision".to_owned(),
                )
            })?;
            end = end.max(host_mapping_end);
        }
    }
    Ok(end)
}

fn read_pointer_word(
    bytes: &[u8],
    offset: usize,
    width: usize,
    endian: Endian,
) -> Result<u64, GoBuildInfoFailure> {
    let value = match width {
        4 => endian.u32(bytes, offset).map(u64::from),
        8 => endian.u64(bytes, offset),
        _ => None,
    };
    value.ok_or_else(|| {
        GoBuildInfoFailure::Malformed("Go pointer word is truncated or invalid".to_owned())
    })
}

fn read_pointer_extent(
    bytes: &[u8],
    mappings: &[FileMapping],
    zero_fills: &[ZeroFill],
    descriptor_address: u64,
    pointer_size: usize,
    endian: Endian,
) -> Result<InlineExtent, GoBuildInfoFailure> {
    let descriptor_size = pointer_size.checked_mul(2).ok_or_else(|| {
        GoBuildInfoFailure::Malformed("Go string descriptor size overflows".to_owned())
    })?;
    let descriptor_offset =
        mapped_file_offset(mappings, zero_fills, descriptor_address, descriptor_size)?;
    let descriptor_end = descriptor_offset
        .checked_add(descriptor_size)
        .ok_or_else(|| {
            GoBuildInfoFailure::Malformed("Go string descriptor range overflows".to_owned())
        })?;
    let descriptor = bytes
        .get(descriptor_offset..descriptor_end)
        .ok_or_else(|| {
            GoBuildInfoFailure::Malformed("Go string descriptor is outside the file".to_owned())
        })?;
    let data_address = read_pointer_word(descriptor, 0, pointer_size, endian)?;
    let pointer_length = read_pointer_word(descriptor, pointer_size, pointer_size, endian)?;
    if pointer_length > MAX_BUILD_INFO_BYTES {
        return Err(GoBuildInfoFailure::ResourceLimit {
            boundary: GoBuildInfoResourceBoundary::BuildInfo,
            message: "Go build-info pointer string length exceeds the 1 MiB limit".to_owned(),
        });
    }
    let length =
        usize::try_from(pointer_length).map_err(|_| GoBuildInfoFailure::ResourceLimit {
            boundary: GoBuildInfoResourceBoundary::BuildInfo,
            message: "Go build-info pointer string length does not fit this platform".to_owned(),
        })?;
    let offset = if length == 0 && data_address == 0 {
        descriptor_offset
    } else {
        mapped_file_offset(mappings, zero_fills, data_address, length)?
    };
    let next = offset.checked_add(length).ok_or_else(|| {
        GoBuildInfoFailure::Malformed("Go pointer string range overflows".to_owned())
    })?;
    Ok(InlineExtent {
        location: GoStringLocation {
            offset,
            bytes: length,
        },
        next,
    })
}

fn read_optional_pointer_extent(
    bytes: &[u8],
    mappings: &[FileMapping],
    zero_fills: &[ZeroFill],
    descriptor_address: u64,
    pointer_size: usize,
    pointer_field: usize,
    endian: Endian,
) -> Result<InlineExtent, GoBuildInfoFailure> {
    let descriptor_size = pointer_size.checked_mul(2).ok_or_else(|| {
        GoBuildInfoFailure::Malformed("Go string descriptor size overflows".to_owned())
    })?;
    if is_zero_filled_span(mappings, zero_fills, descriptor_address, descriptor_size)? {
        return Ok(InlineExtent {
            location: GoStringLocation {
                offset: pointer_field,
                bytes: 0,
            },
            next: pointer_field,
        });
    }
    read_pointer_extent(
        bytes,
        mappings,
        zero_fills,
        descriptor_address,
        pointer_size,
        endian,
    )
}

fn is_zero_filled_span(
    mappings: &[FileMapping],
    zero_fills: &[ZeroFill],
    address: u64,
    size: usize,
) -> Result<bool, GoBuildInfoFailure> {
    let start = u128::from(address);
    let size_u128 = u128::try_from(size).map_err(|_| {
        GoBuildInfoFailure::Malformed(
            "Go build-info span size exceeds address precision".to_owned(),
        )
    })?;
    let end = start.checked_add(size_u128).ok_or_else(|| {
        GoBuildInfoFailure::Malformed("Go build-info span end overflows".to_owned())
    })?;
    if !zero_fills
        .iter()
        .any(|zero| start >= zero.address && end <= zero.address + u128::from(zero.size))
    {
        return Ok(false);
    }
    if mappings.iter().any(|mapping| {
        let file_end = mapping.address + u128::from(mapping.size);
        start < file_end && mapping.address < end
    }) {
        return Err(GoBuildInfoFailure::Malformed(
            "Virtual address has ambiguous file and zero-fill mappings".to_owned(),
        ));
    }
    Ok(true)
}

fn verify_mapping(
    mappings: &[FileMapping],
    zero_fills: &[ZeroFill],
    address: u64,
    file_offset: usize,
    size: usize,
) -> Result<(), GoBuildInfoFailure> {
    let mapped = mapped_file_offset(mappings, zero_fills, address, size)?;
    if mapped != file_offset {
        return Err(GoBuildInfoFailure::Malformed(
            "Go build-info bytes disagree with their virtual mapping".to_owned(),
        ));
    }
    Ok(())
}

fn mapped_file_offset(
    mappings: &[FileMapping],
    zero_fills: &[ZeroFill],
    address: u64,
    size: usize,
) -> Result<usize, GoBuildInfoFailure> {
    let start = u128::from(address);
    let size_u128 = u128::try_from(size).map_err(|_| {
        GoBuildInfoFailure::Malformed(
            "Go build-info span size exceeds address precision".to_owned(),
        )
    })?;
    let end = start.checked_add(size_u128).ok_or_else(|| {
        GoBuildInfoFailure::Malformed("Go build-info span end overflows".to_owned())
    })?;
    if size == 0 {
        let mut origin = None;
        for mapping in mappings {
            let mapping_end = mapping.address + u128::from(mapping.size);
            if start < mapping.address || start > mapping_end {
                continue;
            }
            let candidate = u128::from(mapping.offset) + start - mapping.address;
            if origin.is_some_and(|found| found != candidate) {
                return Err(GoBuildInfoFailure::Malformed(
                    "Virtual span has ambiguous or noncontiguous file mappings".to_owned(),
                ));
            }
            origin = Some(candidate);
        }
        return origin
            .ok_or_else(|| {
                GoBuildInfoFailure::Malformed(
                    "Virtual address or string range is not file mapped".to_owned(),
                )
            })
            .and_then(|offset| {
                usize::try_from(offset).map_err(|_| {
                    GoBuildInfoFailure::Malformed(
                        "Mapped file offset is outside the file".to_owned(),
                    )
                })
            });
    }
    let mut origin = None;
    let mut spans = Vec::new();
    let signed_start = i128::try_from(start).map_err(|_| {
        GoBuildInfoFailure::Malformed("Virtual start exceeds signed mapping precision".to_owned())
    })?;
    for mapping in mappings {
        let mapping_end = mapping.address + u128::from(mapping.size);
        let overlap_start = start.max(mapping.address);
        let overlap_end = end.min(mapping_end);
        if overlap_start >= overlap_end {
            continue;
        }
        let signed_mapping_address = i128::try_from(mapping.address).map_err(|_| {
            GoBuildInfoFailure::Malformed(
                "Virtual mapping address exceeds signed mapping precision".to_owned(),
            )
        })?;
        let candidate_origin = i128::from(mapping.offset) + signed_start - signed_mapping_address;
        if origin.is_some_and(|found| found != candidate_origin) {
            return Err(GoBuildInfoFailure::Malformed(
                "Virtual span has ambiguous or noncontiguous file mappings".to_owned(),
            ));
        }
        origin = Some(candidate_origin);
        spans.push((overlap_start, overlap_end));
    }
    let mapping_origin = origin.ok_or_else(|| {
        GoBuildInfoFailure::Malformed(
            "Virtual address or string range is not file mapped".to_owned(),
        )
    })?;
    if zero_fills.iter().any(|zero| {
        let zero_start = zero.address;
        let zero_end = zero_start + u128::from(zero.size);
        start < zero_end && zero_start < end
    }) {
        return Err(GoBuildInfoFailure::Malformed(
            "Virtual address has ambiguous file and zero-fill mappings".to_owned(),
        ));
    }
    spans.sort_unstable_by_key(|span| span.0);
    let mut cursor = start;
    for (span_start, span_end) in spans {
        if span_start > cursor {
            return Err(GoBuildInfoFailure::Malformed(
                "Virtual address or string range is not file mapped".to_owned(),
            ));
        }
        cursor = cursor.max(span_end);
    }
    if cursor < end {
        return Err(GoBuildInfoFailure::Malformed(
            "Virtual address or string range is not file mapped".to_owned(),
        ));
    }
    usize::try_from(mapping_origin).map_err(|_| {
        GoBuildInfoFailure::Malformed("Mapped file offset is outside the file".to_owned())
    })
}

fn read_inline_extent(
    bytes: &[u8],
    offset: usize,
    end: usize,
) -> Result<InlineExtent, GoBuildInfoFailure> {
    let mut length = 0_u64;
    for index in 0..10 {
        let position = offset.checked_add(index).ok_or_else(|| {
            GoBuildInfoFailure::Malformed("Go build-info varint range overflows".to_owned())
        })?;
        if position >= end {
            return Err(GoBuildInfoFailure::Malformed(
                "Go build-info varint is truncated".to_owned(),
            ));
        }
        let byte = *bytes.get(position).ok_or_else(|| {
            GoBuildInfoFailure::Malformed("Go build-info varint is outside the file".to_owned())
        })?;
        if index == 9 && byte > 1 {
            return Err(GoBuildInfoFailure::Malformed(
                "Go build-info varint overflows 64 bits".to_owned(),
            ));
        }
        length |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            if length > MAX_BUILD_INFO_BYTES {
                return Err(GoBuildInfoFailure::ResourceLimit {
                    boundary: GoBuildInfoResourceBoundary::BuildInfo,
                    message: "Go build-info string length exceeds the 1 MiB limit".to_owned(),
                });
            }
            let size = usize::try_from(length).map_err(|_| GoBuildInfoFailure::ResourceLimit {
                boundary: GoBuildInfoResourceBoundary::BuildInfo,
                message: "Go build-info string length does not fit this platform".to_owned(),
            })?;
            let content = position.checked_add(1).ok_or_else(|| {
                GoBuildInfoFailure::Malformed("Go string offset overflows".to_owned())
            })?;
            let next = content.checked_add(size).ok_or_else(|| {
                GoBuildInfoFailure::Malformed("Go string range overflows".to_owned())
            })?;
            if next > end {
                return Err(GoBuildInfoFailure::Malformed(
                    "Go build-info string range is truncated".to_owned(),
                ));
            }
            return Ok(InlineExtent {
                location: GoStringLocation {
                    offset: content,
                    bytes: size,
                },
                next,
            });
        }
    }
    Err(GoBuildInfoFailure::Malformed(
        "Go build-info varint is unterminated".to_owned(),
    ))
}
