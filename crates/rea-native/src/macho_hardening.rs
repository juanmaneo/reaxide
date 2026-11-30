//! Mach-O hardening observations, adapted from upstream REA's
//! `MachoHardening.ts` and bounded Mach-O readers.

use rea_domain::cancellation::CancellationSignal;
use rea_domain::evidence::BinaryArchitecture;
use rea_domain::native::binary_hardening::{
    BinaryHardeningConfidence, BinaryHardeningFormat, BinaryHardeningImage,
    BinaryHardeningImageStatus, BinaryHardeningProperty, BinaryHardeningRow, BinaryHardeningSlice,
    BinaryHardeningState, ImageBits, MACHO_HARDENING_PROPERTIES,
    MAX_BINARY_HARDENING_SYMBOL_NAME_BYTES, MAX_BINARY_HARDENING_SYMBOL_SCAN_BYTES,
    MAX_BINARY_HARDENING_TABLE_ENTRIES, macho_architecture_name,
};
use rea_domain::native::elf::{ElfByteOrder, ElfFileRange};

const MH_EXECUTE: u32 = 2;
const MH_DYLIB: u32 = 6;
const MH_BUNDLE: u32 = 8;
const MH_ALLOW_STACK_EXECUTION: u32 = 0x20000;
const MH_PIE: u32 = 0x200000;
const MH_NO_HEAP_EXECUTION: u32 = 0x1000000;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_ENCRYPTION_INFO: u32 = 0x21;
const LC_SEGMENT_64: u32 = 0x19;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
const MAX_FAT_ARCHITECTURES: u32 = 128;
const MAX_LOAD_COMMAND_BYTES: u32 = 16 * 1024 * 1024;

/// Why Mach-O hardening inspection failed without a report.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MachOHardeningFailure {
    /// The bytes violate a Mach-O structure consumed by this reader.
    #[error("{0}")]
    Malformed(String),
    /// The bytes identify an unsupported format or byte order.
    #[error("{0}")]
    Unsupported(String),
    /// The caller cancelled the inspection while parsing.
    #[error("inspection was cancelled")]
    Cancelled,
}

#[derive(Debug, Clone)]
struct SliceRef {
    thin: bool,
    hidden: bool,
    index: u32,
    offset: u64,
    size: u64,
    cpu_type: u32,
    cpu_subtype: u32,
    range_issue: Option<RangeIssue>,
}

#[derive(Debug, Clone)]
struct RangeIssue {
    unknown: bool,
    reason: String,
}

#[derive(Debug, Clone, Copy)]
struct MachHeader {
    wide: bool,
    size: usize,
    cpu_type: u32,
    cpu_subtype: u32,
    file_type: u32,
    flags: u32,
    command_count: u32,
    command_bytes: u32,
}

#[derive(Debug, Clone, Copy)]
struct CommandFacts {
    restrict: Option<usize>,
    signature: Option<usize>,
    symtab: Option<Symtab>,
    encryption: Encryption,
}

#[derive(Debug, Clone, Copy)]
struct Symtab {
    symoff: u32,
    nsyms: u32,
    stroff: u32,
    strsize: u32,
}

#[derive(Debug, Clone, Copy)]
enum Encryption {
    Absent,
    Encrypted,
    NotEncrypted,
    Duplicate(u32),
}

/// Decode a thin Mach-O or every declared universal slice.
pub fn parse_macho_hardening(
    bytes: &[u8],
    signal: &CancellationSignal,
) -> Result<Vec<BinaryHardeningImage>, MachOHardeningFailure> {
    ensure_active(signal)?;
    let (slices, fat) = macho_slices(bytes)?;
    if fat {
        let has_macho_slice = slices.iter().any(|slice| {
            !slice.hidden
                && slice.range_issue.is_none()
                && bytes_at(bytes, slice.offset, 4).is_some_and(|magic| {
                    thin_magic(magic).is_some() || big_endian_thin_magic(magic)
                })
        });
        if !has_macho_slice {
            if bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
                && bytes.len() > crate::jvm_class_identity::MAX_JVM_CLASS_IDENTITY_BYTES
            {
                return Err(MachOHardeningFailure::Unsupported(
                    crate::jvm_class_identity::JVM_CLASS_IDENTITY_LIMIT_REASON.to_owned(),
                ));
            }
            return Err(unsupported_format());
        }
    }

    let mut images = Vec::with_capacity(slices.len());
    for slice in slices {
        ensure_active(signal)?;
        if let Some(issue) = slice.range_issue.clone() {
            images.push(failed_image(
                slice,
                if issue.unknown {
                    BinaryHardeningImageStatus::Unknown
                } else {
                    BinaryHardeningImageStatus::Malformed
                },
                issue.reason,
                None,
            ));
            continue;
        }
        let result = parse_slice(bytes, slice.clone(), signal);
        match result {
            Ok(image) => images.push(image),
            Err(MachOHardeningFailure::Malformed(reason)) if !slice.thin => {
                let header = parse_header(bytes, slice.clone()).ok();
                images.push(failed_image(
                    slice,
                    BinaryHardeningImageStatus::Malformed,
                    reason,
                    header,
                ));
            }
            Err(MachOHardeningFailure::Unsupported(reason)) if !slice.thin => {
                images.push(failed_image(
                    slice,
                    BinaryHardeningImageStatus::Unknown,
                    reason,
                    None,
                ));
            }
            Err(failure) => return Err(failure),
        }
    }
    Ok(images)
}

fn macho_slices(bytes: &[u8]) -> Result<(Vec<SliceRef>, bool), MachOHardeningFailure> {
    let Some(magic) = bytes.get(..4) else {
        return Err(unsupported_format());
    };
    if bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        && bytes.len() <= crate::jvm_class_identity::MAX_JVM_CLASS_IDENTITY_BYTES
        && crate::jvm_class_identity::is_jvm_class_file(bytes)
    {
        return Err(unsupported_format());
    }
    if thin_magic(magic).is_some() || big_endian_thin_magic(magic) {
        let (_, little) = parse_thin_header(bytes, 0, bytes.len() as u64)?;
        if !little {
            return Err(MachOHardeningFailure::Unsupported(
                "big-endian Mach-O images are not supported".to_owned(),
            ));
        }
        return Ok((
            vec![SliceRef {
                thin: true,
                hidden: false,
                index: 0,
                offset: 0,
                size: bytes.len() as u64,
                cpu_type: 0,
                cpu_subtype: 0,
                range_issue: None,
            }],
            false,
        ));
    }

    let fat_format = match magic {
        [0xca, 0xfe, 0xba, 0xbe] => Some((false, false)),
        [0xca, 0xfe, 0xba, 0xbf] => Some((true, false)),
        [0xbe, 0xba, 0xfe, 0xca] => Some((false, true)),
        [0xbf, 0xba, 0xfe, 0xca] => Some((true, true)),
        _ => return Err(unsupported_format()),
    };
    let (wide, little) = fat_format.ok_or_else(unsupported_format)?;
    if bytes.len() < 8 {
        return Err(malformed("FAT header is truncated"));
    }
    let count = read_u32(bytes, 4, little).ok_or_else(|| malformed("FAT header is truncated"))?;
    if count == 0 {
        return Err(malformed("FAT header declares no architectures"));
    }
    if count > MAX_FAT_ARCHITECTURES {
        return Err(MachOHardeningFailure::Unsupported(
            "FAT architecture count exceeds the supported 128-entry bound".to_owned(),
        ));
    }
    let entry_size = if wide { 32usize } else { 20usize };
    let table_end = 8usize
        .checked_add(
            (count as usize)
                .checked_mul(entry_size)
                .ok_or_else(|| malformed("FAT table size overflows"))?,
        )
        .ok_or_else(|| malformed("FAT table size overflows"))?;
    if table_end > bytes.len() {
        return Err(malformed("FAT table is truncated"));
    }
    let mut slices = Vec::with_capacity(count as usize + usize::from(!wide));
    for index in 0..count {
        let at = 8 + index as usize * entry_size;
        let cpu_type = read_u32(bytes, at, little)
            .ok_or_else(|| malformed("FAT architecture table is truncated"))?;
        let cpu_subtype = read_u32(bytes, at + 4, little)
            .ok_or_else(|| malformed("FAT architecture table is truncated"))?;
        let (offset, size, alignment) = if wide {
            (
                read_u64(bytes, at + 8, little)
                    .ok_or_else(|| malformed("FAT architecture table is truncated"))?,
                read_u64(bytes, at + 16, little)
                    .ok_or_else(|| malformed("FAT architecture table is truncated"))?,
                read_u32(bytes, at + 24, little)
                    .ok_or_else(|| malformed("FAT architecture table is truncated"))?,
            )
        } else {
            (
                u64::from(
                    read_u32(bytes, at + 8, little)
                        .ok_or_else(|| malformed("FAT architecture table is truncated"))?,
                ),
                u64::from(
                    read_u32(bytes, at + 12, little)
                        .ok_or_else(|| malformed("FAT architecture table is truncated"))?,
                ),
                read_u32(bytes, at + 16, little)
                    .ok_or_else(|| malformed("FAT architecture table is truncated"))?,
            )
        };
        let range_issue = validate_fat_range(
            index,
            offset,
            size,
            alignment,
            table_end as u64,
            bytes.len() as u64,
        );
        slices.push(SliceRef {
            thin: false,
            hidden: false,
            index,
            offset,
            size,
            cpu_type,
            cpu_subtype,
            range_issue,
        });
    }
    if !wide {
        append_apple_hidden_arm64_row(bytes, table_end as u64, count, little, &mut slices);
    }
    let declared: Vec<_> = slices
        .iter()
        .take(count as usize)
        .filter(|slice| slice.range_issue.is_none())
        .collect();
    let mut ordered = declared.clone();
    ordered.sort_by_key(|slice| slice.offset);
    for pair in ordered.windows(2) {
        if let [left, right] = pair {
            let left_end = left.offset.saturating_add(left.size);
            if right.offset < left_end {
                return Err(malformed(format!(
                    "FAT slices {} and {} overlap.",
                    left.index, right.index
                )));
            }
        }
    }
    Ok((slices, true))
}

fn append_apple_hidden_arm64_row(
    bytes: &[u8],
    table_end: u64,
    count: u32,
    little: bool,
    slices: &mut Vec<SliceRef>,
) {
    if table_end.checked_add(20).is_none_or(|end| {
        end > bytes.len() as u64
            || slices
                .iter()
                .take(count as usize)
                .map(|slice| slice.offset)
                .min()
                .is_none_or(|first_offset| end > first_offset)
    }) {
        return;
    }
    let at = table_end as usize;
    let Some(cpu_type) = read_u32(bytes, at, little) else {
        return;
    };
    if cpu_type != CPU_TYPE_ARM64 {
        return;
    }
    let Some(cpu_subtype) = read_u32(bytes, at + 4, little) else {
        return;
    };
    let Some(offset) = read_u32(bytes, at + 8, little) else {
        return;
    };
    let Some(size) = read_u32(bytes, at + 12, little) else {
        return;
    };
    let Some(alignment) = read_u32(bytes, at + 16, little) else {
        return;
    };
    let hidden_end = table_end + 20;
    let mut range_issue = validate_fat_range(
        count,
        u64::from(offset),
        u64::from(size),
        alignment,
        hidden_end,
        bytes.len() as u64,
    );
    if range_issue.is_none() {
        let hidden_range = u64::from(offset)..u64::from(offset) + u64::from(size);
        if let Some(other) = slices.iter().take(count as usize).find(|slice| {
            slice.range_issue.is_none()
                && hidden_range.start < slice.offset.saturating_add(slice.size)
                && slice.offset < hidden_range.end
        }) {
            range_issue = Some(RangeIssue {
                unknown: false,
                reason: format!("Mach-O slices {} and {count} overlap.", other.index),
            });
        }
    }
    slices.push(SliceRef {
        thin: false,
        hidden: true,
        index: count,
        offset: u64::from(offset),
        size: u64::from(size),
        cpu_type,
        cpu_subtype,
        range_issue,
    });
}

fn validate_fat_range(
    index: u32,
    offset: u64,
    size: u64,
    alignment: u32,
    table_end: u64,
    file_size: u64,
) -> Option<RangeIssue> {
    if size == 0 || offset < table_end {
        return Some(RangeIssue {
            unknown: false,
            reason: format!("FAT architecture {index} has an invalid slice range"),
        });
    }
    if offset > file_size || size > file_size.saturating_sub(offset) {
        return Some(RangeIssue {
            unknown: false,
            reason: format!("FAT architecture {index} slice range extends beyond the file"),
        });
    }
    if alignment > 52 {
        return Some(RangeIssue {
            unknown: true,
            reason: format!(
                "FAT architecture {index} alignment exponent {alignment} is unsupported"
            ),
        });
    }
    let alignment = 1u64 << alignment;
    if !offset.is_multiple_of(alignment) {
        return Some(RangeIssue {
            unknown: false,
            reason: format!("FAT architecture {index} offset is not aligned to 2^{alignment}"),
        });
    }
    None
}

fn parse_slice(
    bytes: &[u8],
    slice: SliceRef,
    signal: &CancellationSignal,
) -> Result<BinaryHardeningImage, MachOHardeningFailure> {
    ensure_active(signal)?;
    let header = parse_header(bytes, slice.clone())?;
    if !slice.thin && (header.cpu_type != slice.cpu_type || header.cpu_subtype != slice.cpu_subtype)
    {
        return Err(malformed(format!(
            "FAT architecture {} CPU type/subtype disagrees with its Mach-O header",
            slice.index
        )));
    }
    let facts = read_commands(bytes, slice.clone(), header, signal)?;
    let rows = build_rows(bytes, slice.clone(), header, facts, signal)?;
    Ok(BinaryHardeningImage {
        format: BinaryHardeningFormat::MachO,
        status: BinaryHardeningImageStatus::Parsed,
        reason: None,
        architecture: BinaryArchitecture::from_macho_cpu_type(header.cpu_type),
        bits: Some(if header.wide {
            ImageBits::Bits64
        } else {
            ImageBits::Bits32
        }),
        byte_order: Some(ElfByteOrder::Little),
        machine: Some(header.cpu_type),
        slice: (!slice.thin).then(|| slice_record(slice)),
        rows,
    })
}

fn parse_header(bytes: &[u8], slice: SliceRef) -> Result<MachHeader, MachOHardeningFailure> {
    let base = usize::try_from(slice.offset)
        .map_err(|_| malformed("Mach-O slice offset cannot be represented"))?;
    let size = usize::try_from(slice.size)
        .map_err(|_| malformed("Mach-O slice size cannot be represented"))?;
    let end = base
        .checked_add(size)
        .ok_or_else(|| malformed("Mach-O slice range overflows"))?;
    if end > bytes.len() {
        return Err(malformed("Mach-O slice range extends beyond the file"));
    }
    let (header, little) = parse_thin_header(bytes, base, slice.size)?;
    if !little {
        return Err(MachOHardeningFailure::Unsupported(if slice.thin {
            "big-endian Mach-O images are not supported".to_owned()
        } else {
            "big-endian Mach-O slices are not supported".to_owned()
        }));
    }
    if header.command_bytes > MAX_LOAD_COMMAND_BYTES {
        return Err(MachOHardeningFailure::Unsupported(format!(
            "load commands occupy {} bytes, above the {}-byte limit",
            header.command_bytes, MAX_LOAD_COMMAND_BYTES
        )));
    }
    let commands_end = header
        .size
        .checked_add(header.command_bytes as usize)
        .ok_or_else(|| malformed("Mach-O load-command range overflows"))?;
    if commands_end > size {
        return Err(malformed(format!(
            "truncated Mach-O load commands: the header declares {} bytes after its {}-byte header; the file has {}",
            header.command_bytes, header.size, size
        )));
    }
    Ok(header)
}

fn parse_thin_header(
    bytes: &[u8],
    base: usize,
    slice_size: u64,
) -> Result<(MachHeader, bool), MachOHardeningFailure> {
    let magic = bytes
        .get(base..base.saturating_add(4))
        .ok_or_else(|| malformed("Mach-O header is truncated"))?;
    let (wide, little) = match magic {
        [0xce, 0xfa, 0xed, 0xfe] => (false, true),
        [0xcf, 0xfa, 0xed, 0xfe] => (true, true),
        [0xfe, 0xed, 0xfa, 0xce] => (false, false),
        [0xfe, 0xed, 0xfa, 0xcf] => (true, false),
        _ => {
            return Err(MachOHardeningFailure::Unsupported(
                "FAT slice does not contain a Mach-O header".to_owned(),
            ));
        }
    };
    let header_size = if wide { 32 } else { 28 };
    let header_end = base
        .checked_add(header_size)
        .ok_or_else(|| malformed("Mach-O header range overflows"))?;
    let slice_end = base
        .checked_add(
            usize::try_from(slice_size)
                .map_err(|_| malformed("Mach-O slice size cannot be represented"))?,
        )
        .ok_or_else(|| malformed("Mach-O slice range overflows"))?;
    if header_end > slice_end {
        return Err(malformed(format!(
            "truncated Mach-O header: a {}-bit header needs {header_size} bytes; the slice has {slice_size}",
            if wide { 64 } else { 32 }
        )));
    }
    let raw = bytes.get(base..header_end).ok_or_else(|| malformed(format!(
        "truncated Mach-O header: a {}-bit header needs {header_size} bytes; the slice has {slice_size}",
        if wide { 64 } else { 32 }
    )))?;
    let header = MachHeader {
        wide,
        size: header_size,
        cpu_type: read_u32(raw, 4, little)
            .ok_or_else(|| malformed("Mach-O header is truncated"))?,
        cpu_subtype: read_u32(raw, 8, little)
            .ok_or_else(|| malformed("Mach-O header is truncated"))?,
        file_type: read_u32(raw, 12, little)
            .ok_or_else(|| malformed("Mach-O header is truncated"))?,
        command_count: read_u32(raw, 16, little)
            .ok_or_else(|| malformed("Mach-O header is truncated"))?,
        command_bytes: read_u32(raw, 20, little)
            .ok_or_else(|| malformed("Mach-O header is truncated"))?,
        flags: read_u32(raw, 24, little).ok_or_else(|| malformed("Mach-O header is truncated"))?,
    };
    Ok((header, little))
}

fn read_commands(
    bytes: &[u8],
    slice: SliceRef,
    header: MachHeader,
    signal: &CancellationSignal,
) -> Result<CommandFacts, MachOHardeningFailure> {
    let base = usize::try_from(slice.offset)
        .map_err(|_| malformed("Mach-O slice offset cannot be represented"))?;
    let slice_size = usize::try_from(slice.size)
        .map_err(|_| malformed("Mach-O slice size cannot be represented"))?;
    let table_start = base
        .checked_add(header.size)
        .ok_or_else(|| malformed("Mach-O command table offset overflows"))?;
    let table_end = table_start
        .checked_add(header.command_bytes as usize)
        .ok_or_else(|| malformed("Mach-O command table range overflows"))?;
    if table_end > bytes.len() || table_end > base.saturating_add(slice_size) {
        return Err(malformed(
            "Mach-O load-command table extends outside the slice",
        ));
    }
    let mut facts = CommandFacts {
        restrict: None,
        signature: None,
        symtab: None,
        encryption: Encryption::Absent,
    };
    let mut offset = 0usize;
    let alignment = if header.wide { 8 } else { 4 };
    let mut encryption_count = 0u32;
    let mut encryption_result = None;
    for index in 0..header.command_count {
        ensure_active(signal)?;
        if offset
            .checked_add(8)
            .is_none_or(|end| end > header.command_bytes as usize)
        {
            return Err(malformed(format!(
                "load command {index} starts beyond sizeofcmds"
            )));
        }
        let at = table_start + offset;
        let command = read_u32(bytes, at, true)
            .ok_or_else(|| malformed(format!("load command {index} header is truncated")))?;
        let size = read_u32(bytes, at + 4, true)
            .ok_or_else(|| malformed(format!("load command {index} header is truncated")))?
            as usize;
        if size < 8
            || !size.is_multiple_of(alignment)
            || size > header.command_bytes as usize - offset
        {
            return Err(malformed(format!(
                "load command {index} at offset {offset} has invalid cmdsize {size}"
            )));
        }
        let body = bytes
            .get(at..at + size)
            .ok_or_else(|| malformed(format!("load command {index} extends beyond the file")))?;
        match command {
            LC_SEGMENT | LC_SEGMENT_64 => {
                if validate_segment(body, command, header.wide, slice_size)?
                    .is_some_and(|name| name == b"__RESTRICT")
                    && facts.restrict.is_none()
                {
                    facts.restrict = Some(offset);
                }
            }
            LC_CODE_SIGNATURE => {
                if size < 16 {
                    return Err(malformed(format!(
                        "load command {index} is too short for LC_CODE_SIGNATURE"
                    )));
                }
                let data_offset = read_u32(body, 8, true)
                    .ok_or_else(|| malformed("Mach-O code-signature command is truncated"))?
                    as u64;
                let data_size = read_u32(body, 12, true)
                    .ok_or_else(|| malformed("Mach-O code-signature command is truncated"))?
                    as u64;
                if data_offset.saturating_add(data_size) > slice.size {
                    return Err(malformed(format!(
                        "load command {index} LC_CODE_SIGNATURE data is outside the slice"
                    )));
                }
                facts.signature.get_or_insert(offset);
            }
            LC_SYMTAB => {
                if facts.symtab.is_some() {
                    return Err(malformed("Mach-O slice has more than one LC_SYMTAB"));
                }
                if size < 24 {
                    return Err(malformed("Mach-O LC_SYMTAB command is truncated"));
                }
                facts.symtab = Some(Symtab {
                    symoff: read_u32(body, 8, true)
                        .ok_or_else(|| malformed("Mach-O LC_SYMTAB command is truncated"))?,
                    nsyms: read_u32(body, 12, true)
                        .ok_or_else(|| malformed("Mach-O LC_SYMTAB command is truncated"))?,
                    stroff: read_u32(body, 16, true)
                        .ok_or_else(|| malformed("Mach-O LC_SYMTAB command is truncated"))?,
                    strsize: read_u32(body, 20, true)
                        .ok_or_else(|| malformed("Mach-O LC_SYMTAB command is truncated"))?,
                });
            }
            LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 => {
                encryption_count = encryption_count.saturating_add(1);
                if encryption_count == 1 {
                    encryption_result = Some(encryption_state(
                        body,
                        command,
                        index,
                        header.wide,
                        slice.size,
                    ));
                }
            }
            _ => {}
        }
        offset += size;
    }
    if offset != header.command_bytes as usize {
        return Err(malformed(format!(
            "load commands declare {} commands but sizeofcmds holds {} bytes",
            header.command_count, header.command_bytes
        )));
    }
    if encryption_count > 1 {
        facts.encryption = Encryption::Duplicate(encryption_count);
    } else if let Some(result) = encryption_result {
        facts.encryption = result?;
    }
    Ok(facts)
}

fn encryption_state(
    body: &[u8],
    command: u32,
    index: u32,
    wide: bool,
    slice_size: u64,
) -> Result<Encryption, MachOHardeningFailure> {
    let expected_command = if wide {
        LC_ENCRYPTION_INFO_64
    } else {
        LC_ENCRYPTION_INFO
    };
    if command != expected_command {
        return Err(malformed(format!(
            "load command {index} {} appears in a {}-bit image",
            if command == LC_ENCRYPTION_INFO_64 {
                "LC_ENCRYPTION_INFO_64"
            } else {
                "LC_ENCRYPTION_INFO"
            },
            if wide { 64 } else { 32 }
        )));
    }
    let expected_size = if wide { 24 } else { 20 };
    if body.len() != expected_size {
        return Err(malformed(format!(
            "load command {index} {} has cmdsize {}, expected {expected_size}",
            if wide {
                "LC_ENCRYPTION_INFO_64"
            } else {
                "LC_ENCRYPTION_INFO"
            },
            body.len()
        )));
    }
    let crypt_offset = read_u32(body, 8, true)
        .ok_or_else(|| malformed("Mach-O encryption command is truncated"))?
        as u64;
    let crypt_size = read_u32(body, 12, true)
        .ok_or_else(|| malformed("Mach-O encryption command is truncated"))?
        as u64;
    let crypt_id = read_u32(body, 16, true)
        .ok_or_else(|| malformed("Mach-O encryption command is truncated"))?;
    if crypt_offset.saturating_add(crypt_size) > slice_size {
        return Err(malformed(format!(
            "load command {index} encrypted range ends at {}, beyond the {slice_size}-byte slice",
            crypt_offset.saturating_add(crypt_size)
        )));
    }
    Ok(if crypt_id == 0 {
        Encryption::NotEncrypted
    } else {
        Encryption::Encrypted
    })
}

fn validate_segment(
    command: &[u8],
    kind: u32,
    wide: bool,
    slice_size: usize,
) -> Result<Option<Vec<u8>>, MachOHardeningFailure> {
    let expected = if wide { LC_SEGMENT_64 } else { LC_SEGMENT };
    if kind != expected {
        return Err(malformed(
            "Mach-O segment command width does not match the slice header",
        ));
    }
    let header_size = if wide { 72usize } else { 56usize };
    if command.len() < header_size {
        return Err(malformed("Mach-O segment header is truncated"));
    }
    let (
        address,
        memory_size,
        file_offset,
        file_size,
        protection,
        count_offset,
        section_size,
        section_header_size,
    ) = if wide {
        (
            read_u64(command, 24, true)
                .ok_or_else(|| malformed("Mach-O segment header is truncated"))?,
            read_u64(command, 32, true)
                .ok_or_else(|| malformed("Mach-O segment header is truncated"))?,
            read_u64(command, 40, true)
                .ok_or_else(|| malformed("Mach-O segment header is truncated"))?,
            read_u64(command, 48, true)
                .ok_or_else(|| malformed("Mach-O segment header is truncated"))?,
            read_u32(command, 60, true)
                .ok_or_else(|| malformed("Mach-O segment header is truncated"))?,
            64usize,
            80usize,
            64u32,
        )
    } else {
        (
            u64::from(
                read_u32(command, 24, true)
                    .ok_or_else(|| malformed("Mach-O segment header is truncated"))?,
            ),
            u64::from(
                read_u32(command, 28, true)
                    .ok_or_else(|| malformed("Mach-O segment header is truncated"))?,
            ),
            u64::from(
                read_u32(command, 32, true)
                    .ok_or_else(|| malformed("Mach-O segment header is truncated"))?,
            ),
            u64::from(
                read_u32(command, 36, true)
                    .ok_or_else(|| malformed("Mach-O segment header is truncated"))?,
            ),
            read_u32(command, 44, true)
                .ok_or_else(|| malformed("Mach-O segment header is truncated"))?,
            48usize,
            68usize,
            32u32,
        )
    };
    let sections = read_u32(command, count_offset, true)
        .ok_or_else(|| malformed("Mach-O segment header is truncated"))?
        as usize;
    let address_limit = 1u128 << section_header_size;
    let unmapped = memory_size == 0 && protection == 0;
    if (!unmapped && file_size > memory_size)
        || u128::from(address) + u128::from(memory_size) > address_limit
    {
        return Err(malformed("Mach-O segment addresses or sizes are invalid"));
    }
    if sections > command.len().saturating_sub(header_size) / section_size {
        return Err(malformed(
            "Mach-O section table exceeds its segment command",
        ));
    }
    if file_size != 0
        && (file_offset > slice_size as u64
            || file_size > (slice_size as u64).saturating_sub(file_offset))
    {
        return Err(malformed("Mach-O segment range is outside the file"));
    }
    for index in 0..sections {
        let at = header_size + index * section_size;
        let section = &command[at..at + section_size];
        let size = if wide {
            read_u64(section, 40, true)
                .ok_or_else(|| malformed("Mach-O section header is truncated"))?
        } else {
            u64::from(
                read_u32(section, 36, true)
                    .ok_or_else(|| malformed("Mach-O section header is truncated"))?,
            )
        };
        let file_offset = read_u32(section, if wide { 48 } else { 40 }, true)
            .ok_or_else(|| malformed("Mach-O section header is truncated"))?
            as u64;
        let flags = read_u32(section, if wide { 64 } else { 56 }, true)
            .ok_or_else(|| malformed("Mach-O section header is truncated"))?;
        let section_type = flags & 0xff;
        if size != 0
            && !matches!(section_type, 0x1 | 0xc | 0x12)
            && (file_offset > slice_size as u64
                || size > (slice_size as u64).saturating_sub(file_offset))
        {
            return Err(malformed("Mach-O section payload is outside the file"));
        }
    }
    let name = command
        .get(8..24)
        .ok_or_else(|| malformed("Mach-O segment header is truncated"))?;
    let end = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    Ok(Some(name[..end].to_vec()))
}

fn build_rows(
    bytes: &[u8],
    slice: SliceRef,
    header: MachHeader,
    facts: CommandFacts,
    signal: &CancellationSignal,
) -> Result<Vec<BinaryHardeningRow>, MachOHardeningFailure> {
    let flag_location = Some(file_range(slice.offset + 24, 4)?);
    let bit = |property, mask: u32, name: &str| {
        let set = header.flags & mask != 0;
        row(
            property,
            if set {
                BinaryHardeningState::Enabled
            } else {
                BinaryHardeningState::Disabled
            },
            format!("{name} is {}.", if set { "set" } else { "clear" }),
            flag_location,
            None,
            None,
        )
    };
    let pie = match header.file_type {
        MH_DYLIB | MH_BUNDLE => row(
            BinaryHardeningProperty::Pie,
            BinaryHardeningState::NotApplicable,
            if header.file_type == MH_DYLIB {
                "MH_DYLIB images are position-independent and do not use MH_PIE."
            } else {
                "MH_BUNDLE images are position-independent and do not use MH_PIE."
            }
            .to_owned(),
            flag_location,
            None,
            None,
        ),
        MH_EXECUTE => bit(BinaryHardeningProperty::Pie, MH_PIE, "MH_PIE"),
        file_type => row(
            BinaryHardeningProperty::Pie,
            BinaryHardeningState::NotApplicable,
            format!("MH_PIE applies to MH_EXECUTE. This slice file type is {file_type}."),
            flag_location,
            None,
            None,
        ),
    };
    let restrict_row = match facts.restrict {
        Some(offset) => row(
            BinaryHardeningProperty::RestrictSegment,
            BinaryHardeningState::Enabled,
            "A segment is named __RESTRICT.".to_owned(),
            Some(file_range(
                slice.offset + header.size as u64 + offset as u64 + 8,
                16,
            )?),
            None,
            None,
        ),
        None => row(
            BinaryHardeningProperty::RestrictSegment,
            BinaryHardeningState::Disabled,
            "No segment is named __RESTRICT.".to_owned(),
            None,
            None,
            None,
        ),
    };
    let signature_row = match facts.signature {
        Some(offset) => row(
            BinaryHardeningProperty::CodeSignaturePresent,
            BinaryHardeningState::Enabled,
            "LC_CODE_SIGNATURE is present. This is presence, not validity.".to_owned(),
            Some(file_range(
                slice.offset + header.size as u64 + offset as u64,
                16,
            )?),
            None,
            None,
        ),
        None => row(
            BinaryHardeningProperty::CodeSignaturePresent,
            BinaryHardeningState::Disabled,
            "LC_CODE_SIGNATURE is absent.".to_owned(),
            None,
            None,
            None,
        ),
    };
    let rows = vec![
        pie,
        bit(
            BinaryHardeningProperty::AllowStackExecution,
            MH_ALLOW_STACK_EXECUTION,
            "MH_ALLOW_STACK_EXECUTION",
        ),
        bit(
            BinaryHardeningProperty::NoHeapExecution,
            MH_NO_HEAP_EXECUTION,
            "MH_NO_HEAP_EXECUTION",
        ),
        restrict_row,
        signature_row,
        encryption_row(facts.encryption),
        arm64_row(header.cpu_type, header.cpu_subtype, slice.offset)?,
        stack_row(bytes, slice, header.wide, facts.symtab, signal)?,
        row(
            BinaryHardeningProperty::HardenedRuntime,
            BinaryHardeningState::Unknown,
            "CodeDirectory flags are not read here.".to_owned(),
            None,
            Some("inspect_signature owns Mach-O hardened runtime.".to_owned()),
            Some("inspect_signature".to_owned()),
        ),
    ];
    if rows
        .iter()
        .map(|entry| entry.property)
        .ne(MACHO_HARDENING_PROPERTIES)
    {
        return Err(malformed("Mach-O hardening rows are incomplete"));
    }
    Ok(rows)
}

fn encryption_row(state: Encryption) -> BinaryHardeningRow {
    match state {
        Encryption::Encrypted => row(
            BinaryHardeningProperty::Encrypted,
            BinaryHardeningState::Enabled,
            "LC_ENCRYPTION_INFO cryptid is nonzero.".to_owned(),
            None,
            None,
            None,
        ),
        Encryption::NotEncrypted => row(
            BinaryHardeningProperty::Encrypted,
            BinaryHardeningState::Disabled,
            "LC_ENCRYPTION_INFO cryptid is zero.".to_owned(),
            None,
            None,
            None,
        ),
        Encryption::Absent => row(
            BinaryHardeningProperty::Encrypted,
            BinaryHardeningState::Disabled,
            "No LC_ENCRYPTION_INFO command is present.".to_owned(),
            None,
            None,
            None,
        ),
        Encryption::Duplicate(count) => {
            let reason = format!("slice has {count} encryption load commands");
            row(
                BinaryHardeningProperty::Encrypted,
                BinaryHardeningState::Unknown,
                reason.clone(),
                None,
                Some(reason),
                None,
            )
        }
    }
}

fn arm64_row(
    cpu_type: u32,
    cpu_subtype: u32,
    offset: u64,
) -> Result<BinaryHardeningRow, MachOHardeningFailure> {
    let location = Some(file_range(offset + 8, 4)?);
    if cpu_type != CPU_TYPE_ARM64 {
        return Ok(row(
            BinaryHardeningProperty::Arm64e,
            BinaryHardeningState::NotApplicable,
            format!("CPU type 0x{cpu_type:x} is not ARM64."),
            location,
            None,
            None,
        ));
    }
    let subtype = cpu_subtype & 0x00ff_ffff;
    let architecture = match subtype {
        12 => "arm64e.x1",
        2 => "arm64e",
        1 => "arm64v8",
        _ => "arm64",
    };
    let enabled = matches!(architecture, "arm64e" | "arm64e.x1");
    Ok(row(
        BinaryHardeningProperty::Arm64e,
        if enabled {
            BinaryHardeningState::Enabled
        } else {
            BinaryHardeningState::Disabled
        },
        format!("CPU subtype names this slice {architecture}."),
        location,
        None,
        None,
    ))
}

fn stack_row(
    bytes: &[u8],
    slice: SliceRef,
    wide: bool,
    symtab: Option<Symtab>,
    signal: &CancellationSignal,
) -> Result<BinaryHardeningRow, MachOHardeningFailure> {
    let Some(symtab) = symtab else {
        let reason = "LC_SYMTAB is absent, so stack protector use is unknown.";
        return Ok(row(
            BinaryHardeningProperty::StackProtector,
            BinaryHardeningState::Unknown,
            reason.to_owned(),
            None,
            Some(reason.to_owned()),
            None,
        ));
    };
    if u64::from(symtab.nsyms) > MAX_BINARY_HARDENING_TABLE_ENTRIES {
        return Ok(unknown_stack_budget(
            "The symbol table exceeds its structural budget, so this import sign is unknown.",
        ));
    }
    let width = if wide { 16usize } else { 12usize };
    let symoff = u64::from(symtab.symoff);
    let stroff = u64::from(symtab.stroff);
    let symbols_bytes = u64::from(symtab.nsyms)
        .checked_mul(width as u64)
        .ok_or_else(|| malformed("Mach-O symbol table range overflows"))?;
    if symoff > slice.size
        || stroff > slice.size
        || symbols_bytes > slice.size - symoff
        || u64::from(symtab.strsize) > slice.size - stroff
    {
        return Err(malformed(
            "Mach-O symbol or string table extends outside the slice",
        ));
    }
    let symbol_start = usize::try_from(slice.offset + symoff)
        .map_err(|_| malformed("Mach-O symbol table offset cannot be represented"))?;
    let string_start = usize::try_from(slice.offset + stroff)
        .map_err(|_| malformed("Mach-O string table offset cannot be represented"))?;
    let symbol_end = symbol_start
        .checked_add(
            usize::try_from(symbols_bytes)
                .map_err(|_| malformed("Mach-O symbol table size cannot be represented"))?,
        )
        .ok_or_else(|| malformed("Mach-O symbol table range overflows"))?;
    let string_end = string_start
        .checked_add(symtab.strsize as usize)
        .ok_or_else(|| malformed("Mach-O string table range overflows"))?;
    if symbol_end > bytes.len() || string_end > bytes.len() {
        return Err(malformed(
            "Mach-O symbol or string table extends outside the file",
        ));
    }
    let strings = &bytes[string_start..string_end];
    let mut scanned = 0u64;
    let mut unterminated = false;
    let mut found = None;
    for index in 0..symtab.nsyms as usize {
        ensure_active(signal)?;
        let entry = symbol_start + index * width;
        let name_offset = read_u32(bytes, entry, true)
            .ok_or_else(|| malformed("Mach-O symbol table is truncated"))?
            as usize;
        if name_offset == 0 {
            continue;
        }
        let n_type = *bytes
            .get(entry + 4)
            .ok_or_else(|| malformed("Mach-O symbol table is truncated"))?;
        if n_type & 0x0e != 0 || n_type & 0x01 == 0 {
            continue;
        }
        let value_low = read_u32(bytes, entry + 8, true)
            .ok_or_else(|| malformed("Mach-O symbol table is truncated"))?;
        let value_high = if wide {
            read_u32(bytes, entry + 12, true)
                .ok_or_else(|| malformed("Mach-O symbol table is truncated"))?
        } else {
            0
        };
        if value_low != 0 || value_high != 0 {
            continue;
        }
        if found.is_some() {
            if name_offset >= strings.len() {
                return Err(malformed(
                    "Mach-O symbol name offset is outside the string table",
                ));
            }
            continue;
        }
        if name_offset >= strings.len() {
            return Err(malformed(
                "Mach-O symbol name offset is outside the string table",
            ));
        }
        let remaining = &strings[name_offset..];
        let examined = remaining.len().min(MAX_BINARY_HARDENING_SYMBOL_NAME_BYTES);
        scanned = scanned.saturating_add(examined as u64);
        if scanned > MAX_BINARY_HARDENING_SYMBOL_SCAN_BYTES {
            return Ok(unknown_stack_budget(
                "The symbol-name scan exceeds its structural budget, so this import sign is unknown.",
            ));
        }
        let name_bytes = &remaining[..examined];
        let Some(end) = name_bytes.iter().position(|byte| *byte == 0) else {
            unterminated = true;
            continue;
        };
        let name = &name_bytes[..end];
        if name == b"__stack_chk_fail" || name == b"___stack_chk_fail" {
            found = Some(row(
                BinaryHardeningProperty::StackProtector,
                BinaryHardeningState::Enabled,
                format!(
                    "Undefined symbol {} is present.",
                    String::from_utf8_lossy(name)
                ),
                Some(file_range((string_start + name_offset) as u64, end)?),
                None,
                None,
            ));
        }
    }
    if let Some(found) = found {
        return Ok(found);
    }
    if unterminated {
        let reason = format!(
            "An undefined symbol name has no NUL within the string table or the {}-byte name budget, so this import sign is unknown.",
            MAX_BINARY_HARDENING_SYMBOL_NAME_BYTES
        );
        return Ok(unknown_stack_budget(&reason));
    }
    let reason = "No __stack_chk_fail or ___stack_chk_fail symbol was found.";
    Ok(row(BinaryHardeningProperty::StackProtector, BinaryHardeningState::Unknown, reason.to_owned(), None, Some("No __stack_chk_fail or ___stack_chk_fail symbol was found. A stripped image can omit that symbol while still using a stack protector.".to_owned()), None))
}

fn unknown_stack_budget(reason: &str) -> BinaryHardeningRow {
    row(
        BinaryHardeningProperty::StackProtector,
        BinaryHardeningState::Unknown,
        reason.to_owned(),
        None,
        Some(reason.to_owned()),
        None,
    )
}

fn row(
    property: BinaryHardeningProperty,
    state: BinaryHardeningState,
    basis: String,
    location: Option<ElfFileRange>,
    note: Option<String>,
    next_probe: Option<String>,
) -> BinaryHardeningRow {
    BinaryHardeningRow {
        property,
        state,
        confidence: BinaryHardeningConfidence::Observed,
        basis,
        location,
        note,
        next_probe,
    }
}

fn failed_image(
    slice: SliceRef,
    status: BinaryHardeningImageStatus,
    reason: String,
    header: Option<MachHeader>,
) -> BinaryHardeningImage {
    BinaryHardeningImage {
        format: BinaryHardeningFormat::MachO,
        status,
        reason: Some(reason),
        architecture: header
            .map(|header| BinaryArchitecture::from_macho_cpu_type(header.cpu_type))
            .unwrap_or_else(|| BinaryArchitecture::from_macho_cpu_type(slice.cpu_type)),
        bits: None,
        byte_order: header.map(|_| ElfByteOrder::Little),
        machine: (!slice.thin)
            .then_some(slice.cpu_type)
            .or_else(|| header.map(|header| header.cpu_type)),
        slice: (!slice.thin).then(|| slice_record(slice)),
        rows: Vec::new(),
    }
}

fn slice_record(slice: SliceRef) -> BinaryHardeningSlice {
    BinaryHardeningSlice {
        index: slice.index,
        file_offset: slice.offset,
        size: slice.size,
        cpu_type: slice.cpu_type,
        cpu_subtype: slice.cpu_subtype,
        architecture: macho_architecture_name(slice.cpu_type, slice.cpu_subtype),
    }
}

fn file_range(offset: u64, bytes: usize) -> Result<ElfFileRange, MachOHardeningFailure> {
    let offset = u32::try_from(offset)
        .map_err(|_| malformed("Mach-O evidence offset exceeds the supported range"))?;
    let bytes = u32::try_from(bytes)
        .map_err(|_| malformed("Mach-O evidence range exceeds the supported length"))?;
    Ok(ElfFileRange { offset, bytes })
}

fn thin_magic(bytes: &[u8]) -> Option<(bool, bool)> {
    match bytes {
        [0xce, 0xfa, 0xed, 0xfe, ..] => Some((false, true)),
        [0xcf, 0xfa, 0xed, 0xfe, ..] => Some((true, true)),
        _ => None,
    }
}

fn big_endian_thin_magic(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        [0xfe, 0xed, 0xfa, 0xce, ..] | [0xfe, 0xed, 0xfa, 0xcf, ..]
    )
}

fn bytes_at(bytes: &[u8], offset: u64, length: usize) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    bytes.get(start..start.checked_add(length)?)
}

fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

fn read_u64(bytes: &[u8], offset: usize, little: bool) -> Option<u64> {
    let raw: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if little {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    })
}

fn ensure_active(signal: &CancellationSignal) -> Result<(), MachOHardeningFailure> {
    if signal.is_cancelled() {
        Err(MachOHardeningFailure::Cancelled)
    } else {
        Ok(())
    }
}

fn malformed(message: impl Into<String>) -> MachOHardeningFailure {
    MachOHardeningFailure::Malformed(message.into())
}

fn unsupported_format() -> MachOHardeningFailure {
    MachOHardeningFailure::Unsupported("File is not ELF, PE, or Mach-O".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rea_domain::native::binary_hardening::BinaryHardeningProperty;

    fn macho_fixture() -> Vec<u8> {
        let header_size = 32;
        let command_size = 72;
        let mut bytes = vec![0; header_size + command_size];
        bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        bytes[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
        bytes[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&(command_size as u32).to_le_bytes());
        bytes[24..28].copy_from_slice(&(MH_PIE | MH_NO_HEAP_EXECUTION).to_le_bytes());
        bytes[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bytes[36..40].copy_from_slice(&(command_size as u32).to_le_bytes());
        bytes[40..50].copy_from_slice(b"__RESTRICT");
        bytes
    }

    fn row_for(
        image: &BinaryHardeningImage,
        property: BinaryHardeningProperty,
    ) -> &BinaryHardeningRow {
        image
            .rows
            .iter()
            .find(|row| row.property == property)
            .expect("fixture row")
    }

    #[test]
    fn reports_ordered_thin_macho_hardening_rows() {
        let images = parse_macho_hardening(&macho_fixture(), &CancellationSignal::new()).unwrap();
        let image = &images[0];
        assert_eq!(image.status, BinaryHardeningImageStatus::Parsed);
        assert_eq!(
            image
                .rows
                .iter()
                .map(|row| row.property)
                .collect::<Vec<_>>(),
            MACHO_HARDENING_PROPERTIES
        );
        assert_eq!(
            row_for(image, BinaryHardeningProperty::Pie).state,
            BinaryHardeningState::Enabled
        );
        assert_eq!(
            row_for(image, BinaryHardeningProperty::NoHeapExecution).state,
            BinaryHardeningState::Enabled
        );
        assert_eq!(
            row_for(image, BinaryHardeningProperty::RestrictSegment).state,
            BinaryHardeningState::Enabled
        );
        assert_eq!(
            row_for(image, BinaryHardeningProperty::HardenedRuntime)
                .next_probe
                .as_deref(),
            Some("inspect_signature")
        );
        assert_eq!(image.slice, None);
    }

    #[test]
    fn rejects_big_endian_thin_images_and_keeps_bad_fat_siblings() {
        let mut big_endian = macho_fixture();
        big_endian[..4].copy_from_slice(&[0xfe, 0xed, 0xfa, 0xcf]);
        assert!(matches!(
            parse_macho_hardening(&big_endian, &CancellationSignal::new()),
            Err(MachOHardeningFailure::Unsupported(_))
        ));

        let good = macho_fixture();
        let bad = {
            let mut image = macho_fixture();
            image[20..24].copy_from_slice(&4u32.to_le_bytes());
            image
        };
        let mut fat = vec![0; 8 + 40 + good.len() + bad.len()];
        fat[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        fat[4..8].copy_from_slice(&2u32.to_be_bytes());
        let first_offset = 48u32;
        let second_offset = first_offset + good.len() as u32;
        for (index, (offset, image)) in [(first_offset, &good), (second_offset, &bad)]
            .into_iter()
            .enumerate()
        {
            let at = 8 + index * 20;
            fat[at..at + 4].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
            fat[at + 4..at + 8].copy_from_slice(&0u32.to_be_bytes());
            fat[at + 8..at + 12].copy_from_slice(&offset.to_be_bytes());
            fat[at + 12..at + 16].copy_from_slice(&(image.len() as u32).to_be_bytes());
            fat[at + 16..at + 20].copy_from_slice(&0u32.to_be_bytes());
            let start = offset as usize;
            fat[start..start + image.len()].copy_from_slice(image);
        }
        let images = parse_macho_hardening(&fat, &CancellationSignal::new()).unwrap();
        assert_eq!(images[0].status, BinaryHardeningImageStatus::Parsed);
        assert_eq!(images[1].status, BinaryHardeningImageStatus::Malformed);
        assert!(images[1].rows.is_empty());
    }

    #[test]
    fn cancellation_is_checked_before_parsing() {
        let signal = CancellationSignal::new();
        signal.cancel();
        assert_eq!(
            parse_macho_hardening(&macho_fixture(), &signal),
            Err(MachOHardeningFailure::Cancelled)
        );
    }
}
