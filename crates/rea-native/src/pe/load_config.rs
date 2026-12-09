//! Bounded PE TLS-directory and load-configuration decoding.
//!
//! Upstream reference: `upstream:src/native/pe/PeLoadConfigParser.ts`.

use rea_domain::cancellation::CancellationSignal;
use rea_domain::json::MAX_SAFE_INTEGER;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_load_config::{
    InspectPeLoadConfigInput, PeGuardFlag, PeLoadConfig, PeLoadConfigDirectory,
    PeLoadConfigDirectoryLocation, PeLoadConfigGuardFlags, PeLoadConfigInference,
    PeLoadConfigLocated, PeLoadConfigRange, PeLoadConfigTls,
};

use super::hardening::{PeHardeningFailure, PeImage, read_pe_image};
use super::imports::{FileMappingIndex, MappingFailure};

const TLS_DIRECTORY: usize = 9;
const LOAD_CONFIG_DIRECTORY: usize = 10;
const RVA_END: u64 = 1u64 << 32;
const GUARD_FLAGS: [(u32, PeGuardFlag); 17] = [
    (0x100, PeGuardFlag::ImageGuardCfInstrumented),
    (0x200, PeGuardFlag::ImageGuardCfwInstrumented),
    (0x400, PeGuardFlag::ImageGuardCfFunctionTablePresent),
    (0x800, PeGuardFlag::ImageGuardSecurityCookieUnused),
    (0x1000, PeGuardFlag::ImageGuardProtectDelayloadIat),
    (0x2000, PeGuardFlag::ImageGuardDelayloadIatInItsOwnSection),
    (
        0x4000,
        PeGuardFlag::ImageGuardCfExportSuppressionInfoPresent,
    ),
    (0x8000, PeGuardFlag::ImageGuardCfEnableExportSuppression),
    (0x10000, PeGuardFlag::ImageGuardCfLongjumpTablePresent),
    (0x20000, PeGuardFlag::ImageGuardRfInstrumented),
    (0x40000, PeGuardFlag::ImageGuardRfEnable),
    (0x80000, PeGuardFlag::ImageGuardRfStrict),
    (0x100000, PeGuardFlag::ImageGuardRetpolinePresent),
    (0x400000, PeGuardFlag::ImageGuardEhContinuationTablePresent),
    (0x800000, PeGuardFlag::ImageGuardXfgEnabled),
    (0x1000000, PeGuardFlag::ImageGuardCastguardPresent),
    (0x2000000, PeGuardFlag::ImageGuardMemcpyPresent),
];
const INFERENCE_BITS: [(&str, u32); 6] = [
    ("cfg_instrumented", 0x100),
    ("cf_write_instrumented", 0x200),
    ("rf_instrumented", 0x20000),
    ("retpoline_present", 0x100000),
    ("xfg_enabled", 0x800000),
    ("castguard_present", 0x1000000),
];

/// Why PE load-config inspection failed without a report.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeLoadConfigFailure {
    /// The bytes violate a PE structure consumed by this reader.
    #[error("{0}")]
    Malformed(String),
    /// The bytes identify a format or machine this reader does not support.
    #[error("{0}")]
    Unsupported(String),
    /// A parser-owned or caller-selected allowance was exhausted.
    #[error("{message}")]
    Limit {
        /// Structured limit category.
        limit: PeLoadConfigLimit,
        /// Maximum admitted count.
        allowance: u64,
        /// Human-readable refusal.
        message: String,
    },
    /// The caller cancelled inspection.
    #[error("inspection was cancelled")]
    Cancelled,
}

/// Structured PE load-config parser allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeLoadConfigLimit {
    /// Non-null TLS callback count.
    Callbacks,
}

/// Decode TLS and load-config directories from an already-admitted PE snapshot.
pub fn parse_pe_load_config(
    bytes: &[u8],
    artifact: InspectedArtifact,
    input: &InspectPeLoadConfigInput,
    signal: &CancellationSignal,
) -> Result<PeLoadConfig, PeLoadConfigFailure> {
    ensure_active(signal)?;
    let image = read_pe_image(bytes, signal).map_err(map_image_failure)?;
    let lookup = FileMappingIndex::new(&image.mappings, &image.zero_fills)
        .map_err(|failure| malformed(mapping_message(failure)))?;
    let bits = image.bits;
    let sections = SectionIndex::new(&image);
    let tls = directory(&image, &lookup, TLS_DIRECTORY)?
        .map(|directory| read_tls(bytes, &image, &lookup, &sections, directory, input, signal))
        .transpose()?;
    let load_config = directory(&image, &lookup, LOAD_CONFIG_DIRECTORY)?
        .map(|directory| read_load_config(bytes, &image, &lookup, &sections, directory))
        .transpose()?;
    ensure_active(signal)?;
    let examined_callbacks = match &tls {
        None => 0,
        Some(tls_report) => u32::try_from(tls_report.callbacks.len())
            .map_err(|_| malformed("TLS callback count exceeds the 32-bit result range"))?,
    };
    Ok(PeLoadConfig {
        artifact,
        format: if bits == 64 { "pe32-plus" } else { "pe32" }.to_owned(),
        machine: u32::from(image.machine),
        bits,
        architecture: architecture(image.machine),
        examined_callbacks,
        tls,
        load_config,
        limitations: PeLoadConfig::base_limitations(),
    })
}

fn directory(
    image: &PeImage<'_>,
    lookup: &FileMappingIndex,
    index: usize,
) -> Result<Option<PeLoadConfigDirectoryLocation>, PeLoadConfigFailure> {
    let Some((rva, size)) = image.data_directory(index) else {
        return Ok(None);
    };
    if rva == 0 && size == 0 {
        return Ok(None);
    }
    if rva == 0 || size == 0 {
        return Err(malformed(format!(
            "PE data directory {index} declares a zero RVA or size while the other field is nonzero"
        )));
    }
    if !fits_rva(u64::from(rva), u64::from(size)) {
        return Err(malformed(format!(
            "PE data directory {index} RVA {} span of {size} bytes extends beyond the 32-bit RVA space",
            hex(u64::from(rva))
        )));
    }
    let offset = lookup
        .offset(
            u128::from(image.image_base) + u128::from(rva),
            u128::from(size),
        )
        .map_err(|e| malformed(mapping_message(e)))?;
    Ok(Some(PeLoadConfigDirectoryLocation {
        rva,
        size,
        file_offset: to_u32(offset, "PE directory file offset")?,
    }))
}

fn read_tls(
    bytes: &[u8],
    image: &PeImage<'_>,
    lookup: &FileMappingIndex,
    sections: &SectionIndex,
    directory: PeLoadConfigDirectoryLocation,
    input: &InspectPeLoadConfigInput,
    signal: &CancellationSignal,
) -> Result<PeLoadConfigTls, PeLoadConfigFailure> {
    let bits = image.bits;
    let width = usize::from(bits / 8);
    let structure_bytes = if bits == 64 { 40 } else { 24 };
    if directory.size < structure_bytes {
        return Err(malformed(format!(
            "TLS directory is {} bytes; PE{bits} requires {structure_bytes}",
            directory.size
        )));
    }
    let at = usize::try_from(directory.file_offset)
        .map_err(|_| malformed("TLS directory file offset exceeds the host range"))?;
    let start = read_pointer(bytes, at, width)?;
    let end = read_pointer(bytes, at + width, width)?;
    let index = read_pointer(bytes, at + width * 2, width)?;
    let callbacks_va = read_pointer(bytes, at + width * 3, width)?;
    let zero_fill = read_u32(bytes, at + width * 4)?;
    let characteristics = read_u32(bytes, at + width * 4 + 4)?;
    if end < start {
        return Err(malformed("TLS raw data end precedes its start"));
    }
    let raw_size = end - start;
    let raw_size_u32 = u32::try_from(raw_size)
        .map_err(|_| malformed("TLS raw data size exceeds the 32-bit range"))?;
    let (raw_file, raw_section) = if raw_size == 0 {
        let section = rva_of(image.image_base, start)?
            .map(|rva| sections.name(rva))
            .transpose()?
            .flatten();
        (None, section)
    } else {
        let offset = lookup
            .offset(u128::from(start), u128::from(raw_size))
            .map_err(|e| malformed(mapping_message(e)))?;
        let start_rva = rva_of(image.image_base, start)?;
        let section = if let Some(start_rva_value) = start_rva {
            let last_rva = u64::from(start_rva_value)
                .checked_add(raw_size)
                .and_then(|raw_range_end| raw_range_end.checked_sub(1))
                .ok_or_else(|| malformed("TLS raw data RVA range overflows"))?;
            if last_rva < RVA_END {
                let end_rva = u32::try_from(last_rva)
                    .map_err(|_| malformed("TLS raw data end RVA exceeds the 32-bit range"))?;
                let first_name = sections.name(start_rva_value)?;
                let last_name = sections.name(end_rva)?;
                first_name.filter(|name| Some(name) == last_name.as_ref())
            } else {
                None
            }
        } else {
            None
        };
        (Some(to_u32(offset, "TLS data file offset")?), section)
    };
    let callback_width = to_u32(width, "TLS callback entry width")?;
    let callback_width_u128 = u128::try_from(width)
        .map_err(|_| malformed("TLS callback entry width exceeds the address range"))?;
    let mut callbacks = Vec::new();
    let mut locations: Vec<PeLoadConfigRange> = Vec::new();
    if callbacks_va != 0 {
        let mut slot = u128::from(callbacks_va);
        let mut entries: u64 = 0;
        loop {
            entries = entries
                .checked_add(1)
                .ok_or_else(|| malformed("TLS callback entry count overflows"))?;
            if entries.is_multiple_of(1024) {
                ensure_active(signal)?;
            }
            let offset = lookup
                .offset(slot, callback_width_u128)
                .map_err(|e| malformed(mapping_message(e)))?;
            let value = read_pointer(bytes, offset, width)?;
            consume(
                &mut locations,
                to_u32(offset, "TLS callback offset")?,
                callback_width,
            )?;
            if value == 0 {
                break;
            }
            let callback_count = u64::try_from(callbacks.len())
                .map_err(|_| malformed("TLS callback count exceeds the supported range"))?;
            if callback_count >= input.max_callbacks {
                return Err(PeLoadConfigFailure::Limit {
                    limit: PeLoadConfigLimit::Callbacks,
                    allowance: input.max_callbacks,
                    message: format!(
                        "TLS callback array exceeds the {}-entry callback allowance",
                        input.max_callbacks
                    ),
                });
            }
            callbacks.push(locate(image, lookup, sections, value)?);
            slot = slot
                .checked_add(callback_width_u128)
                .ok_or_else(|| malformed("TLS callback address overflows"))?;
        }
    }
    Ok(PeLoadConfigTls {
        directory,
        start_address_of_raw_data: hex(start),
        end_address_of_raw_data: hex(end),
        raw_data_size: raw_size_u32,
        raw_data_file_offset: raw_file,
        raw_data_section: raw_section,
        address_of_index: locate(image, lookup, sections, index)?,
        address_of_callbacks: hex(callbacks_va),
        size_of_zero_fill: zero_fill,
        characteristics,
        alignment: tls_alignment(characteristics)?,
        callbacks,
        callback_array_locations: locations,
    })
}

fn read_load_config(
    bytes: &[u8],
    image: &PeImage<'_>,
    lookup: &FileMappingIndex,
    sections: &SectionIndex,
    directory: PeLoadConfigDirectoryLocation,
) -> Result<PeLoadConfigDirectory, PeLoadConfigFailure> {
    if directory.size < 4 {
        return Err(malformed(
            "Load configuration directory is shorter than its Size field",
        ));
    }
    let at = usize::try_from(directory.file_offset)
        .map_err(|_| malformed("Load configuration file offset exceeds the host range"))?;
    let size = read_u32(bytes, at)?;
    if size < 4 {
        return Err(malformed(format!(
            "Load configuration Size {size} is shorter than its Size field"
        )));
    }
    if size > directory.size {
        let offset = struct_offset(image, lookup, directory.rva, size)?;
        if offset != at {
            return Err(malformed(format!(
                "Load configuration Size {size} is not contiguously file-backed"
            )));
        }
    } else {
        struct_offset(image, lookup, directory.rva, size)?;
    }
    let bits = image.bits;
    let pointer_width = usize::from(bits / 8);
    let field = |name: Field| -> Result<Option<u64>, PeLoadConfigFailure> {
        if bits == 64 && matches!(name, Field::SeHandlerTable | Field::SeHandlerCount) {
            return Ok(None);
        }
        let (offset, width) = field_layout(bits, name);
        let field_end_usize = offset
            .checked_add(width)
            .ok_or_else(|| malformed("Load configuration field range overflows"))?;
        let field_end_u32 = u32::try_from(field_end_usize)
            .map_err(|_| malformed("Load configuration field range exceeds the 32-bit size"))?;
        if size < field_end_u32 {
            return Ok(None);
        }
        let position = at
            .checked_add(offset)
            .ok_or_else(|| malformed("Load configuration field offset overflows"))?;
        let value = match width {
            2 => u64::from(read_u16(bytes, position)?),
            4 => u64::from(read_u32(bytes, position)?),
            8 => read_pointer(bytes, position, pointer_width)?,
            _ => return Err(malformed("Invalid load configuration field width")),
        };
        Ok(Some(value))
    };
    let located = |name| -> Result<Option<PeLoadConfigLocated>, PeLoadConfigFailure> {
        field(name)?
            .map(|value| locate(image, lookup, sections, value))
            .transpose()
    };
    let number = |name| -> Result<Option<u64>, PeLoadConfigFailure> {
        field(name)?
            .map(|value| {
                if value > MAX_SAFE_INTEGER {
                    return Err(malformed(format!(
                        "Load configuration {} exceeds the safe integer range",
                        name.label()
                    )));
                }
                Ok(value)
            })
            .transpose()
    };
    let raw = |name| -> Result<Option<String>, PeLoadConfigFailure> { Ok(field(name)?.map(hex)) };
    let raw_flags = field(Field::GuardFlags)?
        .map(|value| {
            u32::try_from(value).map_err(|_| malformed("GuardFlags exceeds the 32-bit range"))
        })
        .transpose()?;
    let flags = raw_flags.map(guard_flag_record).transpose()?;
    let dynamic_value_reloc_table_offset = number(Field::DynamicRelocOffset)?
        .map(|value| {
            u32::try_from(value)
                .map_err(|_| malformed("Dynamic relocation-table offset exceeds the 32-bit range"))
        })
        .transpose()?;
    let dynamic_value_reloc_table_section = number(Field::DynamicRelocSection)?
        .map(|value| {
            u16::try_from(value)
                .map_err(|_| malformed("Dynamic relocation-table section exceeds the 16-bit range"))
        })
        .transpose()?;
    Ok(PeLoadConfigDirectory {
        directory,
        size,
        structure_location: PeLoadConfigRange {
            offset: directory.file_offset,
            bytes: size,
        },
        security_cookie: located(Field::SecurityCookie)?,
        se_handler_table: located(Field::SeHandlerTable)?,
        se_handler_count: number(Field::SeHandlerCount)?,
        guard_cf_check_function_pointer: located(Field::GuardCfCheck)?,
        guard_cf_dispatch_function_pointer: located(Field::GuardCfDispatch)?,
        guard_cf_function_table: located(Field::GuardCfTable)?,
        guard_cf_function_count: number(Field::GuardCfCount)?,
        guard_flags: flags.as_ref().map(|record| record.0.clone()),
        guard_address_taken_iat_entry_table: located(Field::AddressTakenIatTable)?,
        guard_address_taken_iat_entry_count: number(Field::AddressTakenIatCount)?,
        guard_long_jump_target_table: located(Field::LongJumpTable)?,
        guard_long_jump_target_count: number(Field::LongJumpCount)?,
        dynamic_value_reloc_table: raw(Field::DynamicRelocTable)?,
        chpe_metadata_pointer: raw(Field::ChpeMetadata)?,
        dynamic_value_reloc_table_offset,
        dynamic_value_reloc_table_section,
        guard_eh_continuation_table: located(Field::EhContinuationTable)?,
        guard_eh_continuation_count: number(Field::EhContinuationCount)?,
        guard_xfg_check_function_pointer: located(Field::XfgCheck)?,
        inferences: flags.map_or_else(Vec::new, |record| record.1),
    })
}

#[derive(Clone, Copy)]
enum Field {
    SecurityCookie,
    SeHandlerTable,
    SeHandlerCount,
    GuardCfCheck,
    GuardCfDispatch,
    GuardCfTable,
    GuardCfCount,
    GuardFlags,
    AddressTakenIatTable,
    AddressTakenIatCount,
    LongJumpTable,
    LongJumpCount,
    DynamicRelocTable,
    ChpeMetadata,
    DynamicRelocOffset,
    DynamicRelocSection,
    EhContinuationTable,
    EhContinuationCount,
    XfgCheck,
}

impl Field {
    fn label(self) -> &'static str {
        match self {
            Self::SecurityCookie => "security_cookie",
            Self::SeHandlerTable => "se_handler_table",
            Self::SeHandlerCount => "se_handler_count",
            Self::GuardCfCheck => "guard_cf_check_function_pointer",
            Self::GuardCfDispatch => "guard_cf_dispatch_function_pointer",
            Self::GuardCfTable => "guard_cf_function_table",
            Self::GuardCfCount => "guard_cf_function_count",
            Self::GuardFlags => "guard_flags",
            Self::AddressTakenIatTable => "guard_address_taken_iat_entry_table",
            Self::AddressTakenIatCount => "guard_address_taken_iat_entry_count",
            Self::LongJumpTable => "guard_long_jump_target_table",
            Self::LongJumpCount => "guard_long_jump_target_count",
            Self::DynamicRelocTable => "dynamic_value_reloc_table",
            Self::ChpeMetadata => "chpe_metadata_pointer",
            Self::DynamicRelocOffset => "dynamic_value_reloc_table_offset",
            Self::DynamicRelocSection => "dynamic_value_reloc_table_section",
            Self::EhContinuationTable => "guard_eh_continuation_table",
            Self::EhContinuationCount => "guard_eh_continuation_count",
            Self::XfgCheck => "guard_xfg_check_function_pointer",
        }
    }
}

fn field_layout(bits: u8, field: Field) -> (usize, usize) {
    let wide = bits == 64;
    match field {
        Field::SecurityCookie => (if wide { 88 } else { 60 }, if wide { 8 } else { 4 }),
        Field::SeHandlerTable => (if wide { 96 } else { 64 }, if wide { 8 } else { 4 }),
        Field::SeHandlerCount => (if wide { 104 } else { 68 }, if wide { 8 } else { 4 }),
        Field::GuardCfCheck => (if wide { 112 } else { 72 }, if wide { 8 } else { 4 }),
        Field::GuardCfDispatch => (if wide { 120 } else { 76 }, if wide { 8 } else { 4 }),
        Field::GuardCfTable => (if wide { 128 } else { 80 }, if wide { 8 } else { 4 }),
        Field::GuardCfCount => (if wide { 136 } else { 84 }, if wide { 8 } else { 4 }),
        Field::GuardFlags => (if wide { 144 } else { 88 }, 4),
        Field::AddressTakenIatTable => (if wide { 160 } else { 104 }, if wide { 8 } else { 4 }),
        Field::AddressTakenIatCount => (if wide { 168 } else { 108 }, if wide { 8 } else { 4 }),
        Field::LongJumpTable => (if wide { 176 } else { 112 }, if wide { 8 } else { 4 }),
        Field::LongJumpCount => (if wide { 184 } else { 116 }, if wide { 8 } else { 4 }),
        Field::DynamicRelocTable => (if wide { 192 } else { 120 }, if wide { 8 } else { 4 }),
        Field::ChpeMetadata => (if wide { 200 } else { 124 }, if wide { 8 } else { 4 }),
        Field::DynamicRelocOffset => (if wide { 224 } else { 136 }, 4),
        Field::DynamicRelocSection => (if wide { 228 } else { 140 }, 2),
        Field::EhContinuationTable => (if wide { 264 } else { 164 }, if wide { 8 } else { 4 }),
        Field::EhContinuationCount => (if wide { 272 } else { 168 }, if wide { 8 } else { 4 }),
        Field::XfgCheck => (if wide { 280 } else { 172 }, if wide { 8 } else { 4 }),
    }
}

fn guard_flag_record(
    raw: u32,
) -> Result<(PeLoadConfigGuardFlags, Vec<PeLoadConfigInference>), PeLoadConfigFailure> {
    let flags: Vec<_> = GUARD_FLAGS
        .iter()
        .filter_map(|(bit, flag)| (raw & bit != 0).then_some(*flag))
        .collect();
    let known = GUARD_FLAGS.iter().fold(0u32, |mask, (bit, _)| mask | bit);
    let inferences = INFERENCE_BITS
        .iter()
        .filter(|(_, bit)| raw & bit != 0)
        .map(|(id, _)| PeLoadConfigInference {
            id: (*id).to_owned(),
            evidence_kind: "inferred".to_owned(),
            basis: format!("GuardFlags has {id} set. That bit is a linker claim; this inspection did not verify the corresponding instructions."),
        })
        .collect();
    let stride = u8::try_from(raw >> 28)
        .map_err(|_| malformed("GuardFlags function-table stride exceeds the 8-bit range"))?;
    let cf_function_table_stride = 4_u8
        .checked_add(stride)
        .ok_or_else(|| malformed("GuardFlags function-table stride overflows"))?;
    Ok((
        PeLoadConfigGuardFlags {
            raw,
            flags,
            unrecognized: raw & !(known | 0xf000_0000),
            cf_function_table_stride,
        },
        inferences,
    ))
}

fn locate(
    image: &PeImage<'_>,
    lookup: &FileMappingIndex,
    sections: &SectionIndex,
    value: u64,
) -> Result<PeLoadConfigLocated, PeLoadConfigFailure> {
    if value == 0 {
        return Ok(PeLoadConfigLocated {
            va: "0x0".to_owned(),
            rva: None,
            file_offset: None,
            section: None,
        });
    }
    let rva = rva_of(image.image_base, value)?;
    let offset = if rva.is_some() {
        match lookup.offset(u128::from(value), 1) {
            Ok(offset) => Some(to_u32(offset, "PE address file offset")?),
            Err(MappingFailure::Unmapped(_)) => None,
            Err(error) => return Err(malformed(mapping_message(error))),
        }
    } else {
        None
    };
    let section = rva
        .map(|section_rva| sections.name(section_rva))
        .transpose()?
        .flatten();
    Ok(PeLoadConfigLocated {
        va: hex(value),
        rva,
        file_offset: offset,
        section,
    })
}

struct SectionSegment {
    start: u64,
    owners: usize,
    name: Option<String>,
}

struct SectionIndex {
    segments: Vec<SectionSegment>,
}
impl SectionIndex {
    fn new(image: &PeImage<'_>) -> Self {
        use std::collections::BTreeSet;
        let mut events = Vec::new();
        for (index, section) in image.sections.iter().enumerate() {
            let span = if section.virtual_size == 0 {
                section.raw_size
            } else {
                section.virtual_size
            };
            if span > 0 {
                events.push((u64::from(section.virtual_address), index, true));
                events.push((
                    u64::from(section.virtual_address) + u64::from(span),
                    index,
                    false,
                ));
            }
        }
        events.sort_by_key(|event| event.0);
        let mut active = BTreeSet::new();
        let mut segments = Vec::new();
        let mut cursor = 0;
        while cursor < events.len() {
            let at = events[cursor].0;
            while cursor < events.len() && events[cursor].0 == at {
                let (_, index, open) = events[cursor];
                if open {
                    active.insert(index);
                } else {
                    active.remove(&index);
                }
                cursor += 1;
            }
            let name = if active.len() == 1 {
                active
                    .iter()
                    .next()
                    .and_then(|index| image.sections.get(*index))
                    .map(|section| section.name.clone())
                    .filter(|name| !name.is_empty())
            } else {
                None
            };
            segments.push(SectionSegment {
                start: at,
                owners: active.len(),
                name,
            });
        }
        Self { segments }
    }
    fn name(&self, rva: u32) -> Result<Option<String>, PeLoadConfigFailure> {
        let target = u64::from(rva);
        let mut low = 0usize;
        let mut high = self.segments.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if self.segments[middle].start <= target {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        let Some(segment) = low
            .checked_sub(1)
            .and_then(|index| self.segments.get(index))
        else {
            return Ok(None);
        };
        match segment.owners {
            0 => Ok(None),
            1 => Ok(segment.name.clone()),
            _ => Err(malformed(format!(
                "PE RVA {} belongs to multiple sections",
                hex(u64::from(rva))
            ))),
        }
    }
}

fn struct_offset(
    image: &PeImage<'_>,
    lookup: &FileMappingIndex,
    rva: u32,
    size: u32,
) -> Result<usize, PeLoadConfigFailure> {
    if !fits_rva(u64::from(rva), u64::from(size)) {
        return Err(malformed(format!(
            "Load configuration Size {size} extends beyond the 32-bit RVA space"
        )));
    }
    lookup
        .offset(
            u128::from(image.image_base) + u128::from(rva),
            u128::from(size),
        )
        .map_err(|_| {
            malformed(format!(
                "Load configuration Size {size} extends beyond its file-backed mapping"
            ))
        })
}

fn consume(
    ranges: &mut Vec<PeLoadConfigRange>,
    offset: u32,
    bytes: u32,
) -> Result<(), PeLoadConfigFailure> {
    if let Some(last) = ranges.last_mut()
        && u64::from(last.offset) + u64::from(last.bytes) == u64::from(offset)
    {
        last.bytes = last
            .bytes
            .checked_add(bytes)
            .ok_or_else(|| malformed("TLS callback range overflows"))?;
        return Ok(());
    }
    ranges.push(PeLoadConfigRange { offset, bytes });
    Ok(())
}
fn read_pointer(bytes: &[u8], offset: usize, width: usize) -> Result<u64, PeLoadConfigFailure> {
    match width {
        4 => Ok(u64::from(read_u32(bytes, offset)?)),
        8 => {
            let slice = bytes
                .get(
                    offset
                        ..offset
                            .checked_add(8)
                            .ok_or_else(|| malformed("PE read range overflows"))?,
                )
                .ok_or_else(|| malformed("PE mapped range is invalid"))?;
            let array: [u8; 8] = slice
                .try_into()
                .map_err(|_| malformed("PE mapped range is invalid"))?;
            Ok(u64::from_le_bytes(array))
        }
        _ => Err(malformed("Invalid PE pointer width")),
    }
}
fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, PeLoadConfigFailure> {
    let slice = bytes
        .get(
            offset
                ..offset
                    .checked_add(2)
                    .ok_or_else(|| malformed("PE read range overflows"))?,
        )
        .ok_or_else(|| malformed("PE mapped range is invalid"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PeLoadConfigFailure> {
    let slice = bytes
        .get(
            offset
                ..offset
                    .checked_add(4)
                    .ok_or_else(|| malformed("PE read range overflows"))?,
        )
        .ok_or_else(|| malformed("PE mapped range is invalid"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
fn tls_alignment(value: u32) -> Result<Option<u32>, PeLoadConfigFailure> {
    const ALIGNMENTS: [Option<u32>; 16] = [
        None,
        Some(1),
        Some(2),
        Some(4),
        Some(8),
        Some(16),
        Some(32),
        Some(64),
        Some(128),
        Some(256),
        Some(512),
        Some(1024),
        Some(2048),
        Some(4096),
        Some(8192),
        None,
    ];
    let alignment_code = u8::try_from((value >> 20) & 0xf)
        .map_err(|_| malformed("PE TLS alignment code exceeds its four-bit field"))?;
    let alignment_index = usize::from(alignment_code);
    ALIGNMENTS
        .get(alignment_index)
        .copied()
        .ok_or_else(|| malformed("PE TLS alignment code is outside the supported table"))
}
fn rva_of(base: u64, va: u64) -> Result<Option<u32>, PeLoadConfigFailure> {
    let Some(relative_address) = va.checked_sub(base) else {
        return Ok(None);
    };
    if relative_address > u64::from(u32::MAX) {
        return Ok(None);
    }
    let report_rva = u32::try_from(relative_address)
        .map_err(|_| malformed("PE address-derived RVA exceeds the 32-bit range"))?;
    Ok(Some(report_rva))
}
fn fits_rva(rva: u64, size: u64) -> bool {
    size > 0 && rva <= RVA_END.saturating_sub(size)
}
fn to_u32(value: usize, label: &str) -> Result<u32, PeLoadConfigFailure> {
    u32::try_from(value).map_err(|_| malformed(format!("{label} exceeds the 32-bit report range")))
}
fn hex(value: u64) -> String {
    format!("0x{value:x}")
}
fn malformed(message: impl Into<String>) -> PeLoadConfigFailure {
    PeLoadConfigFailure::Malformed(message.into())
}
fn mapping_message(error: MappingFailure) -> String {
    match error {
        MappingFailure::Malformed(message)
        | MappingFailure::Unmapped(message)
        | MappingFailure::Ambiguous(message) => message,
    }
}
fn ensure_active(signal: &CancellationSignal) -> Result<(), PeLoadConfigFailure> {
    if signal.is_cancelled() {
        Err(PeLoadConfigFailure::Cancelled)
    } else {
        Ok(())
    }
}
fn map_image_failure(failure: PeHardeningFailure) -> PeLoadConfigFailure {
    match failure {
        PeHardeningFailure::Malformed(message)
        | PeHardeningFailure::Unmapped(message)
        | PeHardeningFailure::Ambiguous(message) => PeLoadConfigFailure::Malformed(message),
        PeHardeningFailure::Unsupported(message) => PeLoadConfigFailure::Unsupported(message),
        PeHardeningFailure::Cancelled => PeLoadConfigFailure::Cancelled,
    }
}
fn architecture(machine: u16) -> String {
    match machine {
        0x014c => "386".to_owned(),
        0x8664 => "amd64".to_owned(),
        0x01c0 | 0x01c2 | 0x01c4 => "arm".to_owned(),
        0xaa64 => "arm64".to_owned(),
        other => format!("pe-machine-{other}"),
    }
}
