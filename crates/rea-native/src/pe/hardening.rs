//! PE hardening observations, ported from upstream REA.
//!
//! Upstream references: `PeHardening.ts`, `PeImage.ts`, and the PE load-config
//! reader in `upstream:src/native/`.

use rea_domain::cancellation::CancellationSignal;
use rea_domain::evidence::BinaryArchitecture;
use rea_domain::native::binary_hardening::{
    BinaryHardeningConfidence, BinaryHardeningFormat, BinaryHardeningImage,
    BinaryHardeningImageStatus, BinaryHardeningProperty, BinaryHardeningRow, BinaryHardeningState,
    ImageBits, PE_HARDENING_PROPERTIES,
};
use rea_domain::native::elf::{ElfByteOrder, ElfFileRange};

const PE32_MAGIC: u16 = 0x10b;
const PE32_PLUS_MAGIC: u16 = 0x20b;
const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
const TLS_DIRECTORY: usize = 9;
const LOAD_CONFIG_DIRECTORY: usize = 10;
const CERTIFICATE_DIRECTORY: usize = 4;
const DEBUG_DIRECTORY: usize = 6;
const MAX_TLS_CALLBACKS: usize = 4096;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Why PE hardening inspection failed without a report.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeHardeningFailure {
    /// The bytes violate a PE structure consumed by this reader.
    #[error("{0}")]
    Malformed(String),
    /// The bytes identify a format or machine this reader does not support.
    #[error("{0}")]
    Unsupported(String),
    /// A requested virtual range has no file-backed mapping.
    #[error("{0}")]
    Unmapped(String),
    /// A requested virtual range has conflicting mappings.
    #[error("{0}")]
    Ambiguous(String),
    /// The caller cancelled the inspection while parsing.
    #[error("inspection was cancelled")]
    Cancelled,
}

impl PeHardeningFailure {
    fn malformed(message: impl Into<String>) -> Self {
        Self::Malformed(message.into())
    }

    fn unsupported(message: impl Into<String>) -> Self {
        Self::Unsupported(message.into())
    }
}

#[derive(Debug, Clone, Copy)]
struct PeDataDirectory {
    address: u32,
    size: u32,
    optional_offset: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct PeSection {
    pub(crate) name: String,
    pub(crate) virtual_address: u32,
    pub(crate) virtual_size: u32,
    pub(crate) raw_size: u32,
    pub(crate) raw_offset: u32,
    pub(crate) characteristics: u32,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Mapping {
    pub(super) address: u128,
    pub(super) offset: u128,
    pub(super) size: u128,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ZeroFill {
    pub(super) address: u128,
    pub(super) size: u128,
}

#[derive(Debug)]
pub(crate) struct PeImage<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) machine: u16,
    pub(crate) bits: u8,
    pub(crate) image_base: u64,
    pub(crate) section_alignment: u32,
    pub(crate) file_alignment: u32,
    optional_offset: usize,
    dll_characteristics: u16,
    directories: Vec<PeDataDirectory>,
    pub(crate) sections: Vec<PeSection>,
    pub(super) mappings: Vec<Mapping>,
    pub(super) zero_fills: Vec<ZeroFill>,
}

#[derive(Debug, Clone, Copy)]
struct DirectorySpan {
    rva: u32,
    size: u32,
    file_offset: usize,
}

/// Decode one PE32 or PE32+ image's hardening rows without executing it.
///
/// Header and section facts are validated before hardening properties are
/// projected. TLS and load-configuration failures affect only the CFG row,
/// matching upstream's independent DllCharacteristics observations.
pub fn parse_pe_hardening(
    bytes: &[u8],
    signal: &CancellationSignal,
) -> Result<BinaryHardeningImage, PeHardeningFailure> {
    ensure_active(signal)?;
    let image = read_pe_image(bytes, signal)?;
    let characteristics = image.dll_characteristics;
    let flags_offset = image.optional_offset + 70;
    let flags_location = Some(file_range(flags_offset, 2)?);

    let bit_row = |property, mask: u16, note: Option<&str>| {
        let set = characteristics & mask != 0;
        row(
            property,
            if set {
                BinaryHardeningState::Enabled
            } else {
                BinaryHardeningState::Disabled
            },
            format!(
                "DllCharacteristics bit 0x{mask:x} is {}.",
                if set { "set" } else { "clear" }
            ),
            flags_location,
            note.map(str::to_owned),
        )
    };

    let high_entropy_note = "HIGH_ENTROPY_VA is defined for 64-bit images.";
    let high_entropy = if image.bits == 64 {
        bit_row(
            BinaryHardeningProperty::HighEntropyVa,
            0x0020,
            Some(high_entropy_note),
        )
    } else {
        row(
            BinaryHardeningProperty::HighEntropyVa,
            BinaryHardeningState::NotApplicable,
            high_entropy_note.to_owned(),
            flags_location,
            Some(high_entropy_note.to_owned()),
        )
    };

    let cfg = match read_guard_flags(&image, signal) {
        Ok(value) => cfg_row(&image, value)?,
        Err(PeHardeningFailure::Cancelled) => return Err(PeHardeningFailure::Cancelled),
        Err(failure) => row(
            BinaryHardeningProperty::CfgInstrumented,
            BinaryHardeningState::Unknown,
            "The load configuration could not be read.",
            None,
            Some(format!(
                "IMAGE_GUARD_CF_INSTRUMENTED is a linker claim, and it is unknown here: {failure}"
            )),
        ),
    };

    let rows = vec![
        bit_row(BinaryHardeningProperty::DynamicBase, 0x0040, None),
        high_entropy,
        bit_row(BinaryHardeningProperty::NxCompat, 0x0100, None),
        bit_row(BinaryHardeningProperty::ForceIntegrity, 0x0080, None),
        bit_row(BinaryHardeningProperty::NoSeh, 0x0400, None),
        bit_row(BinaryHardeningProperty::GuardCf, 0x4000, None),
        cfg,
        directory_row(
            &image,
            BinaryHardeningProperty::AuthenticodePresent,
            CERTIFICATE_DIRECTORY,
            "IMAGE_DIRECTORY_ENTRY_SECURITY",
        )?,
        directory_row(
            &image,
            BinaryHardeningProperty::DebugRecordPresent,
            DEBUG_DIRECTORY,
            "IMAGE_DIRECTORY_ENTRY_DEBUG",
        )?,
    ];
    if rows
        .iter()
        .map(|entry| entry.property)
        .ne(PE_HARDENING_PROPERTIES)
    {
        return Err(PeHardeningFailure::malformed(
            "PE hardening rows are incomplete",
        ));
    }

    let architecture = pe_subject_architecture(image.machine, image.bits);
    Ok(BinaryHardeningImage {
        format: BinaryHardeningFormat::Pe,
        status: BinaryHardeningImageStatus::Parsed,
        reason: None,
        architecture,
        bits: Some(if image.bits == 64 {
            ImageBits::Bits64
        } else {
            ImageBits::Bits32
        }),
        byte_order: Some(ElfByteOrder::Little),
        machine: Some(u32::from(image.machine)),
        slice: None,
        rows,
    })
}

pub(crate) fn read_pe_image<'a>(
    bytes: &'a [u8],
    signal: &CancellationSignal,
) -> Result<PeImage<'a>, PeHardeningFailure> {
    let pe = pe_header_offset(bytes)?;
    range(bytes, pe, 24, "PE signature and COFF header")?;
    let machine = read_u16(bytes, pe + 4, "PE COFF header")?;
    let section_count = usize::from(read_u16(bytes, pe + 6, "PE COFF header")?);
    let optional_size = usize::from(read_u16(bytes, pe + 20, "PE COFF header")?);
    let optional_offset = pe + 24;
    let optional = range(bytes, optional_offset, optional_size, "PE optional header")?;
    let magic = optional
        .get(..2)
        .and_then(|value| value.first_chunk::<2>())
        .map(|value| u16::from_le_bytes(*value))
        .ok_or_else(|| PeHardeningFailure::malformed("truncated PE optional header"))?;
    let (bits, directory_offset, image_base_offset) = match magic {
        PE32_MAGIC => (32, 96, 28),
        PE32_PLUS_MAGIC => (64, 112, 24),
        _ => {
            return Err(PeHardeningFailure::unsupported(
                "Only PE32 and PE32+ image optional headers are supported",
            ));
        }
    };
    if optional.len() < 64 || optional.len() < directory_offset {
        return Err(PeHardeningFailure::malformed(
            "truncated PE optional header",
        ));
    }
    let directory_count = read_u32(optional, directory_offset - 4, "PE optional header")?;
    let available_directory_count = (optional.len() - directory_offset) / 8;
    let directory_count = usize::try_from(directory_count)
        .map_err(|_| PeHardeningFailure::malformed("PE data-directory count is invalid"))?;
    if directory_count > available_directory_count {
        return Err(PeHardeningFailure::malformed(
            "truncated PE data-directory table",
        ));
    }
    let mut directories = Vec::with_capacity(directory_count);
    for index in 0..directory_count {
        ensure_active(signal)?;
        let at = directory_offset + index * 8;
        directories.push(PeDataDirectory {
            address: read_u32(optional, at, "PE data-directory table")?,
            size: read_u32(optional, at + 4, "PE data-directory table")?,
            optional_offset: at,
        });
    }
    let dll_characteristics = read_u16(optional, 70, "PE optional header")?;
    let image_base = if bits == 64 {
        read_u64(optional, image_base_offset, "PE optional header")?
    } else {
        u64::from(read_u32(optional, image_base_offset, "PE optional header")?)
    };
    let size_of_headers = read_u32(optional, 60, "PE optional header")?;
    let section_alignment = read_u32(optional, 32, "PE optional header")?;
    let file_alignment = read_u32(optional, 36, "PE optional header")?;
    validate_machine_magic(machine, magic, &directories)?;

    let table_offset = optional_offset
        .checked_add(optional_size)
        .ok_or_else(|| PeHardeningFailure::malformed("PE sections range is outside the file"))?;
    let table_bytes = section_count
        .checked_mul(40)
        .ok_or_else(|| PeHardeningFailure::malformed("PE sections range is outside the file"))?;
    let section_table = bytes
        .get(table_offset..table_offset.saturating_add(table_bytes))
        .ok_or_else(|| PeHardeningFailure::malformed("PE sections range is outside the file"))?;
    let mut sections = Vec::with_capacity(section_count);
    let mut mappings = vec![Mapping {
        address: u128::from(image_base),
        offset: 0,
        size: u128::from(size_of_headers.min(u32::try_from(bytes.len()).unwrap_or(u32::MAX))),
    }];
    let mut zero_fills = Vec::new();
    for index in 0..section_count {
        if index % 1024 == 0 {
            ensure_active(signal)?;
        }
        let at = index * 40;
        let record = section_table
            .get(at..at + 40)
            .ok_or_else(|| PeHardeningFailure::malformed("PE section header is truncated"))?;
        let name_bytes = record
            .get(..8)
            .ok_or_else(|| PeHardeningFailure::malformed("PE section header is truncated"))?;
        let name_end = name_bytes.iter().position(|byte| *byte == 0).unwrap_or(8);
        let name = name_bytes[..name_end]
            .iter()
            .map(|byte| char::from(*byte))
            .collect::<String>();
        let virtual_size = read_u32(record, 8, "PE section header")?;
        let virtual_address = read_u32(record, 12, "PE section header")?;
        let raw_size = read_u32(record, 16, "PE section header")?;
        let raw_offset = read_u32(record, 20, "PE section header")?;
        let characteristics = read_u32(record, 36, "PE section header")?;

        if raw_size != 0 {
            let raw_range = u128::from(raw_offset) + u128::from(raw_size);
            if raw_range > bytes.len() as u128 {
                return Err(PeHardeningFailure::malformed(
                    "PE section range is outside the file",
                ));
            }
        }
        let address = u128::from(image_base) + u128::from(virtual_address);
        let extent = u128::from(raw_size.max(virtual_size));
        if address + extent > (1u128 << bits) {
            return Err(PeHardeningFailure::malformed(
                "PE section virtual address overflows its address width",
            ));
        }
        if raw_size != 0 {
            mappings.push(Mapping {
                address,
                offset: u128::from(raw_offset),
                size: u128::from(raw_size),
            });
        }
        if virtual_size > raw_size {
            zero_fills.push(ZeroFill {
                address: address + u128::from(raw_size),
                size: u128::from(virtual_size - raw_size),
            });
        }
        sections.push(PeSection {
            name,
            virtual_address,
            virtual_size,
            raw_size,
            raw_offset,
            characteristics,
        });
    }

    Ok(PeImage {
        bytes,
        machine,
        bits,
        image_base,
        section_alignment,
        file_alignment,
        optional_offset,
        dll_characteristics,
        directories,
        sections,
        mappings,
        zero_fills,
    })
}

fn pe_header_offset(bytes: &[u8]) -> Result<usize, PeHardeningFailure> {
    if bytes.len() < 28 || !bytes.starts_with(b"MZ") {
        return Err(PeHardeningFailure::malformed(
            "invalid or truncated DOS MZ header",
        ));
    }
    if bytes.len() < 64 {
        return Err(PeHardeningFailure::unsupported(
            "DOS MZ images are outside the supported ELF, PE and thin Mach-O formats",
        ));
    }
    let header_bytes = usize::from(read_u16(bytes, 8, "DOS MZ header")?) * 16;
    let relocation_count = usize::from(read_u16(bytes, 6, "DOS MZ header")?);
    let relocation_start = usize::from(read_u16(bytes, 24, "DOS MZ header")?);
    let relocation_end = relocation_start + relocation_count * 4;
    if header_bytes != 0 && relocation_count > 0 && relocation_start < 64 && relocation_end > 60 {
        return Err(PeHardeningFailure::unsupported(
            "DOS MZ images are outside the supported ELF, PE and thin Mach-O formats",
        ));
    }
    let offset = usize::try_from(read_u32(bytes, 60, "DOS MZ header")?)
        .map_err(|_| PeHardeningFailure::malformed("PE header offset is invalid"))?;
    if offset == 0 {
        return Err(PeHardeningFailure::unsupported(
            "DOS MZ images are outside the supported ELF, PE and thin Mach-O formats",
        ));
    }
    let signature = bytes.get(offset..offset.saturating_add(4));
    let first_two = bytes.get(offset..offset.saturating_add(2));
    let name = if first_two == Some(b"NE".as_slice()) {
        Some("NE")
    } else if first_two == Some(b"LE".as_slice()) {
        Some("LE")
    } else if first_two == Some(b"LX".as_slice()) {
        Some("LX")
    } else {
        None
    };
    if let Some(name) = name {
        return Err(PeHardeningFailure::unsupported(format!(
            "{name} images are outside the supported ELF, PE and thin Mach-O formats"
        )));
    }
    if signature == Some(PE_SIGNATURE.as_slice()) {
        if offset < 64 {
            return Err(PeHardeningFailure::unsupported(format!(
                "Unsupported overlapping PE header at file offset {offset}; this reader requires the Windows header outside the 64-byte DOS header"
            )));
        }
        return Ok(offset);
    }
    Err(PeHardeningFailure::unsupported(
        "MZ Windows new-header candidate is unresolved",
    ))
}

fn validate_machine_magic(
    machine: u16,
    magic: u16,
    directories: &[PeDataDirectory],
) -> Result<(), PeHardeningFailure> {
    let direct_architecture =
        BinaryArchitecture::from_pe_machine(machine).map(|architecture| (architecture, false));
    let architecture = direct_architecture.or_else(|| {
        [0x4644u16, 0xadc4, 0xadc5, 0x7b79, 0x1993, 0x1992]
            .into_iter()
            .find_map(|override_value| {
                BinaryArchitecture::from_pe_machine(machine ^ override_value)
                    .map(|architecture| (architecture, true))
            })
    });
    let Some((architecture, is_override)) = architecture else {
        return Ok(());
    };
    let managed = directories
        .get(14)
        .is_some_and(|directory| directory.address != 0 || directory.size != 0);
    if is_override && !managed {
        return Ok(());
    }
    let expected = if matches!(
        architecture,
        BinaryArchitecture::X86_64 | BinaryArchitecture::Arm64
    ) {
        PE32_PLUS_MAGIC
    } else {
        PE32_MAGIC
    };
    if magic != expected {
        return Err(PeHardeningFailure::malformed(
            "PE optional-header magic does not match its architecture",
        ));
    }
    Ok(())
}

fn pe_subject_architecture(machine: u16, bits: u8) -> Option<BinaryArchitecture> {
    let architecture = BinaryArchitecture::from_pe_machine(machine)?;
    let expected_bits = match architecture {
        BinaryArchitecture::X86 | BinaryArchitecture::Arm => 32,
        BinaryArchitecture::X86_64 | BinaryArchitecture::Arm64 => 64,
        _ => return None,
    };
    (bits == expected_bits).then_some(architecture)
}

fn directory_span(
    image: &PeImage<'_>,
    index: usize,
) -> Result<Option<DirectorySpan>, PeHardeningFailure> {
    let Some(directory) = image.directories.get(index).copied() else {
        return Ok(None);
    };
    let (rva, size) = (directory.address, directory.size);
    if rva == 0 && size == 0 {
        return Ok(None);
    }
    if rva == 0 || size == 0 {
        return Err(PeHardeningFailure::malformed(format!(
            "PE data directory {index} declares a zero RVA or size while the other field is nonzero"
        )));
    }
    if u64::from(rva) > (1u64 << 32) - u64::from(size) {
        return Err(PeHardeningFailure::malformed(format!(
            "PE data directory {index} RVA 0x{rva:x} span of {size} bytes extends beyond the 32-bit RVA space"
        )));
    }
    let address = u128::from(image.image_base) + u128::from(rva);
    let file_offset = image.map_offset(address, u128::from(size))?;
    Ok(Some(DirectorySpan {
        rva,
        size,
        file_offset,
    }))
}

fn read_guard_flags(
    image: &PeImage<'_>,
    signal: &CancellationSignal,
) -> Result<Option<u32>, PeHardeningFailure> {
    ensure_active(signal)?;
    validate_tls(image, signal)?;
    let Some(directory) = directory_span(image, LOAD_CONFIG_DIRECTORY)? else {
        return Ok(None);
    };
    if directory.size < 4 {
        return Err(PeHardeningFailure::malformed(
            "Load configuration directory is shorter than its Size field",
        ));
    }
    let size = read_u32(image.bytes, directory.file_offset, "Load configuration")?;
    if size < 4 {
        return Err(PeHardeningFailure::malformed(format!(
            "Load configuration Size {size} is shorter than its Size field"
        )));
    }
    if size > directory.size {
        if !fits_rva(directory.rva, size) {
            return Err(PeHardeningFailure::malformed(format!(
                "Load configuration Size {size} extends beyond the 32-bit RVA space"
            )));
        }
        let structure_offset = match image.map_offset(
            u128::from(image.image_base) + u128::from(directory.rva),
            u128::from(size),
        ) {
            Ok(offset) => offset,
            Err(
                PeHardeningFailure::Malformed(_)
                | PeHardeningFailure::Unmapped(_)
                | PeHardeningFailure::Ambiguous(_),
            ) => {
                return Err(PeHardeningFailure::malformed(format!(
                    "Load configuration Size {size} extends beyond its file-backed mapping"
                )));
            }
            Err(failure) => return Err(failure),
        };
        if structure_offset != directory.file_offset {
            return Err(PeHardeningFailure::malformed(format!(
                "Load configuration Size {size} is not contiguously file-backed"
            )));
        }
    }

    validate_load_config_fields(image, directory.file_offset, size)?;
    let flags_field = if image.bits == 64 {
        (144usize, 4usize)
    } else {
        (88usize, 4usize)
    };
    if !cfg_field_covers(image.bits, size) {
        return Ok(None);
    }
    let offset = directory
        .file_offset
        .checked_add(flags_field.0)
        .ok_or_else(|| PeHardeningFailure::malformed("Load configuration offset is invalid"))?;
    Ok(Some(read_u32(
        image.bytes,
        offset,
        "Load configuration GuardFlags",
    )?))
}

fn validate_load_config_fields(
    image: &PeImage<'_>,
    offset: usize,
    size: u32,
) -> Result<(), PeHardeningFailure> {
    let fields: &[(usize, usize, &'static str, FieldKind)] = if image.bits == 64 {
        &[
            (88, 8, "security_cookie", FieldKind::Located),
            (
                112,
                8,
                "guard_cf_check_function_pointer",
                FieldKind::Located,
            ),
            (
                120,
                8,
                "guard_cf_dispatch_function_pointer",
                FieldKind::Located,
            ),
            (128, 8, "guard_cf_function_table", FieldKind::Located),
            (136, 8, "guard_cf_function_count", FieldKind::SafeCount),
            (144, 4, "guard_flags", FieldKind::GuardFlags),
            (
                160,
                8,
                "guard_address_taken_iat_entry_table",
                FieldKind::Located,
            ),
            (
                168,
                8,
                "guard_address_taken_iat_entry_count",
                FieldKind::SafeCount,
            ),
            (176, 8, "guard_long_jump_target_table", FieldKind::Located),
            (184, 8, "guard_long_jump_target_count", FieldKind::SafeCount),
            (192, 8, "dynamic_value_reloc_table", FieldKind::Raw),
            (200, 8, "chpe_metadata_pointer", FieldKind::Raw),
            (
                224,
                4,
                "dynamic_value_reloc_table_offset",
                FieldKind::SafeCount,
            ),
            (
                228,
                2,
                "dynamic_value_reloc_table_section",
                FieldKind::SafeCount,
            ),
            (264, 8, "guard_eh_continuation_table", FieldKind::Located),
            (272, 8, "guard_eh_continuation_count", FieldKind::SafeCount),
            (
                280,
                8,
                "guard_xfg_check_function_pointer",
                FieldKind::Located,
            ),
        ]
    } else {
        &[
            (60, 4, "security_cookie", FieldKind::Located),
            (64, 4, "se_handler_table", FieldKind::Located),
            (68, 4, "se_handler_count", FieldKind::SafeCount),
            (72, 4, "guard_cf_check_function_pointer", FieldKind::Located),
            (
                76,
                4,
                "guard_cf_dispatch_function_pointer",
                FieldKind::Located,
            ),
            (80, 4, "guard_cf_function_table", FieldKind::Located),
            (84, 4, "guard_cf_function_count", FieldKind::SafeCount),
            (88, 4, "guard_flags", FieldKind::GuardFlags),
            (
                104,
                4,
                "guard_address_taken_iat_entry_table",
                FieldKind::Located,
            ),
            (
                108,
                4,
                "guard_address_taken_iat_entry_count",
                FieldKind::SafeCount,
            ),
            (112, 4, "guard_long_jump_target_table", FieldKind::Located),
            (116, 4, "guard_long_jump_target_count", FieldKind::SafeCount),
            (120, 4, "dynamic_value_reloc_table", FieldKind::Raw),
            (124, 4, "chpe_metadata_pointer", FieldKind::Raw),
            (
                136,
                4,
                "dynamic_value_reloc_table_offset",
                FieldKind::SafeCount,
            ),
            (
                140,
                2,
                "dynamic_value_reloc_table_section",
                FieldKind::SafeCount,
            ),
            (164, 4, "guard_eh_continuation_table", FieldKind::Located),
            (168, 4, "guard_eh_continuation_count", FieldKind::SafeCount),
            (
                172,
                4,
                "guard_xfg_check_function_pointer",
                FieldKind::Located,
            ),
        ]
    };
    for &(field_offset, width, name, kind) in fields {
        if size < (field_offset + width) as u32 {
            continue;
        }
        let at = offset
            .checked_add(field_offset)
            .ok_or_else(|| PeHardeningFailure::malformed("Load configuration offset is invalid"))?;
        let value = match width {
            2 => u64::from(read_u16(image.bytes, at, "Load configuration")?),
            4 => u64::from(read_u32(image.bytes, at, "Load configuration")?),
            8 => read_u64(image.bytes, at, "Load configuration")?,
            _ => {
                return Err(PeHardeningFailure::malformed(
                    "invalid load-config field width",
                ));
            }
        };
        match kind {
            FieldKind::SafeCount if value > MAX_SAFE_INTEGER => {
                return Err(PeHardeningFailure::malformed(format!(
                    "Load configuration {name} exceeds the safe integer range"
                )));
            }
            FieldKind::Located => {
                image.locate(u128::from(value))?;
            }
            FieldKind::GuardFlags | FieldKind::Raw | FieldKind::SafeCount => {}
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum FieldKind {
    Located,
    SafeCount,
    GuardFlags,
    Raw,
}

fn validate_tls(
    image: &PeImage<'_>,
    signal: &CancellationSignal,
) -> Result<(), PeHardeningFailure> {
    let Some(directory) = directory_span(image, TLS_DIRECTORY)? else {
        return Ok(());
    };
    let pointer_width = usize::from(image.bits / 8);
    let structure_bytes = if image.bits == 64 { 40 } else { 24 };
    if directory.size < structure_bytes {
        return Err(PeHardeningFailure::malformed(format!(
            "TLS directory is {} bytes; PE{} requires {structure_bytes}",
            directory.size, image.bits
        )));
    }
    let start = read_pointer(image.bytes, directory.file_offset, image.bits)?;
    let end = read_pointer(
        image.bytes,
        directory.file_offset + pointer_width,
        image.bits,
    )?;
    let index = read_pointer(
        image.bytes,
        directory.file_offset + pointer_width * 2,
        image.bits,
    )?;
    let callbacks = read_pointer(
        image.bytes,
        directory.file_offset + pointer_width * 3,
        image.bits,
    )?;
    let _zero_fill = read_u32(
        image.bytes,
        directory.file_offset + pointer_width * 4,
        "TLS directory",
    )?;
    let _characteristics = read_u32(
        image.bytes,
        directory.file_offset + pointer_width * 4 + 4,
        "TLS directory",
    )?;
    if end < start {
        return Err(PeHardeningFailure::malformed(
            "TLS raw data end precedes its start",
        ));
    }
    let raw_size = end - start;
    if raw_size > u64::from(u32::MAX) {
        return Err(PeHardeningFailure::malformed(
            "TLS raw data size exceeds the 32-bit range",
        ));
    }
    if raw_size != 0 {
        let _ = image.map_offset(u128::from(start), u128::from(raw_size))?;
    } else if let Some(rva) = image.rva_of(u128::from(start)) {
        let _ = image.section_name(rva)?;
    }
    if callbacks != 0 {
        let mut slot = u128::from(callbacks);
        let mut count = 0usize;
        loop {
            count = count.saturating_add(1);
            if count.is_multiple_of(1024) {
                ensure_active(signal)?;
            }
            let slot_offset = image.map_offset(slot, pointer_width as u128)?;
            let value = read_pointer(image.bytes, slot_offset, image.bits)?;
            if value == 0 {
                break;
            }
            if count > MAX_TLS_CALLBACKS {
                return Err(PeHardeningFailure::malformed(format!(
                    "TLS callback array exceeds the {MAX_TLS_CALLBACKS}-entry callback allowance"
                )));
            }
            image.locate(u128::from(value))?;
            slot = slot
                .checked_add(pointer_width as u128)
                .ok_or_else(|| PeHardeningFailure::malformed("TLS callback address overflows"))?;
        }
    }
    image.locate(u128::from(index))?;
    Ok(())
}

impl PeImage<'_> {
    fn map_offset(&self, address: u128, size: u128) -> Result<usize, PeHardeningFailure> {
        if size == 0 {
            return Err(PeHardeningFailure::malformed(
                "Virtual span size is invalid",
            ));
        }
        let end = address
            .checked_add(size)
            .ok_or_else(|| PeHardeningFailure::malformed("Virtual span size is invalid"))?;
        let mut spans = Vec::new();
        let mut translation = None;
        for mapping in &self.mappings {
            let map_end = mapping.address + mapping.size;
            let start = address.max(mapping.address);
            let overlap_end = end.min(map_end);
            if start >= overlap_end {
                continue;
            }
            let delta = i128::try_from(mapping.offset)
                .ok()
                .and_then(|offset| {
                    i128::try_from(mapping.address)
                        .ok()
                        .map(|address| offset - address)
                })
                .ok_or_else(|| {
                    PeHardeningFailure::malformed("PE mapping exceeds exact host precision")
                })?;
            if translation.is_some_and(|previous| previous != delta) {
                return Err(PeHardeningFailure::Ambiguous(
                    "Virtual span has ambiguous or noncontiguous file mappings".to_owned(),
                ));
            }
            translation = Some(delta);
            spans.push((start, overlap_end));
        }
        let Some(translation) = translation else {
            return Err(PeHardeningFailure::Unmapped(
                "Virtual address or string range is not file mapped".to_owned(),
            ));
        };
        spans.sort_unstable_by_key(|span| span.0);
        let mut cursor = address;
        for (start, span_end) in spans {
            if start > cursor {
                return Err(PeHardeningFailure::Unmapped(
                    "Virtual address or string range is not file mapped".to_owned(),
                ));
            }
            cursor = cursor.max(span_end);
        }
        if cursor < end {
            return Err(PeHardeningFailure::Unmapped(
                "Virtual address or string range is not file mapped".to_owned(),
            ));
        }
        if self.zero_fills.iter().any(|zero_fill| {
            let zero_end = zero_fill.address + zero_fill.size;
            address < zero_end && zero_fill.address < end
        }) {
            return Err(PeHardeningFailure::Ambiguous(
                "Virtual address has ambiguous file and zero-fill mappings".to_owned(),
            ));
        }
        let mapped = i128::try_from(address)
            .ok()
            .and_then(|address| address.checked_add(translation))
            .and_then(|offset| u128::try_from(offset).ok())
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or_else(|| PeHardeningFailure::malformed("PE mapped offset is invalid"))?;
        let mapped_end = mapped
            .checked_add(
                usize::try_from(size)
                    .map_err(|_| PeHardeningFailure::malformed("Virtual span size is invalid"))?,
            )
            .ok_or_else(|| PeHardeningFailure::malformed("PE mapped range is invalid"))?;
        if mapped_end > self.bytes.len() {
            return Err(PeHardeningFailure::Unmapped(
                "Virtual address or string range is not file mapped".to_owned(),
            ));
        }
        Ok(mapped)
    }

    /// The `(address, size)` of data directory `index`, when the header declares it.
    pub(super) fn data_directory(&self, index: usize) -> Option<(u32, u32)> {
        self.directories
            .get(index)
            .map(|directory| (directory.address, directory.size))
    }

    fn rva_of(&self, address: u128) -> Option<u32> {
        let base = u128::from(self.image_base);
        let delta = address.checked_sub(base)?;
        u32::try_from(delta).ok()
    }

    fn locate(&self, address: u128) -> Result<(), PeHardeningFailure> {
        if address == 0 {
            return Ok(());
        }
        if let Some(rva) = self.rva_of(address) {
            match self.map_offset(address, 1) {
                Ok(_) | Err(PeHardeningFailure::Unmapped(_)) => {}
                Err(failure) => return Err(failure),
            }
            let _ = self.section_name(rva)?;
        }
        Ok(())
    }

    fn section_name(&self, rva: u32) -> Result<Option<&str>, PeHardeningFailure> {
        let mut found = None;
        for section in &self.sections {
            let span = if section.virtual_size == 0 {
                section.raw_size
            } else {
                section.virtual_size
            };
            let end = u64::from(section.virtual_address) + u64::from(span);
            if span != 0
                && u64::from(section.virtual_address) <= u64::from(rva)
                && u64::from(rva) < end
            {
                if found.is_some() {
                    return Err(PeHardeningFailure::Ambiguous(format!(
                        "PE RVA 0x{rva:x} belongs to multiple sections"
                    )));
                }
                found = Some(section.name.as_str());
            }
        }
        Ok(found)
    }
}

fn cfg_row(
    image: &PeImage<'_>,
    flags: Option<u32>,
) -> Result<BinaryHardeningRow, PeHardeningFailure> {
    let Some(flags) = flags else {
        let directory = directory_span(image, LOAD_CONFIG_DIRECTORY)?;
        return Ok(if directory.is_none() {
            row(
                BinaryHardeningProperty::CfgInstrumented,
                BinaryHardeningState::Unknown,
                "No load configuration directory is present.".to_owned(),
                None,
                Some("IMAGE_GUARD_CF_INSTRUMENTED is a linker claim. No load configuration directory is present, so the claim is unknown.".to_owned()),
            )
        } else {
            row(
                BinaryHardeningProperty::CfgInstrumented,
                BinaryHardeningState::Unknown,
                "Load configuration Size does not cover GuardFlags.".to_owned(),
                None,
                Some("IMAGE_GUARD_CF_INSTRUMENTED is a linker claim. GuardFlags is outside Size, so the claim is unknown.".to_owned()),
            )
        });
    };
    let field_offset = if image.bits == 64 { 144 } else { 88 };
    let location = Some(file_range(
        directory_span(image, LOAD_CONFIG_DIRECTORY)?
            .ok_or_else(|| PeHardeningFailure::malformed("load configuration disappeared"))?
            .file_offset
            .checked_add(field_offset)
            .ok_or_else(|| PeHardeningFailure::malformed("load configuration offset is invalid"))?,
        4,
    )?);
    let set = flags & 0x100 != 0;
    Ok(row(
        BinaryHardeningProperty::CfgInstrumented,
        if set {
            BinaryHardeningState::Enabled
        } else {
            BinaryHardeningState::Disabled
        },
        format!(
            "GuardFlags bit IMAGE_GUARD_CF_INSTRUMENTED is {}.",
            if set { "set" } else { "clear" }
        ),
        location,
        Some(
            "IMAGE_GUARD_CF_INSTRUMENTED is a linker claim, not a check that CFG checks run."
                .to_owned(),
        ),
    ))
}

fn directory_row(
    image: &PeImage<'_>,
    property: BinaryHardeningProperty,
    index: usize,
    name: &str,
) -> Result<BinaryHardeningRow, PeHardeningFailure> {
    let Some(entry) = image.directories.get(index) else {
        return Ok(row(
            property,
            BinaryHardeningState::Disabled,
            format!("{name} is absent."),
            None,
            None,
        ));
    };
    let (address, size) = (entry.address, entry.size);
    let location = Some(file_range(
        image.optional_offset + entry.optional_offset,
        8,
    )?);
    if (address == 0) != (size == 0) {
        return Ok(row(
            property,
            BinaryHardeningState::Unknown,
            format!("{name} declares a zero address or size while the other field is nonzero."),
            location,
            Some(format!(
                "{name} is not a resolved directory, so presence is unknown."
            )),
        ));
    }
    Ok(row(
        property,
        if address == 0 {
            BinaryHardeningState::Disabled
        } else {
            BinaryHardeningState::Enabled
        },
        if address == 0 {
            format!("{name} address and size are zero.")
        } else {
            format!("{name} address and size are both nonzero. This is presence, not validity.")
        },
        location,
        None,
    ))
}

fn row(
    property: BinaryHardeningProperty,
    state: BinaryHardeningState,
    basis: impl Into<String>,
    location: Option<ElfFileRange>,
    note: Option<String>,
) -> BinaryHardeningRow {
    BinaryHardeningRow {
        property,
        state,
        confidence: BinaryHardeningConfidence::Observed,
        basis: basis.into(),
        location,
        note,
        next_probe: None,
    }
}

fn file_range(offset: usize, bytes: usize) -> Result<ElfFileRange, PeHardeningFailure> {
    Ok(ElfFileRange {
        offset: u32::try_from(offset)
            .map_err(|_| PeHardeningFailure::malformed("PE offset exceeds the result range"))?,
        bytes: u32::try_from(bytes)
            .map_err(|_| PeHardeningFailure::malformed("PE range exceeds the result range"))?,
    })
}

fn fits_rva(rva: u32, size: u32) -> bool {
    size > 0 && u64::from(rva) <= (1u64 << 32) - u64::from(size)
}

fn ensure_active(signal: &CancellationSignal) -> Result<(), PeHardeningFailure> {
    if signal.is_cancelled() {
        Err(PeHardeningFailure::Cancelled)
    } else {
        Ok(())
    }
}

fn range<'a>(
    bytes: &'a [u8],
    offset: usize,
    size: usize,
    label: &str,
) -> Result<&'a [u8], PeHardeningFailure> {
    let end = offset.checked_add(size).ok_or_else(|| {
        PeHardeningFailure::malformed(format!("{label} range is truncated or outside the file"))
    })?;
    bytes.get(offset..end).ok_or_else(|| {
        PeHardeningFailure::malformed(format!("{label} range is truncated or outside the file"))
    })
}

fn read_u16(bytes: &[u8], offset: usize, label: &str) -> Result<u16, PeHardeningFailure> {
    let bytes = range(bytes, offset, 2, label)?;
    let word = bytes
        .first_chunk::<2>()
        .ok_or_else(|| PeHardeningFailure::malformed(format!("{label} is truncated")))?;
    Ok(u16::from_le_bytes(*word))
}

fn read_u32(bytes: &[u8], offset: usize, label: &str) -> Result<u32, PeHardeningFailure> {
    let bytes = range(bytes, offset, 4, label)?;
    let word = bytes
        .first_chunk::<4>()
        .ok_or_else(|| PeHardeningFailure::malformed(format!("{label} is truncated")))?;
    Ok(u32::from_le_bytes(*word))
}

fn read_u64(bytes: &[u8], offset: usize, label: &str) -> Result<u64, PeHardeningFailure> {
    let bytes = range(bytes, offset, 8, label)?;
    let word = bytes
        .first_chunk::<8>()
        .ok_or_else(|| PeHardeningFailure::malformed(format!("{label} is truncated")))?;
    Ok(u64::from_le_bytes(*word))
}

fn read_pointer(bytes: &[u8], offset: usize, bits: u8) -> Result<u64, PeHardeningFailure> {
    if bits == 64 {
        read_u64(bytes, offset, "PE pointer")
    } else {
        read_u32(bytes, offset, "PE pointer").map(u64::from)
    }
}

fn cfg_field_covers(bits: u8, size: u32) -> bool {
    let offset = if bits == 64 { 144 } else { 88 };
    size >= (offset + 4) as u32
}

#[cfg(test)]
#[path = "../../tests/pe_hardening/fixture.rs"]
pub(super) mod fixture;

#[cfg(test)]
mod tests {
    use super::fixture::pe_hardening_fixture;
    use super::*;

    fn row_for(
        image: &BinaryHardeningImage,
        property: BinaryHardeningProperty,
    ) -> &BinaryHardeningRow {
        image
            .rows
            .iter()
            .find(|row| row.property == property)
            .expect("fixture row exists")
    }

    #[test]
    fn pe64_reports_header_flags_guard_flags_and_absent_directories() {
        let bytes = pe_hardening_fixture(64, 0x4160, Some(0x500));
        let image =
            parse_pe_hardening(&bytes, &CancellationSignal::new()).expect("valid PE fixture");
        assert_eq!(image.format, BinaryHardeningFormat::Pe);
        assert_eq!(image.bits, Some(ImageBits::Bits64));
        assert_eq!(image.architecture, Some(BinaryArchitecture::X86_64));
        assert_eq!(image.byte_order, Some(ElfByteOrder::Little));
        assert_eq!(
            image
                .rows
                .iter()
                .map(|row| row.property)
                .collect::<Vec<_>>(),
            PE_HARDENING_PROPERTIES
        );
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::DynamicBase).state,
            BinaryHardeningState::Enabled
        );
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::HighEntropyVa).state,
            BinaryHardeningState::Enabled
        );
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::CfgInstrumented).state,
            BinaryHardeningState::Enabled
        );
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::CfgInstrumented).location,
            Some(ElfFileRange {
                offset: 0x200 + 144,
                bytes: 4
            })
        );
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::AuthenticodePresent).state,
            BinaryHardeningState::Disabled
        );
    }

    #[test]
    fn pe32_high_entropy_is_not_applicable_and_missing_config_is_unknown() {
        let bytes = pe_hardening_fixture(32, 0, None);
        let optional = 152usize;
        let directory_offset = 96usize;
        let directory = optional + directory_offset + LOAD_CONFIG_DIRECTORY * 8;
        let mut bytes = bytes;
        bytes[directory..directory + 8].fill(0);
        let image =
            parse_pe_hardening(&bytes, &CancellationSignal::new()).expect("valid PE32 fixture");
        assert_eq!(image.bits, Some(ImageBits::Bits32));
        assert_eq!(image.architecture, Some(BinaryArchitecture::X86));
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::HighEntropyVa).state,
            BinaryHardeningState::NotApplicable
        );
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::CfgInstrumented).state,
            BinaryHardeningState::Unknown
        );
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::CfgInstrumented).basis,
            "No load configuration directory is present."
        );
    }

    #[test]
    fn invalid_load_config_keeps_independent_header_rows() {
        let mut bytes = pe_hardening_fixture(64, 0x4160, Some(0x100));
        let directory = 152 + 112 + LOAD_CONFIG_DIRECTORY * 8;
        bytes[directory..directory + 4].fill(0);
        let image = parse_pe_hardening(&bytes, &CancellationSignal::new())
            .expect("hardening retains header facts");
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::DynamicBase).state,
            BinaryHardeningState::Enabled
        );
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::CfgInstrumented).state,
            BinaryHardeningState::Unknown
        );
        assert_eq!(
            row_for(&image, BinaryHardeningProperty::CfgInstrumented)
                .note
                .as_deref(),
            Some(
                "IMAGE_GUARD_CF_INSTRUMENTED is a linker claim, and it is unknown here: PE data directory 10 declares a zero RVA or size while the other field is nonzero"
            )
        );
    }

    #[test]
    fn malformed_sections_and_cancelled_work_fail_without_panicking() {
        let mut bytes = pe_hardening_fixture(64, 0x4160, Some(0x100));
        let section = 152 + 240;
        bytes[section + 20..section + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            parse_pe_hardening(&bytes, &CancellationSignal::new()),
            Err(PeHardeningFailure::Malformed(_))
        ));
        let signal = CancellationSignal::new();
        signal.cancel();
        assert_eq!(
            parse_pe_hardening(&pe_hardening_fixture(64, 0x4160, Some(0x100)), &signal),
            Err(PeHardeningFailure::Cancelled)
        );
    }
}
