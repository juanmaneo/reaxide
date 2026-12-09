//! Bounded cargo-auditable metadata and rustc-path inspection.
//!
//! Upstream references: `upstream:src/rust/RustAuditableReader.ts`,
//! `upstream:src/rust/RustBinaryImage.ts`, and
//! `upstream:src/rust/RustBinaryProvider.ts`.

use std::collections::HashSet;
use std::ops::Range;
use std::path::Path;

use flate2::{Decompress, FlushDecompress, Status};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, ResourceKind};
use rea_domain::go_binary::GoBinaryArchitecture;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::providers::{ProviderIdentity, RUST_BINARY_PROVIDER};
use rea_domain::rust_binary::{
    InspectRustBinaryInput, MAX_INSPECT_RUST_BINARY_FILE_BYTES,
    MAX_INSPECT_RUST_BINARY_OUTPUT_BYTES, RustAuditableMetadata, RustBinary, RustBinaryByteOrder,
    RustBinaryFormat, RustBinarySelectedSlice, RustDependencyEdge, RustPackage, RustPackageKind,
    RustcCommit, RustcHashEvidence, cyclic_dependency_indices,
};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use crate::artifact_read::{ReadSubject, invalid_format, read_failure};
use crate::elf::read_elf_directory;
use crate::go_binary_provider::select_native_image_for_operation;
use crate::pe::{PeHardeningFailure, read_pe_image};

const OPERATION: &str = "inspect_rust_binary";
const RUSTC_PREFIX: &[u8] = b"/rustc/";
const MAX_RUSTC_HASHES: usize = 64;
const MAX_SECTION_BYTES: usize = 1024 * 1024;
const MAX_INFLATED_BYTES: usize = 8 * 1024 * 1024;
const INFLATE_RATIO: usize = 64;
const JSON_DEPTH: usize = 32;
const ELF_SHT_PROGBITS: u32 = 1;
const ELF_SHF_WRITE: u64 = 1;
const ELF_SHF_ALLOC: u64 = 2;
const ELF_SHF_EXECINSTR: u64 = 4;
const ELF_SHF_COMPRESSED: u64 = 0x800;
const PE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const PE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const PE_SCN_MEM_READ: u32 = 0x4000_0000;
const PE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const MACHO_SECTION_READ_ONLY_EXCLUSIONS: u32 = 0x8000_0400;
const MACHO_LC_SEGMENT: u32 = 1;
const MACHO_LC_SEGMENT_64: u32 = 0x19;

#[derive(Debug)]
struct ImageSection {
    name: Option<String>,
    offset: usize,
    stored_size: usize,
    compressed: bool,
    file_backed: bool,
    pe_alignment: Option<usize>,
}

#[derive(Debug)]
struct ImageFacts {
    format: RustBinaryFormat,
    architecture: String,
    bits: u8,
    byte_order: RustBinaryByteOrder,
    sections: Vec<ImageSection>,
    read_only_ranges: Vec<Range<usize>>,
    names_limitation: Option<String>,
}

#[derive(Debug)]
enum ReadFailure {
    Malformed(String),
    Unsupported(String),
    Resource(ResourceKind, String, &'static str, u64),
}

/// Stable-read provider for `inspect_rust_binary`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RustBinaryProvider;

impl RustBinaryProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = RUST_BINARY_PROVIDER;

    /// Read one admitted native image and decode its Rust metadata without execution.
    pub fn inspect(
        &self,
        input: &InspectRustBinaryInput,
        signal: &CancellationSignal,
    ) -> Result<RustBinary, AnalysisError> {
        let subject = ReadSubject {
            operation: OPERATION,
            noun: "Selected artifact",
            path: &input.path,
        };
        let snapshot = read_stable_artifact(
            Path::new(&input.path),
            MAX_INSPECT_RUST_BINARY_FILE_BYTES,
            signal,
        )
        .map_err(|failure| read_failure(failure, &subject, file_size_failure))?;
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let go_arch = input.architecture.map(|architecture| match architecture {
            rea_domain::rust_binary::RustBinaryArchitecture::X86 => GoBinaryArchitecture::X86,
            rea_domain::rust_binary::RustBinaryArchitecture::X86_64 => GoBinaryArchitecture::X86_64,
            rea_domain::rust_binary::RustBinaryArchitecture::Arm => GoBinaryArchitecture::Arm,
            rea_domain::rust_binary::RustBinaryArchitecture::Arm64 => GoBinaryArchitecture::Arm64,
        });
        let selected =
            select_native_image_for_operation(&snapshot.bytes, go_arch, &input.path, OPERATION)?;
        let image = selected.bytes;
        let facts = image_facts(image).map_err(|failure| project_failure(failure, &input.path))?;
        let mut metadata = dependency_metadata(image, &facts)
            .map_err(|failure| project_failure(failure, &input.path))?;
        let mut rustc = rustc_commit(image, &facts.read_only_ranges)
            .map_err(|failure| project_failure(failure, &input.path))?;
        if selected.file_offset != 0 {
            if let Some(selected_metadata) = &mut metadata {
                selected_metadata.file_offset = selected_metadata
                    .file_offset
                    .checked_add(selected.file_offset)
                    .ok_or_else(|| {
                        invalid_format(
                            OPERATION,
                            "Dependency section offset overflows".to_owned(),
                            None,
                        )
                    })?;
            }
            if let Some(commit) = &mut rustc {
                for hash in &mut commit.hashes {
                    hash.file_offset = hash
                        .file_offset
                        .checked_add(selected.file_offset)
                        .ok_or_else(|| {
                            invalid_format(
                                OPERATION,
                                "rustc path offset overflows".to_owned(),
                                None,
                            )
                        })?;
                }
            }
        }
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let bytes = u32::try_from(snapshot.bytes.len()).map_err(|_| {
            file_size_failure("Selected artifact exceeds the 256 MiB limit".to_owned())
        })?;
        let selected_slice = selected.selection.map(|slice| RustBinarySelectedSlice {
            kind: slice.kind,
            container: slice.container,
            offset: slice.offset,
            byte_length: slice.byte_length,
            cpu_type: slice.cpu_type,
            cpu_subtype: slice.cpu_subtype,
            container_table_sha256: slice.container_table_sha256.to_string(),
        });
        let limitations = limitations(&facts, metadata.as_ref(), rustc.as_ref());
        let report = RustBinary {
            artifact: InspectedArtifact {
                path: input.path.clone(),
                sha256: snapshot.sha256,
                bytes,
            },
            format: facts.format,
            architecture: facts.architecture,
            bits: facts.bits,
            byte_order: facts.byte_order,
            selected_slice,
            auditable_metadata: metadata,
            rustc_commit: rustc,
            limitations,
        };
        let encoded = serde_json::to_vec(&report).map_err(|_| {
            AnalysisError::output(OPERATION, "Rust reader produced an unserializable report.")
        })?;
        if encoded.len() > MAX_INSPECT_RUST_BINARY_OUTPUT_BYTES {
            return Err(resource_failure(
                ResourceKind::Transport,
                "Complete Rust metadata exceeds the 8 MiB report limit".to_owned(),
                "maximum_output_bytes",
                MAX_INSPECT_RUST_BINARY_OUTPUT_BYTES as u64,
            ));
        }
        Ok(report)
    }
}

fn file_size_failure(message: String) -> AnalysisError {
    resource_failure(
        ResourceKind::FileSize,
        message,
        "maximum_file_bytes",
        MAX_INSPECT_RUST_BINARY_FILE_BYTES,
    )
}

fn resource_failure(
    kind: ResourceKind,
    message: String,
    limit_name: &str,
    limit: u64,
) -> AnalysisError {
    let mut limits = Map::new();
    limits.insert(limit_name.to_owned(), Value::from(limit));
    AnalysisError::resource_constraint(OPERATION, kind, message, Some(limits))
}

fn project_failure(failure: ReadFailure, path: &str) -> AnalysisError {
    match failure {
        ReadFailure::Malformed(message) => invalid_format(OPERATION, message, None),
        ReadFailure::Unsupported(message) => {
            AnalysisError::unsupported_target(OPERATION, path.to_owned(), message)
        }
        ReadFailure::Resource(kind, message, name, limit) => {
            resource_failure(kind, message, name, limit)
        }
    }
}

fn image_facts(bytes: &[u8]) -> Result<ImageFacts, ReadFailure> {
    if bytes.starts_with(b"\x7fELF") {
        return elf_facts(bytes);
    }
    if bytes.starts_with(b"MZ") {
        return pe_facts(bytes);
    }
    if is_macho_magic(bytes) {
        return macho_facts(bytes);
    }
    Err(ReadFailure::Unsupported(
        "Only ELF, PE, and Mach-O native images are supported".to_owned(),
    ))
}

fn elf_facts(bytes: &[u8]) -> Result<ImageFacts, ReadFailure> {
    let directory = read_elf_directory(bytes).map_err(|failure| match failure {
        crate::elf::ElfImageFailure::Malformed(message) => ReadFailure::Malformed(message),
        crate::elf::ElfImageFailure::Structure(message) => ReadFailure::Resource(
            ResourceKind::Memory,
            message,
            "maximum_structure_bytes",
            16 * 1024 * 1024,
        ),
    })?;
    let bits = u8::try_from(directory.class.bits())
        .map_err(|_| ReadFailure::Malformed("Unsupported ELF class".to_owned()))?;
    let byte_order = if directory.endian.little {
        RustBinaryByteOrder::Little
    } else {
        RustBinaryByteOrder::Big
    };
    let architecture = elf_architecture(directory.machine);
    let mut sections = Vec::new();
    let mut read_only_ranges = Vec::new();
    for section in &directory.sections {
        let name = section
            .name
            .as_ref()
            .and_then(|range| directory.names.get(range.clone()))
            .map(crate::elf::latin1);
        let offset = usize::try_from(section.header.offset).map_err(|_| {
            ReadFailure::Malformed("ELF section offset is not addressable".to_owned())
        })?;
        let size = usize::try_from(section.header.size).map_err(|_| {
            ReadFailure::Malformed("ELF section size is not addressable".to_owned())
        })?;
        let compressed = section.header.flags & ELF_SHF_COMPRESSED != 0;
        let file_backed = section.file_backed;
        let read_only = section.header.section_type == ELF_SHT_PROGBITS
            && file_backed
            && !compressed
            && section.header.flags & ELF_SHF_ALLOC != 0
            && section.header.flags & (ELF_SHF_WRITE | ELF_SHF_EXECINSTR) == 0;
        if read_only
            && size > 0
            && let Some(range) = checked_range(bytes.len(), offset, size)
        {
            read_only_ranges.push(range);
        }
        sections.push(ImageSection {
            name,
            offset,
            stored_size: size,
            compressed,
            file_backed,
            pe_alignment: None,
        });
    }
    for program in &directory.programs {
        let header = program.header;
        if header.program_type != 1
            || header.flags & 4 == 0
            || header.flags & 3 != 0
            || header.file_size == 0
        {
            continue;
        }
        let offset = usize::try_from(header.offset).map_err(|_| {
            ReadFailure::Malformed("ELF load range offset is not addressable".to_owned())
        })?;
        let size = usize::try_from(header.file_size).map_err(|_| {
            ReadFailure::Malformed("ELF load range size is not addressable".to_owned())
        })?;
        read_only_ranges.push(checked_range(bytes.len(), offset, size).ok_or_else(|| {
            ReadFailure::Malformed("ELF load range extends beyond the file".to_owned())
        })?);
    }
    Ok(ImageFacts {
        format: RustBinaryFormat::Elf,
        architecture,
        bits,
        byte_order,
        sections,
        read_only_ranges,
        names_limitation: directory.section_names_limitation,
    })
}

fn pe_facts(bytes: &[u8]) -> Result<ImageFacts, ReadFailure> {
    let signal = CancellationSignal::new();
    let image = read_pe_image(bytes, &signal).map_err(map_pe_failure)?;
    let architecture = pe_architecture(image.machine);
    let mut sections = Vec::new();
    let mut read_only_ranges = Vec::new();
    for section in &image.sections {
        let offset = usize::try_from(section.raw_offset).map_err(|_| {
            ReadFailure::Malformed("PE section offset is not addressable".to_owned())
        })?;
        let raw_size = usize::try_from(section.raw_size)
            .map_err(|_| ReadFailure::Malformed("PE section size is not addressable".to_owned()))?;
        let virtual_size = usize::try_from(section.virtual_size).map_err(|_| {
            ReadFailure::Malformed("PE section virtual size is not addressable".to_owned())
        })?;
        let stored = if section.virtual_size == 0 {
            raw_size
        } else {
            raw_size.min(virtual_size)
        };
        let section_range = checked_range(bytes.len(), offset, stored);
        let file_backed = stored > 0 && section_range.is_some();
        let read_only = file_backed
            && section.characteristics & PE_SCN_MEM_READ != 0
            && section.characteristics & (PE_SCN_MEM_WRITE | PE_SCN_MEM_EXECUTE) == 0
            && section.characteristics & PE_SCN_CNT_INITIALIZED_DATA != 0;
        if read_only && let Some(read_only_range) = section_range {
            read_only_ranges.push(read_only_range);
        }
        let file_alignment = usize::try_from(image.file_alignment).map_err(|_| {
            ReadFailure::Malformed("PE file alignment is not addressable".to_owned())
        })?;
        let aligned_padding =
            image.file_alignment > 0 && raw_size > 0 && raw_size.is_multiple_of(file_alignment);
        sections.push(ImageSection {
            name: Some(section.name.clone()),
            offset,
            stored_size: stored,
            compressed: false,
            file_backed,
            pe_alignment: (section.virtual_size == 0 && aligned_padding).then_some(file_alignment),
        });
    }
    Ok(ImageFacts {
        format: RustBinaryFormat::Pe,
        architecture,
        bits: image.bits,
        byte_order: RustBinaryByteOrder::Little,
        sections,
        read_only_ranges,
        names_limitation: None,
    })
}

fn map_pe_failure(failure: PeHardeningFailure) -> ReadFailure {
    match failure {
        PeHardeningFailure::Malformed(message)
        | PeHardeningFailure::Unmapped(message)
        | PeHardeningFailure::Ambiguous(message) => ReadFailure::Malformed(message),
        PeHardeningFailure::Unsupported(message) => ReadFailure::Unsupported(message),
        PeHardeningFailure::Cancelled => {
            ReadFailure::Malformed("PE inspection was cancelled".to_owned())
        }
    }
}

fn macho_facts(bytes: &[u8]) -> Result<ImageFacts, ReadFailure> {
    let (wide, little) = match bytes.get(..4) {
        Some([0xce, 0xfa, 0xed, 0xfe]) => (false, true),
        Some([0xcf, 0xfa, 0xed, 0xfe]) => (true, true),
        Some([0xfe, 0xed, 0xfa, 0xce]) => (false, false),
        Some([0xfe, 0xed, 0xfa, 0xcf]) => (true, false),
        _ => {
            return Err(ReadFailure::Unsupported(
                "Unsupported Mach-O byte order or universal container".to_owned(),
            ));
        }
    };
    let header_size = if wide { 32 } else { 28 };
    if bytes.len() < header_size {
        return Err(ReadFailure::Malformed(
            "Mach-O header is truncated".to_owned(),
        ));
    }
    let cpu = read_u32(bytes, 4, little)?;
    let ncmds = read_u32_as_usize(bytes, 16, little, "Mach-O load command count")?;
    let command_bytes = read_u32_as_usize(bytes, 20, little, "Mach-O load-command size")?;
    if command_bytes > 16 * 1024 * 1024 {
        return Err(ReadFailure::Resource(
            ResourceKind::Memory,
            "Mach-O load commands exceed the 16 MiB structure limit".to_owned(),
            "maximum_structure_bytes",
            16 * 1024 * 1024,
        ));
    }
    let command_end = header_size
        .checked_add(command_bytes)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| {
            ReadFailure::Malformed("Mach-O load commands extend beyond the file".to_owned())
        })?;
    let mut cursor = header_size;
    let mut sections = Vec::new();
    let mut read_only_ranges = Vec::new();
    for _ in 0..ncmds {
        let cmd = read_u32(bytes, cursor, little)?;
        let cmdsize = read_u32_as_usize(
            bytes,
            cursor.checked_add(4).ok_or_else(|| {
                ReadFailure::Malformed("Mach-O command offset overflows".to_owned())
            })?,
            little,
            "Mach-O command size",
        )?;
        let end = cursor
            .checked_add(cmdsize)
            .filter(|end| *end <= command_end)
            .ok_or_else(|| {
                ReadFailure::Malformed("Mach-O load command has an invalid size".to_owned())
            })?;
        if cmdsize < 8 || !cmdsize.is_multiple_of(if wide { 8 } else { 4 }) {
            return Err(ReadFailure::Malformed(
                "Mach-O load command has an invalid size".to_owned(),
            ));
        }
        if cmd == MACHO_LC_SEGMENT || cmd == MACHO_LC_SEGMENT_64 {
            if (cmd == MACHO_LC_SEGMENT_64) != wide {
                return Err(ReadFailure::Malformed(
                    "Mach-O segment command width disagrees with the header".to_owned(),
                ));
            }
            let base = if wide { 72 } else { 56 };
            let section_size = if wide { 80 } else { 68 };
            if cmdsize < base {
                return Err(ReadFailure::Malformed(
                    "Mach-O segment command is truncated".to_owned(),
                ));
            }
            let mut segment_name = [0_u8; 16];
            segment_name.copy_from_slice(bytes.get(cursor + 8..cursor + 24).ok_or_else(|| {
                ReadFailure::Malformed("Mach-O segment name is truncated".to_owned())
            })?);
            let (vmaddr, vmsize, fileoff, filesize, initprot, nsects) = if wide {
                (
                    read_u64(bytes, cursor + 24, little)?,
                    read_u64(bytes, cursor + 32, little)?,
                    read_u64(bytes, cursor + 40, little)?,
                    read_u64(bytes, cursor + 48, little)?,
                    read_u32(bytes, cursor + 60, little)?,
                    read_u32_as_usize(bytes, cursor + 64, little, "Mach-O section count")?,
                )
            } else {
                (
                    u64::from(read_u32(bytes, cursor + 24, little)?),
                    u64::from(read_u32(bytes, cursor + 28, little)?),
                    u64::from(read_u32(bytes, cursor + 32, little)?),
                    u64::from(read_u32(bytes, cursor + 36, little)?),
                    read_u32(bytes, cursor + 44, little)?,
                    read_u32_as_usize(bytes, cursor + 48, little, "Mach-O section count")?,
                )
            };
            let section_table_end = nsects
                .checked_mul(section_size)
                .and_then(|table_bytes| base.checked_add(table_bytes))
                .ok_or_else(|| {
                    ReadFailure::Malformed(
                        "Mach-O section table exceeds its segment command".to_owned(),
                    )
                })?;
            if section_table_end > cmdsize {
                return Err(ReadFailure::Malformed(
                    "Mach-O section table exceeds its segment command".to_owned(),
                ));
            }
            let segment_offset = usize::try_from(fileoff).map_err(|_| {
                ReadFailure::Malformed("Mach-O segment offset is not addressable".to_owned())
            })?;
            let segment_size = usize::try_from(filesize).map_err(|_| {
                ReadFailure::Malformed("Mach-O segment size is not addressable".to_owned())
            })?;
            if segment_size > 0
                && checked_range(bytes.len(), segment_offset, segment_size).is_none()
            {
                return Err(ReadFailure::Malformed(
                    "Mach-O segment extends beyond the file".to_owned(),
                ));
            }
            for index in 0..nsects {
                let at = cursor + base + index * section_size;
                let sectname = fixed_name(bytes, at)?;
                let segname = fixed_name(bytes, at + 16)?;
                let (addr, section_size_raw, section_offset_raw, flags) = if wide {
                    (
                        read_u64(bytes, at + 32, little)?,
                        read_u64(bytes, at + 40, little)?,
                        read_u32(bytes, at + 48, little)?,
                        read_u32(bytes, at + 64, little)?,
                    )
                } else {
                    (
                        u64::from(read_u32(bytes, at + 32, little)?),
                        u64::from(read_u32(bytes, at + 36, little)?),
                        read_u32(bytes, at + 40, little)?,
                        read_u32(bytes, at + 56, little)?,
                    )
                };
                let section_size_bytes = usize::try_from(section_size_raw).map_err(|_| {
                    ReadFailure::Malformed("Mach-O section size is not addressable".to_owned())
                })?;
                let section_file_offset = usize::try_from(section_offset_raw).map_err(|_| {
                    ReadFailure::Malformed("Mach-O section offset is not addressable".to_owned())
                })?;
                let zero_fill = matches!(flags & 0xff, 1 | 12 | 18);
                let address_delta = addr.checked_sub(vmaddr);
                let file_delta = u64::from(section_offset_raw).checked_sub(fileoff);
                let in_segment_memory = address_delta.is_some_and(|delta| {
                    delta <= vmsize && section_size_raw <= vmsize.saturating_sub(delta)
                });
                let in_segment_file = file_delta.is_some_and(|delta| {
                    delta <= filesize && section_size_raw <= filesize.saturating_sub(delta)
                });
                let section_data_range = (!zero_fill && in_segment_memory && in_segment_file)
                    .then(|| checked_range(bytes.len(), section_file_offset, section_size_bytes))
                    .flatten();
                let file_backed = section_data_range.is_some();
                let read_only = file_backed
                    && initprot & 1 != 0
                    && initprot & 2 == 0
                    && flags & MACHO_SECTION_READ_ONLY_EXCLUSIONS == 0;
                if read_only && let Some(read_only_range) = section_data_range {
                    read_only_ranges.push(read_only_range);
                }
                let name = format!("{},{}", segname, sectname);
                sections.push(ImageSection {
                    name: Some(name),
                    offset: section_file_offset,
                    stored_size: section_size_bytes,
                    compressed: false,
                    file_backed,
                    pe_alignment: None,
                });
            }
        }
        cursor = end;
    }
    if cursor != command_end {
        return Err(ReadFailure::Malformed(
            "Mach-O load commands do not consume the declared command table".to_owned(),
        ));
    }
    let bits = if wide { 64 } else { 32 };
    Ok(ImageFacts {
        format: RustBinaryFormat::Macho,
        architecture: macho_architecture(cpu),
        bits,
        byte_order: if little {
            RustBinaryByteOrder::Little
        } else {
            RustBinaryByteOrder::Big
        },
        sections,
        read_only_ranges,
        names_limitation: None,
    })
}

fn is_macho_magic(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(..4),
        Some(
            [0xce, 0xfa, 0xed, 0xfe]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xce]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
                | [0xca, 0xfe, 0xba, 0xbf]
                | [0xbf, 0xba, 0xfe, 0xca]
        )
    )
}

fn fixed_name(bytes: &[u8], offset: usize) -> Result<String, ReadFailure> {
    let end = offset
        .checked_add(16)
        .ok_or_else(|| ReadFailure::Malformed("Mach-O section name offset overflows".to_owned()))?;
    let raw = bytes
        .get(offset..end)
        .ok_or_else(|| ReadFailure::Malformed("Mach-O section name is truncated".to_owned()))?;
    let name_end = match raw.iter().position(|byte| *byte == 0) {
        Some(terminator) => terminator,
        None => raw.len(),
    };
    Ok(crate::elf::latin1(&raw[..name_end]))
}

fn elf_architecture(machine: u16) -> String {
    match machine {
        3 => "386".to_owned(),
        62 => "amd64".to_owned(),
        8 => "mips".to_owned(),
        20 => "ppc".to_owned(),
        21 => "ppc64".to_owned(),
        22 => "s390".to_owned(),
        40 => "arm".to_owned(),
        164 => "hexagon".to_owned(),
        183 => "arm64".to_owned(),
        243 => "riscv".to_owned(),
        258 => "loongarch".to_owned(),
        other => format!("elf-machine-{other}"),
    }
}
fn pe_architecture(machine: u16) -> String {
    match machine {
        0x014c => "386".to_owned(),
        0x8664 => "amd64".to_owned(),
        0x01c0 | 0x01c4 => "arm".to_owned(),
        0xaa64 => "arm64".to_owned(),
        other => format!("pe-machine-{other}"),
    }
}
fn macho_architecture(cpu: u32) -> String {
    match cpu {
        7 => "386".to_owned(),
        0x0100_0007 => "amd64".to_owned(),
        12 => "arm".to_owned(),
        0x0100_000c => "arm64".to_owned(),
        0x0200_000c => "arm64_32".to_owned(),
        18 => "ppc".to_owned(),
        0x0100_0012 => "ppc64".to_owned(),
        other => format!("macho-cpu-{other}"),
    }
}

fn dependency_metadata(
    bytes: &[u8],
    facts: &ImageFacts,
) -> Result<Option<RustAuditableMetadata>, ReadFailure> {
    let expected = if facts.format == RustBinaryFormat::Macho {
        "__DATA,.dep-v0"
    } else {
        ".dep-v0"
    };
    let mut matched = facts
        .sections
        .iter()
        .filter(|section| section.name.as_deref() == Some(expected));
    let Some(section) = matched.next() else {
        return Ok(None);
    };
    if matched.next().is_some() {
        return Err(ReadFailure::Malformed(
            "Image contains more than one dependency section".to_owned(),
        ));
    }
    if section.compressed {
        return Err(ReadFailure::Unsupported(
            "Compressed dependency sections are unsupported".to_owned(),
        ));
    }
    if !section.file_backed {
        return Err(ReadFailure::Malformed(
            "Dependency section is not file-backed".to_owned(),
        ));
    }
    let end = section
        .offset
        .checked_add(section.stored_size)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| {
            ReadFailure::Malformed("Dependency section range extends beyond the file".to_owned())
        })?;
    let payload = bytes.get(section.offset..end).ok_or_else(|| {
        ReadFailure::Malformed("Dependency section range extends beyond the file".to_owned())
    })?;
    parse_dependency_section(expected, section.offset, payload, section.pe_alignment)
}

fn parse_dependency_section(
    name: &str,
    file_offset: usize,
    stored: &[u8],
    pe_alignment: Option<usize>,
) -> Result<Option<RustAuditableMetadata>, ReadFailure> {
    if stored.is_empty() {
        return Err(ReadFailure::Malformed(
            "Dependency section is empty".to_owned(),
        ));
    }
    if stored.len() > MAX_SECTION_BYTES && pe_alignment.is_none() {
        return Err(ReadFailure::Resource(
            ResourceKind::Memory,
            "Dependency section exceeds the 1 MiB compressed limit".to_owned(),
            "maximum_compressed_bytes",
            MAX_SECTION_BYTES as u64,
        ));
    }
    let allocation_limit = MAX_INFLATED_BYTES.min(stored.len().saturating_mul(INFLATE_RATIO));
    let (inflated, consumed) = inflate_zlib(stored, allocation_limit)?;
    if consumed > MAX_SECTION_BYTES {
        return Err(ReadFailure::Resource(
            ResourceKind::Memory,
            "Dependency section exceeds the 1 MiB compressed limit".to_owned(),
            "maximum_compressed_bytes",
            MAX_SECTION_BYTES as u64,
        ));
    }
    if let Some(alignment) = pe_alignment.filter(|value| *value > 0) {
        let expected = consumed
            .checked_add(alignment - 1)
            .map(|n| n / alignment * alignment)
            .ok_or_else(|| {
                ReadFailure::Malformed("PE dependency padding size overflows".to_owned())
            })?;
        if stored.len() != expected
            || stored
                .get(consumed..)
                .is_none_or(|padding| padding.iter().any(|byte| *byte != 0))
        {
            return Err(ReadFailure::Malformed(
                "Dependency section has bytes after the zlib stream".to_owned(),
            ));
        }
    } else if consumed != stored.len() {
        return Err(ReadFailure::Malformed(
            "Dependency section has bytes after the zlib stream".to_owned(),
        ));
    }
    let compressed_limit = MAX_INFLATED_BYTES.min(consumed.saturating_mul(INFLATE_RATIO));
    if inflated.len() > compressed_limit {
        return Err(ReadFailure::Resource(
            ResourceKind::Memory,
            "Inflated dependency JSON exceeds the size limit".to_owned(),
            "maximum_uncompressed_bytes",
            compressed_limit as u64,
        ));
    }
    let text = std::str::from_utf8(&inflated)
        .map_err(|_| ReadFailure::Malformed("Dependency JSON is not valid UTF-8".to_owned()))?;
    reject_depth_and_duplicate_keys(text)?;
    let parsed_document: Value = serde_json::from_str(text)
        .map_err(|_| ReadFailure::Malformed("Dependency section JSON is invalid".to_owned()))?;
    let document = parsed_document.as_object().ok_or_else(|| {
        ReadFailure::Malformed("Dependency JSON does not match the format schema".to_owned())
    })?;
    reject_keys(
        document,
        &["format", "packages"],
        "Dependency JSON does not match the format schema",
    )?;
    let format_version = optional_u32(
        document.get("format"),
        "Dependency JSON does not match the format schema",
    )?;
    let raw_packages = document
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ReadFailure::Malformed("Dependency JSON does not match the format schema".to_owned())
        })?;
    admit_graph_expansion(raw_packages)?;
    let mut packages = Vec::with_capacity(raw_packages.len());
    let mut roots = Vec::new();
    for (index, raw) in raw_packages.iter().enumerate() {
        let object = raw.as_object().ok_or_else(|| {
            ReadFailure::Malformed(format!(
                "Dependency package {index} does not match the package schema"
            ))
        })?;
        reject_keys(
            object,
            &[
                "name",
                "version",
                "source",
                "kind",
                "dependencies",
                "features",
                "root",
            ],
            &format!("Dependency package {index} does not match the package schema"),
        )?;
        let malformed = || {
            ReadFailure::Malformed(format!(
                "Dependency package {index} does not match the package schema"
            ))
        };
        let nonempty = |field: &str| {
            object
                .get(field)
                .and_then(Value::as_str)
                .filter(|text_value| !text_value.is_empty())
                .map(str::to_owned)
                .ok_or_else(malformed)
        };
        let package_name = nonempty("name")?;
        let version = nonempty("version")?;
        let source = nonempty("source")?;
        let kind = match object.get("kind") {
            None => None,
            Some(Value::String(kind_name)) if kind_name == "runtime" => {
                Some(RustPackageKind::Runtime)
            }
            Some(Value::String(kind_name)) if kind_name == "build" => Some(RustPackageKind::Build),
            _ => return Err(malformed()),
        };
        let dependencies = match object.get("dependencies") {
            None => Vec::new(),
            Some(Value::Array(dependency_values)) => dependency_values
                .iter()
                .map(|dependency_value| {
                    let dependency_index =
                        nonnegative_safe_integer(dependency_value).ok_or_else(malformed)?;
                    usize::try_from(dependency_index).map_err(|_| malformed())
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(malformed()),
        };
        let features = match object.get("features") {
            None => None,
            Some(Value::Array(feature_values)) => Some(
                feature_values
                    .iter()
                    .map(|feature_value| {
                        feature_value
                            .as_str()
                            .filter(|feature| !feature.is_empty())
                            .map(str::to_owned)
                            .ok_or_else(malformed)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            _ => return Err(malformed()),
        };
        let root = match object.get("root") {
            None => false,
            Some(Value::Bool(root_value)) => *root_value,
            _ => return Err(malformed()),
        };
        if root {
            roots.push(index);
        }
        packages.push(RustPackage {
            name: package_name,
            version,
            source,
            kind,
            dependencies,
            features,
            root,
        });
    }
    if roots.len() > 1 {
        return Err(ReadFailure::Malformed(
            "Dependency JSON declares more than one root package".to_owned(),
        ));
    }
    for (from, package) in packages.iter().enumerate() {
        for &to in &package.dependencies {
            if to >= packages.len() {
                return Err(ReadFailure::Malformed(format!(
                    "Dependency index {to} from package {from} is outside the package list"
                )));
            }
        }
    }
    let root_package_index = roots.first().copied();
    let mut dependency_edges = Vec::new();
    for (from_index, package) in packages.iter().enumerate() {
        for &to_index in &package.dependencies {
            dependency_edges.push(RustDependencyEdge {
                from_index,
                to_index,
            });
        }
    }
    let cyclic_dependency_indices = cyclic_dependency_indices(&packages);
    Ok(Some(RustAuditableMetadata {
        section_name: name.to_owned(),
        file_offset,
        section_bytes: stored.len(),
        compressed_bytes: consumed,
        uncompressed_bytes: inflated.len(),
        format_version,
        packages,
        root_package_index,
        dependency_edges,
        cyclic_dependency_indices,
    }))
}

fn inflate_zlib(input: &[u8], maximum: usize) -> Result<(Vec<u8>, usize), ReadFailure> {
    let maximum_bytes = u64::try_from(maximum).map_err(|_| {
        ReadFailure::Malformed("Inflated data limit exceeds the supported range".to_owned())
    })?;
    let mut decoder = Decompress::new(true);
    let mut output = Vec::with_capacity(maximum.min(64 * 1024));
    let mut chunk = [0_u8; 8192];
    loop {
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let input_offset = usize::try_from(before_in).map_err(|_| {
            ReadFailure::Malformed("Compressed stream cursor exceeds the host range".to_owned())
        })?;
        let remaining_input = input.get(input_offset..).ok_or_else(|| {
            ReadFailure::Malformed("Compressed stream cursor exceeds its input".to_owned())
        })?;
        let status = decoder
            .decompress(remaining_input, &mut chunk, FlushDecompress::Finish)
            .map_err(|_| {
                ReadFailure::Malformed(
                    "Dependency section is not a complete zlib stream".to_owned(),
                )
            })?;
        let produced_bytes = decoder.total_out().checked_sub(before_out).ok_or_else(|| {
            ReadFailure::Malformed("Inflated stream output count moved backwards".to_owned())
        })?;
        let produced = usize::try_from(produced_bytes).map_err(|_| {
            ReadFailure::Resource(
                ResourceKind::Memory,
                "Inflated dependency JSON exceeds the size limit".to_owned(),
                "maximum_uncompressed_bytes",
                maximum_bytes,
            )
        })?;
        let remaining_output = maximum.checked_sub(output.len()).ok_or_else(|| {
            ReadFailure::Malformed("Inflated output already exceeds its size limit".to_owned())
        })?;
        if produced > remaining_output {
            return Err(ReadFailure::Resource(
                ResourceKind::Memory,
                "Inflated dependency JSON exceeds the size limit".to_owned(),
                "maximum_uncompressed_bytes",
                maximum_bytes,
            ));
        }
        output.extend_from_slice(
            chunk
                .get(..produced)
                .ok_or_else(|| ReadFailure::Malformed("Invalid zlib output length".to_owned()))?,
        );
        if status == Status::StreamEnd {
            break;
        }
        if decoder.total_in() == before_in && decoder.total_out() == before_out {
            return Err(ReadFailure::Malformed(
                "Dependency section is not a complete zlib stream".to_owned(),
            ));
        }
        if output.len() >= maximum && status != Status::StreamEnd {
            return Err(ReadFailure::Resource(
                ResourceKind::Memory,
                "Inflated dependency JSON exceeds the size limit".to_owned(),
                "maximum_uncompressed_bytes",
                maximum_bytes,
            ));
        }
    }
    let consumed = usize::try_from(decoder.total_in()).map_err(|_| {
        ReadFailure::Malformed("Compressed stream length is not addressable".to_owned())
    })?;
    Ok((output, consumed))
}

fn admit_graph_expansion(packages: &[Value]) -> Result<(), ReadFailure> {
    let mut estimate = packages
        .len()
        .saturating_mul(97)
        .saturating_add(packages.len().saturating_sub(1));
    let mut edge_count = 0_usize;
    let check = |projected_bytes: usize, projected_edges: usize| -> Result<(), ReadFailure> {
        let edges = projected_edges
            .saturating_mul(29)
            .saturating_add(projected_edges.saturating_sub(1));
        if projected_bytes.saturating_add(edges) > MAX_INSPECT_RUST_BINARY_OUTPUT_BYTES {
            return Err(ReadFailure::Resource(
                ResourceKind::Transport,
                "Dependency graph exceeds the complete report byte budget before expansion"
                    .to_owned(),
                "maximum_output_bytes",
                MAX_INSPECT_RUST_BINARY_OUTPUT_BYTES as u64,
            ));
        }
        Ok(())
    };
    check(estimate, edge_count)?;
    for package in packages {
        if let Some(object) = package.as_object() {
            if let Some(features) = object.get("features").and_then(Value::as_array) {
                estimate = estimate.saturating_add(
                    serde_json::to_vec(features)
                        .map_or(MAX_INSPECT_RUST_BINARY_OUTPUT_BYTES, |bytes| bytes.len())
                        .saturating_sub(2),
                );
                check(estimate, edge_count)?;
            }
            if let Some(dependencies) = object.get("dependencies").and_then(Value::as_array) {
                edge_count = edge_count.saturating_add(dependencies.len());
                estimate =
                    estimate.saturating_add(dependencies.len().saturating_mul(2).saturating_sub(1));
                check(estimate, edge_count)?;
            }
        }
    }
    Ok(())
}

fn reject_depth_and_duplicate_keys(text: &str) -> Result<(), ReadFailure> {
    #[derive(Default)]
    struct Frame {
        object: bool,
        expect_key: bool,
        keys: HashSet<String>,
    }
    let bytes = text.as_bytes();
    let mut frames: Vec<Frame> = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'"' => {
                let start = cursor;
                cursor += 1;
                let mut escaped = false;
                while cursor < bytes.len() {
                    let byte = bytes[cursor];
                    cursor += 1;
                    if escaped {
                        escaped = false;
                    } else if byte == b'\\' {
                        escaped = true;
                    } else if byte == b'"' {
                        break;
                    }
                }
                if let Some(frame) = frames
                    .last_mut()
                    .filter(|frame| frame.object && frame.expect_key)
                {
                    let key: String =
                        serde_json::from_slice(&bytes[start..cursor]).map_err(|_| {
                            ReadFailure::Malformed("Dependency section JSON is invalid".to_owned())
                        })?;
                    if !frame.keys.insert(key.clone()) {
                        return Err(ReadFailure::Malformed(format!(
                            "Dependency JSON contains duplicate field {key:?}"
                        )));
                    }
                    frame.expect_key = false;
                }
            }
            b'{' => {
                frames.push(Frame {
                    object: true,
                    expect_key: true,
                    keys: HashSet::new(),
                });
                if frames.len() > JSON_DEPTH {
                    return Err(ReadFailure::Malformed(
                        "Dependency JSON nesting exceeds 32 levels".to_owned(),
                    ));
                }
                cursor += 1;
            }
            b'[' => {
                frames.push(Frame::default());
                if frames.len() > JSON_DEPTH {
                    return Err(ReadFailure::Malformed(
                        "Dependency JSON nesting exceeds 32 levels".to_owned(),
                    ));
                }
                cursor += 1;
            }
            b'}' | b']' => {
                frames.pop();
                cursor += 1;
            }
            b',' => {
                if let Some(frame) = frames.last_mut().filter(|frame| frame.object) {
                    frame.expect_key = true;
                }
                cursor += 1;
            }
            _ => cursor += 1,
        }
    }
    Ok(())
}

fn reject_keys(
    object: &Map<String, Value>,
    allowed: &[&str],
    message: &str,
) -> Result<(), ReadFailure> {
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(ReadFailure::Malformed(message.to_owned()));
    }
    Ok(())
}
fn optional_u32(value: Option<&Value>, message: &str) -> Result<Option<u32>, ReadFailure> {
    match value {
        None => Ok(None),
        Some(raw_value) => {
            let integer = nonnegative_safe_integer(raw_value)
                .ok_or_else(|| ReadFailure::Malformed(message.to_owned()))?;
            let integer_u32 =
                u32::try_from(integer).map_err(|_| ReadFailure::Malformed(message.to_owned()))?;
            Ok(Some(integer_u32))
        }
    }
}

fn nonnegative_safe_integer(value: &Value) -> Option<u64> {
    const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
    const MAX_SAFE_INTEGER_U64: u64 = 9_007_199_254_740_991;
    const FRACTION_MASK: u64 = (1_u64 << 52) - 1;
    const HIDDEN_BIT: u64 = 1_u64 << 52;

    let number = value.as_f64()?;
    if !number.is_finite() || number < 0.0 || number.fract() != 0.0 || number > MAX_SAFE_INTEGER {
        return None;
    }
    let bits = number.to_bits();
    let exponent_field = (bits >> 52) & 0x7ff;
    let significand_fraction = bits & FRACTION_MASK;
    if exponent_field == 0 {
        return (significand_fraction == 0).then_some(0);
    }
    let exponent = exponent_field.checked_sub(1023)?;
    if exponent > 52 {
        return None;
    }
    let fractional_bits = match u32::try_from(52 - exponent) {
        Ok(fractional_bits) => fractional_bits,
        Err(_) => return None,
    };
    let significand = HIDDEN_BIT | significand_fraction;
    let fractional_mask = if fractional_bits == 0 {
        0
    } else {
        (1_u64 << fractional_bits) - 1
    };
    if significand & fractional_mask != 0 {
        return None;
    }
    let integer = significand >> fractional_bits;
    (integer <= MAX_SAFE_INTEGER_U64).then_some(integer)
}

fn rustc_commit(
    bytes: &[u8],
    source_ranges: &[Range<usize>],
) -> Result<Option<RustcCommit>, ReadFailure> {
    let mut ranges = source_ranges.to_vec();
    ranges.sort_by_key(|range| range.start);
    let mut merged: Vec<Range<usize>> = Vec::new();
    for range in ranges {
        if range.start >= range.end {
            continue;
        }
        if let Some(last) = merged.last_mut().filter(|last| range.start <= last.end) {
            last.end = last.end.max(range.end);
        } else {
            merged.push(range);
        }
    }
    let mut seen = HashSet::new();
    let mut hashes = Vec::new();
    for range in merged {
        let region = bytes.get(range.clone()).ok_or_else(|| {
            ReadFailure::Malformed("Read-only data range extends beyond the file".to_owned())
        })?;
        let mut cursor = 0;
        while let Some(relative) = region
            .get(cursor..)
            .and_then(|tail| find_subslice(tail, RUSTC_PREFIX))
        {
            let at = cursor + relative;
            let start = at + RUSTC_PREFIX.len();
            let end = start.saturating_add(40);
            let hash_candidate = region.get(start..end);
            if let Some(hash_bytes) = hash_candidate.filter(|candidate_hash| {
                candidate_hash
                    .iter()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
                    && region.get(end) == Some(&b'/')
            }) {
                let text = std::str::from_utf8(hash_bytes)
                    .map_err(|_| ReadFailure::Malformed("rustc hash is not ASCII".to_owned()))?
                    .to_owned();
                if seen.insert(text.clone()) {
                    if hashes.len() >= MAX_RUSTC_HASHES {
                        return Err(ReadFailure::Resource(
                            ResourceKind::Capacity,
                            "Read-only data contains more than 64 distinct rustc commit paths"
                                .to_owned(),
                            "maximum_rustc_hashes",
                            MAX_RUSTC_HASHES as u64,
                        ));
                    }
                    hashes.push(RustcHashEvidence {
                        hash: text,
                        file_offset: range.start + at,
                    });
                }
            }
            cursor = at + 1;
        }
    }
    Ok((!hashes.is_empty()).then_some(RustcCommit {
        evidence_kind: "inferred".to_owned(),
        hashes,
    }))
}
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
fn checked_range(length: usize, offset: usize, size: usize) -> Option<Range<usize>> {
    let end = offset.checked_add(size)?;
    (end <= length).then_some(offset..end)
}
fn read_u32_as_usize(
    bytes: &[u8],
    at: usize,
    little: bool,
    label: &str,
) -> Result<usize, ReadFailure> {
    usize::try_from(read_u32(bytes, at, little)?)
        .map_err(|_| ReadFailure::Malformed(format!("{label} exceeds the addressable range")))
}

fn read_u32(bytes: &[u8], at: usize, little: bool) -> Result<u32, ReadFailure> {
    let end = at
        .checked_add(4)
        .ok_or_else(|| ReadFailure::Malformed("Integer offset overflows".to_owned()))?;
    let raw = bytes
        .get(at..end)
        .and_then(|slice| slice.first_chunk::<4>())
        .copied()
        .ok_or_else(|| ReadFailure::Malformed("Native image structure is truncated".to_owned()))?;
    Ok(if little {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}
fn read_u64(bytes: &[u8], at: usize, little: bool) -> Result<u64, ReadFailure> {
    let end = at
        .checked_add(8)
        .ok_or_else(|| ReadFailure::Malformed("Integer offset overflows".to_owned()))?;
    let raw = bytes
        .get(at..end)
        .and_then(|slice| slice.first_chunk::<8>())
        .copied()
        .ok_or_else(|| ReadFailure::Malformed("Native image structure is truncated".to_owned()))?;
    Ok(if little {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    })
}

fn limitations(
    facts: &ImageFacts,
    metadata: Option<&RustAuditableMetadata>,
    rustc: Option<&RustcCommit>,
) -> Vec<String> {
    let mut result = vec![
        "Embedded dependency metadata is file content. It does not authenticate package names, versions, sources, or the compiler that produced the binary.".to_owned(),
        "Only the .dep-v0 dependency section and read-only compiler path strings are inspected. Functions, types, and runtime behavior are not recovered.".to_owned(),
        "Resource guards bound the selected file to 256 MiB, the compressed dependency stream to 1 MiB, inflated JSON to the smaller of 8 MiB and 64 times consumed compressed bytes, and the complete report to 8 MiB.".to_owned(),
    ];
    if let Some(reason) = &facts.names_limitation {
        result.push(reason.clone());
    }
    if metadata.is_none() {
        result.push(if facts.names_limitation.is_some() { "The presence of .dep-v0 could not be determined because section names are unavailable." } else { "No .dep-v0 section was found. Absence of .dep-v0 does not mean the binary has no dependencies." }.to_owned());
    }
    if let Some(version) = metadata.and_then(|metadata_entry| metadata_entry.format_version)
        && ![0, 1, 8].contains(&version)
    {
        let preceding = [0_u32, 1, 8]
            .into_iter()
            .filter(|known| *known < version)
            .max()
            .unwrap_or(0);
        result.push(format!("cargo-auditable format revision {version} is unknown. Its schema directs readers to interpret it using the highest known preceding revision ({preceding}); this specific revision has not been independently verified."));
    }
    if metadata.is_some_and(|metadata_entry| {
        metadata_entry
            .packages
            .iter()
            .any(|package| package.kind.is_none())
    }) {
        result.push("An omitted package kind is left null. The embedded format treats an omitted kind as runtime, and that default was not stored in the section.".to_owned());
    }
    if metadata.is_some_and(|metadata_entry| !metadata_entry.cyclic_dependency_indices.is_empty()) {
        result.push(
            "Dependency indices contain a cycle. The cycle is reported and was not traversed."
                .to_owned(),
        );
    }
    match rustc {
        None => result.push("No /rustc/<40-hex>/ path was found in read-only data, so a rustc commit hash is unknown.".to_owned()),
        Some(commit) if commit.hashes.len() == 1 => result.push("The rustc commit hash is inferred from a /rustc/<40-hex>/ path in read-only data. It does not by itself prove which compiler produced the binary.".to_owned()),
        Some(_) => result.push("Read-only data contains more than one /rustc/<40-hex>/ path, so a single rustc commit is unknown.".to_owned()),
    }
    result
}
