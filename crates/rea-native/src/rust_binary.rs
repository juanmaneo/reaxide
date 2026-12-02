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
            if let Some(metadata) = &mut metadata {
                metadata.file_offset = metadata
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
        let stored = if section.virtual_size == 0 {
            raw_size
        } else {
            raw_size.min(section.virtual_size as usize)
        };
        let range = checked_range(bytes.len(), offset, stored);
        let file_backed = stored > 0 && range.is_some();
        let read_only = file_backed
            && section.characteristics & PE_SCN_MEM_READ != 0
            && section.characteristics & (PE_SCN_MEM_WRITE | PE_SCN_MEM_EXECUTE) == 0
            && section.characteristics & PE_SCN_CNT_INITIALIZED_DATA != 0;
        if read_only && let Some(range) = range {
            read_only_ranges.push(range);
        }
        let aligned_padding = image.file_alignment > 0
            && raw_size > 0
            && raw_size.is_multiple_of(image.file_alignment as usize);
        sections.push(ImageSection {
            name: Some(section.name.clone()),
            offset,
            stored_size: stored,
            compressed: false,
            file_backed,
            pe_alignment: (section.virtual_size == 0 && aligned_padding)
                .then_some(image.file_alignment as usize),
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
    let ncmds = read_u32(bytes, 16, little)? as usize;
    let command_bytes = read_u32(bytes, 20, little)? as usize;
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
        let cmdsize = read_u32(
            bytes,
            cursor.checked_add(4).ok_or_else(|| {
                ReadFailure::Malformed("Mach-O command offset overflows".to_owned())
            })?,
            little,
        )? as usize;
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
                    read_u32(bytes, cursor + 64, little)? as usize,
                )
            } else {
                (
                    u64::from(read_u32(bytes, cursor + 24, little)?),
                    u64::from(read_u32(bytes, cursor + 28, little)?),
                    u64::from(read_u32(bytes, cursor + 32, little)?),
                    u64::from(read_u32(bytes, cursor + 36, little)?),
                    read_u32(bytes, cursor + 44, little)?,
                    read_u32(bytes, cursor + 48, little)? as usize,
                )
            };
            let section_table = nsects
                .checked_mul(section_size)
                .and_then(|size| base.checked_add(size))
                .filter(|size| *size <= cmdsize)
                .ok_or_else(|| {
                    ReadFailure::Malformed(
                        "Mach-O section table exceeds its segment command".to_owned(),
                    )
                })?;
            let _ = section_table;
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
                let (addr, size, offset, flags) = if wide {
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
                let size = usize::try_from(size).map_err(|_| {
                    ReadFailure::Malformed("Mach-O section size is not addressable".to_owned())
                })?;
                let offset = usize::try_from(offset).map_err(|_| {
                    ReadFailure::Malformed("Mach-O section offset is not addressable".to_owned())
                })?;
                let zero_fill = matches!(flags & 0xff, 1 | 12 | 18);
                let address_delta = addr.checked_sub(vmaddr);
                let file_delta = u64::try_from(offset)
                    .ok()
                    .and_then(|section_offset| section_offset.checked_sub(fileoff));
                let section_size = u64::try_from(size).ok();
                let in_segment_memory =
                    address_delta
                        .zip(section_size)
                        .is_some_and(|(delta, section_size)| {
                            delta <= vmsize && section_size <= vmsize.saturating_sub(delta)
                        });
                let in_segment_file =
                    file_delta
                        .zip(section_size)
                        .is_some_and(|(delta, section_size)| {
                            delta <= filesize && section_size <= filesize.saturating_sub(delta)
                        });
                let range = (!zero_fill && in_segment_memory && in_segment_file)
                    .then(|| checked_range(bytes.len(), offset, size))
                    .flatten();
                let file_backed = range.is_some();
                let read_only = file_backed
                    && initprot & 1 != 0
                    && initprot & 2 == 0
                    && flags & MACHO_SECTION_READ_ONLY_EXCLUSIONS == 0;
                if read_only && let Some(range) = range {
                    read_only_ranges.push(range);
                }
                let name = format!("{},{}", segname, sectname);
                sections.push(ImageSection {
                    name: Some(name),
                    offset,
                    stored_size: size,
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
    let name_end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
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
    let value: Value = serde_json::from_str(text)
        .map_err(|_| ReadFailure::Malformed("Dependency section JSON is invalid".to_owned()))?;
    let document = value.as_object().ok_or_else(|| {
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
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .ok_or_else(malformed)
        };
        let name = nonempty("name")?;
        let version = nonempty("version")?;
        let source = nonempty("source")?;
        let kind = match object.get("kind") {
            None => None,
            Some(Value::String(value)) if value == "runtime" => Some(RustPackageKind::Runtime),
            Some(Value::String(value)) if value == "build" => Some(RustPackageKind::Build),
            _ => return Err(malformed()),
        };
        let dependencies = match object.get("dependencies") {
            None => Vec::new(),
            Some(Value::Array(values)) => values
                .iter()
                .map(|value| {
                    nonnegative_safe_integer(value)
                        .and_then(|index| usize::try_from(index).ok())
                        .ok_or_else(malformed)
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(malformed()),
        };
        let features = match object.get("features") {
            None => None,
            Some(Value::Array(values)) => Some(
                values
                    .iter()
                    .map(|value| {
                        value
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
            Some(Value::Bool(value)) => *value,
            _ => return Err(malformed()),
        };
        if root {
            roots.push(index);
        }
        packages.push(RustPackage {
            name,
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
    let mut decoder = Decompress::new(true);
    let mut output = Vec::with_capacity(maximum.min(64 * 1024));
    let mut chunk = [0_u8; 8192];
    loop {
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let status = decoder
            .decompress(
                input
                    .get(usize::try_from(before_in).unwrap_or(usize::MAX)..)
                    .unwrap_or(&[]),
                &mut chunk,
                FlushDecompress::Finish,
            )
            .map_err(|_| {
                ReadFailure::Malformed(
                    "Dependency section is not a complete zlib stream".to_owned(),
                )
            })?;
        let produced =
            usize::try_from(decoder.total_out().saturating_sub(before_out)).unwrap_or(usize::MAX);
        if produced > maximum.saturating_sub(output.len()) {
            return Err(ReadFailure::Resource(
                ResourceKind::Memory,
                "Inflated dependency JSON exceeds the size limit".to_owned(),
                "maximum_uncompressed_bytes",
                maximum as u64,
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
                maximum as u64,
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
    let check = |estimate: usize, edge_count: usize| -> Result<(), ReadFailure> {
        let edges = edge_count
            .saturating_mul(29)
            .saturating_add(edge_count.saturating_sub(1));
        if estimate.saturating_add(edges) > MAX_INSPECT_RUST_BINARY_OUTPUT_BYTES {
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
        Some(value) => nonnegative_safe_integer(value)
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| ReadFailure::Malformed(message.to_owned())),
    }
}

fn nonnegative_safe_integer(value: &Value) -> Option<u64> {
    const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

    let number = value.as_f64()?;
    (number.is_finite() && number >= 0.0 && number.fract() == 0.0 && number <= MAX_SAFE_INTEGER)
        .then_some(number as u64)
}

fn rustc_commit(bytes: &[u8], ranges: &[Range<usize>]) -> Result<Option<RustcCommit>, ReadFailure> {
    let mut ranges = ranges.to_vec();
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
            let hash = region.get(start..end);
            if let Some(hash) = hash.filter(|hash| {
                hash.iter()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
                    && region.get(end) == Some(&b'/')
            }) {
                let text = std::str::from_utf8(hash)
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
fn read_u32(bytes: &[u8], at: usize, little: bool) -> Result<u32, ReadFailure> {
    let raw: [u8; 4] = bytes
        .get(
            at..at
                .checked_add(4)
                .ok_or_else(|| ReadFailure::Malformed("Integer offset overflows".to_owned()))?,
        )
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| ReadFailure::Malformed("Native image structure is truncated".to_owned()))?;
    Ok(if little {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}
fn read_u64(bytes: &[u8], at: usize, little: bool) -> Result<u64, ReadFailure> {
    let raw: [u8; 8] = bytes
        .get(
            at..at
                .checked_add(8)
                .ok_or_else(|| ReadFailure::Malformed("Integer offset overflows".to_owned()))?,
        )
        .and_then(|slice| slice.try_into().ok())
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
    if let Some(version) = metadata.and_then(|metadata| metadata.format_version)
        && ![0, 1, 8].contains(&version)
    {
        let preceding = [0_u32, 1, 8]
            .into_iter()
            .filter(|known| *known < version)
            .max()
            .unwrap_or(0);
        result.push(format!("cargo-auditable format revision {version} is unknown. Its schema directs readers to interpret it using the highest known preceding revision ({preceding}); this specific revision has not been independently verified."));
    }
    if metadata.is_some_and(|metadata| {
        metadata
            .packages
            .iter()
            .any(|package| package.kind.is_none())
    }) {
        result.push("An omitted package kind is left null. The embedded format treats an omitted kind as runtime, and that default was not stored in the section.".to_owned());
    }
    if metadata.is_some_and(|metadata| !metadata.cyclic_dependency_indices.is_empty()) {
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

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    const ELF_SHT_NOBITS: u32 = 8;

    fn compressed(json: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(json).expect("fixture write");
        encoder.finish().expect("fixture finish")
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

    fn elf_section_fixture(section_type: u32, flags: u64, named: bool) -> Vec<u8> {
        let mut bytes = vec![0; 4096];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut bytes, 16, 2);
        put16(&mut bytes, 18, 62);
        put32(&mut bytes, 20, 1);
        put64(&mut bytes, 32, 128);
        put64(&mut bytes, 40, 256);
        put16(&mut bytes, 52, 64);
        put16(&mut bytes, 54, 56);
        put16(&mut bytes, 56, 1);
        put16(&mut bytes, 58, 64);
        put16(&mut bytes, 60, 3);
        put16(&mut bytes, 62, 1);

        put32(&mut bytes, 128, 1);
        put32(&mut bytes, 132, 6);
        put64(&mut bytes, 144, 0x400000);
        let file_size = bytes.len() as u64;
        put64(&mut bytes, 160, file_size);
        put64(&mut bytes, 168, file_size);
        put64(&mut bytes, 176, 0x1000);

        let names = b"\0.shstrtab\0.rodata\0";
        put32(&mut bytes, 320, 1);
        put32(&mut bytes, 324, 3);
        put64(&mut bytes, 344, 768);
        put64(&mut bytes, 352, names.len() as u64);
        bytes[768..768 + names.len()].copy_from_slice(names);

        let section = 384;
        put32(&mut bytes, section, if named { 11 } else { 0 });
        put32(&mut bytes, section + 4, section_type);
        put64(&mut bytes, section + 8, flags);
        put64(&mut bytes, section + 16, 0x400800);
        put64(&mut bytes, section + 24, 2048);
        let rustc_path = b"/rustc/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/library/core";
        put64(&mut bytes, section + 32, rustc_path.len() as u64);
        put64(&mut bytes, section + 48, 1);
        bytes[2048..2048 + rustc_path.len()].copy_from_slice(rustc_path);
        bytes
    }

    fn pe_section_fixture(
        payload: &[u8],
        virtual_size: u32,
        raw_size: u32,
        file_alignment: u32,
    ) -> Vec<u8> {
        let raw_offset = 512;
        let mut bytes = vec![0; raw_offset + raw_size as usize];
        bytes[..2].copy_from_slice(b"MZ");
        put32(&mut bytes, 60, 128);
        bytes[128..132].copy_from_slice(b"PE\0\0");
        put16(&mut bytes, 132, 0x8664);
        put16(&mut bytes, 134, 1);
        put16(&mut bytes, 148, 112);
        put16(&mut bytes, 152, 0x20b);
        put64(&mut bytes, 176, 0x140000000);
        put32(&mut bytes, 184, 0x1000);
        put32(&mut bytes, 188, file_alignment);
        put32(&mut bytes, 212, 512);
        put32(&mut bytes, 260, 0);

        let section = 264;
        bytes[section..section + 7].copy_from_slice(b".dep-v0");
        put32(&mut bytes, section + 8, virtual_size);
        put32(&mut bytes, section + 12, 0x1000);
        put32(&mut bytes, section + 16, raw_size);
        put32(&mut bytes, section + 20, raw_offset as u32);
        put32(
            &mut bytes,
            section + 36,
            PE_SCN_MEM_READ | PE_SCN_CNT_INITIALIZED_DATA,
        );
        bytes[raw_offset..raw_offset + payload.len()].copy_from_slice(payload);
        bytes
    }

    fn macho_section_fixture(cpu: u32, section_size: u64) -> Vec<u8> {
        let mut bytes = vec![0; 2048];
        put32(&mut bytes, 0, 0xfeedfacf);
        put32(&mut bytes, 4, cpu);
        put32(&mut bytes, 16, 1);
        put32(&mut bytes, 20, 152);

        let command = 32;
        put32(&mut bytes, command, MACHO_LC_SEGMENT_64);
        put32(&mut bytes, command + 4, 152);
        bytes[command + 8..command + 14].copy_from_slice(b"__TEXT");
        put64(&mut bytes, command + 24, 0x100000000);
        put64(&mut bytes, command + 32, 0x1000);
        put64(&mut bytes, command + 40, 512);
        put64(&mut bytes, command + 48, 1024);
        put32(&mut bytes, command + 56, 5);
        put32(&mut bytes, command + 60, 5);
        put32(&mut bytes, command + 64, 1);

        let section = command + 72;
        bytes[section..section + 9].copy_from_slice(b"__cstring");
        bytes[section + 16..section + 22].copy_from_slice(b"__TEXT");
        put64(&mut bytes, section + 32, 0x100000000);
        put64(&mut bytes, section + 40, section_size);
        put32(&mut bytes, section + 48, 512);
        bytes
    }

    #[test]
    fn parses_defaulted_packages_and_graph_edges() {
        let json = br#"{"format":8,"packages":[{"name":"app","version":"1","source":"registry","root":true,"dependencies":[1]},{"name":"lib","version":"2","source":"git","kind":"build","features":["a"]}]}"#;
        let zlib = compressed(json);
        let metadata = parse_dependency_section(".dep-v0", 32, &zlib, None)
            .unwrap()
            .unwrap();
        assert_eq!(metadata.root_package_index, Some(0));
        assert_eq!(metadata.packages[0].kind, None);
        assert_eq!(metadata.packages[0].features, None);
        assert_eq!(metadata.packages[1].dependencies, Vec::<usize>::new());
        assert_eq!(
            metadata.dependency_edges,
            [RustDependencyEdge {
                from_index: 0,
                to_index: 1
            }]
        );
        assert_eq!(metadata.format_version, Some(8));
    }

    #[test]
    fn scans_named_unnamed_and_name_unavailable_elf_read_only_sections() {
        let rustc_path = b"/rustc/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/library/core";
        for (named, expected_name) in [(true, Some(".rodata")), (false, Some(""))] {
            let bytes = elf_section_fixture(ELF_SHT_PROGBITS, ELF_SHF_ALLOC, named);
            let facts = elf_facts(&bytes).unwrap();
            assert_eq!(facts.sections[2].name.as_deref(), expected_name);
            assert_eq!(facts.read_only_ranges.len(), 1);
            assert_eq!(facts.read_only_ranges[0], 2048..2048 + rustc_path.len());
            assert_eq!(
                rustc_commit(&bytes, &facts.read_only_ranges)
                    .unwrap()
                    .unwrap()
                    .hashes[0]
                    .file_offset,
                2048
            );
        }

        let mut unavailable = elf_section_fixture(ELF_SHT_PROGBITS, ELF_SHF_ALLOC, true);
        put16(&mut unavailable, 62, 0);
        let facts = elf_facts(&unavailable).unwrap();
        assert_eq!(facts.sections[2].name, None);
        assert_eq!(
            rustc_commit(&unavailable, &facts.read_only_ranges)
                .unwrap()
                .unwrap()
                .hashes[0]
                .file_offset,
            2048
        );
    }

    #[test]
    fn excludes_non_read_only_and_unavailable_elf_section_ranges() {
        for (section_type, flags) in [
            (ELF_SHT_PROGBITS, ELF_SHF_ALLOC | ELF_SHF_WRITE),
            (ELF_SHT_PROGBITS, ELF_SHF_ALLOC | ELF_SHF_EXECINSTR),
            (ELF_SHT_PROGBITS, 0),
            (ELF_SHT_NOBITS, ELF_SHF_ALLOC),
            (0, ELF_SHF_ALLOC),
        ] {
            let bytes = elf_section_fixture(section_type, flags, false);
            let facts = elf_facts(&bytes).unwrap();
            assert!(facts.read_only_ranges.is_empty());
            assert!(
                rustc_commit(&bytes, &facts.read_only_ranges)
                    .unwrap()
                    .is_none()
            );
        }

        let mut bytes = elf_section_fixture(ELF_SHT_PROGBITS, ELF_SHF_ALLOC, false);
        let file_size = bytes.len() as u64;
        put64(&mut bytes, 384 + 32, file_size);
        let facts = elf_facts(&bytes).unwrap();
        assert!(facts.read_only_ranges.is_empty());
        assert!(
            rustc_commit(&bytes, &facts.read_only_ranges)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn scans_only_read_only_macho_section_bytes_and_maps_architectures() {
        let rustc_path = b"/rustc/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/library/core";
        let mut bytes = macho_section_fixture(0x0200_000c, rustc_path.len() as u64);
        bytes[512..512 + rustc_path.len()].copy_from_slice(rustc_path);
        let facts = macho_facts(&bytes).unwrap();
        assert_eq!(facts.architecture, "arm64_32");
        assert_eq!(facts.read_only_ranges.len(), 1);
        assert_eq!(facts.read_only_ranges[0], 512..512 + rustc_path.len());
        assert_eq!(
            rustc_commit(&bytes, &facts.read_only_ranges)
                .unwrap()
                .unwrap()
                .hashes[0]
                .file_offset,
            512
        );

        let mut decoy = macho_section_fixture(7, 16);
        decoy[512 + 100..512 + 100 + rustc_path.len()].copy_from_slice(rustc_path);
        let facts = macho_facts(&decoy).unwrap();
        assert_eq!(facts.architecture, "386");
        assert!(
            rustc_commit(&decoy, &facts.read_only_ranges)
                .unwrap()
                .is_none()
        );
        assert_eq!(macho_architecture(0x0100_0007), "amd64");
    }

    #[test]
    fn handles_pe_file_alignment_padding_like_the_oracle() {
        let payload = compressed(br#"{"packages":[]}"#);
        let raw = 512;

        let nonzero_virtual_size = pe_section_fixture(&payload, payload.len() as u32, raw, raw);
        let facts = pe_facts(&nonzero_virtual_size).unwrap();
        let metadata = dependency_metadata(&nonzero_virtual_size, &facts)
            .unwrap()
            .unwrap();
        assert_eq!(metadata.section_bytes, payload.len());
        assert_eq!(metadata.compressed_bytes, payload.len());

        let zero_virtual_size = pe_section_fixture(&payload, 0, raw, raw);
        let facts = pe_facts(&zero_virtual_size).unwrap();
        let metadata = dependency_metadata(&zero_virtual_size, &facts)
            .unwrap()
            .unwrap();
        assert_eq!(metadata.section_bytes, raw as usize);
        assert_eq!(metadata.compressed_bytes, payload.len());

        let mut junk = zero_virtual_size;
        junk[512 + payload.len()] = 1;
        let facts = pe_facts(&junk).unwrap();
        assert!(dependency_metadata(&junk, &facts).is_err());
    }

    #[test]
    fn parses_json_integer_numbers_with_decimal_and_exponent_notation() {
        let metadata = parse_dependency_section(
            ".dep-v0",
            0,
            &compressed(
                br#"{"format":8.0,"packages":[{"name":"a","version":"1","source":"s","dependencies":[1.0,1e0]},{"name":"b","version":"1","source":"s"}]}"#,
            ),
            None,
        )
        .unwrap()
        .unwrap();

        assert_eq!(metadata.format_version, Some(8));
        assert_eq!(metadata.packages[0].dependencies, [1, 1]);
    }

    #[test]
    fn rejects_fractional_negative_unsafe_and_out_of_range_json_integers() {
        for payload in [
            br#"{"packages":[{"name":"a","version":"1","source":"s","dependencies":[1.5]},{"name":"b","version":"1","source":"s"}]}"#.as_slice(),
            br#"{"packages":[{"name":"a","version":"1","source":"s","dependencies":[-1]}]}"#.as_slice(),
            br#"{"packages":[{"name":"a","version":"1","source":"s","dependencies":[9007199254740992]}]}"#.as_slice(),
            br#"{"format":4294967296.0,"packages":[]}"#.as_slice(),
        ] {
            assert!(parse_dependency_section(".dep-v0", 0, &compressed(payload), None).is_err());
        }
    }

    #[test]
    fn rejects_duplicate_fields_trailing_zlib_bytes_and_unknown_package_fields() {
        for payload in [
            br#"{"packages":[],"packages":[]}"#.as_slice(),
            br#"{"packages":[{"name":"x","name":"y","version":"1","source":"s"}]}"#.as_slice(),
        ] {
            assert!(parse_dependency_section(".dep-v0", 0, &compressed(payload), None).is_err());
        }
        let mut trailing = compressed(br#"{"packages":[]}"#);
        trailing.push(1);
        assert!(parse_dependency_section(".dep-v0", 0, &trailing, None).is_err());
        let unknown =
            compressed(br#"{"packages":[{"name":"x","version":"1","source":"s","extra":true}]}"#);
        assert!(parse_dependency_section(".dep-v0", 0, &unknown, None).is_err());
    }

    #[test]
    fn reports_depth_limit_and_dependency_cycles() {
        let deep = format!(
            "{{\"packages\":[],\"x\":{}}}",
            "[".repeat(32) + "0" + &"]".repeat(32)
        );
        assert!(
            parse_dependency_section(".dep-v0", 0, &compressed(deep.as_bytes()), None).is_err()
        );
        let cyclic = compressed(
            br#"{"packages":[{"name":"a","version":"1","source":"s","dependencies":[0]}]}"#,
        );
        assert_eq!(
            parse_dependency_section(".dep-v0", 0, &cyclic, None)
                .unwrap()
                .unwrap()
                .cyclic_dependency_indices,
            [0]
        );
    }
}
