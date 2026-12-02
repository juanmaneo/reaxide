//! Bounded, execution-free PE32/PE32+ resource-tree decoding.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, Write};

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_resources::{
    InspectPeResourcesInput, PE_RESOURCE_METADATA_BYTES, PeResource, PeResourceCoverage,
    PeResourceCoverageStatus, PeResourceDirectory, PeResourceDirectoryLocation,
    PeResourceIconGroup, PeResourceIconImage, PeResourceIdentity, PeResourcePayload,
    PeResourceRange, PeResources, pe_resource_limitations,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

const RESOURCE_DIRECTORY_BYTES: usize = 16;
const RESOURCE_ENTRY_BYTES: usize = 8;
const RESOURCE_NAME_PREFIX_BYTES: usize = 2;
const RESOURCE_DATA_ENTRY_BYTES: usize = 16;
const RESOURCE_DIRECTORY_INDEX: usize = 2;

/// Failure encountered while parsing a PE resource tree.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PeResourcesFailure {
    /// A declared PE structure or resource-tree fact is malformed.
    #[error("{0}")]
    Malformed(String),
    /// The selected image is not a supported PE32/PE32+ image.
    #[error("{0}")]
    Unsupported(String),
    /// A caller or fixed parser budget was exhausted.
    #[error("{message}")]
    Limit {
        /// The exhausted resource.
        limit: PeResourcesLimit,
        /// The applicable allowance.
        allowance: u64,
        /// Caller-facing explanation.
        message: String,
    },
    /// The caller cancelled parsing.
    #[error("PE resource parsing was cancelled")]
    Cancelled,
}

/// Resource budgets that may reject a PE resource inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeResourcesLimit {
    /// Resource-directory entry count.
    Entries,
    /// Complete-result metadata size.
    Metadata,
}

/// Parse a stable-read PE artifact into a complete resource-tree inventory.
pub fn parse_pe_resources(
    bytes: &[u8],
    artifact: InspectedArtifact,
    input: &InspectPeResourcesInput,
    signal: &CancellationSignal,
) -> Result<PeResources, PeResourcesFailure> {
    ensure_active(signal)?;
    let layout = ResourceLayout::new(bytes)?;
    let rva = layout.resource_rva;
    let size = layout.resource_size;
    if (rva == 0) != (size == 0) {
        return malformed("Inconsistent PE resource directory RVA/size.");
    }

    let root_offset = if size == 0 { 0 } else { layout.map(rva, size)? };
    let directory = if size == 0 {
        None
    } else {
        Some(PeResourceDirectoryLocation {
            rva,
            location: range(root_offset, size)?,
            data_directory_location: range(layout.directory_offset, 8)?,
        })
    };
    let mut parser = ResourceParser {
        bytes,
        input,
        signal,
        layout: &layout,
        directories: Vec::new(),
        resources: Vec::new(),
        occupied: Vec::new(),
        names: HashMap::new(),
        examined: 0,
        metadata_bytes: 0,
        decoded_name_reservation: 0,
    };
    if size > 0 {
        parser.visit(0, Vec::new(), Vec::new(), &mut Vec::new())?;
    }
    parser.reject_overlapping_ranges()?;
    parser.hash_payloads()?;
    let icon_groups = parser.read_icon_groups()?;
    let resource_count = u32::try_from(parser.resources.len())
        .map_err(|_| malformed_error("PE resource count exceeds its output type"))?;
    let report = PeResources {
        artifact,
        format: layout.format.clone(),
        machine: u32::from(layout.machine),
        directory,
        directories: parser.directories,
        resources: parser.resources,
        icon_groups,
        coverage: PeResourceCoverage {
            status: PeResourceCoverageStatus::Complete,
            examined_entries: parser.examined,
            resources: resource_count,
        },
        limitations: pe_resource_limitations(),
    };
    ensure_active(signal)?;
    if json_size(&report, PE_RESOURCE_METADATA_BYTES)? > PE_RESOURCE_METADATA_BYTES {
        return Err(metadata_limit());
    }
    Ok(report)
}

fn ensure_active(signal: &CancellationSignal) -> Result<(), PeResourcesFailure> {
    if signal.is_cancelled() {
        Err(PeResourcesFailure::Cancelled)
    } else {
        Ok(())
    }
}

fn malformed<T>(message: &str) -> Result<T, PeResourcesFailure> {
    Err(malformed_error(message))
}

fn malformed_error(message: &str) -> PeResourcesFailure {
    PeResourcesFailure::Malformed(message.to_owned())
}

fn metadata_limit() -> PeResourcesFailure {
    PeResourcesFailure::Limit {
        limit: PeResourcesLimit::Metadata,
        allowance: PE_RESOURCE_METADATA_BYTES as u64,
        message: "PE resource metadata exceeds the 8 MiB complete-result allocation budget."
            .to_owned(),
    }
}

fn range(offset: usize, bytes: u32) -> Result<PeResourceRange, PeResourcesFailure> {
    Ok(PeResourceRange {
        offset: u32::try_from(offset)
            .map_err(|_| malformed_error("PE file offset exceeds the output range type"))?,
        bytes,
    })
}

fn read_u16(bytes: &[u8], at: usize) -> Result<u16, PeResourcesFailure> {
    let raw = bytes
        .get(at..at.saturating_add(2))
        .ok_or_else(|| malformed_error("PE resource structure is truncated"))?;
    let Some(raw) = raw.first_chunk::<2>() else {
        return malformed("PE resource structure is truncated");
    };
    Ok(u16::from_le_bytes(*raw))
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32, PeResourcesFailure> {
    let raw = bytes
        .get(at..at.saturating_add(4))
        .ok_or_else(|| malformed_error("PE resource structure is truncated"))?;
    let Some(raw) = raw.first_chunk::<4>() else {
        return malformed("PE resource structure is truncated");
    };
    Ok(u32::from_le_bytes(*raw))
}

#[derive(Debug, Clone, Copy)]
struct ResourceSection {
    rva: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

impl ResourceSection {
    fn virtual_extent(self) -> u32 {
        if self.virtual_size == 0 {
            self.raw_size
        } else {
            self.virtual_size
        }
    }

    fn intersects(self, rva: u32, size: u32) -> bool {
        let extent = u64::from(self.virtual_extent());
        extent > 0
            && u64::from(self.rva) < u64::from(rva) + u64::from(size.max(1))
            && u64::from(rva) < u64::from(self.rva) + extent
    }
}

struct ResourceLayout {
    format: String,
    machine: u16,
    header_size: u32,
    directory_offset: usize,
    resource_rva: u32,
    resource_size: u32,
    sections: Vec<ResourceSection>,
    file_size: usize,
}

impl ResourceLayout {
    fn new(bytes: &[u8]) -> Result<Self, PeResourcesFailure> {
        if bytes.len() < 64 || !bytes.starts_with(b"MZ") {
            return malformed("Invalid or truncated DOS MZ header.");
        }
        let pe_offset = usize::try_from(read_u32(bytes, 60)?)
            .map_err(|_| malformed_error("PE header offset is invalid"))?;
        let coff_offset = pe_offset
            .checked_add(4)
            .ok_or_else(|| malformed_error("PE COFF header range overflows"))?;
        let optional_offset = pe_offset
            .checked_add(24)
            .ok_or_else(|| malformed_error("PE optional header range overflows"))?;
        let signature_end = pe_offset
            .checked_add(4)
            .ok_or_else(|| malformed_error("PE signature range overflows"))?;
        if bytes.get(pe_offset..signature_end) != Some(b"PE\0\0") {
            if pe_offset == 0 {
                return Err(PeResourcesFailure::Unsupported(
                    "DOS MZ images do not contain PE resource or certificate tables".to_owned(),
                ));
            }
            return malformed("MZ header does not declare a PE image in the inspected bytes.");
        }
        let section_count = usize::from(read_u16(bytes, coff_offset + 2)?);
        let machine = read_u16(bytes, coff_offset)?;
        let optional_size = usize::from(read_u16(bytes, coff_offset + 16)?);
        let optional_end = optional_offset
            .checked_add(optional_size)
            .ok_or_else(|| malformed_error("PE optional header range overflows"))?;
        if optional_end > bytes.len() {
            return malformed("PE optional header is truncated.");
        }
        let magic = read_u16(bytes, optional_offset)?;
        let (format, directory_base, count_offset) = match magic {
            0x10b => ("pe32", 96usize, 92usize),
            0x20b => ("pe32-plus", 112usize, 108usize),
            _ => {
                return Err(PeResourcesFailure::Unsupported(
                    "Only PE32 and PE32+ image optional headers are supported".to_owned(),
                ));
            }
        };
        if optional_size < directory_base {
            return malformed("Truncated PE optional header data-directory table.");
        }
        let directory_count = usize::try_from(read_u32(bytes, optional_offset + count_offset)?)
            .map_err(|_| malformed_error("PE data-directory count is invalid"))?;
        if directory_count > (optional_size - directory_base) / 8 {
            return malformed("PE directory count exceeds its optional header.");
        }
        let header_size = read_u32(bytes, optional_offset + 60)?;
        let section_table = optional_end;
        let section_table_bytes = section_count
            .checked_mul(40)
            .ok_or_else(|| malformed_error("PE section table range overflows"))?;
        let section_table_end = section_table
            .checked_add(section_table_bytes)
            .ok_or_else(|| malformed_error("PE section table range overflows"))?;
        if section_table_end > bytes.len()
            || usize::try_from(header_size).unwrap_or(usize::MAX) < section_table_end
            || usize::try_from(header_size).unwrap_or(usize::MAX) > bytes.len()
        {
            return malformed("Invalid PE SizeOfHeaders.");
        }
        let directory_offset = optional_offset
            .checked_add(directory_base)
            .and_then(|at| at.checked_add(RESOURCE_DIRECTORY_INDEX * 8))
            .ok_or_else(|| malformed_error("PE resource-directory offset overflows"))?;
        let (resource_rva, resource_size) = if directory_count > RESOURCE_DIRECTORY_INDEX {
            (
                read_u32(bytes, directory_offset)?,
                read_u32(bytes, directory_offset + 4)?,
            )
        } else {
            (0, 0)
        };
        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let at = section_table
                .checked_add(
                    index
                        .checked_mul(40)
                        .ok_or_else(|| malformed_error("PE section table range overflows"))?,
                )
                .ok_or_else(|| malformed_error("PE section table range overflows"))?;
            let section = ResourceSection {
                virtual_size: read_u32(bytes, at + 8)?,
                rva: read_u32(bytes, at + 12)?,
                raw_size: read_u32(bytes, at + 16)?,
                raw_offset: read_u32(bytes, at + 20)?,
            };
            if u64::from(section.rva) + u64::from(section.virtual_extent()) > 0x1_0000_0000 {
                return malformed("PE section RVA range overflows.");
            }
            if section.raw_size > 0 {
                if section.raw_offset < header_size {
                    return malformed("PE section raw bytes overlap headers.");
                }
                if u64::from(section.raw_offset) + u64::from(section.raw_size) > bytes.len() as u64
                {
                    return malformed("PE section range is outside the file.");
                }
            }
            sections.push(section);
        }
        let mut backed: Vec<ResourceSection> = sections
            .iter()
            .copied()
            .filter(|section| section.raw_size > 0)
            .collect();
        backed.sort_by_key(|section| section.raw_offset);
        for adjacent in backed.windows(2) {
            let Some((left, right)) = adjacent.first().zip(adjacent.get(1)) else {
                continue;
            };
            if right.raw_offset < left.raw_offset.saturating_add(left.raw_size) {
                return malformed("PE sections have overlapping raw file ranges.");
            }
        }
        Ok(Self {
            format: format.to_owned(),
            machine,
            header_size,
            directory_offset,
            resource_rva,
            resource_size,
            sections,
            file_size: bytes.len(),
        })
    }

    fn map(&self, rva: u32, size: u32) -> Result<usize, PeResourcesFailure> {
        if u64::from(rva) + u64::from(size) > 0x1_0000_0000 {
            return malformed("Resource RVA range overflows.");
        }
        let containing: Vec<ResourceSection> = self
            .sections
            .iter()
            .copied()
            .filter(|section| rva >= section.rva && rva - section.rva < section.virtual_extent())
            .collect();
        let candidates = if size == 0 && containing.is_empty() {
            self.sections
                .iter()
                .copied()
                .filter(|section| {
                    section.virtual_extent() > 0
                        && rva.checked_sub(section.rva) == Some(section.virtual_extent())
                })
                .collect::<Vec<_>>()
        } else {
            containing
        };

        if rva < self.header_size {
            if self
                .sections
                .iter()
                .copied()
                .any(|section| section.intersects(rva, size))
                || size > self.header_size - rva
            {
                return malformed("Ambiguous resource header RVA mapping.");
            }
            self.require_file_extent(rva, size)?;
            return usize::try_from(rva)
                .map_err(|_| malformed_error("Resource file offset is invalid"));
        }
        if candidates.len() != 1 {
            return malformed("Resource RVA has missing or overlapping section mappings.");
        }
        let section = candidates[0];
        let within = rva - section.rva;
        if size > section.virtual_extent().saturating_sub(within) {
            return malformed("Resource range leaves its section's virtual size.");
        }
        if within > section.raw_size || size > section.raw_size.saturating_sub(within) {
            return malformed("Resource range is not entirely file-backed in one section.");
        }
        if self.sections.iter().copied().any(|other| {
            other.rva != section.rva
                || other.raw_offset != section.raw_offset
                || other.raw_size != section.raw_size
                || other.virtual_size != section.virtual_size
        } && other.intersects(rva, size)) {
            return malformed("Resource interval intersects overlapping virtual sections.");
        }
        let offset = section
            .raw_offset
            .checked_add(within)
            .ok_or_else(|| malformed_error("Resource file offset overflows"))?;
        self.require_file_extent(offset, size)?;
        usize::try_from(offset).map_err(|_| malformed_error("Resource file offset is invalid"))
    }

    fn require_file_extent(&self, offset: u32, size: u32) -> Result<(), PeResourcesFailure> {
        if u64::from(offset) + u64::from(size) > self.file_size as u64 {
            return malformed("PE range leaves the artifact.");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OccupiedKind {
    Directory,
    Name,
    DataEntry,
    Payload,
}

#[derive(Debug, Clone, Copy)]
struct OccupiedRange {
    offset: usize,
    bytes: usize,
    kind: OccupiedKind,
}

struct ResourceParser<'a, 'b> {
    bytes: &'a [u8],
    input: &'b InspectPeResourcesInput,
    signal: &'b CancellationSignal,
    layout: &'b ResourceLayout,
    directories: Vec<PeResourceDirectory>,
    resources: Vec<PeResource>,
    occupied: Vec<OccupiedRange>,
    names: HashMap<u32, PeResourceIdentity>,
    examined: u32,
    metadata_bytes: usize,
    decoded_name_reservation: usize,
}

impl ResourceParser<'_, '_> {
    fn relative(&self, offset: u32, bytes: u32) -> Result<usize, PeResourcesFailure> {
        if offset > self.layout.resource_size
            || bytes > self.layout.resource_size.saturating_sub(offset)
        {
            return malformed("Resource directory offset leaves the declared resource interval.");
        }
        let root = self
            .layout
            .map(self.layout.resource_rva, self.layout.resource_size)?;
        let at =
            root.checked_add(usize::try_from(offset).map_err(|_| {
                malformed_error("Resource directory offset exceeds the host range")
            })?)
            .ok_or_else(|| malformed_error("Resource directory file offset overflows"))?;
        let end =
            at.checked_add(usize::try_from(bytes).map_err(|_| {
                malformed_error("Resource directory length exceeds the host range")
            })?)
            .ok_or_else(|| malformed_error("Resource directory file range overflows"))?;
        if end > self.bytes.len() {
            return malformed("Resource directory range leaves the artifact.");
        }
        Ok(at)
    }

    fn record_range(
        &mut self,
        offset: usize,
        bytes: usize,
        kind: OccupiedKind,
    ) -> Result<PeResourceRange, PeResourcesFailure> {
        if bytes > 0 {
            self.occupied.push(OccupiedRange {
                offset,
                bytes,
                kind,
            });
        }
        Ok(PeResourceRange {
            offset: u32::try_from(offset)
                .map_err(|_| malformed_error("PE file offset exceeds the output range type"))?,
            bytes: u32::try_from(bytes)
                .map_err(|_| malformed_error("PE range length exceeds the output range type"))?,
        })
    }

    fn account<T: serde::Serialize>(&mut self, value: &T) -> Result<(), PeResourcesFailure> {
        let row_bytes = json_size(
            value,
            PE_RESOURCE_METADATA_BYTES.saturating_sub(self.metadata_bytes),
        )?;
        self.metadata_bytes = self
            .metadata_bytes
            .checked_add(row_bytes.saturating_add(1))
            .ok_or_else(metadata_limit)?;
        if self.metadata_bytes > PE_RESOURCE_METADATA_BYTES {
            return Err(metadata_limit());
        }
        Ok(())
    }

    fn ensure_metadata_capacity(&self, projected: usize) -> Result<(), PeResourcesFailure> {
        let retained = self
            .metadata_bytes
            .checked_add(self.decoded_name_reservation)
            .ok_or_else(metadata_limit)?;
        if projected > PE_RESOURCE_METADATA_BYTES.saturating_sub(retained) {
            return Err(metadata_limit());
        }
        Ok(())
    }

    fn reserve_decoded_name(&mut self, utf16_units: u16) -> Result<(), PeResourcesFailure> {
        let projected = usize::from(utf16_units)
            .checked_mul(10)
            .and_then(|bytes| bytes.checked_add(256))
            .ok_or_else(metadata_limit)?;
        let total = self
            .decoded_name_reservation
            .checked_add(projected)
            .ok_or_else(metadata_limit)?;
        self.ensure_metadata_capacity(projected)?;
        self.decoded_name_reservation = total;
        Ok(())
    }

    fn read_identity(&mut self, encoded: u32) -> Result<PeResourceIdentity, PeResourcesFailure> {
        if encoded & 0x8000_0000 == 0 {
            return Ok(PeResourceIdentity::Id { id: encoded });
        }
        let relative = encoded & 0x7fff_ffff;
        if let Some(identity) = self.names.get(&relative) {
            return Ok(identity.clone());
        }
        if !relative.is_multiple_of(2) {
            return malformed("Unaligned PE resource name.");
        }
        let prefix = self.relative(relative, RESOURCE_NAME_PREFIX_BYTES as u32)?;
        let units = read_u16(self.bytes, prefix)?;
        self.reserve_decoded_name(units)?;
        let payload_bytes = u32::from(units)
            .checked_mul(2)
            .ok_or_else(|| malformed_error("PE resource name length overflows"))?;
        let total = (RESOURCE_NAME_PREFIX_BYTES as u32)
            .checked_add(payload_bytes)
            .ok_or_else(|| malformed_error("PE resource name range overflows"))?;
        let at = self.relative(relative, total)?;
        let raw_start = at + RESOURCE_NAME_PREFIX_BYTES;
        let raw_end = raw_start
            .checked_add(
                usize::try_from(payload_bytes)
                    .map_err(|_| malformed_error("PE resource name exceeds the host range"))?,
            )
            .ok_or_else(|| malformed_error("PE resource name range overflows"))?;
        let raw = self
            .bytes
            .get(raw_start..raw_end)
            .ok_or_else(|| malformed_error("PE resource name is truncated"))?;
        let utf16: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let name = String::from_utf16_lossy(&utf16);
        let mut utf16le_hex = String::with_capacity(raw.len().saturating_mul(2));
        for byte in raw {
            let _ = write!(utf16le_hex, "{byte:02x}");
        }
        let identity = PeResourceIdentity::Name {
            name,
            utf16le_hex,
            location: self.record_range(
                at,
                RESOURCE_NAME_PREFIX_BYTES + raw.len(),
                OccupiedKind::Name,
            )?,
        };
        self.names.insert(relative, identity.clone());
        Ok(identity)
    }

    fn visit(
        &mut self,
        offset: u32,
        path: Vec<PeResourceIdentity>,
        incoming: Vec<PeResourceRange>,
        ancestors: &mut Vec<u32>,
    ) -> Result<(), PeResourcesFailure> {
        ensure_active(self.signal)?;
        if ancestors.contains(&offset) {
            return malformed("Cyclic PE resource directory.");
        }
        let header = self.relative(offset, RESOURCE_DIRECTORY_BYTES as u32)?;
        let characteristics = read_u32(self.bytes, header)?;
        let timestamp = read_u32(self.bytes, header + 4)?;
        let major_version = read_u16(self.bytes, header + 8)?;
        let minor_version = read_u16(self.bytes, header + 10)?;
        let named_entries = read_u16(self.bytes, header + 12)?;
        let id_entries = read_u16(self.bytes, header + 14)?;
        let count = u32::from(named_entries) + u32::from(id_entries);
        if u64::from(count)
            > self
                .input
                .max_entries
                .saturating_sub(u64::from(self.examined))
        {
            return Err(PeResourcesFailure::Limit {
                limit: PeResourcesLimit::Entries,
                allowance: self.input.max_entries,
                message: "PE resource directory entry budget exceeded; no partial inventory was returned."
                    .to_owned(),
            });
        }
        self.examined = self
            .examined
            .checked_add(count)
            .ok_or_else(|| malformed_error("PE resource entry count overflows"))?;
        let table_bytes = count
            .checked_mul(RESOURCE_ENTRY_BYTES as u32)
            .and_then(|bytes| bytes.checked_add(RESOURCE_DIRECTORY_BYTES as u32))
            .ok_or_else(|| malformed_error("PE resource directory size overflows"))?;
        let full_directory = self.relative(offset, table_bytes)?;
        let directory = PeResourceDirectory {
            path: path.clone(),
            entry_locations: incoming.clone(),
            location: self.record_range(
                full_directory,
                usize::try_from(table_bytes)
                    .map_err(|_| malformed_error("PE resource directory exceeds host range"))?,
                OccupiedKind::Directory,
            )?,
            characteristics,
            timestamp,
            major_version,
            minor_version,
            named_entries,
            id_entries,
        };
        self.account(&directory)?;
        self.directories.push(directory);

        let mut identities = HashSet::new();
        ancestors.push(offset);
        for index in 0..count {
            if index % 128 == 0 {
                ensure_active(self.signal)?;
            }
            let entry_offset = full_directory
                .checked_add(RESOURCE_DIRECTORY_BYTES)
                .and_then(|at| {
                    usize::try_from(index)
                        .ok()
                        .and_then(|index| index.checked_mul(RESOURCE_ENTRY_BYTES))
                        .and_then(|delta| at.checked_add(delta))
                })
                .ok_or_else(|| malformed_error("PE resource entry offset overflows"))?;
            let encoded_identity = read_u32(self.bytes, entry_offset)?;
            let encoded_target = read_u32(self.bytes, entry_offset + 4)?;
            let is_named = encoded_identity & 0x8000_0000 != 0;
            if is_named != (index < u32::from(named_entries)) {
                return malformed(
                    "Resource name/ID entry counts disagree with encoded identities.",
                );
            }
            let identity = self.read_identity(encoded_identity)?;
            let key = identity_key(&identity);
            if !identities.insert(key) {
                return malformed("Duplicate identity within a resource directory.");
            }
            let mut child_path = path.clone();
            child_path.push(identity.clone());
            let mut child_incoming = incoming.clone();
            child_incoming.push(range(entry_offset, RESOURCE_ENTRY_BYTES as u32)?);
            let target_offset = encoded_target & 0x7fff_ffff;
            if encoded_target & 0x8000_0000 != 0 {
                if child_path.len() >= 3 {
                    return malformed("Unsupported resource tree deeper than type/name/language.");
                }
                self.visit(target_offset, child_path, child_incoming, ancestors)?;
            } else {
                if child_path.len() != 3 {
                    return malformed(
                        "Unsupported resource leaf outside the type/name/language profile.",
                    );
                }
                self.read_leaf(target_offset, child_path, child_incoming)?;
            }
        }
        let popped = ancestors.pop();
        if popped != Some(offset) {
            return malformed("PE resource traversal ancestry became inconsistent.");
        }
        Ok(())
    }

    fn read_leaf(
        &mut self,
        offset: u32,
        path: Vec<PeResourceIdentity>,
        entry_locations: Vec<PeResourceRange>,
    ) -> Result<(), PeResourcesFailure> {
        let data_entry = self.relative(offset, RESOURCE_DATA_ENTRY_BYTES as u32)?;
        let rva = read_u32(self.bytes, data_entry)?;
        let size = read_u32(self.bytes, data_entry + 4)?;
        let payload_offset = self.layout.map(rva, size)?;
        let [Some(resource_type), Some(name), Some(language)] =
            [path.first(), path.get(1), path.get(2)]
        else {
            return malformed("Incomplete resource identity.");
        };
        let index = u32::try_from(self.resources.len())
            .map_err(|_| malformed_error("PE resource count exceeds its output type"))?;
        let resource = PeResource {
            index,
            resource_type: resource_type.clone(),
            name: name.clone(),
            language: language.clone(),
            entry_locations,
            data_entry_location: self.record_range(
                data_entry,
                RESOURCE_DATA_ENTRY_BYTES,
                OccupiedKind::DataEntry,
            )?,
            code_page: read_u32(self.bytes, data_entry + 8)?,
            reserved: read_u32(self.bytes, data_entry + 12)?,
            payload: PeResourcePayload {
                rva,
                location: self.record_range(
                    payload_offset,
                    usize::try_from(size)
                        .map_err(|_| malformed_error("PE payload size exceeds the host range"))?,
                    OccupiedKind::Payload,
                )?,
                sha256: "0".repeat(64),
            },
        };
        self.account(&resource)?;
        self.resources.push(resource);
        Ok(())
    }

    fn reject_overlapping_ranges(&mut self) -> Result<(), PeResourcesFailure> {
        self.occupied.sort_by(|left, right| {
            left.offset
                .cmp(&right.offset)
                .then_with(|| right.bytes.cmp(&left.bytes))
        });
        let mut previous: Option<OccupiedRange> = None;
        for current in &self.occupied {
            if let Some(prior) = previous {
                let prior_end = prior.offset.saturating_add(prior.bytes);
                if current.offset < prior_end
                    && (current.offset != prior.offset
                        || current.bytes != prior.bytes
                        || current.kind != prior.kind)
                {
                    return malformed("Non-identical resource byte ranges overlap.");
                }
            }
            previous = Some(*current);
        }
        Ok(())
    }

    fn hash_payloads(&mut self) -> Result<(), PeResourcesFailure> {
        let mut hashes = HashMap::<(u32, u32), String>::new();
        for resource in &mut self.resources {
            ensure_active(self.signal)?;
            let location = resource.payload.location;
            let key = (location.offset, location.bytes);
            if let Some(digest) = hashes.get(&key) {
                resource.payload.sha256 = digest.clone();
                continue;
            }
            let start = usize::try_from(location.offset)
                .map_err(|_| malformed_error("PE payload offset exceeds the host range"))?;
            let end = start
                .checked_add(
                    usize::try_from(location.bytes)
                        .map_err(|_| malformed_error("PE payload length exceeds the host range"))?,
                )
                .ok_or_else(|| malformed_error("PE payload range overflows"))?;
            let payload = self
                .bytes
                .get(start..end)
                .ok_or_else(|| malformed_error("PE payload leaves the artifact"))?;
            let mut hash = Sha256::new();
            for chunk in payload.chunks(1024 * 1024) {
                ensure_active(self.signal)?;
                hash.update(chunk);
            }
            let digest = Sha256Digest::from_bytes(hash.finalize().into()).to_string();
            resource.payload.sha256 = digest.clone();
            hashes.insert(key, digest);
        }
        Ok(())
    }

    fn read_icon_groups(&mut self) -> Result<Vec<PeResourceIconGroup>, PeResourcesFailure> {
        let mut images_by_id = HashMap::<u32, Vec<u32>>::new();
        for resource in &self.resources {
            if let (PeResourceIdentity::Id { id: 3 }, PeResourceIdentity::Id { id }) =
                (&resource.resource_type, &resource.name)
            {
                images_by_id.entry(*id).or_default().push(resource.index);
            }
        }
        let mut groups = Vec::new();
        for group_index in 0..self.resources.len() {
            let Some(group) = self.resources.get(group_index).cloned() else {
                continue;
            };
            if !matches!(&group.resource_type, PeResourceIdentity::Id { id: 14 }) {
                continue;
            }
            let payload = group.payload.location;
            let start = usize::try_from(payload.offset)
                .map_err(|_| malformed_error("PE icon-group offset exceeds the host range"))?;
            let length = usize::try_from(payload.bytes)
                .map_err(|_| malformed_error("PE icon-group length exceeds the host range"))?;
            if length < 6 {
                return malformed("Malformed RT_GROUP_ICON header.");
            }
            let reserved = read_u16(self.bytes, start)?;
            let kind = read_u16(self.bytes, start + 2)?;
            let count = read_u16(self.bytes, start + 4)?;
            if reserved != 0 || kind != 1 {
                return malformed("Malformed RT_GROUP_ICON header.");
            }
            let expected = 6usize
                .checked_add(usize::from(count).saturating_mul(14))
                .ok_or_else(|| malformed_error("RT_GROUP_ICON size overflows"))?;
            if length != expected {
                return malformed("RT_GROUP_ICON length does not match its image count.");
            }
            let mut images = Vec::with_capacity(usize::from(count));
            for index in 0..count {
                ensure_active(self.signal)?;
                let at = start + 6 + usize::from(index) * 14;
                let id = read_u16(self.bytes, at + 12)?;
                let candidate_indices = images_by_id
                    .get(&u32::from(id))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let candidate_bytes = candidate_indices
                    .len()
                    .checked_mul(11)
                    .and_then(|bytes| bytes.checked_add(302))
                    .ok_or_else(metadata_limit)?;
                self.ensure_metadata_capacity(candidate_bytes)?;
                let candidates = candidate_indices.to_vec();
                let same_language = candidates.iter().copied().find(|candidate| {
                    self.resources
                        .get(*candidate as usize)
                        .is_some_and(|resource| same_identity(&resource.language, &group.language))
                });
                let declared_bytes = read_u32(self.bytes, at + 8)?;
                let image = PeResourceIconImage {
                    location: range(at, 14)?,
                    width: *self.bytes.get(at).unwrap_or(&0),
                    height: *self.bytes.get(at + 1).unwrap_or(&0),
                    color_count: *self.bytes.get(at + 2).unwrap_or(&0),
                    reserved: *self.bytes.get(at + 3).unwrap_or(&0),
                    planes: read_u16(self.bytes, at + 4)?,
                    bit_count: read_u16(self.bytes, at + 6)?,
                    declared_bytes,
                    resource_id: id,
                    candidate_resource_indices: candidates,
                    same_language_resource_index: same_language,
                    size_matches: same_language.and_then(|resource_index| {
                        self.resources
                            .get(resource_index as usize)
                            .map(|resource| resource.payload.location.bytes == declared_bytes)
                    }),
                };
                self.account(&image)?;
                images.push(image);
            }
            let resource_index = group.index;
            self.account(&PeResourceIconGroup {
                resource_index,
                images: Vec::new(),
            })?;
            groups.push(PeResourceIconGroup {
                resource_index,
                images,
            });
        }
        Ok(groups)
    }
}

fn identity_key(identity: &PeResourceIdentity) -> String {
    match identity {
        PeResourceIdentity::Id { id } => format!("id:{id}"),
        PeResourceIdentity::Name { utf16le_hex, .. } => format!("name:{utf16le_hex}"),
    }
}

fn same_identity(left: &PeResourceIdentity, right: &PeResourceIdentity) -> bool {
    match (left, right) {
        (PeResourceIdentity::Id { id: left }, PeResourceIdentity::Id { id: right }) => {
            left == right
        }
        (
            PeResourceIdentity::Name {
                utf16le_hex: left, ..
            },
            PeResourceIdentity::Name {
                utf16le_hex: right, ..
            },
        ) => left == right,
        _ => false,
    }
}

struct BoundedCounter {
    written: usize,
    allowance: usize,
}

impl Write for BoundedCounter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(next) = self.written.checked_add(bytes.len()) else {
            self.written = usize::MAX;
            return Err(io::Error::other(
                "serialized PE resource metadata exceeds allowance",
            ));
        };
        self.written = next;
        if self.written > self.allowance {
            return Err(io::Error::other(
                "serialized PE resource metadata exceeds allowance",
            ));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_size<T: serde::Serialize>(
    value: &T,
    allowance: usize,
) -> Result<usize, PeResourcesFailure> {
    let mut writer = BoundedCounter {
        written: 0,
        allowance,
    };
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(writer.written),
        Err(_error) if writer.written > allowance => Err(metadata_limit()),
        Err(error) => Err(malformed_error(&format!(
            "Could not serialize PE resource facts: {error}"
        ))),
    }
}

#[cfg(test)]
#[path = "../../tests/pe_resources/fixture.rs"]
mod fixture;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::fixture::{
        PeResourceFixture, Resource, pe_resource_fixture, pe_resource_fixture_with_record_alignment,
    };
    use super::*;

    fn parse(bytes: &[u8], max_entries: u64) -> Result<PeResources, PeResourcesFailure> {
        let input = InspectPeResourcesInput {
            path: "/fixtures/example.exe".to_owned(),
            max_file_bytes: 64 * 1024 * 1024,
            max_entries,
        };
        parse_pe_resources(
            bytes,
            InspectedArtifact {
                path: input.path.clone(),
                sha256: Sha256Digest::of(bytes),
                bytes: u32::try_from(bytes.len()).expect("fixture is bounded"),
            },
            &input,
            &CancellationSignal::new(),
        )
    }

    #[test]
    fn inventories_pe32_and_pe32_plus_resources_and_icon_candidates() {
        for plus in [false, true] {
            let fixture = pe_resource_fixture(plus, None);
            let report = parse(&fixture.bytes, 4096).expect("valid fixture");
            assert_eq!(report.format, if plus { "pe32-plus" } else { "pe32" });
            assert_eq!(report.resources.len(), 5);
            assert_eq!(report.coverage.status, PeResourceCoverageStatus::Complete);
            assert!(report.resources.iter().any(|resource| {
                matches!(
                    &resource.name,
                    PeResourceIdentity::Name {
                        name,
                        utf16le_hex,
                        ..
                    } if name == "7" && utf16le_hex == "3700"
                )
            }));
            assert_eq!(
                report.icon_groups[0].images[0].candidate_resource_indices,
                [0, 1]
            );
            assert_eq!(
                report.icon_groups[0].images[0].same_language_resource_index,
                Some(0)
            );
            assert_eq!(report.icon_groups[0].images[0].size_matches, Some(true));
            assert!(
                report.icon_groups[0].images[1]
                    .candidate_resource_indices
                    .is_empty()
            );
            assert_eq!(
                report.icon_groups[0].images[1].same_language_resource_index,
                None
            );
        }
    }

    #[test]
    fn dos_mz_without_a_pe_pointer_is_unsupported_but_truncated_mz_is_malformed() {
        let mut dos = vec![0; 64];
        dos[..2].copy_from_slice(b"MZ");
        dos[2..4].copy_from_slice(&64u16.to_le_bytes());
        dos[4..6].copy_from_slice(&1u16.to_le_bytes());
        dos[8..10].copy_from_slice(&2u16.to_le_bytes());
        assert!(matches!(
            parse(&dos, 4096),
            Err(PeResourcesFailure::Unsupported(_))
        ));
        assert!(matches!(
            parse(&dos[..63], 4096),
            Err(PeResourcesFailure::Malformed(_))
        ));
    }

    #[test]
    fn accepts_two_byte_aligned_records_after_utf16_names() {
        for plus in [false, true] {
            for (resource, named_type) in [
                (
                    Resource::leaf_with_named_language(10, 1, "AB", b"opaque resource"),
                    false,
                ),
                (
                    Resource::leaf_with_named_type("AB", 1, 1033, b"opaque resource"),
                    true,
                ),
            ] {
                let mut fixture =
                    pe_resource_fixture_with_record_alignment(plus, Some(vec![resource]), 2);
                let data_offset = fixture.data_offsets[0];
                assert_eq!(data_offset % 4, 2);
                if named_type {
                    assert!(
                        fixture
                            .directory_offsets
                            .iter()
                            .any(|offset| offset % 4 == 2)
                    );
                }

                let report = parse(&fixture.bytes, 4096).expect("word-aligned records");
                assert_eq!(
                    report
                        .directories
                        .iter()
                        .map(|directory| directory.location.offset)
                        .collect::<Vec<_>>(),
                    fixture
                        .directory_offsets
                        .iter()
                        .map(|offset| *offset as u32)
                        .collect::<Vec<_>>()
                );
                assert_eq!(report.coverage.resources, 1);
                assert_eq!(
                    report.resources[0].data_entry_location,
                    PeResourceRange {
                        offset: data_offset as u32,
                        bytes: 16,
                    }
                );
                assert_eq!(
                    report.resources[0].payload.sha256,
                    Sha256Digest::of(b"opaque resource").to_string()
                );

                let data_directory_size = data_offset - 0x400 + 15;
                fixture.bytes[fixture.directory_offset + 4..fixture.directory_offset + 8]
                    .copy_from_slice(&(data_directory_size as u32).to_le_bytes());
                assert!(matches!(
                    parse(&fixture.bytes, 4096),
                    Err(PeResourcesFailure::Malformed(_))
                ));
            }
        }
    }

    #[test]
    fn absent_and_empty_resource_trees_are_distinct() {
        let mut fixture = pe_resource_fixture(false, Some(Vec::new()));
        let empty = parse(&fixture.bytes, 4096).expect("present empty tree");
        assert!(empty.directory.is_some());
        assert_eq!(empty.directories.len(), 1);
        assert!(empty.resources.is_empty());
        fixture.bytes[fixture.directory_offset..fixture.directory_offset + 8].fill(0);
        let absent = parse(&fixture.bytes, 4096).expect("absent resource tree");
        assert!(absent.directory.is_none());
        assert!(absent.directories.is_empty());
    }

    #[test]
    fn preserves_empty_branch_path_and_incoming_entry_location() {
        let mut fixture = pe_resource_fixture(
            false,
            Some(vec![crate::pe::resources::fixture::Resource::leaf(
                10, 7, 1033, b"data",
            )]),
        );
        let populated = parse(&fixture.bytes, 4096).expect("populated tree");
        let branch = fixture.directory_offsets[1];
        fixture.bytes[branch + 12..branch + 16].fill(0);
        let empty = parse(&fixture.bytes, 4096).expect("empty branch");
        assert!(empty.resources.is_empty());
        assert_eq!(empty.directories.len(), 2);
        assert_eq!(
            empty.directories[1].path,
            vec![populated.resources[0].resource_type.clone()]
        );
        assert_eq!(
            empty.directories[1].entry_locations,
            vec![populated.resources[0].entry_locations[0]],
        );
    }

    #[test]
    fn rejects_malformed_cycles_duplicate_ids_and_budget_exhaustion() {
        let mut fixture = pe_resource_fixture(false, None);
        let cycle_target = fixture.entry_offsets[0] + 4;
        fixture.bytes[cycle_target..cycle_target + 4]
            .copy_from_slice(&0x8000_0000u32.to_le_bytes());
        assert!(matches!(
            parse(&fixture.bytes, 4096),
            Err(PeResourcesFailure::Malformed(_))
        ));

        let fixture = pe_resource_fixture(false, None);
        assert!(matches!(
            parse(&fixture.bytes, 1),
            Err(PeResourcesFailure::Limit {
                limit: PeResourcesLimit::Entries,
                ..
            })
        ));

        let mut fixture = pe_resource_fixture(false, None);
        let first = fixture.entry_offsets[0];
        fixture.bytes.copy_within(first..first + 4, first + 8);
        assert!(matches!(
            parse(&fixture.bytes, 4096),
            Err(PeResourcesFailure::Malformed(_))
        ));
    }

    fn section_sizes(fixture: &PeResourceFixture) -> (u32, u32) {
        let at = fixture.section_offset;
        let virtual_size = u32::from_le_bytes(
            fixture.bytes[at + 8..at + 12]
                .try_into()
                .expect("section virtual size bytes"),
        );
        let raw_size = u32::from_le_bytes(
            fixture.bytes[at + 16..at + 20]
                .try_into()
                .expect("section raw size bytes"),
        );
        (virtual_size, raw_size)
    }

    fn write_data_entry(fixture: &mut PeResourceFixture, rva: u32, size: u32) {
        let at = fixture.data_offsets[0];
        fixture.bytes[at..at + 4].copy_from_slice(&rva.to_le_bytes());
        fixture.bytes[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
    }

    #[test]
    fn accepts_exact_shared_payload_ranges_and_rejects_partial_overlap() {
        let fixture = pe_resource_fixture(false, None);
        let first_rva = u32::from_le_bytes(
            fixture.bytes[fixture.data_offsets[0]..fixture.data_offsets[0] + 4]
                .try_into()
                .expect("first payload RVA bytes"),
        );

        let mut shared = fixture;
        let second = shared.data_offsets[1];
        shared.bytes[second..second + 4].copy_from_slice(&first_rva.to_le_bytes());
        let report = parse(&shared.bytes, 4096).expect("identical shared range");
        assert_eq!(report.resources[0].payload, report.resources[1].payload);

        let mut overlapping = pe_resource_fixture(false, None);
        let second = overlapping.data_offsets[1];
        overlapping.bytes[second..second + 4].copy_from_slice(&(first_rva + 1).to_le_bytes());
        assert!(matches!(
            parse(&overlapping.bytes, 4096),
            Err(PeResourcesFailure::Malformed(_))
        ));
    }

    #[test]
    fn preserves_icon_size_mismatch_and_unresolved_language_states() {
        let mut fixture = pe_resource_fixture(false, None);
        let group_data = *fixture.data_offsets.last().expect("icon-group data entry");
        let group_rva = u32::from_le_bytes(
            fixture.bytes[group_data..group_data + 4]
                .try_into()
                .expect("icon-group payload RVA bytes"),
        );
        let payload = usize::try_from(group_rva - 0x1c00).expect("fixture payload offset");
        fixture.bytes[payload + 14..payload + 18].copy_from_slice(&123u32.to_le_bytes());

        let mismatch = parse(&fixture.bytes, 4096).expect("icon size mismatch is metadata");
        assert_eq!(
            mismatch.icon_groups[0].images[0].same_language_resource_index,
            Some(0)
        );
        assert_eq!(mismatch.icon_groups[0].images[0].size_matches, Some(false));

        let language_entry = mismatch.resources[4].entry_locations[2].offset as usize;
        fixture.bytes[language_entry..language_entry + 4].copy_from_slice(&2057u32.to_le_bytes());
        let unresolved = parse(&fixture.bytes, 4096).expect("unresolved language is metadata");
        assert_eq!(
            unresolved.icon_groups[0].images[0].candidate_resource_indices,
            [0, 1]
        );
        assert_eq!(
            unresolved.icon_groups[0].images[0].same_language_resource_index,
            None
        );
        assert_eq!(unresolved.icon_groups[0].images[0].size_matches, None);
    }

    #[test]
    fn rejects_payload_ranges_that_cross_or_leave_virtual_section_extent() {
        for (within, expected) in [
            (
                0u32,
                "Resource RVA has missing or overlapping section mappings.",
            ),
            (
                u32::MAX,
                "Resource range leaves its section's virtual size.",
            ),
        ] {
            let mut fixture = pe_resource_fixture(false, None);
            let (virtual_size, raw_size) = section_sizes(&fixture);
            assert!(raw_size.saturating_sub(virtual_size) >= 8);
            let offset = if within == u32::MAX {
                virtual_size - 2
            } else {
                virtual_size
            };
            write_data_entry(&mut fixture, 0x2000 + offset, 4);
            assert!(matches!(
                parse(&fixture.bytes, 4096),
                Err(PeResourcesFailure::Malformed(message)) if message == expected
            ));
        }
    }

    #[test]
    fn accepts_empty_payload_at_virtual_end_and_rejects_it_past_the_end() {
        let mut fixture = pe_resource_fixture(false, None);
        let (virtual_size, _) = section_sizes(&fixture);
        write_data_entry(&mut fixture, 0x2000 + virtual_size, 0);
        let report = parse(&fixture.bytes, 4096).expect("empty payload at section end");
        assert_eq!(
            report.resources[0].payload.location,
            PeResourceRange {
                offset: 0x400 + virtual_size,
                bytes: 0,
            }
        );
        assert_eq!(
            report.resources[0].payload.sha256,
            Sha256Digest::of(&[]).to_string()
        );

        let mut fixture = pe_resource_fixture(false, None);
        let (virtual_size, _) = section_sizes(&fixture);
        write_data_entry(&mut fixture, 0x2000 + virtual_size + 1, 0);
        assert!(matches!(
            parse(&fixture.bytes, 4096),
            Err(PeResourcesFailure::Malformed(message))
                if message == "Resource RVA has missing or overlapping section mappings."
        ));
    }

    #[test]
    fn rejects_empty_payload_at_unbacked_virtual_end() {
        let mut fixture = pe_resource_fixture(false, None);
        let (_, raw_size) = section_sizes(&fixture);
        fixture.bytes[fixture.section_offset + 8..fixture.section_offset + 12]
            .copy_from_slice(&(raw_size + 1).to_le_bytes());
        write_data_entry(&mut fixture, 0x2000 + raw_size + 1, 0);
        assert!(matches!(
            parse(&fixture.bytes, 4096),
            Err(PeResourcesFailure::Malformed(message))
                if message == "Resource range is not entirely file-backed in one section."
        ));
    }

    #[test]
    fn maps_empty_payload_at_a_section_boundary_into_the_later_section() {
        let mut fixture = pe_resource_fixture(false, None);
        let (virtual_size, _) = section_sizes(&fixture);
        let later_rva = 0x2000 + virtual_size;
        let raw_offset = fixture.bytes.len();
        fixture.bytes.extend_from_slice(b"LATE");
        fixture.bytes[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        let later = fixture.section_offset + 40;
        fixture.bytes[later + 8..later + 12].copy_from_slice(&4u32.to_le_bytes());
        fixture.bytes[later + 12..later + 16].copy_from_slice(&later_rva.to_le_bytes());
        fixture.bytes[later + 16..later + 20].copy_from_slice(&4u32.to_le_bytes());
        fixture.bytes[later + 20..later + 24].copy_from_slice(&(raw_offset as u32).to_le_bytes());
        write_data_entry(&mut fixture, later_rva, 0);

        let report = parse(&fixture.bytes, 4096).expect("boundary maps to the next section");
        assert_eq!(
            report.resources[0].payload.location,
            PeResourceRange {
                offset: raw_offset as u32,
                bytes: 0,
            }
        );
    }

    #[test]
    fn zero_virtual_size_uses_the_file_backed_raw_extent() {
        let mut fixture = pe_resource_fixture(false, None);
        fixture.bytes[fixture.section_offset + 8..fixture.section_offset + 12].fill(0);
        let report = parse(&fixture.bytes, 4096).expect("zero VirtualSize uses raw size");
        assert_eq!(report.coverage.resources, 5);
    }

    #[test]
    fn maps_a_later_section_starting_inside_earlier_raw_padding() {
        let mut fixture = pe_resource_fixture(false, None);
        let (virtual_size, raw_size) = section_sizes(&fixture);
        let later_rva = 0x2000 + virtual_size.div_ceil(4) * 4;
        assert!(later_rva > 0x2000 + virtual_size);
        assert!(later_rva < 0x2000 + raw_size);
        let raw_offset = fixture.bytes.len();
        fixture.bytes.extend_from_slice(b"LATE");
        fixture.bytes[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        let later = fixture.section_offset + 40;
        fixture.bytes[later + 8..later + 12].copy_from_slice(&4u32.to_le_bytes());
        fixture.bytes[later + 12..later + 16].copy_from_slice(&later_rva.to_le_bytes());
        fixture.bytes[later + 16..later + 20].copy_from_slice(&4u32.to_le_bytes());
        fixture.bytes[later + 20..later + 24].copy_from_slice(&(raw_offset as u32).to_le_bytes());
        write_data_entry(&mut fixture, later_rva, 4);

        let report = parse(&fixture.bytes, 4096).expect("later section owns the payload");
        assert_eq!(
            report.resources[0].payload.location,
            PeResourceRange {
                offset: raw_offset as u32,
                bytes: 4,
            }
        );
        assert_eq!(
            report.resources[0].payload.sha256,
            Sha256Digest::of(b"LATE").to_string()
        );
    }

    #[test]
    fn payload_hashes_match_the_source_ranges_and_cancellation_is_typed() {
        let fixture = pe_resource_fixture(false, None);
        let report = parse(&fixture.bytes, 4096).expect("valid fixture");
        for resource in report.resources {
            let range = resource.payload.location;
            let start = range.offset as usize;
            let end = start + range.bytes as usize;
            assert_eq!(
                resource.payload.sha256,
                Sha256Digest::of(&fixture.bytes[start..end]).to_string()
            );
        }
        let signal = CancellationSignal::new();
        signal.cancel();
        let input = InspectPeResourcesInput::new("/fixtures/example.exe");
        assert_eq!(
            parse_pe_resources(
                &fixture.bytes,
                InspectedArtifact {
                    path: input.path.clone(),
                    sha256: Sha256Digest::of(&fixture.bytes),
                    bytes: fixture.bytes.len() as u32
                },
                &input,
                &signal,
            ),
            Err(PeResourcesFailure::Cancelled)
        );
    }
}
