//! Stable-read provider for Go build-information inspection.
//!
//! Upstream reference: `upstream:src/go/GoBinaryProvider.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{
    AnalysisError, FixedAllowance, FixedAllowanceKind, InputIssue, InputIssueReason,
    ResourceConstraintError, ResourceConstraintRecovery, ResourceKind,
};
use rea_domain::go_binary::{
    GoBinary, GoBinaryArchitecture, GoBinaryByteOrder, GoBinaryFormat, GoBinarySelectedSlice,
    InspectGoBinaryInput, MAX_INSPECT_GO_BINARY_FILE_BYTES,
};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::providers::{GO_BINARY_PROVIDER, ProviderIdentity};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use crate::artifact_read::{ReadSubject, invalid_format, read_failure};
use crate::elf::{GoBuildInfoFailure, parse_elf_go_build_info};
use crate::macho_go_build_info::parse_macho_go_build_info;
use crate::pe::parse_pe_go_build_info;

const OPERATION: &str = "inspect_go_binary";
const OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const LIMITATIONS: [&str; 3] = [
    "Embedded build metadata is observed file content, not proof of compiler identity, dependency authenticity or runtime behavior.",
    "Only Go build information is inspected; function names, source mappings, type metadata and decompiled code are not recovered.",
    "Resource guards bound stable artifact reads and cumulative header searches to 256 MiB each, aggregate embedded strings to 1 MiB, structural table decoding to 16 MiB and complete metadata payloads to 8 MiB; these are not operating-system memory or CPU limits.",
];

/// Portable Go build-information reader over one bounded, identity-checked file.
#[derive(Debug, Clone, Copy, Default)]
pub struct GoBinaryProvider;

impl GoBinaryProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = GO_BINARY_PROVIDER;

    /// Read `input.path` once and decode its native image's Go build information.
    pub fn inspect(
        &self,
        input: &InspectGoBinaryInput,
        signal: &CancellationSignal,
    ) -> Result<GoBinary, AnalysisError> {
        let subject = ReadSubject {
            operation: OPERATION,
            noun: "Selected artifact",
            path: &input.path,
        };
        let snapshot = read_stable_artifact(
            Path::new(&input.path),
            MAX_INSPECT_GO_BINARY_FILE_BYTES,
            signal,
        )
        .map_err(|failure| read_failure(failure, &subject, file_size_failure))?;
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }

        let selected = select_native_image(&snapshot.bytes, input.architecture, &input.path)?;
        let image = selected.bytes;
        let (format, build_info) = if image.starts_with(b"\x7fELF") {
            (GoBinaryFormat::Elf, parse_elf_go_build_info(image))
        } else if image.starts_with(b"MZ") {
            (GoBinaryFormat::Pe, parse_pe_go_build_info(image))
        } else {
            (GoBinaryFormat::Macho, parse_macho_go_build_info(image))
        };
        let build_info = build_info.map_err(|failure| parse_failure(failure, &input.path))?;
        let (architecture, bits, byte_order) = image_identity(image, format)
            .map_err(|message| invalid_format(OPERATION, message, None))?;
        let build_info = add_file_offset(build_info, selected.file_offset)
            .map_err(|message| invalid_format(OPERATION, message, None))?;
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }

        let artifact_bytes = u32::try_from(snapshot.bytes.len()).map_err(|_| {
            file_size_failure(format!(
                "Selected artifact exceeds {MAX_INSPECT_GO_BINARY_FILE_BYTES} bytes: {}",
                input.path
            ))
        })?;
        let mut limitations = LIMITATIONS.map(str::to_owned).to_vec();
        if build_info.is_none() {
            limitations.push(
                "No recognized Go build-info record was found in the inspected image; absent metadata does not establish that the binary is not Go.".to_owned(),
            );
        }
        if build_info
            .as_ref()
            .is_some_and(|info| info.go_version.is_none() || info.module_text.is_none())
        {
            limitations.push(
                "Some embedded Go strings contain non-UTF8 bytes; undecodable text is null and exact source bytes are preserved as base64.".to_owned(),
            );
        }
        if build_info
            .as_ref()
            .is_some_and(|info| info.module.main.is_none())
        {
            limitations.push(
                "Dependency coverage is unknown because no main-module record was decoded from the embedded module information, as in GOPATH-mode builds. Decoded dependency records remain visible; an empty list does not establish the absence of dependencies.".to_owned(),
            );
        }
        if build_info
            .as_ref()
            .is_some_and(|info| !info.module.complete)
        {
            limitations.push(
                "Some embedded module-text records could not be parsed completely; their original lines are preserved and additional metadata remains unknown.".to_owned(),
            );
        }

        let report = GoBinary {
            artifact: InspectedArtifact {
                path: input.path.clone(),
                sha256: snapshot.sha256,
                bytes: artifact_bytes,
            },
            format,
            architecture,
            bits,
            byte_order,
            selected_slice: selected.selection,
            build_info,
            limitations,
        };
        let encoded = serde_json::to_vec(&report).map_err(|_| {
            AnalysisError::output(OPERATION, "Go reader produced an unserializable report.")
        })?;
        if encoded.len() > OUTPUT_BYTES {
            return Err(output_limit(&input.path));
        }
        Ok(report)
    }
}

pub(crate) struct SelectedNativeImage<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) file_offset: usize,
    pub(crate) selection: Option<GoBinarySelectedSlice>,
}

#[derive(Clone, Copy)]
struct FatSlice {
    index: usize,
    offset: usize,
    size: usize,
    alignment: u32,
    cpu_type: u32,
    cpu_subtype: u32,
}

struct FatContainer {
    table_end: usize,
    slices: Vec<FatSlice>,
}

pub(crate) fn select_native_image<'a>(
    bytes: &'a [u8],
    architecture: Option<GoBinaryArchitecture>,
    path: &str,
) -> Result<SelectedNativeImage<'a>, AnalysisError> {
    select_native_image_for_operation(bytes, architecture, path, OPERATION)
}

pub(crate) fn select_native_image_for_operation<'a>(
    bytes: &'a [u8],
    architecture: Option<GoBinaryArchitecture>,
    path: &str,
    operation: &'static str,
) -> Result<SelectedNativeImage<'a>, AnalysisError> {
    let Some(fat) = read_fat_container(bytes).map_err(|message| {
        invalid_format(
            operation,
            format!("Selected artifact {path}: {message}"),
            None,
        )
    })?
    else {
        return match architecture {
            Some(architecture) => Err(AnalysisError::input(
                operation,
                [InputIssue::new(["architecture"], InputIssueReason::InvalidValue)
                    .with_message(format!(
                        "architecture {} was selected, but the file is not a universal Mach-O; omit architecture.",
                        architecture.as_str()
                    ))],
            )),
            None => Ok(SelectedNativeImage {
                bytes,
                file_offset: 0,
                selection: None,
            }),
        };
    };

    let available = fat
        .slices
        .iter()
        .map(|slice| cpu_name(slice.cpu_type, slice.cpu_subtype))
        .collect::<Vec<_>>()
        .join(", ");
    let Some(architecture) = architecture else {
        return Err(AnalysisError::input(
            operation,
            [
                InputIssue::new(["architecture"], InputIssueReason::InvalidValue).with_message(
                    format!("Universal Mach-O holds {available}; select one architecture."),
                ),
            ],
        ));
    };
    let matches = fat
        .slices
        .iter()
        .filter(|slice| slice.cpu_type == macho_cpu_type(architecture))
        .collect::<Vec<_>>();
    let Some(slice) = matches.first().copied() else {
        return Err(AnalysisError::input(
            operation,
            [
                InputIssue::new(["architecture"], InputIssueReason::InvalidValue).with_message(
                    format!(
                        "Universal Mach-O holds {available}, not {}.",
                        architecture.as_str()
                    ),
                ),
            ],
        ));
    };
    if matches.len() > 1 {
        return Err(AnalysisError::input(
            operation,
            [InputIssue::new(["architecture"], InputIssueReason::InvalidValue).with_message(
                format!(
                    "Universal Mach-O holds several {} slices ({available}); no slice was selected.",
                    architecture.as_str()
                ),
            )],
        ));
    }

    let end = slice
        .offset
        .checked_add(slice.size)
        .ok_or_else(|| invalid_format(operation, "FAT slice range overflows".to_owned(), None))?;
    let selected_bytes = bytes.get(slice.offset..end).ok_or_else(|| {
        invalid_format(
            operation,
            "FAT slice range extends beyond the file".to_owned(),
            None,
        )
    })?;
    let Some((cpu_type, cpu_subtype)) = thin_macho_identity(selected_bytes) else {
        return Err(invalid_format(
            operation,
            format!(
                "FAT architecture {} has a truncated Mach-O identity",
                slice.index
            ),
            None,
        ));
    };
    if cpu_type != slice.cpu_type || cpu_subtype != slice.cpu_subtype {
        return Err(invalid_format(
            operation,
            format!(
                "FAT architecture {} CPU type/subtype disagrees with its Mach-O header",
                slice.index
            ),
            None,
        ));
    }

    Ok(SelectedNativeImage {
        bytes: selected_bytes,
        file_offset: slice.offset,
        selection: Some(GoBinarySelectedSlice {
            kind: "macho-selected-image-v1".to_owned(),
            container: "fat".to_owned(),
            offset: slice.offset,
            byte_length: slice.size,
            cpu_type: slice.cpu_type,
            cpu_subtype: slice.cpu_subtype,
            container_table_sha256: rea_domain::digest::Sha256Digest::of(&bytes[..fat.table_end])
                .to_string(),
        }),
    })
}

fn read_fat_container(bytes: &[u8]) -> Result<Option<FatContainer>, String> {
    let Some(magic) = bytes.get(..4) else {
        return Ok(None);
    };
    let (wide, little) = match magic {
        [0xca, 0xfe, 0xba, 0xbe] => (false, false),
        [0xbe, 0xba, 0xfe, 0xca] => (false, true),
        [0xca, 0xfe, 0xba, 0xbf] => (true, false),
        [0xbf, 0xba, 0xfe, 0xca] => (true, true),
        _ => return Ok(None),
    };
    if bytes.len() < 8 {
        return Ok(None);
    }
    let count = read_ordered_u32(bytes, 4, little)? as usize;
    if count == 0 {
        return Err("FAT header declares no architectures".to_owned());
    }
    if count > 128 {
        return Ok(None);
    }
    let entry_size = if wide { 32_usize } else { 20 };
    let table_end = count
        .checked_mul(entry_size)
        .and_then(|table_bytes| 8_usize.checked_add(table_bytes))
        .ok_or_else(|| "FAT architecture table size overflows".to_owned())?;
    if table_end > bytes.len() {
        return Ok(None);
    }

    let mut slices = Vec::with_capacity(count);
    for index in 0..count {
        let base = 8 + index * entry_size;
        let cpu_type = read_ordered_u32(bytes, base, little)?;
        let cpu_subtype = read_ordered_u32(bytes, base + 4, little)?;
        let (offset, size, alignment) = if wide {
            let offset = read_ordered_u64(bytes, base + 8, little)?;
            let size = read_ordered_u64(bytes, base + 16, little)?;
            let offset = usize::try_from(offset)
                .map_err(|_| "FAT offset exceeds the addressable range".to_owned())?;
            let size = usize::try_from(size)
                .map_err(|_| "FAT size exceeds the addressable range".to_owned())?;
            (offset, size, read_ordered_u32(bytes, base + 24, little)?)
        } else {
            (
                read_ordered_u32(bytes, base + 8, little)? as usize,
                read_ordered_u32(bytes, base + 12, little)? as usize,
                read_ordered_u32(bytes, base + 16, little)?,
            )
        };
        let slice = FatSlice {
            index,
            offset,
            size,
            alignment,
            cpu_type,
            cpu_subtype,
        };
        validate_fat_slice_range(slice, bytes.len(), table_end)?;
        slices.push(slice);
    }

    for slice in &slices {
        let end = slice.offset + slice.size;
        let range = bytes.get(slice.offset..end).ok_or_else(|| {
            format!(
                "FAT architecture {} slice range extends beyond the file",
                slice.index
            )
        })?;
        if thin_macho_identity(range).is_none() {
            return Ok(None);
        }
    }
    Ok(Some(FatContainer { table_end, slices }))
}

fn validate_fat_slice_range(
    slice: FatSlice,
    file_bytes: usize,
    table_end: usize,
) -> Result<(), String> {
    if slice.size == 0 || slice.offset < table_end {
        return Err(format!(
            "FAT architecture {} has an invalid slice range",
            slice.index
        ));
    }
    if slice.offset > file_bytes || slice.size > file_bytes - slice.offset {
        return Err(format!(
            "FAT architecture {} slice range extends beyond the file",
            slice.index
        ));
    }
    if slice.alignment > 52 {
        return Err(format!(
            "FAT architecture {} alignment exponent {} is unsupported",
            slice.index, slice.alignment
        ));
    }
    if !slice.offset.is_multiple_of(1_usize << slice.alignment) {
        return Err(format!(
            "FAT architecture {} offset is not aligned to 2^{}",
            slice.index, slice.alignment
        ));
    }
    Ok(())
}

fn thin_macho_identity(bytes: &[u8]) -> Option<(u32, u32)> {
    let order = match bytes.get(..4)? {
        [0xce, 0xfa, 0xed, 0xfe] | [0xcf, 0xfa, 0xed, 0xfe] => GoBinaryByteOrder::Little,
        [0xfe, 0xed, 0xfa, 0xce] | [0xfe, 0xed, 0xfa, 0xcf] => GoBinaryByteOrder::Big,
        _ => return None,
    };
    Some((
        read_u32(bytes, 4, order).ok()?,
        read_u32(bytes, 8, order).ok()?,
    ))
}

fn read_ordered_u32(bytes: &[u8], offset: usize, little: bool) -> Result<u32, String> {
    let value = bytes
        .get(offset..offset.saturating_add(4))
        .ok_or_else(|| "FAT architecture table is truncated".to_owned())?;
    let value: [u8; 4] = value
        .try_into()
        .map_err(|_| "FAT architecture table is truncated".to_owned())?;
    Ok(if little {
        u32::from_le_bytes(value)
    } else {
        u32::from_be_bytes(value)
    })
}

fn read_ordered_u64(bytes: &[u8], offset: usize, little: bool) -> Result<u64, String> {
    let value = bytes
        .get(offset..offset.saturating_add(8))
        .ok_or_else(|| "FAT architecture table is truncated".to_owned())?;
    let value: [u8; 8] = value
        .try_into()
        .map_err(|_| "FAT architecture table is truncated".to_owned())?;
    Ok(if little {
        u64::from_le_bytes(value)
    } else {
        u64::from_be_bytes(value)
    })
}

fn macho_cpu_type(architecture: GoBinaryArchitecture) -> u32 {
    match architecture {
        GoBinaryArchitecture::X86 => 7,
        GoBinaryArchitecture::X86_64 => 0x0100_0007,
        GoBinaryArchitecture::Arm => 12,
        GoBinaryArchitecture::Arm64 => 0x0100_000c,
    }
}

fn cpu_name(cpu_type: u32, cpu_subtype: u32) -> String {
    let name = match cpu_type {
        7 => Some("x86"),
        0x0100_0007 => Some("x86_64"),
        12 => Some("arm"),
        0x0100_000c => Some("arm64"),
        _ => None,
    };
    let subtype = format!("0x{cpu_subtype:x}");
    name.map_or_else(
        || format!("cpu type 0x{cpu_type:x} subtype {subtype}"),
        |name| format!("{name} (subtype {subtype})"),
    )
}

fn add_file_offset(
    mut build_info: Option<rea_domain::go::GoBuildInfo>,
    file_offset: usize,
) -> Result<Option<rea_domain::go::GoBuildInfo>, String> {
    if file_offset == 0 {
        return Ok(build_info);
    }
    if let Some(info) = &mut build_info {
        info.header_offset = info
            .header_offset
            .checked_add(file_offset)
            .ok_or_else(|| "Go build-info header file offset overflows".to_owned())?;
        info.version_location.offset = info
            .version_location
            .offset
            .checked_add(file_offset)
            .ok_or_else(|| "Go version file offset overflows".to_owned())?;
        info.module_location.offset = info
            .module_location
            .offset
            .checked_add(file_offset)
            .ok_or_else(|| "Go module file offset overflows".to_owned())?;
    }
    Ok(build_info)
}

fn image_identity(
    bytes: &[u8],
    format: GoBinaryFormat,
) -> Result<(String, u8, GoBinaryByteOrder), String> {
    match format {
        GoBinaryFormat::Elf => {
            let class = *bytes
                .get(4)
                .ok_or_else(|| "ELF identification is truncated".to_owned())?;
            let order = *bytes
                .get(5)
                .ok_or_else(|| "ELF identification is truncated".to_owned())?;
            let (bits, byte_order) = match (class, order) {
                (1, 1) => (32, GoBinaryByteOrder::Little),
                (1, 2) => (32, GoBinaryByteOrder::Big),
                (2, 1) => (64, GoBinaryByteOrder::Little),
                (2, 2) => (64, GoBinaryByteOrder::Big),
                _ => return Err("ELF class or byte order is invalid".to_owned()),
            };
            let machine = read_u16(bytes, 18, byte_order)?;
            let architecture = match machine {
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
            };
            Ok((architecture, bits, byte_order))
        }
        GoBinaryFormat::Pe => {
            let pe_offset = usize::try_from(read_u32(bytes, 0x3c, GoBinaryByteOrder::Little)?)
                .map_err(|_| "PE header offset is invalid".to_owned())?;
            let machine_offset = pe_offset
                .checked_add(4)
                .ok_or_else(|| "PE machine offset overflows".to_owned())?;
            let machine = read_u16(bytes, machine_offset, GoBinaryByteOrder::Little)?;
            let optional = pe_offset
                .checked_add(24)
                .ok_or_else(|| "PE optional-header offset overflows".to_owned())?;
            let magic = read_u16(bytes, optional, GoBinaryByteOrder::Little)?;
            let bits = match magic {
                0x10b => 32,
                0x20b => 64,
                _ => return Err("PE optional-header magic is invalid".to_owned()),
            };
            let architecture = match machine {
                0x014c => "386".to_owned(),
                0x8664 => "amd64".to_owned(),
                0x01c0 | 0x01c2 | 0x01c4 => "arm".to_owned(),
                0xaa64 => "arm64".to_owned(),
                other => format!("pe-machine-{other}"),
            };
            Ok((architecture, bits, GoBinaryByteOrder::Little))
        }
        GoBinaryFormat::Macho => {
            let magic = bytes
                .get(..4)
                .ok_or_else(|| "Mach-O header is truncated".to_owned())?;
            let (bits, byte_order) = match magic {
                [0xce, 0xfa, 0xed, 0xfe] => (32, GoBinaryByteOrder::Little),
                [0xcf, 0xfa, 0xed, 0xfe] => (64, GoBinaryByteOrder::Little),
                [0xfe, 0xed, 0xfa, 0xce] => (32, GoBinaryByteOrder::Big),
                [0xfe, 0xed, 0xfa, 0xcf] => (64, GoBinaryByteOrder::Big),
                _ => return Err("Mach-O header is invalid".to_owned()),
            };
            let cpu = read_u32(bytes, 4, byte_order)?;
            let architecture = match cpu {
                7 => "386",
                0x0100_0007 => "amd64",
                12 => "arm",
                0x0100_000c => "arm64",
                0x0200_000c => "arm64_32",
                18 => "ppc",
                0x0100_0012 => "ppc64",
                other => return Ok((format!("macho-cpu-{other}"), bits, byte_order)),
            };
            Ok((architecture.to_owned(), bits, byte_order))
        }
    }
}

fn read_u16(bytes: &[u8], offset: usize, order: GoBinaryByteOrder) -> Result<u16, String> {
    let raw = bytes
        .get(offset..offset.saturating_add(2))
        .ok_or_else(|| "Native image header is truncated".to_owned())?;
    let array: [u8; 2] = raw
        .try_into()
        .map_err(|_| "Native image header is truncated".to_owned())?;
    Ok(match order {
        GoBinaryByteOrder::Little => u16::from_le_bytes(array),
        GoBinaryByteOrder::Big => u16::from_be_bytes(array),
    })
}

fn read_u32(bytes: &[u8], offset: usize, order: GoBinaryByteOrder) -> Result<u32, String> {
    let raw = bytes
        .get(offset..offset.saturating_add(4))
        .ok_or_else(|| "Native image header is truncated".to_owned())?;
    let array: [u8; 4] = raw
        .try_into()
        .map_err(|_| "Native image header is truncated".to_owned())?;
    Ok(match order {
        GoBinaryByteOrder::Little => u32::from_le_bytes(array),
        GoBinaryByteOrder::Big => u32::from_be_bytes(array),
    })
}

fn parse_failure(failure: GoBuildInfoFailure, path: &str) -> AnalysisError {
    let message = failure.to_string();
    match failure {
        GoBuildInfoFailure::Malformed(_) => invalid_format(OPERATION, message, None),
        GoBuildInfoFailure::Unsupported(_) => {
            AnalysisError::unsupported_target(OPERATION, path.to_owned(), message)
        }
        GoBuildInfoFailure::ResourceLimit { boundary, .. } => {
            let (resource, allowance, kind) = match boundary {
                crate::elf::GoBuildInfoResourceBoundary::Search => (
                    ResourceKind::Cpu,
                    "The Go build-info header-search allowance",
                    FixedAllowanceKind::Work,
                ),
                crate::elf::GoBuildInfoResourceBoundary::BuildInfo => (
                    ResourceKind::Memory,
                    "The Go build-info string allowance",
                    FixedAllowanceKind::Parser,
                ),
                crate::elf::GoBuildInfoResourceBoundary::Structure => (
                    ResourceKind::Memory,
                    "The Go structural decoding allowance",
                    FixedAllowanceKind::Parser,
                ),
            };
            ResourceConstraintError::new(
                OPERATION,
                resource,
                message,
                Some(Map::from_iter([
                    (
                        "boundary".to_owned(),
                        Value::String(boundary.as_str().to_owned()),
                    ),
                    (
                        "maximum_bytes".to_owned(),
                        Value::from(boundary.maximum_bytes()),
                    ),
                ])),
            )
            .with_recovery(ResourceConstraintRecovery::fixed(FixedAllowance::new(
                allowance, kind,
            )))
            .into()
        }
        GoBuildInfoFailure::Cancelled => AnalysisError::cancelled(OPERATION),
    }
}

fn file_size_failure(message: String) -> AnalysisError {
    ResourceConstraintError::new(
        OPERATION,
        ResourceKind::FileSize,
        message,
        Some(Map::from_iter([(
            "maximum_input_bytes".to_owned(),
            Value::from(MAX_INSPECT_GO_BINARY_FILE_BYTES),
        )])),
    )
    .with_recovery(ResourceConstraintRecovery::non_retryable(format!(
        "Select a suitable stable artifact within the reported {MAX_INSPECT_GO_BINARY_FILE_BYTES}-byte input byte allowance. This release has no runtime override. Do not truncate required bytes; retrying the unchanged oversized input will fail again."
    )))
    .into()
}

fn output_limit(path: &str) -> AnalysisError {
    ResourceConstraintError::new(
        OPERATION,
        ResourceKind::Transport,
        format!(
            "Complete Go metadata for {path} exceeds the inline output budget; no partial success is returned."
        ),
        Some(Map::from_iter([(
            "maximum_output_bytes".to_owned(),
            Value::from(OUTPUT_BYTES),
        )])),
    )
    .with_recovery(ResourceConstraintRecovery::fixed(FixedAllowance::new(
        "The Go complete-report allowance",
        FixedAllowanceKind::Report,
    )))
    .into()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use std::fs;

    use rea_domain::error::AnalysisErrorKind;

    use super::*;

    fn universal_macho(slices: &[(u32, u32)]) -> Vec<u8> {
        let table_end = 8 + slices.len() * 20;
        let mut bytes = vec![0_u8; 64 + slices.len() * 64];
        bytes[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        bytes[4..8].copy_from_slice(&(slices.len() as u32).to_be_bytes());
        for (index, &(cpu_type, cpu_subtype)) in slices.iter().enumerate() {
            let entry = 8 + index * 20;
            let offset = 64 + index * 64;
            bytes[entry..entry + 4].copy_from_slice(&cpu_type.to_be_bytes());
            bytes[entry + 4..entry + 8].copy_from_slice(&cpu_subtype.to_be_bytes());
            bytes[entry + 8..entry + 12].copy_from_slice(&(offset as u32).to_be_bytes());
            bytes[entry + 12..entry + 16].copy_from_slice(&32_u32.to_be_bytes());
            bytes[entry + 16..entry + 20].copy_from_slice(&4_u32.to_be_bytes());
            bytes[offset..offset + 4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
            bytes[offset + 4..offset + 8].copy_from_slice(&cpu_type.to_le_bytes());
            bytes[offset + 8..offset + 12].copy_from_slice(&cpu_subtype.to_le_bytes());
        }
        assert!(table_end <= 64);
        bytes
    }

    #[test]
    fn derives_native_image_identity_for_supported_formats() {
        let mut elf = vec![0; 20];
        elf[4] = 2;
        elf[5] = 1;
        elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
        assert_eq!(
            image_identity(&elf, GoBinaryFormat::Elf).unwrap(),
            ("amd64".to_owned(), 64, GoBinaryByteOrder::Little)
        );

        let mut pe = vec![0; 0x5a];
        pe[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        pe[0x44..0x46].copy_from_slice(&0x8664_u16.to_le_bytes());
        pe[0x58..0x5a].copy_from_slice(&0x20b_u16.to_le_bytes());
        assert_eq!(
            image_identity(&pe, GoBinaryFormat::Pe).unwrap(),
            ("amd64".to_owned(), 64, GoBinaryByteOrder::Little)
        );

        let mut macho = vec![0; 8];
        macho[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        macho[4..8].copy_from_slice(&0x0100_0007_u32.to_le_bytes());
        assert_eq!(
            image_identity(&macho, GoBinaryFormat::Macho).unwrap(),
            ("amd64".to_owned(), 64, GoBinaryByteOrder::Little)
        );
    }

    #[test]
    fn rejects_architecture_selection_for_a_non_universal_artifact() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("not-a-fat-image");
        fs::write(&path, b"not a universal image").expect("write artifact");
        let input = InspectGoBinaryInput {
            path: path.to_string_lossy().into_owned(),
            architecture: Some(GoBinaryArchitecture::Arm64),
        };
        let error = GoBinaryProvider
            .inspect(&input, &CancellationSignal::new())
            .expect_err("a selector must not be ignored");
        assert!(matches!(error.kind(), AnalysisErrorKind::Input(_)));
    }

    #[test]
    fn selects_one_requested_universal_macho_slice_and_retains_container_identity() {
        let bytes = universal_macho(&[(0x0100_0007, 3), (0x0100_000c, 0)]);
        let selected =
            select_native_image(&bytes, Some(GoBinaryArchitecture::Arm64), "/tmp/universal")
                .expect("select the requested slice");
        assert_eq!(selected.file_offset, 128);
        assert_eq!(selected.bytes.len(), 32);
        let identity = selected.selection.expect("record selected slice");
        assert_eq!(identity.offset, 128);
        assert_eq!(identity.byte_length, 32);
        assert_eq!(identity.cpu_type, 0x0100_000c);
        assert_eq!(identity.cpu_subtype, 0);
        assert_eq!(identity.container_table_sha256.len(), 64);
    }

    #[test]
    fn inspects_a_caller_selected_universal_macho_from_one_stable_artifact() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("universal");
        let bytes = universal_macho(&[(0x0100_0007, 3), (0x0100_000c, 0)]);
        fs::write(&path, &bytes).expect("write universal image");
        let input = InspectGoBinaryInput {
            path: path.to_string_lossy().into_owned(),
            architecture: Some(GoBinaryArchitecture::Arm64),
        };

        let report = GoBinaryProvider
            .inspect(&input, &CancellationSignal::new())
            .expect("inspect selected slice");
        assert_eq!(report.artifact.path, input.path);
        assert_eq!(report.artifact.bytes as usize, bytes.len());
        assert_eq!(report.format, GoBinaryFormat::Macho);
        assert_eq!(report.architecture, "arm64");
        assert_eq!(report.selected_slice.as_ref().unwrap().offset, 128);
        assert!(report.build_info.is_none());
    }

    #[test]
    fn universal_macho_requires_exactly_one_matching_slice_and_valid_identity() {
        let bytes = universal_macho(&[(0x0100_0007, 3), (0x0100_000c, 0)]);
        for architecture in [None, Some(GoBinaryArchitecture::Arm)] {
            assert!(select_native_image(&bytes, architecture, "/tmp/universal").is_err());
        }

        let duplicate = universal_macho(&[(0x0100_0007, 3), (0x0100_0007, 8)]);
        assert!(
            select_native_image(
                &duplicate,
                Some(GoBinaryArchitecture::X86_64),
                "/tmp/universal"
            )
            .is_err()
        );

        let mut wrong_identity = universal_macho(&[(0x0100_0007, 3)]);
        wrong_identity[68..72].copy_from_slice(&0x0100_000c_u32.to_le_bytes());
        assert!(
            select_native_image(
                &wrong_identity,
                Some(GoBinaryArchitecture::X86_64),
                "/tmp/universal"
            )
            .is_err()
        );

        let mut invalid_range = universal_macho(&[(0x0100_0007, 3)]);
        invalid_range[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(
            select_native_image(
                &invalid_range,
                Some(GoBinaryArchitecture::X86_64),
                "/tmp/universal"
            )
            .is_err()
        );
    }

    #[test]
    fn adds_the_selected_slice_offset_to_each_go_source_range() {
        let info = rea_domain::go::GoBuildInfo {
            header_offset: 12,
            encoding: rea_domain::go::GoBuildInfoEncoding::Inline,
            go_version: None,
            go_version_bytes_base64: String::new(),
            module_text: None,
            module_bytes_base64: String::new(),
            version_location: rea_domain::go::GoStringLocation {
                offset: 44,
                bytes: 0,
            },
            module_location: rea_domain::go::GoStringLocation {
                offset: 48,
                bytes: 0,
            },
            module: rea_domain::go::GoModuleMetadata {
                path: None,
                main: None,
                dependencies: vec![],
                settings: vec![],
                unparsed_lines: vec![],
                unparsed_line_bytes_base64: vec![],
                complete: true,
            },
        };
        let relocated = add_file_offset(Some(info), 128)
            .expect("add original artifact offset")
            .expect("build info is present");
        assert_eq!(relocated.header_offset, 140);
        assert_eq!(relocated.version_location.offset, 172);
        assert_eq!(relocated.module_location.offset, 176);
    }

    #[test]
    fn inspects_the_current_executable_from_one_stable_artifact() {
        let source = std::env::current_exe().expect("current test executable");
        let bytes = fs::read(&source).expect("read current test executable");
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("subject");
        fs::write(&path, &bytes).expect("write test artifact");
        let input = InspectGoBinaryInput {
            path: path.to_string_lossy().into_owned(),
            architecture: None,
        };

        let report = GoBinaryProvider
            .inspect(&input, &CancellationSignal::new())
            .expect("inspect valid native executable");
        assert_eq!(report.artifact.path, input.path);
        assert_eq!(report.artifact.bytes as usize, bytes.len());
        assert!(!report.architecture.is_empty());
        assert!(report.limitations.iter().any(|limitation| {
            limitation == "Only Go build information is inspected; function names, source mappings, type metadata and decompiled code are not recovered."
        }));
    }
}
