//! Bounded PE export-directory decoding.
//!
//! Upstream reference: `upstream:src/native/exports/NativeExportParser.ts`.

use std::collections::{BTreeMap, BTreeSet};

use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::native_exports::{
    MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES, MAX_NATIVE_EXPORT_ROWS, NativeExportCoverage,
    NativeExportCoverageStatus, NativeExportIssue, NativeExportIssueCode, PeExport,
    PeExportDirectory, PeNativeExports,
};

use super::hardening::{PeHardeningFailure, PeImage, read_pe_image};
use crate::elf::latin1;

const EXPORT_DIRECTORY: usize = 0;
const EXPORT_DIRECTORY_BYTES: usize = 40;
const MAXIMUM_NAME_BYTES: usize = 4096;
const LIMITATIONS: [&str; 2] = [
    "Rows reproduce the PE export directory; they do not establish that an export is reachable, safe to call or loaded at runtime.",
    "Forwarded exports resolve in another DLL, which is not opened; ordinal-only exports have no name in this image.",
];

/// Decode one PE32 or PE32+ export directory without executing the image.
pub(crate) fn parse_pe_exports(
    bytes: &[u8],
    artifact: InspectedArtifact,
) -> Result<PeNativeExports, PeHardeningFailure> {
    let signal = rea_domain::cancellation::CancellationSignal::new();
    let image = read_pe_image(bytes, &signal)?;
    let (architecture, bits) = (pe_architecture(image.machine), image.bits);
    let Some((rva, size)) = image.data_directory(EXPORT_DIRECTORY) else {
        return Ok(absent(artifact, architecture, bits));
    };
    if rva == 0 && size == 0 {
        return Ok(absent(artifact, architecture, bits));
    }
    if rva == 0 || size == 0 {
        return Err(PeHardeningFailure::Malformed(format!(
            "PE data directory {EXPORT_DIRECTORY} declares a zero RVA or size while the other field is nonzero"
        )));
    }
    let directory_end = u64::from(rva) + u64::from(size);
    if directory_end > (1_u64 << 32) {
        return Err(PeHardeningFailure::Malformed(format!(
            "PE data directory {EXPORT_DIRECTORY} RVA 0x{rva:x} span of {size} bytes extends beyond the 32-bit RVA space"
        )));
    }
    let header = image.map_offset(
        u128::from(image.image_base) + u128::from(rva),
        EXPORT_DIRECTORY_BYTES as u128,
    )?;
    let timestamp = read_u32(bytes, header + 4)?;
    let dll_name_rva = read_u32(bytes, header + 12)?;
    let ordinal_base = read_u32(bytes, header + 16)?;
    let function_count = read_u32(bytes, header + 20)?;
    let name_count = read_u32(bytes, header + 24)?;
    let functions_rva = read_u32(bytes, header + 28)?;
    let names_rva = read_u32(bytes, header + 32)?;
    let ordinals_rva = read_u32(bytes, header + 36)?;
    check_declared_row_budget(function_count, "PE export address table")?;
    check_declared_row_budget(name_count, "PE export name table")?;

    let functions = map_table(&image, functions_rva, function_count, 4)?;
    let names = map_table(&image, names_rva, name_count, 4)?;
    let ordinals = map_table(&image, ordinals_rva, name_count, 2)?;
    let dll_name = match mapped_c_string(&image, bytes, dll_name_rva, MAXIMUM_NAME_BYTES, None) {
        Ok(value) => Some(latin1(&value)),
        Err(_) => None,
    };
    let mut issues = Vec::new();
    if dll_name.is_none() {
        issues.push(NativeExportIssue {
            code: NativeExportIssueCode::NameUnreadable,
            location: Some(hex(u64::from(dll_name_rva))),
            message: "Export directory DLL name could not be read".to_owned(),
        });
    }
    let mut names_by_slot = BTreeMap::<u32, Vec<String>>::new();
    let mut named_slots = BTreeSet::new();
    let mut retained_text = 0usize;
    for index in 0..name_count {
        let slot = read_u16(bytes, ordinals + index as usize * 2)? as u32;
        let name_rva = read_u32(bytes, names + index as usize * 4)?;
        if slot >= function_count {
            issues.push(NativeExportIssue {
                code: NativeExportIssueCode::MalformedEntry,
                location: Some(hex(u64::from(name_rva))),
                message: format!("Export name {index} selects address-table slot {slot}, outside its {function_count} slots"),
            });
            continue;
        }
        named_slots.insert(slot);
        match mapped_c_string(&image, bytes, name_rva, MAXIMUM_NAME_BYTES, None) {
            Ok(raw) => {
                let address = read_u32(bytes, functions + slot as usize * 4)?;
                if address == 0 {
                    continue;
                }
                let text = latin1(&raw);
                retain_text(&mut retained_text, &text)?;
                names_by_slot.entry(slot).or_default().push(text);
            }
            Err(error) => issues.push(NativeExportIssue {
                code: NativeExportIssueCode::NameUnreadable,
                location: Some(hex(u64::from(name_rva))),
                message: error,
            }),
        }
    }
    let mut exports = Vec::new();
    for index in 0..function_count {
        let function_rva = read_u32(bytes, functions + index as usize * 4)?;
        if function_rva == 0 {
            continue;
        }
        let ordinal = u64::from(ordinal_base) + u64::from(index);
        let (address, forwarder) = if function_rva >= rva && u64::from(function_rva) < directory_end {
            let remaining = usize::try_from(directory_end - u64::from(function_rva)).unwrap_or(0);
            match mapped_c_string(
                &image,
                bytes,
                function_rva,
                MAXIMUM_NAME_BYTES.min(remaining.saturating_sub(1)),
                Some(remaining),
            ) {
                Ok(value) => (None, Some(latin1(&value))),
                Err(message) => {
                    issues.push(NativeExportIssue {
                        code: NativeExportIssueCode::MalformedEntry,
                        location: Some(hex(u64::from(function_rva))),
                        message: format!("Forwarder of ordinal {ordinal}: {message}"),
                    });
                    continue;
                }
            }
        } else {
            (Some(hex(u64::from(image.image_base) + u64::from(function_rva))), None)
        };
        if let Some(export_names) = names_by_slot.get(&index) {
            for name in export_names {
                retain_text(&mut retained_text, forwarder.as_deref().unwrap_or(""))?;
                check_row_budget(exports.len() + 1)?;
                exports.push(PeExport { name: Some(name.clone()), ordinal, address: address.clone(), forwarder: forwarder.clone() });
            }
        } else if !named_slots.contains(&index) {
            retain_text(&mut retained_text, forwarder.as_deref().unwrap_or(""))?;
            check_row_budget(exports.len() + 1)?;
            exports.push(PeExport { name: None, ordinal, address, forwarder });
        }
    }
    let coverage = coverage(issues.len(), function_count, exports.len());
    Ok(PeNativeExports {
        artifact,
        architecture,
        bits,
        export_directory: Some(PeExportDirectory { rva, size, dll_name, ordinal_base, timestamp }),
        exports,
        coverage,
        issues,
        limitations: LIMITATIONS.iter().map(|value| (*value).to_owned()).collect(),
    })
}

fn absent(artifact: InspectedArtifact, architecture: String, bits: u8) -> PeNativeExports {
    PeNativeExports {
        artifact,
        architecture,
        bits,
        export_directory: None,
        exports: Vec::new(),
        coverage: coverage(0, 0, 0),
        issues: Vec::new(),
        limitations: std::iter::once("The image declares no export directory, so it exports nothing by name or ordinal.".to_owned())
            .chain(LIMITATIONS.iter().map(|value| (*value).to_owned())).collect(),
    }
}

fn coverage(issues: usize, examined: u32, exports: usize) -> NativeExportCoverage {
    NativeExportCoverage {
        status: if issues == 0 { NativeExportCoverageStatus::Complete } else { NativeExportCoverageStatus::Partial },
        reason: (issues > 0).then(|| format!("{issues} export table issue(s) affect reported rows or metadata; see issues")),
        examined_entries: examined,
        exports: u32::try_from(exports).unwrap_or(u32::MAX),
    }
}

fn map_table(image: &PeImage<'_>, rva: u32, count: u32, width: usize) -> Result<usize, PeHardeningFailure> {
    if count == 0 { return Ok(0); }
    let size = u128::from(count) * width as u128;
    image.map_offset(u128::from(image.image_base) + u128::from(rva), size)
}

fn mapped_c_string(
    image: &PeImage<'_>, bytes: &[u8], rva: u32, maximum: usize, bound: Option<usize>,
) -> Result<Vec<u8>, String> {
    if maximum == 0 { return Err(format!("Export name at RVA {} is empty", hex(u64::from(rva)))); }
    let limit = bound.unwrap_or(maximum).min(maximum);
    let mut output = Vec::new();
    for index in 0..limit {
        let current = u64::from(rva) + index as u64;
        let current = u32::try_from(current).map_err(|_| "Virtual address or string range is not file mapped".to_owned())?;
        let offset = image.map_offset(u128::from(image.image_base) + u128::from(current), 1).map_err(|error| error.to_string())?;
        let byte = *bytes.get(offset).ok_or_else(|| "Virtual address or string range is not file mapped".to_owned())?;
        if byte == 0 {
            if output.is_empty() { return Err(format!("Export name at RVA {} is empty", hex(u64::from(rva)))); }
            return Ok(output);
        }
        output.push(byte);
    }
    if bound.is_some() && output.len() == limit {
        return Err("Export forwarder string does not terminate inside the export directory".to_owned());
    }
    Err(format!("Export name at RVA {} exceeds the {maximum}-byte name allowance or is not NUL-terminated", hex(u64::from(rva))))
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, PeHardeningFailure> {
    bytes.get(offset..offset.saturating_add(2)).and_then(|value| value.first_chunk::<2>()).copied().map(u16::from_le_bytes).ok_or_else(|| PeHardeningFailure::Malformed("PE export structure is truncated".to_owned()))
}
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PeHardeningFailure> {
    bytes.get(offset..offset.saturating_add(4)).and_then(|value| value.first_chunk::<4>()).copied().map(u32::from_le_bytes).ok_or_else(|| PeHardeningFailure::Malformed("PE export structure is truncated".to_owned()))
}
fn hex(value: u64) -> String { format!("0x{value:x}") }
fn check_row_budget(count: u32, label: &str) -> Result<(), PeHardeningFailure> {
    if count as usize > MAX_NATIVE_EXPORT_ROWS {
        return Err(PeHardeningFailure::Malformed(format!("{label} declares {count} entries, above the {MAX_NATIVE_EXPORT_ROWS}-entry export inventory allowance")));
    }
    Ok(())
}
fn check_row_budget_usize(count: usize) -> Result<(), PeHardeningFailure> {
    if count > MAX_NATIVE_EXPORT_ROWS {
        return Err(PeHardeningFailure::Malformed(format!("Export inventory declares {count} entries, above the {MAX_NATIVE_EXPORT_ROWS}-entry export inventory allowance")));
    }
    Ok(())
}
fn retain_text(total: &mut usize, value: &str) -> Result<(), PeHardeningFailure> {
    *total = total.saturating_add(value.len());
    if *total > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES {
        return Err(PeHardeningFailure::Malformed(format!("Export names exceed the {}-byte retained-text allowance", MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES)));
    }
    Ok(())
}
fn check_row_budget(count: usize) -> Result<(), PeHardeningFailure> { check_row_budget_usize(count) }
fn pe_architecture(machine: u16) -> String {
    match machine {
        0x014c => "386".to_owned(), 0x8664 => "amd64".to_owned(), 0x01c0 | 0x01c2 | 0x01c4 => "arm".to_owned(),
        0xaa64 => "arm64".to_owned(), _ => format!("pe-machine-{machine}"),
    }
}
