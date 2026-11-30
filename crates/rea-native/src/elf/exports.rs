//! ELF dynamic-symbol export decoding using the shared ELF directory reader.

use std::collections::{BTreeMap, HashSet};

use rea_domain::cancellation::CancellationSignal;
use rea_domain::native::native_exports::{
    ElfExport, ElfExportBinding, ElfExportType, ElfExportVisibility, ElfNativeExports,
    NativeExportCoverage, NativeExportCoverageStatus, NativeExportIssue, NativeExportIssueCode,
    MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES, MAX_NATIVE_EXPORT_ROWS,
};
use serde_json::{Value, json};

use super::header::{ElfClass, read_elf_symbol};
use super::image::{ElfImageFailure, read_elf_directory};
use super::section_names::read_elf_string_bytes;
use super::{BinaryFormatFailureKind, descriptors::latin1};
use rea_domain::native::elf::InspectedArtifact;

const SHT_STRTAB: u32 = 3;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;
const LIMITATIONS: [&str; 3] = [
    "Rows list defined default- or protected-visibility global, weak and unique dynamic symbols; local, hidden, internal and undefined symbols are not exports.",
    "A hidden symbol version is not the default version that a by-name dlsym lookup selects.",
    "Rows reproduce the dynamic symbol table; they do not establish that a symbol is reachable, safe to call or loaded at runtime.",
];

/// Why ELF export inspection failed without a report.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ElfExportsFailure {
    /// The bytes violate an ELF structure consumed by this reader.
    #[error("{0}")]
    Malformed(String),
    /// A fixed export inventory allowance was exceeded.
    #[error("{0}")]
    Limit(String),
    /// Inspection was cancelled.
    #[error("inspection was cancelled")]
    Cancelled,
}

/// Decode defined ELF dynamic symbols and supported GNU version tables.
pub fn parse_elf_exports(
    bytes: &[u8],
    artifact: InspectedArtifact,
    signal: &CancellationSignal,
) -> Result<ElfNativeExports, ElfExportsFailure> {
    if signal.is_cancelled() {
        return Err(ElfExportsFailure::Cancelled);
    }
    let directory = read_elf_directory(bytes).map_err(map_directory_failure)?;
    let bits = if directory.class == ElfClass::Elf64 { 64 } else { 32 };
    let architecture = architecture(directory.machine);
    let byte_order = if directory.endian.little { "little" } else { "big" }.to_owned();
    let base = |exports, coverage, issues, limitations| ElfNativeExports {
        artifact: artifact.clone(), architecture: architecture.clone(), bits, byte_order: byte_order.clone(), exports, coverage, issues, limitations,
    };
    let sections = &directory.sections;
    let dynsym = sections.iter().find(|section| section.header.section_type == SHT_DYNSYM);
    let dynamic_segment = directory.programs.iter().any(|program| program.header.program_type == 2);
    if sections.is_empty() || (dynsym.is_none() && dynamic_segment) {
        let reason = if sections.is_empty() {
            "The ELF has no section headers; enumerating dynamic symbols from the dynamic segment is not implemented"
        } else {
            "The ELF declares a dynamic segment but has no dynamic symbol section; enumerating dynamic symbols from the dynamic segment is not implemented"
        };
        return Ok(base(Vec::new(), NativeExportCoverage {
            status: NativeExportCoverageStatus::Unsupported,
            reason: Some(reason.to_owned()), examined_entries: 0, exports: 0,
        }, Vec::new(), LIMITATIONS.iter().map(|value| (*value).to_owned()).collect()));
    }
    let Some(dynsym) = dynsym else {
        let mut limitations = vec!["The ELF has no dynamic symbol table, so it exports no dynamic symbols.".to_owned()];
        limitations.extend(LIMITATIONS.iter().map(|value| (*value).to_owned()));
        return Ok(base(Vec::new(), coverage(NativeExportCoverageStatus::Complete, None, 0, 0), Vec::new(), limitations));
    };
    let width = if bits == 64 { 24usize } else { 16usize };
    let symbol_section = &dynsym.header;
    let strings = sections.get(symbol_section.link as usize);
    if symbol_section.entry_size != width as u64 || symbol_section.size % width as u64 != 0 || symbol_section.size < width as u64 || strings.is_none_or(|s| s.header.section_type != SHT_STRTAB) {
        return Err(ElfExportsFailure::Malformed("ELF dynamic symbol table entry size, length, null entry or string-table link is invalid".to_owned()));
    }
    let count = usize::try_from(symbol_section.size / width as u64).map_err(|_| ElfExportsFailure::Malformed("ELF dynamic symbol count is invalid".to_owned()))?;
    if count > MAX_NATIVE_EXPORT_ROWS {
        return Err(ElfExportsFailure::Limit(format!("ELF dynamic symbol table declares {count} entries, above the {MAX_NATIVE_EXPORT_ROWS}-entry export inventory allowance")));
    }
    let table = section_bytes(bytes, symbol_section.offset, symbol_section.size, "ELF dynamic symbols")?;
    if table.get(..width).is_none_or(|null| null.iter().any(|byte| *byte != 0)) {
        return Err(ElfExportsFailure::Malformed("ELF dynamic symbol table null entry has nonzero fields".to_owned()));
    }
    let names_header = &strings.expect("validated dynamic string-table link").header;
    let names = section_bytes(bytes, names_header.offset, names_header.size, "ELF dynamic strings")?;
    let mut issues = Vec::new();
    let versym = sections.iter().find(|section| section.header.section_type == SHT_GNU_VERSYM && section.header.link == dynsym.header_offset_index());
    let mut versions: Option<Vec<u16>> = None;
    let mut version_table_bad = false;
    if let Some(section) = versym {
        match section_bytes(bytes, section.header.offset, section.header.size, "ELF symbol versions") {
            Ok(raw) if raw.len() == count.saturating_mul(2) => {
                versions = Some(raw.chunks_exact(2).map(|chunk| directory.endian.u16(chunk, 0).unwrap_or(0)).collect());
            }
            Ok(_) | Err(_) => {
                version_table_bad = true;
                issues.push(NativeExportIssue { code: NativeExportIssueCode::VersionUnresolved, location: Some(hex(section.header.offset)), message: format!("Symbol version table has {} bytes for {count} symbols", section.header.size) });
            }
        }
    }
    let mut version_names = read_version_names(bytes, sections, directory.endian, &mut issues)?;
    let mut unresolved = HashSet::new();
    let mut retained = 0usize;
    let mut exports = Vec::new();
    for index in 1..count {
        if index % 1024 == 0 && signal.is_cancelled() { return Err(ElfExportsFailure::Cancelled); }
        let at = index * width;
        let symbol = read_elf_symbol(&table[at..at + width], directory.class, directory.endian).map_err(ElfExportsFailure::Malformed)?;
        let binding = match symbol.info >> 4 { 1 => ElfExportBinding::Global, 2 => ElfExportBinding::Weak, 10 => ElfExportBinding::Unique, _ => continue };
        let visibility = match symbol.other & 3 { 0 => ElfExportVisibility::Default, 3 => ElfExportVisibility::Protected, _ => continue };
        if symbol.section_index == 0 { continue; }
        let mut version = None;
        if version_table_bad { version = Some(Value::String("unknown".to_owned())); }
        else if let Some(raw_versions) = &versions {
            let raw = raw_versions.get(index).copied().unwrap_or(0);
            let version_index = raw & 0x7fff;
            if version_index >= 2 {
                let found = version_names.remove(&version_index);
                let decoded = found.unwrap_or(None);
                if decoded.is_none() && unresolved.insert(version_index) {
                    issues.push(NativeExportIssue { code: NativeExportIssueCode::VersionUnresolved, location: Some(hex(symbol.value)), message: format!("Version index {version_index}, first used by symbol {index}, has no unambiguous version name") });
                }
                version = Some(json!({
                    "index": version_index,
                    "name": decoded.as_ref().map(|item| &item.0),
                    "name_bytes_base64": decoded.as_ref().and_then(|item| item.1.clone()),
                    "name_utf8_decodable": decoded.as_ref().map(|item| item.2),
                    "hidden": raw & 0x8000 != 0,
                }));
            }
        }
        let raw_name = match read_elf_string_bytes(names, symbol.name_offset as usize) {
            Ok(name) => name,
            Err(error) => {
                issues.push(NativeExportIssue { code: NativeExportIssueCode::NameUnreadable, location: Some(hex(symbol.value)), message: format!("Dynamic symbol {index}: {error}") });
                continue;
            }
        };
        if raw_name.is_empty() {
            issues.push(NativeExportIssue { code: NativeExportIssueCode::NameUnreadable, location: Some(hex(symbol.value)), message: format!("Defined global dynamic symbol {index} has an empty name") });
            continue;
        }
        let (name, base64, utf8) = decode_name(&raw_name);
        charge_text(&mut retained, &name)?;
        if let Some(version_name) = version.as_ref().and_then(|value| value.get("name")).and_then(Value::as_str) { charge_text(&mut retained, version_name)?; }
        if let Some(encoded) = base64.as_deref() { charge_text(&mut retained, encoded)?; }
        if let Some(encoded) = version.as_ref().and_then(|value| value.get("name_bytes_base64")).and_then(Value::as_str) { charge_text(&mut retained, encoded)?; }
        exports.push(ElfExport {
            name, name_bytes_base64: base64, name_utf8_decodable: utf8,
            value: hex(symbol.value), size: symbol.size.to_string(),
            kind: match symbol.info & 0xf { 1 => ElfExportType::Object, 2 => ElfExportType::Function, 6 => ElfExportType::Tls, 10 => ElfExportType::Ifunc, _ => ElfExportType::Other },
            binding, visibility, version,
        });
    }
    let status = if issues.is_empty() { NativeExportCoverageStatus::Complete } else { NativeExportCoverageStatus::Partial };
    Ok(base(exports.clone(), coverage(status, None, (count - 1) as u32, exports.len() as u32), issues, LIMITATIONS.iter().map(|value| (*value).to_owned()).collect()))
}

fn read_version_names(
    bytes: &[u8], sections: &[super::image::SectionRecord], endian: super::header::Endian,
    issues: &mut Vec<NativeExportIssue>,
) -> Result<BTreeMap<u16, Option<(String, Option<String>, bool)>>, ElfExportsFailure> {
    let mut result = BTreeMap::new();
    for section in sections.iter().filter(|section| matches!(section.header.section_type, SHT_GNU_VERNEED | SHT_GNU_VERDEF)) {
        let label = if section.header.section_type == SHT_GNU_VERNEED { "Version requirements" } else { "Version definitions" };
        let Some(strings) = sections.get(section.header.link as usize).filter(|value| value.header.section_type == SHT_STRTAB) else {
            issues.push(NativeExportIssue { code: NativeExportIssueCode::VersionUnresolved, location: Some(hex(section.header.offset)), message: format!("{label} do not link to a string table") });
            continue;
        };
        let table = match section_bytes(bytes, section.header.offset, section.header.size, label) {
            Ok(table) => table,
            Err(error) => { issues.push(NativeExportIssue { code: NativeExportIssueCode::VersionUnresolved, location: Some(hex(section.header.offset)), message: format!("{label}: {error}") }); continue; }
        };
        let names = section_bytes(bytes, strings.header.offset, strings.header.size, "ELF version strings")?;
        let mut offset = 0usize;
        let records = usize::try_from(section.header.info).unwrap_or(usize::MAX).min(MAX_NATIVE_EXPORT_ROWS);
        for record in 0..records {
            let (minimum, aux_offset, next, index, count) = if section.header.section_type == SHT_GNU_VERNEED {
                if offset.checked_add(16).is_none_or(|end| end > table.len()) { break; }
                (16usize, endian.u32(table, offset + 8).unwrap_or(0) as usize, endian.u32(table, offset + 12).unwrap_or(0) as usize, 0u16, endian.u16(table, offset + 2).unwrap_or(0) as usize)
            } else {
                if offset.checked_add(20).is_none_or(|end| end > table.len()) { break; }
                (20usize, endian.u32(table, offset + 12).unwrap_or(0) as usize, endian.u32(table, offset + 16).unwrap_or(0) as usize, endian.u16(table, offset + 4).unwrap_or(0) & 0x7fff, endian.u16(table, offset + 6).unwrap_or(0) as usize)
            };
            if section.header.section_type == SHT_GNU_VERDEF {
                if count == 0 || aux_offset < minimum { break; }
                let Some(name_offset) = offset.checked_add(aux_offset).filter(|at| at + 4 <= table.len()).and_then(|at| endian.u32(table, at)) else { break; };
                if let Ok(raw) = read_elf_string_bytes(names, name_offset as usize) { result.insert(index, decode_name(&raw)); }
            } else {
                if aux_offset < minimum && count > 0 { break; }
                let mut aux = match offset.checked_add(aux_offset) { Some(value) => value, None => break };
                for item in 0..count {
                    if aux.checked_add(16).is_none_or(|end| end > table.len()) { break; }
                    let version_index = endian.u16(table, aux + 6).unwrap_or(0) & 0x7fff;
                    let name_offset = endian.u32(table, aux + 8).unwrap_or(0);
                    if let Ok(raw) = read_elf_string_bytes(names, name_offset as usize) { result.insert(version_index, decode_name(&raw)); }
                    let aux_next = endian.u32(table, aux + 12).unwrap_or(0) as usize;
                    if item + 1 < count { if aux_next < 16 { break; } aux = match aux.checked_add(aux_next) { Some(value) => value, None => break }; }
                }
            }
            if record + 1 < records { if next < minimum { break; } offset = match offset.checked_add(next) { Some(value) => value, None => break }; }
        }
    }
    Ok(result)
}

fn decode_name(raw: &[u8]) -> (String, Option<String>, bool) {
    match std::str::from_utf8(raw) {
        Ok(name) => (name.to_owned(), raw.iter().any(|byte| *byte >= 0x80).then(|| base64(raw)), true),
        Err(_) => (latin1(raw), Some(base64(raw)), false),
    }
}
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0]; let b = *chunk.get(1).unwrap_or(&0); let c = *chunk.get(2).unwrap_or(&0);
        output.push(char::from(TABLE[usize::from(a >> 2)]));
        output.push(char::from(TABLE[usize::from(((a & 3) << 4) | (b >> 4))]));
        output.push(if chunk.len() > 1 { char::from(TABLE[usize::from(((b & 15) << 2) | (c >> 6))]) } else { '=' });
        output.push(if chunk.len() > 2 { char::from(TABLE[usize::from(c & 63)]) } else { '=' });
    }
    output
}
fn section_bytes<'a>(bytes: &'a [u8], offset: u64, size: u64, label: &str) -> Result<&'a [u8], ElfExportsFailure> {
    let start = usize::try_from(offset).map_err(|_| ElfExportsFailure::Malformed(format!("{label} range is invalid")))?;
    let length = usize::try_from(size).map_err(|_| ElfExportsFailure::Malformed(format!("{label} range is invalid")))?;
    bytes.get(start..start.saturating_add(length)).ok_or_else(|| ElfExportsFailure::Malformed(format!("{label} range is truncated or outside the file")))
}
fn charge_text(total: &mut usize, value: &str) -> Result<(), ElfExportsFailure> {
    *total = total.saturating_add(value.len());
    if *total > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES { return Err(ElfExportsFailure::Limit(format!("Export names exceed the {MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES}-byte retained-text allowance"))); }
    Ok(())
}
fn coverage(status: NativeExportCoverageStatus, reason: Option<String>, examined_entries: u32, exports: u32) -> NativeExportCoverage { NativeExportCoverage { status, reason, examined_entries, exports } }
fn architecture(machine: u16) -> String {
    match machine { 3 => "386", 62 => "amd64", 20 => "ppc", 21 => "ppc64", 22 => "s390", 40 => "arm", 183 => "arm64", 8 => "mips", 243 => "riscv", 258 => "loongarch", other => return format!("elf-machine-{other}") }.to_owned()
}
fn hex(value: u64) -> String { format!("0x{value:x}") }
fn map_directory_failure(error: ElfImageFailure) -> ElfExportsFailure { match error { ElfImageFailure::Malformed(message) | ElfImageFailure::Structure(message) => ElfExportsFailure::Malformed(message) } }

/// Format failure category retained for shared provider projection.
pub const fn malformed_kind() -> BinaryFormatFailureKind { BinaryFormatFailureKind::Malformed }
