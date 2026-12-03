//! ELF dynamic-symbol export decoding using the shared ELF directory reader.

use std::collections::{BTreeMap, HashMap, HashSet};

use rea_domain::cancellation::CancellationSignal;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::native_exports::{
    ElfExport, ElfExportVersion, ElfUnknownVersion, ElfVersionRecord,
    MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES, MAX_NATIVE_EXPORT_ROWS, NativeExportIssue,
    NativeExports, NativeExportsCoverage, NativeExportsCoverageStatus, decode_elf_export_name,
};

use super::header::{ElfClass, Endian};
use super::image::{ElfImageFailure, SectionRecord, read_elf_directory};
use super::section_names::{StringTableEntry, observe_string_table_entry};

const SHT_STRTAB: u32 = 3;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;
const PT_DYNAMIC: u32 = 2;
const MAXIMUM_NAME_BYTES: usize = 65_536;
const VERSION_VISIT_INTERVAL: usize = 1024;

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
) -> Result<NativeExports, ElfExportsFailure> {
    if signal.is_cancelled() {
        return Err(ElfExportsFailure::Cancelled);
    }
    let directory = read_elf_directory(bytes).map_err(map_directory_failure)?;
    if signal.is_cancelled() {
        return Err(ElfExportsFailure::Cancelled);
    }

    let bits = directory.class.bits() as u8;
    let architecture = architecture(directory.machine);
    let byte_order = if directory.endian.little {
        "little"
    } else {
        "big"
    }
    .to_owned();
    let sections = &directory.sections;
    let base = |exports, coverage, issues, limitations| NativeExports::Elf {
        artifact: artifact.clone(),
        architecture: architecture.clone(),
        bits,
        byte_order: byte_order.clone(),
        exports,
        coverage,
        issues,
        limitations,
    };
    let dynsym = sections
        .iter()
        .find(|section| section.header.section_type == SHT_DYNSYM);
    let dynamic_segment = directory
        .programs
        .iter()
        .any(|program| program.header.program_type == PT_DYNAMIC);

    if sections.is_empty() || (dynsym.is_none() && dynamic_segment) {
        let reason = if sections.is_empty() {
            "The ELF has no section headers; enumerating dynamic symbols from the dynamic segment is not implemented"
        } else {
            "The ELF declares a dynamic segment but has no dynamic symbol section; enumerating dynamic symbols from the dynamic segment is not implemented"
        };
        return Ok(base(
            Vec::new(),
            coverage(
                NativeExportsCoverageStatus::Unsupported,
                Some(reason.to_owned()),
                0,
                0,
            ),
            Vec::new(),
            limitations(),
        ));
    }
    let Some(dynsym) = dynsym else {
        let mut limits = vec![
            "The ELF has no dynamic symbol table, so it exports no dynamic symbols.".to_owned(),
        ];
        limits.extend(LIMITATIONS.iter().map(|value| (*value).to_owned()));
        return Ok(base(
            Vec::new(),
            coverage(NativeExportsCoverageStatus::Complete, None, 0, 0),
            Vec::new(),
            limits,
        ));
    };

    let width = directory.class.symbol_bytes();
    let symbol_section = &dynsym.header;
    let string_section = usize::try_from(symbol_section.link)
        .ok()
        .and_then(|index| sections.get(index));
    if symbol_section.entry_size != width as u64
        || symbol_section.size % width as u64 != 0
        || symbol_section.size < width as u64
        || string_section.is_none_or(|section| section.header.section_type != SHT_STRTAB)
    {
        return Err(ElfExportsFailure::Malformed(
            "ELF dynamic symbol table entry size, length, null entry or string-table link is invalid"
                .to_owned(),
        ));
    }

    let count = usize::try_from(symbol_section.size / width as u64).map_err(|_| {
        ElfExportsFailure::Malformed("ELF dynamic symbol count is invalid".to_owned())
    })?;
    if count > MAX_NATIVE_EXPORT_ROWS {
        return Err(ElfExportsFailure::Limit(format!(
            "ELF dynamic symbol table declares {count} entries, above the {MAX_NATIVE_EXPORT_ROWS}-entry export inventory allowance"
        )));
    }
    let table = section_bytes(
        bytes,
        symbol_section.offset,
        symbol_section.size,
        "ELF dynamic symbols",
    )?;
    if table
        .get(..width)
        .is_none_or(|null_entry| null_entry.iter().any(|byte| *byte != 0))
    {
        return Err(ElfExportsFailure::Malformed(
            "ELF dynamic symbol table null entry has nonzero fields".to_owned(),
        ));
    }
    let Some(strings) = string_section else {
        return Err(ElfExportsFailure::Malformed(
            "ELF dynamic symbol table string-table link is invalid".to_owned(),
        ));
    };
    let names = section_bytes(
        bytes,
        strings.header.offset,
        strings.header.size,
        "ELF dynamic strings",
    )?;

    let mut issues = Vec::new();
    let dynsym_index = sections
        .iter()
        .position(|section| std::ptr::eq(section, dynsym));
    let versym = dynsym_index.and_then(|index| {
        sections.iter().find(|section| {
            section.header.section_type == SHT_GNU_VERSYM
                && usize::try_from(section.header.link).ok() == Some(index)
        })
    });
    let mut version_values = None;
    let mut bad_versym = false;
    let mut versym_issue_reported = false;
    if let Some(section) = versym {
        let expected_size = count.checked_mul(2).ok_or_else(|| {
            ElfExportsFailure::Malformed("ELF symbol version table length is invalid".to_owned())
        })?;
        match section_bytes(
            bytes,
            section.header.offset,
            section.header.size,
            "ELF symbol versions",
        ) {
            Ok(raw) if raw.len() == expected_size => {
                let mut values = Vec::with_capacity(count);
                for (index, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
                    if index % VERSION_VISIT_INTERVAL == 0 && signal.is_cancelled() {
                        return Err(ElfExportsFailure::Cancelled);
                    }
                    let Some(value) = directory.endian.u16(chunk, 0) else {
                        bad_versym = true;
                        break;
                    };
                    values.push(value);
                }
                if values.len() == count {
                    version_values = Some(values);
                } else {
                    bad_versym = true;
                }
            }
            Ok(_) => bad_versym = true,
            Err(error) => {
                bad_versym = true;
                versym_issue_reported = true;
                issues.push(NativeExportIssue {
                    code: "version_unresolved".to_owned(),
                    location: Some(hex(section.header.offset)),
                    message: error.to_string(),
                });
            }
        }
        if bad_versym && !versym_issue_reported {
            issues.push(NativeExportIssue {
                code: "version_unresolved".to_owned(),
                location: Some(hex(section.header.offset)),
                message: format!(
                    "Symbol version table has {} bytes for {count} symbols",
                    section.header.size
                ),
            });
        }
    }

    if signal.is_cancelled() {
        return Err(ElfExportsFailure::Cancelled);
    }
    let version_names = read_version_names(bytes, sections, directory.endian, &mut issues, signal)?;
    if signal.is_cancelled() {
        return Err(ElfExportsFailure::Cancelled);
    }
    let mut unresolved = HashSet::new();
    let mut retained_text = 0usize;
    let mut exports = Vec::new();
    for index in 1..count {
        if (index - 1) % VERSION_VISIT_INTERVAL == 0 && signal.is_cancelled() {
            return Err(ElfExportsFailure::Cancelled);
        }
        let start = index.checked_mul(width).ok_or_else(|| {
            ElfExportsFailure::Malformed("ELF dynamic symbol offset is invalid".to_owned())
        })?;
        let end = start.checked_add(width).ok_or_else(|| {
            ElfExportsFailure::Malformed("ELF dynamic symbol offset is invalid".to_owned())
        })?;
        let record = table.get(start..end).ok_or_else(|| {
            ElfExportsFailure::Malformed("ELF dynamic symbol record is truncated".to_owned())
        })?;
        let symbol = read_symbol(record, directory.class, directory.endian)?;
        let binding = match symbol.info >> 4 {
            1 => "global",
            2 => "weak",
            10 => "unique",
            _ => continue,
        };
        let visibility = match symbol.other & 3 {
            0 => "default",
            3 => "protected",
            _ => continue,
        };
        if symbol.section_index == 0 {
            continue;
        }

        let version = if bad_versym {
            Some(ElfExportVersion::Unknown(ElfUnknownVersion))
        } else if let Some(values) = &version_values {
            match values.get(index).copied() {
                None => {
                    issues.push(NativeExportIssue {
                        code: "version_unresolved".to_owned(),
                        location: Some(hex(symbol.value)),
                        message: "Symbol version table is missing a dynamic symbol entry"
                            .to_owned(),
                    });
                    Some(ElfExportVersion::Unknown(ElfUnknownVersion))
                }
                Some(raw_version) => {
                    let version_index = raw_version & 0x7fff;
                    if version_index < 2 {
                        None
                    } else {
                        let decoded = version_names.get(&version_index).cloned().flatten();
                        if decoded.is_none() && unresolved.insert(version_index) {
                            issues.push(NativeExportIssue {
                                code: "version_unresolved".to_owned(),
                                location: Some(hex(symbol.value)),
                                message: format!(
                                    "Version index {version_index}, first used by symbol {index}, has no unambiguous version name"
                                ),
                            });
                        }
                        Some(ElfExportVersion::Record(ElfVersionRecord {
                            index: version_index,
                            name: decoded.as_ref().map(|item| item.name.clone()),
                            name_bytes_base64: decoded
                                .as_ref()
                                .and_then(|item| item.name_bytes_base64.clone()),
                            name_utf8_decodable: decoded
                                .as_ref()
                                .map(|item| item.name_utf8_decodable),
                            hidden: raw_version & 0x8000 != 0,
                        }))
                    }
                }
            }
        } else {
            None
        };

        let (name, utf8, base64) = match read_export_name(names, symbol.name_offset) {
            Ok(value) => value,
            Err(error) => {
                issues.push(NativeExportIssue {
                    code: "name_unreadable".to_owned(),
                    location: Some(hex(symbol.value)),
                    message: format!("Dynamic symbol {index}: {error}"),
                });
                continue;
            }
        };
        if name.is_empty() {
            issues.push(NativeExportIssue {
                code: "name_unreadable".to_owned(),
                location: Some(hex(symbol.value)),
                message: format!("Defined global dynamic symbol {index} has an empty name"),
            });
            continue;
        }
        charge_export_text(
            &mut retained_text,
            &name,
            base64.as_deref(),
            version.as_ref(),
        )?;
        exports.push(ElfExport {
            name,
            name_bytes_base64: base64,
            name_utf8_decodable: utf8,
            value: hex(symbol.value),
            size: symbol.size.to_string(),
            symbol_type: symbol_type(symbol.info & 0x0f),
            binding: binding.to_owned(),
            visibility: visibility.to_owned(),
            version,
        });
    }

    if signal.is_cancelled() {
        return Err(ElfExportsFailure::Cancelled);
    }
    let status = if issues.is_empty() {
        NativeExportsCoverageStatus::Complete
    } else {
        NativeExportsCoverageStatus::Partial
    };
    let reason = (!issues.is_empty()).then(|| {
        format!(
            "{} export table issue(s) affect reported rows or metadata; see issues",
            issues.len()
        )
    });
    let export_count = u32::try_from(exports.len()).map_err(|_| {
        ElfExportsFailure::Limit("ELF export row count cannot be represented".to_owned())
    })?;
    let examined = u32::try_from(count.saturating_sub(1)).map_err(|_| {
        ElfExportsFailure::Limit("ELF examined symbol count cannot be represented".to_owned())
    })?;
    Ok(base(
        exports,
        coverage(status, reason, examined, export_count),
        issues,
        limitations(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Symbol {
    name_offset: u32,
    info: u8,
    other: u8,
    section_index: u16,
    value: u64,
    size: u64,
}

fn read_symbol(bytes: &[u8], class: ElfClass, endian: Endian) -> Result<Symbol, ElfExportsFailure> {
    let wide = class.is_wide();
    let name_offset = endian.u32(bytes, 0);
    let info_at = if wide { 4 } else { 12 };
    let other_at = info_at + 1;
    let section_at = if wide { 6 } else { 14 };
    let value_at = if wide { 8 } else { 4 };
    let size_at = if wide { 16 } else { 8 };
    let symbol = name_offset
        .zip(bytes.get(info_at).copied())
        .zip(bytes.get(other_at).copied())
        .zip(endian.u16(bytes, section_at))
        .zip(endian.word(class, bytes, value_at))
        .zip(endian.word(class, bytes, size_at));
    let Some((((((name_offset, info), other), section_index), value), size)) = symbol else {
        return Err(ElfExportsFailure::Malformed(
            "ELF dynamic symbol record is truncated".to_owned(),
        ));
    };
    Ok(Symbol {
        name_offset,
        info,
        other,
        section_index,
        value,
        size,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedName {
    name: String,
    name_bytes_base64: Option<String>,
    name_utf8_decodable: bool,
}

fn read_export_name(names: &[u8], offset: u32) -> Result<(String, bool, Option<String>), String> {
    let offset = usize::try_from(offset)
        .map_err(|_| "ELF string offset is outside its string table".to_owned())?;
    match observe_string_table_entry(names, offset, MAXIMUM_NAME_BYTES) {
        StringTableEntry::Outside => {
            Err("ELF string offset is outside its string table".to_owned())
        }
        StringTableEntry::Terminated(raw) => {
            let (name, utf8, base64) = decode_elf_export_name(raw);
            Ok((name, utf8, base64))
        }
        StringTableEntry::Truncated { examined_bytes } => {
            let end = offset.saturating_add(examined_bytes);
            if end < names.len() {
                Err(format!(
                    "String termination was not established within its {MAXIMUM_NAME_BYTES}-byte read allowance"
                ))
            } else {
                Err("ELF string is unterminated inside its string table".to_owned())
            }
        }
    }
}

#[derive(Debug)]
enum VersionWalkFailure {
    Malformed(String),
    Work(String),
    Cancelled,
}

impl From<String> for VersionWalkFailure {
    fn from(message: String) -> Self {
        Self::Malformed(message)
    }
}

struct VersionNames {
    by_index: BTreeMap<u16, Option<DecodedName>>,
    decoded: HashMap<(usize, u32), Result<Option<DecodedName>, String>>,
    decoded_bytes: usize,
    retained_bytes: usize,
}

impl VersionNames {
    fn new() -> Self {
        Self {
            by_index: BTreeMap::new(),
            decoded: HashMap::new(),
            decoded_bytes: 0,
            retained_bytes: 0,
        }
    }

    fn read(
        &mut self,
        section_index: usize,
        names: &[u8],
        name_offset: u32,
    ) -> Result<Option<DecodedName>, VersionWalkFailure> {
        let key = (section_index, name_offset);
        if let Some(cached) = self.decoded.get(&key) {
            return cached.clone().map_err(VersionWalkFailure::Malformed);
        }
        if self.decoded.len() >= MAX_NATIVE_EXPORT_ROWS {
            return Err(VersionWalkFailure::Work(format!(
                "ELF version name decoding exceeds its {MAX_NATIVE_EXPORT_ROWS}-entry cache allowance; remaining version names are unknown"
            )));
        }

        let result = match read_export_name(names, name_offset) {
            Ok((name, utf8, base64)) if !name.is_empty() => Ok(Some(DecodedName {
                name,
                name_bytes_base64: base64,
                name_utf8_decodable: utf8,
            })),
            Ok(_) => Ok(None),
            Err(error) => Err(error),
        };
        let charge = match &result {
            Ok(Some(decoded)) => 512usize.saturating_add(
                decoded
                    .name
                    .len()
                    .saturating_add(decoded.name_bytes_base64.as_ref().map_or(0, String::len))
                    .saturating_mul(6),
            ),
            Ok(None) => 512,
            Err(_) => 4096,
        };
        if self.decoded_bytes.saturating_add(charge) > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES {
            return Err(VersionWalkFailure::Work(format!(
                "ELF version name decoding exceeds its {MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES}-byte cache allowance; remaining version names are unknown"
            )));
        }
        self.decoded_bytes += charge;
        self.decoded.insert(key, result.clone());
        result.map_err(VersionWalkFailure::Malformed)
    }

    fn insert(
        &mut self,
        index: u16,
        decoded: Option<DecodedName>,
    ) -> Result<(), VersionWalkFailure> {
        let previous_bytes = self
            .by_index
            .get(&index)
            .and_then(Option::as_ref)
            .map_or(0, decoded_name_bytes);
        let next_bytes = decoded.as_ref().map_or(0, decoded_name_bytes);
        let total = self
            .retained_bytes
            .saturating_sub(previous_bytes)
            .saturating_add(next_bytes);
        if total > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES {
            return Err(VersionWalkFailure::Work(format!(
                "ELF version names exceed the {MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES}-byte retained-text allowance; remaining version names are unknown"
            )));
        }
        self.by_index.insert(index, decoded);
        self.retained_bytes = total;
        Ok(())
    }
}

fn decoded_name_bytes(name: &DecodedName) -> usize {
    name.name
        .len()
        .saturating_add(name.name_bytes_base64.as_ref().map_or(0, String::len))
}

fn read_version_names(
    bytes: &[u8],
    sections: &[SectionRecord],
    endian: Endian,
    issues: &mut Vec<NativeExportIssue>,
    signal: &CancellationSignal,
) -> Result<BTreeMap<u16, Option<DecodedName>>, ElfExportsFailure> {
    let mut names = VersionNames::new();
    if let Some(section) = sections
        .iter()
        .find(|section| section.header.section_type == SHT_GNU_VERNEED)
    {
        let outcome = parse_version_requirements(
            bytes, sections, section, endian, signal, &mut names, issues,
        );
        handle_version_outcome(outcome, section, "Version requirements", &mut names, issues)?;
    }
    if let Some(section) = sections
        .iter()
        .find(|section| section.header.section_type == SHT_GNU_VERDEF)
    {
        let outcome =
            parse_version_definitions(bytes, sections, section, endian, signal, &mut names);
        handle_version_outcome(outcome, section, "Version definitions", &mut names, issues)?;
    }
    Ok(names.by_index)
}

fn handle_version_outcome(
    outcome: Result<(), VersionWalkFailure>,
    section: &SectionRecord,
    label: &str,
    names: &mut VersionNames,
    issues: &mut Vec<NativeExportIssue>,
) -> Result<(), ElfExportsFailure> {
    match outcome {
        Ok(()) => Ok(()),
        Err(VersionWalkFailure::Cancelled) => Err(ElfExportsFailure::Cancelled),
        Err(VersionWalkFailure::Malformed(message)) => {
            issues.push(NativeExportIssue {
                code: "version_unresolved".to_owned(),
                location: Some(hex(section.header.offset)),
                message: format!("{label}: {message}"),
            });
            Ok(())
        }
        Err(VersionWalkFailure::Work(message)) => {
            names.by_index.clear();
            names.retained_bytes = 0;
            issues.push(NativeExportIssue {
                code: "version_unresolved".to_owned(),
                location: Some(hex(section.header.offset)),
                message: format!("{label}: {message}"),
            });
            Ok(())
        }
    }
}

fn version_section_data<'a>(
    bytes: &'a [u8],
    sections: &[SectionRecord],
    section: &SectionRecord,
    label: &str,
) -> Result<(&'a [u8], &'a [u8], usize), String> {
    let string_index = usize::try_from(section.header.link)
        .ok()
        .filter(|index| {
            sections
                .get(*index)
                .is_some_and(|strings| strings.header.section_type == SHT_STRTAB)
        })
        .ok_or_else(|| format!("{label} do not link to a string table"))?;
    let strings = sections
        .get(string_index)
        .ok_or_else(|| format!("{label} do not link to a string table"))?;
    let table = section_bytes(bytes, section.header.offset, section.header.size, label)
        .map_err(|error| error.to_string())?;
    let name_bytes = section_bytes(
        bytes,
        strings.header.offset,
        strings.header.size,
        &format!("{label} strings"),
    )
    .map_err(|error| error.to_string())?;
    Ok((table, name_bytes, string_index))
}

struct VersionVisitBudget {
    allowance: usize,
    visited: usize,
}

impl VersionVisitBudget {
    fn new(table_size: usize, minimum_record_bytes: usize) -> Self {
        Self {
            allowance: (table_size / minimum_record_bytes).min(MAX_NATIVE_EXPORT_ROWS),
            visited: 0,
        }
    }

    fn visit(
        &mut self,
        signal: &CancellationSignal,
        table_size: usize,
    ) -> Result<(), VersionWalkFailure> {
        if signal.is_cancelled() {
            return Err(VersionWalkFailure::Cancelled);
        }
        self.visited = self.visited.saturating_add(1);
        if self.visited > self.allowance {
            return Err(VersionWalkFailure::Work(format!(
                "ELF version traversal work allowance of {} record visits was exhausted; remaining version names are unknown",
                self.allowance.min(table_size)
            )));
        }
        Ok(())
    }
}

fn parse_version_requirements(
    bytes: &[u8],
    sections: &[SectionRecord],
    section: &SectionRecord,
    endian: Endian,
    signal: &CancellationSignal,
    names: &mut VersionNames,
    issues: &mut Vec<NativeExportIssue>,
) -> Result<(), VersionWalkFailure> {
    let (table, strings, string_index) =
        version_section_data(bytes, sections, section, "Version requirements")?;
    let mut budget = VersionVisitBudget::new(table.len(), 16);
    let mut offset = 0usize;
    for record in 0..section.header.info {
        if offset.checked_add(16).is_none_or(|end| end > table.len()) {
            return Err(VersionWalkFailure::Malformed(
                "Version requirement chain leaves its section".to_owned(),
            ));
        }
        budget.visit(signal, table.len())?;
        let auxiliary_count = read_u16(table, offset + 2, endian)?;
        let auxiliary_offset =
            usize::try_from(read_u32(table, offset + 8, endian)?).map_err(|_| {
                VersionWalkFailure::Malformed(
                    "Version requirement auxiliary offset is invalid".to_owned(),
                )
            })?;
        let next = usize::try_from(read_u32(table, offset + 12, endian)?).map_err(|_| {
            VersionWalkFailure::Malformed("Version requirement next offset is invalid".to_owned())
        })?;
        if auxiliary_count > 0 && auxiliary_offset < 16 {
            return Err(VersionWalkFailure::Malformed(
                "Version requirement auxiliary chain starts inside its header".to_owned(),
            ));
        }
        let mut auxiliary = offset.checked_add(auxiliary_offset).ok_or_else(|| {
            VersionWalkFailure::Malformed(
                "Version requirement auxiliary offset overflows".to_owned(),
            )
        })?;
        for item in 0..auxiliary_count {
            if auxiliary
                .checked_add(16)
                .is_none_or(|end| end > table.len())
            {
                return Err(VersionWalkFailure::Malformed(
                    "Version requirement auxiliary chain leaves its section".to_owned(),
                ));
            }
            budget.visit(signal, table.len())?;
            let version_index = read_u16(table, auxiliary + 6, endian)? & 0x7fff;
            let name_offset = read_u32(table, auxiliary + 8, endian)?;
            let auxiliary_next = usize::try_from(read_u32(table, auxiliary + 12, endian)?)
                .map_err(|_| {
                    VersionWalkFailure::Malformed(
                        "Version requirement auxiliary next offset is invalid".to_owned(),
                    )
                })?;
            match names.read(string_index, strings, name_offset) {
                Ok(decoded) => names.insert(version_index, decoded)?,
                Err(VersionWalkFailure::Malformed(message)) => issues.push(NativeExportIssue {
                    code: "version_unresolved".to_owned(),
                    location: Some(hex(section.header.offset.saturating_add(auxiliary as u64))),
                    message: format!("Version requirement name: {message}"),
                }),
                Err(error) => return Err(error),
            }
            if item + 1 < auxiliary_count {
                if auxiliary_next < 16 {
                    return Err(VersionWalkFailure::Malformed(
                        "Version requirement auxiliary chain ends before its declared count"
                            .to_owned(),
                    ));
                }
                auxiliary = auxiliary.checked_add(auxiliary_next).ok_or_else(|| {
                    VersionWalkFailure::Malformed(
                        "Version requirement auxiliary offset overflows".to_owned(),
                    )
                })?;
            }
        }
        if record + 1 < section.header.info {
            if next < 16 {
                return Err(VersionWalkFailure::Malformed(
                    "Version requirement chain ends before its declared count".to_owned(),
                ));
            }
            offset = offset.checked_add(next).ok_or_else(|| {
                VersionWalkFailure::Malformed(
                    "Version requirement record offset overflows".to_owned(),
                )
            })?;
        }
    }
    Ok(())
}

fn parse_version_definitions(
    bytes: &[u8],
    sections: &[SectionRecord],
    section: &SectionRecord,
    endian: Endian,
    signal: &CancellationSignal,
    names: &mut VersionNames,
) -> Result<(), VersionWalkFailure> {
    let (table, strings, string_index) =
        version_section_data(bytes, sections, section, "Version definitions")?;
    let mut budget = VersionVisitBudget::new(table.len(), 8);
    let mut offset = 0usize;
    for record in 0..section.header.info {
        if offset.checked_add(20).is_none_or(|end| end > table.len()) {
            return Err(VersionWalkFailure::Malformed(
                "Version definition chain leaves its section".to_owned(),
            ));
        }
        budget.visit(signal, table.len())?;
        let version_index = read_u16(table, offset + 4, endian)? & 0x7fff;
        let auxiliary_count = read_u16(table, offset + 6, endian)?;
        let auxiliary_offset =
            usize::try_from(read_u32(table, offset + 12, endian)?).map_err(|_| {
                VersionWalkFailure::Malformed(
                    "Version definition auxiliary offset is invalid".to_owned(),
                )
            })?;
        let next = usize::try_from(read_u32(table, offset + 16, endian)?).map_err(|_| {
            VersionWalkFailure::Malformed("Version definition next offset is invalid".to_owned())
        })?;
        if auxiliary_count == 0
            || auxiliary_offset < 20
            || offset
                .checked_add(auxiliary_offset)
                .and_then(|at| at.checked_add(8))
                .is_none_or(|end| end > table.len())
        {
            return Err(VersionWalkFailure::Malformed(
                "Version definition name entry leaves its section".to_owned(),
            ));
        }
        let mut auxiliary = offset.checked_add(auxiliary_offset).ok_or_else(|| {
            VersionWalkFailure::Malformed(
                "Version definition auxiliary offset overflows".to_owned(),
            )
        })?;
        let name_offset = read_u32(table, auxiliary, endian)?;
        match names.read(string_index, strings, name_offset) {
            Ok(decoded) => names.insert(version_index, decoded)?,
            Err(VersionWalkFailure::Malformed(message)) => {
                return Err(VersionWalkFailure::Malformed(format!(
                    "Version definition name: {message}"
                )));
            }
            Err(error) => return Err(error),
        }
        for item in 0..auxiliary_count {
            if auxiliary.checked_add(8).is_none_or(|end| end > table.len()) {
                return Err(VersionWalkFailure::Malformed(
                    "Version definition auxiliary chain leaves its section".to_owned(),
                ));
            }
            budget.visit(signal, table.len())?;
            if item + 1 < auxiliary_count {
                let auxiliary_next = usize::try_from(read_u32(table, auxiliary + 4, endian)?)
                    .map_err(|_| {
                        VersionWalkFailure::Malformed(
                            "Version definition auxiliary next offset is invalid".to_owned(),
                        )
                    })?;
                if auxiliary_next < 8 {
                    return Err(VersionWalkFailure::Malformed(
                        "Version definition auxiliary chain ends before its declared count"
                            .to_owned(),
                    ));
                }
                auxiliary = auxiliary.checked_add(auxiliary_next).ok_or_else(|| {
                    VersionWalkFailure::Malformed(
                        "Version definition auxiliary offset overflows".to_owned(),
                    )
                })?;
            }
        }
        if record + 1 < section.header.info {
            if next < 20 {
                return Err(VersionWalkFailure::Malformed(
                    "Version definition chain ends before its declared count".to_owned(),
                ));
            }
            offset = offset.checked_add(next).ok_or_else(|| {
                VersionWalkFailure::Malformed(
                    "Version definition record offset overflows".to_owned(),
                )
            })?;
        }
    }
    Ok(())
}

fn read_u16(bytes: &[u8], offset: usize, endian: Endian) -> Result<u16, VersionWalkFailure> {
    endian.u16(bytes, offset).ok_or_else(|| {
        VersionWalkFailure::Malformed("GNU version table field is truncated".to_owned())
    })
}

fn read_u32(bytes: &[u8], offset: usize, endian: Endian) -> Result<u32, VersionWalkFailure> {
    endian.u32(bytes, offset).ok_or_else(|| {
        VersionWalkFailure::Malformed("GNU version table field is truncated".to_owned())
    })
}

fn charge_export_text(
    retained: &mut usize,
    name: &str,
    name_base64: Option<&str>,
    version: Option<&ElfExportVersion>,
) -> Result<(), ElfExportsFailure> {
    let mut additional = name.len().saturating_add(name_base64.map_or(0, str::len));
    if let Some(ElfExportVersion::Record(record)) = version {
        additional = additional
            .saturating_add(record.name.as_ref().map_or(0, String::len))
            .saturating_add(record.name_bytes_base64.as_ref().map_or(0, String::len));
    }
    *retained = retained.saturating_add(additional);
    if *retained > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES {
        return Err(ElfExportsFailure::Limit(format!(
            "Export names exceed the {MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES}-byte retained-text allowance"
        )));
    }
    Ok(())
}

fn section_bytes<'a>(
    bytes: &'a [u8],
    offset: u64,
    size: u64,
    label: &str,
) -> Result<&'a [u8], ElfExportsFailure> {
    let start = usize::try_from(offset)
        .map_err(|_| ElfExportsFailure::Malformed(format!("{label} range is invalid")))?;
    let length = usize::try_from(size)
        .map_err(|_| ElfExportsFailure::Malformed(format!("{label} range is invalid")))?;
    let end = start
        .checked_add(length)
        .ok_or_else(|| ElfExportsFailure::Malformed(format!("{label} range is invalid")))?;
    bytes.get(start..end).ok_or_else(|| {
        ElfExportsFailure::Malformed(format!("{label} range is truncated or outside the file"))
    })
}

fn coverage(
    status: NativeExportsCoverageStatus,
    reason: Option<String>,
    examined_entries: u32,
    exports: u32,
) -> NativeExportsCoverage {
    NativeExportsCoverage {
        status,
        reason,
        examined_entries,
        exports,
    }
}

fn limitations() -> Vec<String> {
    LIMITATIONS
        .iter()
        .map(|value| (*value).to_owned())
        .collect()
}

fn symbol_type(value: u8) -> String {
    match value {
        1 => "object",
        2 => "function",
        6 => "tls",
        10 => "ifunc",
        _ => "other",
    }
    .to_owned()
}

fn architecture(machine: u16) -> String {
    match machine {
        3 => "386",
        62 => "amd64",
        20 => "ppc",
        21 => "ppc64",
        22 => "s390",
        40 => "arm",
        183 => "arm64",
        8 => "mips",
        243 => "riscv",
        258 => "loongarch",
        other => return format!("elf-machine-{other}"),
    }
    .to_owned()
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn map_directory_failure(error: ElfImageFailure) -> ElfExportsFailure {
    match error {
        ElfImageFailure::Malformed(message) | ElfImageFailure::Structure(message) => {
            ElfExportsFailure::Malformed(message)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use rea_domain::digest::Sha256Digest;

    #[derive(Clone)]
    struct TestSymbol {
        name: Vec<u8>,
        binding: u8,
        symbol_type: u8,
        visibility: u8,
        section_index: u16,
        value: u64,
        size: u64,
        version: u16,
    }

    impl TestSymbol {
        fn named(name: impl Into<Vec<u8>>) -> Self {
            Self {
                name: name.into(),
                binding: 1,
                symbol_type: 2,
                visibility: 0,
                section_index: 1,
                value: 0x1000,
                size: 8,
                version: 1,
            }
        }
    }

    #[derive(Clone)]
    struct TestSection {
        section_type: u32,
        link: u32,
        info: u32,
        entry_size: u64,
        data: Vec<u8>,
    }

    struct TestImageOptions {
        symbols: Vec<TestSymbol>,
        include_versym: bool,
        versym_override: Option<Vec<u8>>,
        requirements: Vec<(u16, Vec<u8>)>,
        definitions: Vec<(u16, Vec<u8>)>,
        malformed_requirement_aux: bool,
        dynamic_segment: bool,
        sections_present: bool,
        include_dynsym: bool,
    }

    impl Default for TestImageOptions {
        fn default() -> Self {
            Self {
                symbols: Vec::new(),
                include_versym: false,
                versym_override: None,
                requirements: Vec::new(),
                definitions: Vec::new(),
                malformed_requirement_aux: false,
                dynamic_segment: false,
                sections_present: true,
                include_dynsym: true,
            }
        }
    }

    fn artifact(bytes: &[u8]) -> InspectedArtifact {
        InspectedArtifact {
            path: "/fixture/lib.so".to_owned(),
            sha256: Sha256Digest::of(bytes),
            bytes: u32::try_from(bytes.len()).unwrap(),
        }
    }

    fn append_string(strings: &mut Vec<u8>, value: &[u8]) -> u32 {
        let offset = u32::try_from(strings.len()).unwrap();
        strings.extend_from_slice(value);
        strings.push(0);
        offset
    }

    fn append_u16(bytes: &mut Vec<u8>, value: u16) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn append_u32(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn append_u64(bytes: &mut Vec<u8>, value: u64) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn make_image(options: TestImageOptions) -> Vec<u8> {
        let mut strings = vec![0];
        let symbol_name_offsets: Vec<u32> = options
            .symbols
            .iter()
            .map(|symbol| append_string(&mut strings, &symbol.name))
            .collect();
        let requirement_offsets: Vec<u32> = options
            .requirements
            .iter()
            .map(|(_, name)| append_string(&mut strings, name))
            .collect();
        let definition_offsets: Vec<u32> = options
            .definitions
            .iter()
            .map(|(_, name)| append_string(&mut strings, name))
            .collect();

        let mut dynsym = vec![0; 24];
        for (symbol, name_offset) in options.symbols.iter().zip(symbol_name_offsets) {
            append_u32(&mut dynsym, name_offset);
            dynsym.push((symbol.binding << 4) | (symbol.symbol_type & 0x0f));
            dynsym.push(symbol.visibility);
            append_u16(&mut dynsym, symbol.section_index);
            append_u64(&mut dynsym, symbol.value);
            append_u64(&mut dynsym, symbol.size);
        }

        let mut sections = vec![TestSection {
            section_type: 0,
            link: 0,
            info: 0,
            entry_size: 0,
            data: Vec::new(),
        }];
        if options.sections_present {
            sections.push(TestSection {
                section_type: SHT_STRTAB,
                link: 0,
                info: 0,
                entry_size: 0,
                data: strings,
            });
            if options.include_dynsym {
                sections.push(TestSection {
                    section_type: SHT_DYNSYM,
                    link: 1,
                    info: 0,
                    entry_size: 24,
                    data: dynsym,
                });
            }
            if options.include_versym {
                let mut versions = vec![0, 0];
                for symbol in &options.symbols {
                    versions.extend_from_slice(&symbol.version.to_le_bytes());
                }
                sections.push(TestSection {
                    section_type: SHT_GNU_VERSYM,
                    link: 2,
                    info: 0,
                    entry_size: 2,
                    data: options.versym_override.unwrap_or(versions),
                });
            }
            if !options.requirements.is_empty() {
                let mut requirements = Vec::new();
                for (index, (version_index, _)) in options.requirements.iter().enumerate() {
                    append_u16(&mut requirements, 1);
                    append_u16(&mut requirements, 1);
                    append_u32(&mut requirements, 0);
                    append_u32(&mut requirements, 16);
                    append_u32(
                        &mut requirements,
                        if index + 1 < options.requirements.len() {
                            32
                        } else {
                            0
                        },
                    );
                    append_u32(&mut requirements, 0);
                    append_u16(&mut requirements, 0);
                    append_u16(&mut requirements, *version_index);
                    append_u32(&mut requirements, requirement_offsets[index]);
                    append_u32(&mut requirements, 0);
                }
                if options.malformed_requirement_aux {
                    requirements[8..12].copy_from_slice(&31u32.to_le_bytes());
                }
                sections.push(TestSection {
                    section_type: SHT_GNU_VERNEED,
                    link: 1,
                    info: u32::try_from(options.requirements.len()).unwrap(),
                    entry_size: 0,
                    data: requirements,
                });
            }
            if !options.definitions.is_empty() {
                let mut definitions = Vec::new();
                for (index, (version_index, _)) in options.definitions.iter().enumerate() {
                    append_u16(&mut definitions, 1);
                    append_u16(&mut definitions, 0);
                    append_u16(&mut definitions, *version_index);
                    append_u16(&mut definitions, 1);
                    append_u32(&mut definitions, 0);
                    append_u32(&mut definitions, 20);
                    append_u32(
                        &mut definitions,
                        if index + 1 < options.definitions.len() {
                            28
                        } else {
                            0
                        },
                    );
                    append_u32(&mut definitions, definition_offsets[index]);
                    append_u32(&mut definitions, 0);
                }
                sections.push(TestSection {
                    section_type: SHT_GNU_VERDEF,
                    link: 1,
                    info: u32::try_from(options.definitions.len()).unwrap(),
                    entry_size: 0,
                    data: definitions,
                });
            }
        }

        let program_count = usize::from(options.dynamic_segment);
        let mut bytes = vec![0; 64 + program_count * 56];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        if options.dynamic_segment {
            bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
            bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
            bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
            bytes[64..68].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        }

        if options.sections_present {
            let mut section_records = Vec::new();
            for section in &sections {
                let offset = if section.data.is_empty() {
                    0u64
                } else {
                    let offset = u64::try_from(bytes.len()).unwrap();
                    bytes.extend_from_slice(&section.data);
                    offset
                };
                section_records.push((section, offset, section.data.len() as u64));
            }
            let section_offset = u64::try_from(bytes.len()).unwrap();
            for (section, offset, size) in section_records {
                append_u32(&mut bytes, 0);
                append_u32(&mut bytes, section.section_type);
                append_u64(&mut bytes, 0);
                append_u64(&mut bytes, 0);
                append_u64(&mut bytes, offset);
                append_u64(&mut bytes, size);
                append_u32(&mut bytes, section.link);
                append_u32(&mut bytes, section.info);
                append_u64(&mut bytes, 1);
                append_u64(&mut bytes, section.entry_size);
            }
            bytes[40..48].copy_from_slice(&section_offset.to_le_bytes());
            bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
            bytes[60..62].copy_from_slice(&u16::try_from(sections.len()).unwrap().to_le_bytes());
            bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
        }
        bytes
    }

    fn parse(options: TestImageOptions) -> Result<NativeExports, ElfExportsFailure> {
        let bytes = make_image(options);
        parse_elf_exports(&bytes, artifact(&bytes), &CancellationSignal::new())
    }

    fn elf_result(
        result: NativeExports,
    ) -> (
        Vec<ElfExport>,
        NativeExportsCoverage,
        Vec<NativeExportIssue>,
    ) {
        match result {
            NativeExports::Elf {
                exports,
                coverage,
                issues,
                ..
            } => (exports, coverage, issues),
            NativeExports::Pe { .. } => panic!("parser returned PE exports"),
        }
    }

    #[test]
    fn retains_defined_export_classes_and_exact_raw_name_bytes() {
        let symbols = vec![
            TestSymbol::named("global"),
            TestSymbol {
                binding: 2,
                symbol_type: 1,
                value: 0x1001,
                ..TestSymbol::named("weak")
            },
            TestSymbol {
                binding: 10,
                symbol_type: 10,
                visibility: 3,
                value: 0x1002,
                ..TestSymbol::named("unique_ifunc")
            },
            TestSymbol {
                name: vec![b'n', 0xff],
                value: 0x1003,
                ..TestSymbol::named(Vec::<u8>::new())
            },
            TestSymbol {
                visibility: 2,
                ..TestSymbol::named("hidden")
            },
            TestSymbol {
                section_index: 0,
                ..TestSymbol::named("undefined")
            },
            TestSymbol {
                binding: 0,
                ..TestSymbol::named("local")
            },
        ];
        let result = parse(TestImageOptions {
            symbols,
            ..TestImageOptions::default()
        })
        .unwrap();
        let (exports, coverage, issues) = elf_result(result);
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
        assert_eq!((coverage.examined_entries, coverage.exports), (7, 4));
        assert!(issues.is_empty());
        assert_eq!(exports[0].binding, "global");
        assert_eq!(exports[1].binding, "weak");
        assert_eq!(exports[1].symbol_type, "object");
        assert_eq!(exports[2].binding, "unique");
        assert_eq!(exports[2].visibility, "protected");
        assert_eq!(exports[2].symbol_type, "ifunc");
        assert_eq!(exports[3].name, "nÿ");
        assert_eq!(exports[3].name_bytes_base64.as_deref(), Some("bv8="));
        assert!(!exports[3].name_utf8_decodable);
    }

    #[test]
    fn resolves_requirements_and_definitions_repeatedly_with_definition_precedence() {
        let mut first = TestSymbol::named("defined_twice");
        first.version = 2;
        let mut second = TestSymbol::named("defined_again");
        second.version = 2;
        let mut required = TestSymbol::named("required_hidden");
        required.version = 0x8003;
        let mut index_zero = TestSymbol::named("index_zero");
        index_zero.version = 0;
        let mut index_one = TestSymbol::named("index_one");
        index_one.version = 1;
        let (exports, coverage, issues) = elf_result(
            parse(TestImageOptions {
                symbols: vec![first, second, required, index_zero, index_one],
                include_versym: true,
                requirements: vec![(2, b"REQUIREMENT".to_vec()), (3, b"GLIBC_2.2.5".to_vec())],
                definitions: vec![(2, b"DEFINITION".to_vec())],
                ..TestImageOptions::default()
            })
            .unwrap(),
        );
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
        assert!(issues.is_empty());
        assert_eq!(
            exports[0].version.as_ref().and_then(version_name),
            Some("DEFINITION")
        );
        assert_eq!(
            exports[1].version.as_ref().and_then(version_name),
            Some("DEFINITION")
        );
        assert_eq!(
            exports[2].version.as_ref().and_then(version_name),
            Some("GLIBC_2.2.5")
        );
        assert!(matches!(
            exports[2].version.as_ref(),
            Some(ElfExportVersion::Record(ElfVersionRecord {
                hidden: true,
                ..
            }))
        ));
        assert!(exports[3].version.is_none());
        assert!(exports[4].version.is_none());
    }

    fn version_name(version: &ElfExportVersion) -> Option<&str> {
        match version {
            ElfExportVersion::Unknown(_) => None,
            ElfExportVersion::Record(record) => record.name.as_deref(),
        }
    }

    #[test]
    fn malformed_symbol_version_table_keeps_exports_with_unknown_versions() {
        let mut first = TestSymbol::named("first");
        first.version = 2;
        let mut second = TestSymbol::named("second");
        second.version = 3;
        let (exports, coverage, issues) = elf_result(
            parse(TestImageOptions {
                symbols: vec![first, second],
                include_versym: true,
                versym_override: Some(vec![0, 0, 2, 0]),
                ..TestImageOptions::default()
            })
            .unwrap(),
        );
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Partial);
        assert_eq!(
            coverage.reason.as_deref(),
            Some("1 export table issue(s) affect reported rows or metadata; see issues")
        );
        assert_eq!(exports.len(), 2);
        assert!(
            exports.iter().all(|export| matches!(
                export.version.as_ref(),
                Some(ElfExportVersion::Unknown(_))
            ))
        );
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].code, "version_unresolved");
    }

    #[test]
    fn malformed_requirement_chain_is_partial_without_dropping_symbols() {
        let mut symbol = TestSymbol::named("still_exported");
        symbol.version = 2;
        let (exports, coverage, issues) = elf_result(
            parse(TestImageOptions {
                symbols: vec![symbol],
                include_versym: true,
                requirements: vec![(2, b"REQ".to_vec())],
                malformed_requirement_aux: true,
                ..TestImageOptions::default()
            })
            .unwrap(),
        );
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Partial);
        assert_eq!(exports.len(), 1);
        assert!(matches!(
            exports[0].version.as_ref(),
            Some(ElfExportVersion::Record(ElfVersionRecord {
                name: None,
                ..
            }))
        ));
        assert!(
            issues
                .iter()
                .any(|issue| issue.code == "version_unresolved")
        );
    }

    #[test]
    fn reports_unsupported_dynamic_segment_cases() {
        for options in [
            TestImageOptions {
                sections_present: false,
                ..TestImageOptions::default()
            },
            TestImageOptions {
                dynamic_segment: true,
                include_dynsym: false,
                ..TestImageOptions::default()
            },
        ] {
            let expected_reason = if options.sections_present {
                "The ELF declares a dynamic segment but has no dynamic symbol section; enumerating dynamic symbols from the dynamic segment is not implemented"
            } else {
                "The ELF has no section headers; enumerating dynamic symbols from the dynamic segment is not implemented"
            };
            let (exports, coverage, issues) = elf_result(parse(options).unwrap());
            assert!(exports.is_empty());
            assert_eq!(coverage.status, NativeExportsCoverageStatus::Unsupported);
            assert_eq!(coverage.reason.as_deref(), Some(expected_reason));
            assert!(issues.is_empty());
        }
    }

    #[test]
    fn cancellation_is_observed_before_parsing() {
        let bytes = make_image(TestImageOptions::default());
        let signal = CancellationSignal::new();
        signal.cancel();
        assert_eq!(
            parse_elf_exports(&bytes, artifact(&bytes), &signal),
            Err(ElfExportsFailure::Cancelled)
        );
    }

    #[test]
    fn cancellation_is_observed_during_version_table_walks() {
        let bytes = make_image(TestImageOptions {
            requirements: vec![(2, b"GLIBC_2.2.5".to_vec())],
            ..TestImageOptions::default()
        });
        let directory = read_elf_directory(&bytes).unwrap();
        let signal = CancellationSignal::new();
        signal.cancel();
        assert_eq!(
            read_version_names(
                &bytes,
                &directory.sections,
                directory.endian,
                &mut Vec::new(),
                &signal,
            ),
            Err(ElfExportsFailure::Cancelled)
        );
    }

    #[test]
    fn refuses_a_nonzero_null_symbol_entry() {
        let mut bytes = make_image(TestImageOptions {
            symbols: vec![TestSymbol::named("export")],
            ..TestImageOptions::default()
        });
        let directory = read_elf_directory(&bytes).unwrap();
        let dynsym = directory
            .sections
            .iter()
            .find(|section| section.header.section_type == SHT_DYNSYM)
            .unwrap();
        let offset = usize::try_from(dynsym.header.offset).unwrap();
        bytes[offset] = 1;
        assert!(matches!(
            parse_elf_exports(&bytes, artifact(&bytes), &CancellationSignal::new()),
            Err(ElfExportsFailure::Malformed(_))
        ));
    }
}
