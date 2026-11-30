//! Bounded PE import and delay-load descriptor decoding.

use rea_domain::cancellation::CancellationSignal;
use rea_domain::native::elf::{ElfFileRange, InspectedArtifact};
use rea_domain::native::pe_imports::{
    InspectPeImportsInput, MAX_INSPECT_PE_IMPORT_RETAINED_TEXT_BYTES, PeDelayImportDll,
    PeImportCoverage, PeImportCoverageStatus, PeImportDirectory, PeImportDll, PeImportFormat,
    PeImportFunction, PeImportIssue, PeImportIssueCode, PeImports,
};

use super::super::hardening::{PeHardeningFailure, PeImage, read_pe_image};
use super::compat::PefileReadCompatibility;
use super::imphash::{self, ImphashFacts};
use super::mapping::{FileMappingIndex, MappingFailure};

const IMPORT_DIRECTORY: usize = 1;
const DELAY_IMPORT_DIRECTORY: usize = 13;
const IMPORT_DESCRIPTOR_BYTES: u32 = 20;
const DELAY_DESCRIPTOR_BYTES: u32 = 32;
const MAXIMUM_NAME_BYTES: usize = 4096;
const CHECKPOINT_ENTRIES: usize = 1024;
const PE_RVA_END: u64 = 1u64 << 32;

/// Why PE import inspection failed without a report.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeImportsFailure {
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
        limit: PeImportLimit,
        /// Maximum admitted count or bytes.
        allowance: u64,
        /// Human-readable refusal.
        message: String,
    },
    /// The caller cancelled inspection.
    #[error("inspection was cancelled")]
    Cancelled,
}

/// Structured PE import parser allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeImportLimit {
    /// Combined import and delay-load DLL descriptor count.
    Dlls,
    /// Function thunk count.
    Functions,
    /// Retained DLL and function name text.
    RetainedText,
}

impl PeImportsFailure {
    fn limit(limit: PeImportLimit, allowance: u64, message: String) -> Self {
        Self::Limit {
            limit,
            allowance,
            message,
        }
    }
}

/// Decode both PE import directories from an already-admitted byte snapshot.
pub fn parse_pe_imports(
    bytes: &[u8],
    artifact: InspectedArtifact,
    input: &InspectPeImportsInput,
    signal: &CancellationSignal,
) -> Result<PeImports, PeImportsFailure> {
    ensure_active(signal)?;
    let image = read_pe_image(bytes, signal).map_err(map_image_failure)?;
    let lookup = FileMappingIndex::new(&image.mappings, &image.zero_fills);
    let compatibility = PefileReadCompatibility::new(&image);
    let mut mapping_compatibility = true;
    let mut parser = Parser {
        image: &image,
        lookup: &lookup,
        compatibility: &compatibility,
        mapping_compatibility: &mut mapping_compatibility,
        input,
        signal,
        examined_dlls: 0,
        examined_functions: 0,
        checkpoints: 0,
        retained_text: 0,
        issues: Vec::new(),
    };
    let bits = image.bits;
    let machine = u32::from(image.machine);
    let architecture = architecture(image.machine);
    let format = if bits == 64 {
        PeImportFormat::Pe32Plus
    } else {
        PeImportFormat::Pe32
    };
    let mut imports = Vec::new();
    let mut import_directory = None;
    let mut truncated_descriptor = None;
    let mut pefile_thunk_reads = 0usize;
    if let Some((rva, size)) = image
        .data_directory(IMPORT_DIRECTORY)
        .filter(|(rva, _)| *rva != 0)
    {
        let mut locations = Vec::new();
        let mut index = 0usize;
        loop {
            parser.checkpoint()?;
            let descriptor_rva = u64::from(rva) + index as u64 * u64::from(IMPORT_DESCRIPTOR_BYTES);
            let Some(offset) =
                parser.map_descriptor(descriptor_rva, IMPORT_DESCRIPTOR_BYTES, "Import descriptor")
            else {
                break;
            };
            consume(&mut locations, offset, IMPORT_DESCRIPTOR_BYTES);
            let oft = read_u32(bytes, offset)?;
            let timestamp = read_u32(bytes, offset + 4)?;
            let forwarder = read_u32(bytes, offset + 8)?;
            let name_rva = read_u32(bytes, offset + 12)?;
            let ft = read_u32(bytes, offset + 16)?;
            if oft == 0 && timestamp == 0 && forwarder == 0 && name_rva == 0 && ft == 0 {
                break;
            }
            parser.examined_dlls += 1;
            parser.dll_budget()?;
            let name = parser.read_name(name_rva, "Import descriptor DLL name")?;
            let functions = if ft == 0 {
                parser.missing_table(
                    descriptor_rva,
                    if oft == 0 {
                        "Import descriptor declares neither a lookup table nor an import address table (FirstThunk is zero); its functions are unknown".to_owned()
                    } else {
                        format!("Import descriptor has a zero FirstThunk (import address table RVA); its lookup table at {} is not decoded", hex(u64::from(oft)))
                    },
                );
                Vec::new()
            } else {
                parser.read_functions(if oft == 0 { ft } else { oft }, ft)?
            };
            if ft != 0 {
                let count =
                    replay_symbol_cap(&parser, &mut pefile_thunk_reads, oft, ft, functions.len());
                if count < functions.len() && truncated_descriptor.is_none() {
                    truncated_descriptor = Some(index);
                }
            }
            imports.push(PeImportDll {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                name,
                name_rva,
                original_first_thunk_rva: oft,
                first_thunk_rva: ft,
                time_date_stamp: timestamp,
                forwarder_chain: forwarder,
                location: ElfFileRange {
                    offset: offset as u32,
                    bytes: IMPORT_DESCRIPTOR_BYTES,
                },
                functions,
            });
            index += 1;
        }
        import_directory = Some(PeImportDirectory {
            rva,
            size,
            locations,
        });
    }
    let standard_issues = parser.issues.len();
    let standard_mapping_compatibility = *parser.mapping_compatibility;
    let mut delay_imports = Vec::new();
    let mut delay_import_directory = None;
    if let Some((rva, size)) = image
        .data_directory(DELAY_IMPORT_DIRECTORY)
        .filter(|(rva, _)| *rva != 0)
    {
        let mut locations = Vec::new();
        let mut index = 0usize;
        loop {
            parser.checkpoint()?;
            let descriptor_rva = u64::from(rva) + index as u64 * u64::from(DELAY_DESCRIPTOR_BYTES);
            let Some(offset) = parser.map_descriptor(
                descriptor_rva,
                DELAY_DESCRIPTOR_BYTES,
                "Delay-load descriptor",
            ) else {
                break;
            };
            consume(&mut locations, offset, DELAY_DESCRIPTOR_BYTES);
            let attributes = read_u32(bytes, offset)?;
            let name_rva = read_u32(bytes, offset + 4)?;
            let module_handle = read_u32(bytes, offset + 8)?;
            let iat = read_u32(bytes, offset + 12)?;
            let int = read_u32(bytes, offset + 16)?;
            let bound = read_u32(bytes, offset + 20)?;
            let unload = read_u32(bytes, offset + 24)?;
            let timestamp = read_u32(bytes, offset + 28)?;
            if [
                attributes,
                name_rva,
                module_handle,
                iat,
                int,
                bound,
                unload,
                timestamp,
            ]
            .iter()
            .all(|value| *value == 0)
            {
                break;
            }
            parser.examined_dlls += 1;
            parser.dll_budget()?;
            if attributes & 1 == 0 {
                parser.issue(PeImportIssueCode::UnsupportedForm, Some(hex(descriptor_rva)), "Delay-load descriptor uses virtual addresses rather than RVAs; those entries are not decoded".to_owned());
                index += 1;
                continue;
            }
            let name = parser.read_name(name_rva, "Delay-load DLL name")?;
            let functions = if iat == 0 {
                parser.missing_table(descriptor_rva, "Delay-load descriptor has a zero import address table RVA; its functions are not decoded".to_owned());
                Vec::new()
            } else if int == 0 {
                parser.missing_table(descriptor_rva, "Delay-load descriptor has a zero import name table RVA; its address table holds loader thunks rather than names, so its functions are not decoded".to_owned());
                Vec::new()
            } else {
                parser.read_functions(int, iat)?
            };
            delay_imports.push(PeDelayImportDll {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                name,
                name_rva,
                attributes,
                import_address_table_rva: iat,
                import_name_table_rva: int,
                bound_import_rva: bound,
                unload_information_table_rva: unload,
                module_handle_rva: module_handle,
                time_date_stamp: timestamp,
                location: ElfFileRange {
                    offset: offset as u32,
                    bytes: DELAY_DESCRIPTOR_BYTES,
                },
                functions,
            });
            index += 1;
        }
        delay_import_directory = Some(PeImportDirectory {
            rva,
            size,
            locations,
        });
    }
    let coverage = make_coverage(
        &parser.issues,
        parser.examined_dlls,
        imports.iter().map(|dll| dll.functions.len()).sum(),
        delay_imports.iter().map(|dll| dll.functions.len()).sum(),
    );
    let mut limitations = PeImports::base_limitations();
    if import_directory.is_none() {
        limitations.insert(0, "IMAGE_DIRECTORY_ENTRY_IMPORT is absent. That is not proof the image never imported APIs through another table or overlay.".to_owned());
    }
    let imphash = imphash::calculate(
        &imports,
        ImphashFacts {
            standard_issues,
            mapping_compatibility: standard_mapping_compatibility,
            truncated_descriptor,
            bits,
            directory_rva: import_directory
                .as_ref()
                .map_or(0, |directory| directory.rva),
            file_bytes: bytes.len(),
        },
    );
    Ok(PeImports {
        artifact,
        format,
        machine,
        bits,
        architecture,
        import_directory,
        delay_import_directory,
        imports,
        delay_imports,
        imphash,
        coverage,
        issues: parser.issues,
        limitations,
    })
}

struct Parser<'a, 'b> {
    image: &'a PeImage<'a>,
    lookup: &'a FileMappingIndex,
    compatibility: &'a PefileReadCompatibility,
    mapping_compatibility: &'b mut bool,
    input: &'a InspectPeImportsInput,
    signal: &'a CancellationSignal,
    examined_dlls: usize,
    examined_functions: usize,
    checkpoints: usize,
    retained_text: usize,
    issues: Vec<PeImportIssue>,
}

impl Parser<'_, '_> {
    fn checkpoint(&mut self) -> Result<(), PeImportsFailure> {
        self.checkpoints += 1;
        if self.checkpoints.is_multiple_of(CHECKPOINT_ENTRIES) {
            ensure_active(self.signal)?;
        }
        Ok(())
    }

    fn dll_budget(&self) -> Result<(), PeImportsFailure> {
        if self.examined_dlls as u64 > self.input.max_dlls {
            return Err(PeImportsFailure::limit(
                PeImportLimit::Dlls,
                self.input.max_dlls,
                format!(
                    "Import inventory declares {} descriptors, above the {}-entry DLL allowance",
                    self.examined_dlls, self.input.max_dlls
                ),
            ));
        }
        Ok(())
    }

    fn function_budget(&self) -> Result<(), PeImportsFailure> {
        if self.examined_functions as u64 > self.input.max_functions {
            return Err(PeImportsFailure::limit(
                PeImportLimit::Functions,
                self.input.max_functions,
                format!(
                    "Import inventory declares {} functions, above the {}-entry function allowance",
                    self.examined_functions, self.input.max_functions
                ),
            ));
        }
        Ok(())
    }

    fn retain(&mut self, value: &str) -> Result<(), PeImportsFailure> {
        self.retained_text = self.retained_text.saturating_add(value.chars().count());
        if self.retained_text > MAX_INSPECT_PE_IMPORT_RETAINED_TEXT_BYTES {
            return Err(PeImportsFailure::limit(
                PeImportLimit::RetainedText,
                MAX_INSPECT_PE_IMPORT_RETAINED_TEXT_BYTES as u64,
                format!(
                    "Import names exceed the fixed {MAX_INSPECT_PE_IMPORT_RETAINED_TEXT_BYTES}-byte retained-text allowance"
                ),
            ));
        }
        Ok(())
    }

    fn map(&mut self, rva: u64, size: u32) -> Result<usize, MappingFailure> {
        if !fits_rva(rva, u64::from(size)) {
            return Err(MappingFailure::Malformed(format!(
                "PE RVA {} span of {size} bytes extends beyond the 32-bit RVA space",
                hex(rva)
            )));
        }
        let address = u128::from(self.image.image_base) + u128::from(rva);
        let offset = self.lookup.offset(address, u128::from(size))?;
        *self.mapping_compatibility &=
            self.compatibility
                .compatible(rva as u32, size as usize, offset);
        Ok(offset)
    }

    fn map_descriptor(&mut self, rva: u64, size: u32, label: &str) -> Option<usize> {
        if !fits_rva(rva, u64::from(size)) {
            self.issue(
                PeImportIssueCode::MalformedEntry,
                Some(hex(rva)),
                format!("{label} span of {size} bytes extends beyond the 32-bit RVA space"),
            );
            return None;
        }
        match self.map(rva, size) {
            Ok(offset) => Some(offset),
            Err(failure) => {
                self.issue(
                    PeImportIssueCode::DescriptorUnreadable,
                    Some(hex(rva)),
                    format!("{label}: {}", mapping_message(failure)),
                );
                None
            }
        }
    }

    fn read_name(&mut self, rva: u32, label: &str) -> Result<Option<String>, PeImportsFailure> {
        match self.c_string(u64::from(rva)) {
            Ok(name) => {
                self.retain(&name)?;
                Ok(Some(name))
            }
            Err(
                MappingFailure::Malformed(message)
                | MappingFailure::Unmapped(message)
                | MappingFailure::Ambiguous(message),
            ) => {
                self.issue(
                    PeImportIssueCode::NameUnreadable,
                    Some(hex(u64::from(rva))),
                    format!("{label}: {message}"),
                );
                Ok(None)
            }
        }
    }

    fn c_string(&mut self, rva: u64) -> Result<String, MappingFailure> {
        if !fits_rva(rva, 1) {
            return Err(MappingFailure::Malformed(format!(
                "PE RVA {} span of 1 bytes extends beyond the 32-bit RVA space",
                hex(rva)
            )));
        }
        let maximum = MAXIMUM_NAME_BYTES.min((PE_RVA_END - rva - 1) as usize);
        let raw = self.lookup.read_cstring(
            self.image.bytes,
            u128::from(self.image.image_base) + u128::from(rva),
            maximum,
        )?;
        if raw.is_empty() {
            return Err(MappingFailure::Malformed(format!(
                "Import name at RVA {} is empty",
                hex(rva)
            )));
        }
        if *self.mapping_compatibility {
            let size = raw.len().saturating_add(1);
            match self.lookup.offset(
                u128::from(self.image.image_base) + u128::from(rva),
                size as u128,
            ) {
                Ok(offset) => {
                    *self.mapping_compatibility &=
                        self.compatibility.compatible(rva as u32, size, offset)
                }
                Err(_) => *self.mapping_compatibility = false,
            }
        }
        Ok(raw)
    }

    fn read_functions(
        &mut self,
        name_table: u32,
        address_table: u32,
    ) -> Result<Vec<PeImportFunction>, PeImportsFailure> {
        let width = u32::from(self.image.bits / 8);
        let ordinal_flag = if self.image.bits == 64 {
            1u64 << 63
        } else {
            1u64 << 31
        };
        let mut functions = Vec::new();
        let mut index = 0u64;
        loop {
            self.checkpoint()?;
            let name_rva = u64::from(name_table) + index * u64::from(width);
            let iat_rva = u64::from(address_table) + index * u64::from(width);
            if !fits_rva(name_rva, u64::from(width)) {
                self.issue(PeImportIssueCode::MalformedEntry, Some(hex(name_rva)), format!("Import lookup table span of {width} bytes extends beyond the 32-bit RVA space"));
                break;
            }
            let offset = match self.map(name_rva, width) {
                Ok(offset) => offset,
                Err(failure) => {
                    self.issue(
                        PeImportIssueCode::ThunkUnreadable,
                        Some(hex(name_rva)),
                        mapping_message(failure),
                    );
                    break;
                }
            };
            let thunk = read_word(self.image.bytes, offset, width)?;
            if thunk == 0 {
                break;
            }
            if !fits_rva(iat_rva, u64::from(width)) {
                self.issue(PeImportIssueCode::MalformedEntry, Some(hex(iat_rva)), format!("Import address table span of {width} bytes extends beyond the 32-bit RVA space"));
                break;
            }
            self.examined_functions += 1;
            self.function_budget()?;
            let thunk_hex = format!("{thunk:x}");
            if thunk & ordinal_flag != 0 {
                functions.push(PeImportFunction {
                    hint: None,
                    name: None,
                    ordinal: Some((thunk & 0xffff) as u16),
                    ilt_rva: (name_table != address_table).then_some(name_rva as u32),
                    iat_rva: iat_rva as u32,
                    thunk_hex,
                });
                index += 1;
                continue;
            }
            if thunk > 0x7fff_ffff {
                self.issue(
                    PeImportIssueCode::MalformedEntry,
                    Some(format!("0x{thunk_hex}")),
                    "A named import thunk uses bits outside its 31-bit hint/name RVA".to_owned(),
                );
                index += 1;
                continue;
            }
            let hint_rva = thunk as u32;
            let function = (|| -> Result<(u16, String), MappingFailure> {
                let hint_offset = self.map(u64::from(hint_rva), 3)?;
                let hint =
                    read_u16(self.image.bytes, hint_offset).map_err(MappingFailure::Malformed)?;
                let name = self.c_string(u64::from(hint_rva) + 2)?;
                Ok((hint, name))
            })();
            match function {
                Ok((hint, name)) => {
                    self.retain(&name)?;
                    functions.push(PeImportFunction {
                        hint: Some(hint),
                        name: Some(name),
                        ordinal: None,
                        ilt_rva: (name_table != address_table).then_some(name_rva as u32),
                        iat_rva: iat_rva as u32,
                        thunk_hex,
                    });
                }
                Err(failure) => self.issue(
                    PeImportIssueCode::NameUnreadable,
                    Some(hex(u64::from(hint_rva))),
                    mapping_message(failure),
                ),
            }
            index += 1;
        }
        Ok(functions)
    }

    fn missing_table(&mut self, rva: u64, message: String) {
        self.issue(PeImportIssueCode::MalformedEntry, Some(hex(rva)), message);
    }

    fn issue(&mut self, code: PeImportIssueCode, location: Option<String>, message: String) {
        self.issues.push(PeImportIssue {
            code,
            location,
            message,
        });
    }
}

fn replay_symbol_cap(
    parser: &Parser<'_, '_>,
    total: &mut usize,
    oft: u32,
    ft: u32,
    entries: usize,
) -> usize {
    let table_rva = if oft == 0 { ft } else { oft };
    let parsed = replay_table(parser, total, table_rva, Some(entries));
    if oft != 0 {
        let _ = replay_table(parser, total, ft, None);
    }
    parsed
}

fn replay_table(
    parser: &Parser<'_, '_>,
    total: &mut usize,
    rva: u32,
    entries: Option<usize>,
) -> usize {
    let width = u32::from(parser.image.bits / 8);
    let mut processed = 0usize;
    for index in 0usize.. {
        if *total > 0x2000 {
            break;
        }
        *total += 1;
        if let Some(entries) = entries {
            if index == entries {
                break;
            }
        } else {
            let entry_rva = u64::from(rva) + index as u64 * u64::from(width);
            if !fits_rva(entry_rva, u64::from(width)) {
                break;
            }
            let Ok(offset) = parser.lookup.offset(
                u128::from(parser.image.image_base) + u128::from(entry_rva),
                u128::from(width),
            ) else {
                break;
            };
            let Ok(word) = read_word(parser.image.bytes, offset, width) else {
                break;
            };
            if word == 0 {
                break;
            }
        }
        processed += 1;
    }
    processed
}

fn make_coverage(
    issues: &[PeImportIssue],
    examined: usize,
    imports: usize,
    delay_imports: usize,
) -> PeImportCoverage {
    let status = if issues.is_empty() {
        PeImportCoverageStatus::Complete
    } else {
        PeImportCoverageStatus::Partial
    };
    PeImportCoverage {
        status,
        reason: (!issues.is_empty()).then(|| {
            format!(
                "{} import table issue(s) affect reported rows or metadata; see issues",
                issues.len()
            )
        }),
        examined_dlls: examined as u32,
        imports: imports as u32,
        delay_imports: delay_imports as u32,
    }
}

fn consume(spans: &mut Vec<ElfFileRange>, offset: usize, bytes: u32) {
    if let Some(last) = spans.last_mut()
        && u64::from(last.offset) + u64::from(last.bytes) == offset as u64
    {
        last.bytes += bytes;
        return;
    }
    spans.push(ElfFileRange {
        offset: offset as u32,
        bytes,
    });
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| "PE mapped range is invalid".to_owned())?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| "Virtual address or string range is not file mapped".to_owned())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PeImportsFailure> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| PeImportsFailure::Malformed("PE mapped range is invalid".to_owned()))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| PeImportsFailure::Malformed("PE mapped range is invalid".to_owned()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_word(bytes: &[u8], offset: usize, width: u32) -> Result<u64, PeImportsFailure> {
    if width == 4 {
        return Ok(u64::from(read_u32(bytes, offset)?));
    }
    let end = offset
        .checked_add(8)
        .ok_or_else(|| PeImportsFailure::Malformed("PE mapped range is invalid".to_owned()))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| PeImportsFailure::Malformed("PE mapped range is invalid".to_owned()))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn fits_rva(rva: u64, size: u64) -> bool {
    size > 0 && rva <= PE_RVA_END - size
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn mapping_message(failure: MappingFailure) -> String {
    match failure {
        MappingFailure::Malformed(message)
        | MappingFailure::Unmapped(message)
        | MappingFailure::Ambiguous(message) => message,
    }
}

fn ensure_active(signal: &CancellationSignal) -> Result<(), PeImportsFailure> {
    if signal.is_cancelled() {
        Err(PeImportsFailure::Cancelled)
    } else {
        Ok(())
    }
}

fn map_image_failure(failure: PeHardeningFailure) -> PeImportsFailure {
    match failure {
        PeHardeningFailure::Malformed(message)
        | PeHardeningFailure::Unmapped(message)
        | PeHardeningFailure::Ambiguous(message) => PeImportsFailure::Malformed(message),
        PeHardeningFailure::Unsupported(message) => PeImportsFailure::Unsupported(message),
        PeHardeningFailure::Cancelled => PeImportsFailure::Cancelled,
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use rea_domain::cancellation::CancellationSignal;
    use rea_domain::digest::Sha256Digest;
    use rea_domain::native::elf::InspectedArtifact;
    use rea_domain::native::pe_imports::{
        InspectPeImportsInput, PeImportCoverageStatus, PeImportFormat, PeImportIssueCode,
    };

    use super::{PeImportLimit, PeImportsFailure, parse_pe_imports};

    const FILE_OFFSET: usize = 0x400;
    const SECTION_RVA: u32 = 0x1000;

    fn fixture(bits: u8, delay: bool, imports: bool) -> Vec<u8> {
        let mut bytes = vec![0; FILE_OFFSET + 0x800];
        bytes[0..2].copy_from_slice(b"MZ");
        put_u32(&mut bytes, 60, 128);
        bytes[128..132].copy_from_slice(b"PE\0\0");
        let wide = bits == 64;
        put_u16(&mut bytes, 132, if wide { 0x8664 } else { 0x014c });
        put_u16(&mut bytes, 134, 1);
        let directories_at = if wide { 112 } else { 96 };
        let optional_size = directories_at + 16 * 8;
        put_u16(&mut bytes, 148, optional_size as u16);
        let optional = 152;
        put_u16(&mut bytes, optional, if wide { 0x20b } else { 0x10b });
        if wide {
            bytes[optional + 24..optional + 32]
                .copy_from_slice(&0x0001_8000_0000_u64.to_le_bytes());
        } else {
            put_u32(&mut bytes, optional + 28, 0x1000_0000);
        }
        put_u32(&mut bytes, optional + directories_at - 4, 16);
        put_u32(&mut bytes, optional + 60, FILE_OFFSET as u32);
        let section = optional + optional_size;
        bytes[section..section + 6].copy_from_slice(b".idata");
        put_u32(&mut bytes, section + 8, 0x800);
        put_u32(&mut bytes, section + 12, SECTION_RVA);
        put_u32(&mut bytes, section + 16, 0x800);
        put_u32(&mut bytes, section + 20, FILE_OFFSET as u32);
        put_u32(&mut bytes, section + 36, 0x4000_0040);

        if imports {
            put_u32(&mut bytes, optional + directories_at + 8, 0x1000);
            put_u32(&mut bytes, optional + directories_at + 12, 40);
            put_u32(&mut bytes, file_offset(0x1000), 0x1040);
            put_u32(&mut bytes, file_offset(0x1000) + 12, 0x10c0);
            put_u32(&mut bytes, file_offset(0x1000) + 16, 0x1060);
            put_thunk(&mut bytes, 0x1040, bits, 0x1080);
            put_thunk(&mut bytes, 0x1040 + u32::from(bits / 8), bits, 0x10a0);
            put_thunk(&mut bytes, 0x1060, bits, 0x1080);
            put_thunk(&mut bytes, 0x1060 + u32::from(bits / 8), bits, 0x10a0);
            put_u16(&mut bytes, file_offset(0x1080), 1);
            put_string(&mut bytes, 0x1082, "GetProcAddress");
            put_u16(&mut bytes, file_offset(0x10a0), 2);
            put_string(&mut bytes, 0x10a2, "ExitProcess");
            put_string(&mut bytes, 0x10c0, "KERNEL32.dll");
        }
        if delay {
            put_u32(&mut bytes, optional + directories_at + 13 * 8, 0x1100);
            put_u32(&mut bytes, optional + directories_at + 13 * 8 + 4, 64);
            let descriptor = file_offset(0x1100);
            put_u32(&mut bytes, descriptor, 1);
            put_u32(&mut bytes, descriptor + 4, 0x1190);
            put_u32(&mut bytes, descriptor + 12, 0x1220);
            put_u32(&mut bytes, descriptor + 16, 0x1200);
            put_thunk(&mut bytes, 0x1200, bits, 0x1240);
            put_thunk(&mut bytes, 0x1220, bits, 0x1240);
            put_u16(&mut bytes, file_offset(0x1240), 3);
            put_string(&mut bytes, 0x1242, "Sleep");
            put_string(&mut bytes, 0x1190, "KERNEL32.dll");
        }
        bytes
    }

    fn file_offset(rva: u32) -> usize {
        FILE_OFFSET + (rva - SECTION_RVA) as usize
    }

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_thunk(bytes: &mut [u8], rva: u32, bits: u8, value: u32) {
        let offset = file_offset(rva);
        if bits == 64 {
            bytes[offset..offset + 8].copy_from_slice(&u64::from(value).to_le_bytes());
        } else {
            put_u32(bytes, offset, value);
        }
    }

    fn put_string(bytes: &mut [u8], rva: u32, value: &str) {
        let offset = file_offset(rva);
        bytes[offset..offset + value.len()].copy_from_slice(value.as_bytes());
    }

    fn parse(
        bytes: &[u8],
        input: &InspectPeImportsInput,
    ) -> Result<rea_domain::native::pe_imports::PeImports, PeImportsFailure> {
        parse_pe_imports(
            bytes,
            InspectedArtifact {
                path: "/tmp/imports.exe".to_owned(),
                sha256: Sha256Digest::of(bytes),
                bytes: bytes.len() as u32,
            },
            input,
            &CancellationSignal::new(),
        )
    }

    #[test]
    fn named_pe32_plus_imports_match_the_upstream_fixture_hash() {
        let bytes = fixture(64, false, true);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(report.format, PeImportFormat::Pe32Plus);
        assert_eq!(report.imports[0].name.as_deref(), Some("KERNEL32.dll"));
        assert_eq!(
            report.imports[0].functions[0].name.as_deref(),
            Some("GetProcAddress")
        );
        assert_eq!(
            report.imports[0].functions[1].name.as_deref(),
            Some("ExitProcess")
        );
        assert_eq!(
            report.imphash.md5.as_deref(),
            Some("92cef6cc91a85825f3c8a0516517c66f")
        );
        assert_eq!(report.coverage.status, PeImportCoverageStatus::Complete);
    }

    #[test]
    fn named_pe32_imports_use_four_byte_thunks() {
        let bytes = fixture(32, false, true);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(report.format, PeImportFormat::Pe32);
        assert_eq!(report.bits, 32);
        assert_eq!(report.imports[0].functions.len(), 2);
        assert_eq!(
            report.imphash.md5.as_deref(),
            Some("92cef6cc91a85825f3c8a0516517c66f")
        );
    }

    #[test]
    fn ordinal_thunks_are_preserved_without_a_function_name() {
        let mut bytes = fixture(64, false, true);
        let table = file_offset(0x1040);
        bytes[table..table + 8].copy_from_slice(&(0x8000_0000_0000_0007u64).to_le_bytes());
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(report.imports[0].functions[0].ordinal, Some(7));
        assert_eq!(report.imports[0].functions[0].name, None);
        assert_eq!(report.imports[0].functions[0].thunk_hex, "8000000000000007");
    }

    #[test]
    fn delay_load_rows_are_separate_from_the_standard_import_hash() {
        let bytes = fixture(64, true, true);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(
            report.delay_imports[0].name.as_deref(),
            Some("KERNEL32.dll")
        );
        assert_eq!(
            report.delay_imports[0].functions[0].name.as_deref(),
            Some("Sleep")
        );
        assert_eq!(
            report.imphash.md5.as_deref(),
            Some("92cef6cc91a85825f3c8a0516517c66f")
        );
        assert_eq!(report.coverage.examined_dlls, 2);
    }

    #[test]
    fn absent_import_directory_is_complete_but_has_no_hash() {
        let bytes = fixture(64, false, false);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert!(report.import_directory.is_none());
        assert!(report.imports.is_empty());
        assert_eq!(report.coverage.status, PeImportCoverageStatus::Complete);
        assert!(report.imphash.md5.is_none());
    }

    #[test]
    fn descriptor_and_function_allowances_fail_closed() {
        let bytes = fixture(64, true, true);
        let mut input = InspectPeImportsInput::new("/tmp/imports.exe");
        input.max_dlls = 1;
        assert!(matches!(
            parse(&bytes, &input),
            Err(PeImportsFailure::Limit {
                limit: PeImportLimit::Dlls,
                ..
            })
        ));
        input.max_dlls = 256;
        input.max_functions = 1;
        assert!(matches!(
            parse(&bytes, &input),
            Err(PeImportsFailure::Limit {
                limit: PeImportLimit::Functions,
                ..
            })
        ));
    }

    #[test]
    fn descriptor_mapping_gaps_return_partial_coverage_with_retained_rows() {
        let source = fixture(64, false, true);
        let mut split = vec![0xcc; 0x1000 + (0x800 - 0x28)];
        split[..FILE_OFFSET + 20].copy_from_slice(&source[..FILE_OFFSET + 20]);
        split[0x1000..].copy_from_slice(&source[FILE_OFFSET + 0x28..]);
        let section = 152 + 240;
        put_u16(&mut split, 134, 2);
        put_u32(&mut split, section + 8, 20);
        put_u32(&mut split, section + 16, 20);
        let second = section + 40;
        split[second..second + 7].copy_from_slice(b".idata2");
        put_u32(&mut split, second + 8, 0x800 - 0x28);
        put_u32(&mut split, second + 12, 0x1028);
        put_u32(&mut split, second + 16, 0x800 - 0x28);
        put_u32(&mut split, second + 20, 0x1000);
        put_u32(&mut split, second + 36, 0x4000_0040);
        let report = parse(&split, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(report.imports.len(), 1);
        assert_eq!(report.import_directory.as_ref().unwrap().locations.len(), 1);
        assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.code == PeImportIssueCode::DescriptorUnreadable)
        );
        assert!(report.imphash.md5.is_none());
    }

    #[test]
    fn cancellation_is_checked_before_parsing() {
        let bytes = fixture(64, false, true);
        let signal = CancellationSignal::new();
        signal.cancel();
        let result = parse_pe_imports(
            &bytes,
            InspectedArtifact {
                path: "/tmp/imports.exe".to_owned(),
                sha256: Sha256Digest::of(&bytes),
                bytes: bytes.len() as u32,
            },
            &InspectPeImportsInput::new("/tmp/imports.exe"),
            &signal,
        );
        assert_eq!(result, Err(PeImportsFailure::Cancelled));
    }

    #[test]
    fn unreadable_standard_names_and_thunks_reduce_coverage_and_withhold_hash() {
        let mut bytes = fixture(64, false, true);
        put_u32(&mut bytes, file_offset(0x1000) + 12, 0x7fff_0000);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(report.imports[0].name, None);
        assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
        assert!(report.imphash.md5.is_none());

        let mut bytes = fixture(64, false, true);
        put_u32(&mut bytes, file_offset(0x1000), 0x7fff_0000);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert!(report.imports[0].functions.is_empty());
        assert_eq!(report.issues[0].code, PeImportIssueCode::ThunkUnreadable);
        assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
        assert!(report.imphash.md5.is_none());
    }

    #[test]
    fn zero_first_thunk_is_reported_as_partial_metadata() {
        let mut bytes = fixture(64, false, true);
        put_u32(&mut bytes, file_offset(0x1000) + 16, 0);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(report.imports[0].name.as_deref(), Some("KERNEL32.dll"));
        assert!(report.imports[0].functions.is_empty());
        assert!(report.issues[0].message.contains("FirstThunk"));
        assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
        assert!(report.imphash.md5.is_none());
    }

    #[test]
    fn ordinal_hash_uses_known_names_and_the_decimal_fallback() {
        let mut bytes = fixture(32, false, true);
        let dll_name = file_offset(0x10c0);
        bytes[dll_name..dll_name + 12].fill(0);
        bytes[dll_name..dll_name + 10].copy_from_slice(b"USER32.dll");
        put_u32(&mut bytes, file_offset(0x1040), 0x8000_002a);
        put_u32(&mut bytes, file_offset(0x1044), 0);
        put_u32(&mut bytes, file_offset(0x1064), 0);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(report.imports[0].functions[0].ordinal, Some(42));
        assert_eq!(
            report.imphash.md5.as_deref(),
            Some("f39f7ee67c122319a74d4270d3e5c36c")
        );

        let mut bytes = fixture(32, false, true);
        let dll_name = file_offset(0x10c0);
        bytes[dll_name..dll_name + 12].fill(0);
        bytes[dll_name..dll_name + 12].copy_from_slice(b"OLEAUT32.dll");
        put_u32(&mut bytes, file_offset(0x1040), 0x8000_0002);
        put_u32(&mut bytes, file_offset(0x1044), 0);
        put_u32(&mut bytes, file_offset(0x1064), 0);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(
            report.imphash.md5.as_deref(),
            Some("3dc76082b322e4bf41120e4657c7f5c6")
        );
    }

    #[test]
    fn delay_load_zero_tables_and_virtual_addresses_are_partial_without_changing_hash() {
        for field in [12, 16] {
            let mut bytes = fixture(64, true, true);
            put_u32(&mut bytes, file_offset(0x1100) + field, 0);
            let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
            assert!(report.delay_imports[0].functions.is_empty());
            assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
            assert_eq!(
                report.imphash.md5.as_deref(),
                Some("92cef6cc91a85825f3c8a0516517c66f")
            );
        }

        let mut bytes = fixture(64, true, true);
        put_u32(&mut bytes, file_offset(0x1100), 0);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert!(report.delay_imports.is_empty());
        assert_eq!(report.issues[0].code, PeImportIssueCode::UnsupportedForm);
        assert_eq!(
            report.imphash.md5.as_deref(),
            Some("92cef6cc91a85825f3c8a0516517c66f")
        );
    }

    #[test]
    fn a_nonterminating_dll_name_cannot_cross_the_uint32_rva_end() {
        let mut bytes = fixture(64, false, true);
        let high_offset = 0xc00;
        bytes.resize(high_offset + 8, 0);
        let section = 152 + 240;
        put_u16(&mut bytes, 134, 2);
        let second = section + 40;
        bytes[second..second + 5].copy_from_slice(b".high");
        put_u32(&mut bytes, second + 8, 8);
        put_u32(&mut bytes, second + 12, 0xffff_fff8);
        put_u32(&mut bytes, second + 16, 8);
        put_u32(&mut bytes, second + 20, high_offset as u32);
        put_u32(&mut bytes, second + 36, 0x4000_0040);
        bytes[high_offset..high_offset + 8].copy_from_slice(b"KERNEL32");
        put_u32(&mut bytes, file_offset(0x1000) + 12, 0xffff_fff8);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(report.imports[0].name, None);
        assert_eq!(report.issues[0].location.as_deref(), Some("0xfffffff8"));
        assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
        assert!(report.imphash.md5.is_none());
    }

    #[test]
    fn iat_rva_overflow_retains_only_valid_rows() {
        let mut bytes = fixture(32, false, true);
        put_u32(&mut bytes, file_offset(0x1000) + 16, 0xffff_fffc);
        let report = parse(&bytes, &InspectPeImportsInput::new("/tmp/imports.exe")).unwrap();
        assert_eq!(report.imports[0].functions.len(), 1);
        assert_eq!(report.imports[0].functions[0].iat_rva, 0xffff_fffc);
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.location.as_deref() == Some("0x100000000"))
        );
        assert_eq!(report.coverage.status, PeImportCoverageStatus::Partial);
        assert!(report.imphash.md5.is_none());
    }
}
