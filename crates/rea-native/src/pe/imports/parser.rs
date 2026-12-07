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
