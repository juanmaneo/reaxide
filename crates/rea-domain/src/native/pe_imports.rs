//! Result contract and caller input for `inspect_pe_imports`.
//!
//! Upstream reference: `upstream:src/domain/native/peImports.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::InputIssue;
use crate::input::InputObject;
use crate::native::elf::{ElfFileRange, InspectedArtifact};

/// Hard ceiling on the caller-selected input read budget (512 MiB).
pub const MAX_INSPECT_PE_IMPORT_FILE_BYTES: u64 = 536_870_912;
/// Smallest accepted `max_file_bytes`.
pub const MIN_INSPECT_PE_IMPORT_FILE_BYTES: u64 = 64;
/// Default `max_file_bytes` (64 MiB).
pub const DEFAULT_INSPECT_PE_IMPORT_FILE_BYTES: u64 = 67_108_864;
/// Hard ceiling on import and delay-load descriptors examined together.
pub const MAX_INSPECT_PE_IMPORT_DLLS: u64 = 4096;
/// Default descriptor budget.
pub const DEFAULT_INSPECT_PE_IMPORT_DLLS: u64 = 256;
/// Hard ceiling on named and ordinal functions across every table.
pub const MAX_INSPECT_PE_IMPORT_FUNCTIONS: u64 = 262_144;
/// Default function budget.
pub const DEFAULT_INSPECT_PE_IMPORT_FUNCTIONS: u64 = 8192;
/// Fixed ceiling on decoded DLL and function name text retained in one report.
pub const MAX_INSPECT_PE_IMPORT_RETAINED_TEXT_BYTES: usize = 16_777_216;

/// Caller input for `inspect_pe_imports`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectPeImportsInput {
    /// Absolute filesystem path to a PE image.
    pub path: String,
    /// Maximum stable artifact bytes to read.
    pub max_file_bytes: u64,
    /// Maximum import and delay-load descriptors to examine.
    pub max_dlls: u64,
    /// Maximum imported functions to examine across every table.
    pub max_functions: u64,
}

impl InspectPeImportsInput {
    /// Input for `path` with upstream default budgets.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            max_file_bytes: DEFAULT_INSPECT_PE_IMPORT_FILE_BYTES,
            max_dlls: DEFAULT_INSPECT_PE_IMPORT_DLLS,
            max_functions: DEFAULT_INSPECT_PE_IMPORT_FUNCTIONS,
        }
    }

    /// Admit raw caller arguments; `None` means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let max_file_bytes = object.integer(
            "max_file_bytes",
            MIN_INSPECT_PE_IMPORT_FILE_BYTES,
            MAX_INSPECT_PE_IMPORT_FILE_BYTES,
            DEFAULT_INSPECT_PE_IMPORT_FILE_BYTES,
        );
        let max_dlls = object.integer(
            "max_dlls",
            1,
            MAX_INSPECT_PE_IMPORT_DLLS,
            DEFAULT_INSPECT_PE_IMPORT_DLLS,
        );
        let max_functions = object.integer(
            "max_functions",
            1,
            MAX_INSPECT_PE_IMPORT_FUNCTIONS,
            DEFAULT_INSPECT_PE_IMPORT_FUNCTIONS,
        );
        object.finish()?;
        match (path, max_file_bytes, max_dlls, max_functions) {
            (Some(path), Some(max_file_bytes), Some(max_dlls), Some(max_functions)) => Ok(Self {
                path,
                max_file_bytes,
                max_dlls,
                max_functions,
            }),
            _ => Err(Vec::new()),
        }
    }
}

/// PE32 or PE32+ image format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PeImportFormat {
    /// 32-bit PE image.
    Pe32,
    /// 64-bit PE image.
    Pe32Plus,
}

/// One decoded import thunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeImportFunction {
    /// Hint for named imports; null for ordinal imports.
    pub hint: Option<u16>,
    /// Function name; null for ordinal imports or unreadable names.
    pub name: Option<String>,
    /// Ordinal for ordinal imports; null for named imports.
    pub ordinal: Option<u16>,
    /// Import lookup table entry RVA, or null when lookup and address tables coincide.
    pub ilt_rva: Option<u32>,
    /// Import address table entry RVA.
    pub iat_rva: u32,
    /// Original thunk as lowercase hexadecimal without a prefix.
    pub thunk_hex: String,
}

/// One standard import descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeImportDll {
    /// Zero-based descriptor index.
    pub index: u32,
    /// DLL name, or null when unreadable.
    pub name: Option<String>,
    /// DLL name RVA.
    pub name_rva: u32,
    /// Original first thunk RVA.
    pub original_first_thunk_rva: u32,
    /// First thunk RVA.
    pub first_thunk_rva: u32,
    /// Descriptor timestamp.
    pub time_date_stamp: u32,
    /// Descriptor forwarder chain.
    pub forwarder_chain: u32,
    /// File location of the descriptor.
    pub location: ElfFileRange,
    /// Imported functions retained from this descriptor.
    pub functions: Vec<PeImportFunction>,
}

/// One delay-load import descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeDelayImportDll {
    /// Zero-based descriptor index.
    pub index: u32,
    /// DLL name, or null when unreadable.
    pub name: Option<String>,
    /// DLL name RVA.
    pub name_rva: u32,
    /// Delay descriptor attributes.
    pub attributes: u32,
    /// Import address table RVA.
    pub import_address_table_rva: u32,
    /// Import name table RVA.
    pub import_name_table_rva: u32,
    /// Bound import address table RVA.
    pub bound_import_rva: u32,
    /// Unload information table RVA.
    pub unload_information_table_rva: u32,
    /// Module handle storage RVA.
    pub module_handle_rva: u32,
    /// Descriptor timestamp.
    pub time_date_stamp: u32,
    /// File location of the descriptor.
    pub location: ElfFileRange,
    /// Imported functions retained from this descriptor.
    pub functions: Vec<PeImportFunction>,
}

/// A declared import directory and descriptor bytes consumed from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeImportDirectory {
    /// Directory RVA.
    pub rva: u32,
    /// Declared directory size.
    pub size: u32,
    /// File spans consumed in descriptor order.
    pub locations: Vec<ElfFileRange>,
}

/// A parser issue that makes coverage partial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeImportIssue {
    /// Stable issue category.
    pub code: PeImportIssueCode,
    /// RVA or thunk location rendered as hexadecimal, when known.
    pub location: Option<String>,
    /// Human-readable issue detail.
    pub message: String,
}

/// Stable category for a partial import-table issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeImportIssueCode {
    /// A declared value or range is malformed.
    MalformedEntry,
    /// A descriptor could not be read.
    DescriptorUnreadable,
    /// A DLL or function name could not be read.
    NameUnreadable,
    /// A thunk could not be read.
    ThunkUnreadable,
    /// A valid but unsupported descriptor form was encountered.
    UnsupportedForm,
}

/// Why an imphash is withheld, if it is not available.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeImportHash {
    /// Hash compatibility implementation label.
    pub algorithm: String,
    /// Lowercase MD5 digest when pefile parity is established.
    pub md5: Option<String>,
    /// Reason the digest was withheld.
    pub reason: Option<String>,
}

/// Whether import inventory covered every declared row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeImportCoverageStatus {
    /// No import-table issues were observed.
    Complete,
    /// One or more import-table issues were observed.
    Partial,
}

/// Import inventory coverage and examined counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeImportCoverage {
    /// Coverage state.
    pub status: PeImportCoverageStatus,
    /// Partial-coverage explanation, if any.
    pub reason: Option<String>,
    /// Import and delay-load descriptors examined together.
    pub examined_dlls: u32,
    /// Standard import functions retained.
    pub imports: u32,
    /// Delay-load functions retained.
    pub delay_imports: u32,
}

/// Static import inventory for one PE32/PE32+ image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeImports {
    /// Stable-read artifact identity.
    pub artifact: InspectedArtifact,
    /// PE image format.
    pub format: PeImportFormat,
    /// COFF machine value.
    pub machine: u32,
    /// Pointer width in bits.
    pub bits: u8,
    /// Human-readable architecture label.
    pub architecture: String,
    /// Standard import directory facts, if declared.
    pub import_directory: Option<PeImportDirectory>,
    /// Delay-load directory facts, if declared.
    pub delay_import_directory: Option<PeImportDirectory>,
    /// Standard import descriptors.
    pub imports: Vec<PeImportDll>,
    /// Delay-load import descriptors.
    pub delay_imports: Vec<PeDelayImportDll>,
    /// pefile-compatible standard import hash, when established.
    pub imphash: PeImportHash,
    /// Parser coverage summary.
    pub coverage: PeImportCoverage,
    /// Partial import-table issues.
    pub issues: Vec<PeImportIssue>,
    /// Scope and interpretation limitations.
    pub limitations: Vec<String>,
}

impl PeImports {
    /// Exact fixed limitations for PE import inventory.
    pub fn base_limitations() -> Vec<String> {
        vec![
            "Rows reproduce the PE import and delay-load directories; they do not establish that an import is bound, forwarded or reachable at runtime.".to_owned(),
            "Bound import snapshots, the import address table as loaded, and export-forward resolution in another DLL remain unobserved.".to_owned(),
        ]
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use serde_json::json;

    use super::*;

    #[test]
    fn input_applies_defaults_and_rejects_extra_members() {
        let parsed = InspectPeImportsInput::parse(Some(&json!({"path":"/tmp/a.exe"}))).unwrap();
        assert_eq!(parsed.max_file_bytes, 67_108_864);
        assert_eq!(parsed.max_dlls, 256);
        assert_eq!(parsed.max_functions, 8192);
        assert!(
            InspectPeImportsInput::parse(Some(&json!({"path":"/tmp/a.exe","detail":"summary"})))
                .is_err()
        );
    }
}
