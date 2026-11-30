//! Result contract and caller input for `inspect_native_exports`.
//!
//! Upstream reference: `upstream:src/domain/native/nativeExports.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::InputIssue;
use crate::input::InputObject;
use crate::native::elf::InspectedArtifact;

/// Hard ceiling on the caller-selected input read budget (512 MiB).
pub const MAX_INSPECT_NATIVE_EXPORTS_FILE_BYTES: u64 = 536_870_912;
/// Default stable artifact read budget (256 MiB).
pub const DEFAULT_INSPECT_NATIVE_EXPORTS_FILE_BYTES: u64 = 268_435_456;
/// Fixed bound on reported export rows.
pub const MAX_NATIVE_EXPORT_ROWS: usize = 262_144;
/// Retained export name text allowance.
pub const MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// Strict caller input for `inspect_native_exports`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectNativeExportsInput {
    /// Absolute filesystem path to a PE or ELF image.
    pub path: String,
    /// Maximum stable artifact bytes to read.
    pub max_file_bytes: u64,
}

impl InspectNativeExportsInput {
    /// Input for `path` with the upstream default read budget.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            max_file_bytes: DEFAULT_INSPECT_NATIVE_EXPORTS_FILE_BYTES,
        }
    }

    /// Admit raw caller arguments; `None` means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let max_file_bytes = object.integer(
            "max_file_bytes",
            64,
            MAX_INSPECT_NATIVE_EXPORTS_FILE_BYTES,
            DEFAULT_INSPECT_NATIVE_EXPORTS_FILE_BYTES,
        );
        object.finish()?;
        match (path, max_file_bytes) {
            (Some(path), Some(max_file_bytes)) => Ok(Self {
                path,
                max_file_bytes,
            }),
            _ => Err(Vec::new()),
        }
    }
}

/// PE or ELF format reported by the parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeExportsFormat {
    /// Portable Executable.
    Pe,
    /// Executable and Linkable Format.
    Elf,
}

/// PE export-address-table slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeExport {
    /// Export name, or null for an ordinal-only export.
    pub name: Option<String>,
    /// Export ordinal, including the directory's ordinal base.
    pub ordinal: u64,
    /// Lowercase hexadecimal image address, or null for a forwarder.
    pub address: Option<String>,
    /// Forwarder string, or null for an address in this image.
    pub forwarder: Option<String>,
}

/// ELF symbol-version identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ElfExportVersion {
    /// The symbol version table could not be read.
    Unknown(ElfUnknownVersion),
    /// A symbol version resolved from GNU version tables.
    Record(ElfVersionRecord),
}

/// The literal unknown-version marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "unknown")]
pub struct ElfUnknownVersion;

/// Resolved GNU symbol-version record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElfVersionRecord {
    /// GNU version index.
    pub index: u16,
    /// Display name, null when unresolved.
    pub name: Option<String>,
    /// Base64-encoded exact non-ASCII name bytes.
    pub name_bytes_base64: Option<String>,
    /// Whether the name bytes are valid UTF-8, or null when unresolved.
    pub name_utf8_decodable: Option<bool>,
    /// Whether the version index has the hidden bit set.
    pub hidden: bool,
}

/// ELF dynamic symbol export row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElfExport {
    /// Display name decoded as UTF-8 or lossless Latin-1.
    pub name: String,
    /// Base64-encoded exact non-ASCII name bytes.
    pub name_bytes_base64: Option<String>,
    /// Whether the source name bytes are valid UTF-8.
    pub name_utf8_decodable: bool,
    /// `st_value` as lowercase hexadecimal.
    pub value: String,
    /// `st_size` as an unsigned decimal string.
    pub size: String,
    /// ELF symbol type.
    #[serde(rename = "type")]
    pub symbol_type: String,
    /// ELF symbol binding.
    pub binding: String,
    /// ELF symbol visibility.
    pub visibility: String,
    /// GNU version, null when unversioned.
    pub version: Option<ElfExportVersion>,
}

/// Coverage state for the export inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeExportsCoverageStatus {
    /// All declared entries and metadata were read.
    Complete,
    /// One or more issues affect rows or metadata.
    Partial,
    /// Export enumeration is unsupported for the available declarations.
    Unsupported,
}

/// Export inventory coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeExportsCoverage {
    /// Coverage state.
    pub status: NativeExportsCoverageStatus,
    /// Explanation when coverage is partial or unsupported.
    pub reason: Option<String>,
    /// Number of entries examined.
    pub examined_entries: u32,
    /// Number of retained export rows.
    pub exports: u32,
}

/// An export-table issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeExportIssue {
    /// Issue classification.
    pub code: String,
    /// Hexadecimal RVA or address, when known.
    pub location: Option<String>,
    /// Source-derived issue text.
    pub message: String,
}

/// PE export-directory metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeExportDirectory {
    /// Directory RVA.
    pub rva: u32,
    /// Declared directory size.
    pub size: u32,
    /// DLL name, or null when unreadable.
    pub dll_name: Option<String>,
    /// Ordinal base.
    pub ordinal_base: u32,
    /// PE timestamp.
    pub timestamp: u32,
}

/// Complete static export inventory for one PE or ELF image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "lowercase", deny_unknown_fields)]
pub enum NativeExports {
    /// PE export-directory inventory.
    Pe {
        /// Stable-read artifact identity.
        artifact: InspectedArtifact,
        /// Architecture label.
        architecture: String,
        /// Pointer width in bits.
        bits: u8,
        /// Export directory, null when not declared.
        export_directory: Option<PeExportDirectory>,
        /// Retained PE export rows.
        exports: Vec<PeExport>,
        /// Coverage counts and status.
        coverage: NativeExportsCoverage,
        /// Recoverable table issues.
        issues: Vec<NativeExportIssue>,
        /// Scope and interpretation limitations.
        limitations: Vec<String>,
    },
    /// ELF dynamic-symbol inventory.
    Elf {
        /// Stable-read artifact identity.
        artifact: InspectedArtifact,
        /// Architecture label.
        architecture: String,
        /// Pointer width in bits.
        bits: u8,
        /// ELF byte order.
        byte_order: String,
        /// Retained ELF export rows.
        exports: Vec<ElfExport>,
        /// Coverage counts and status.
        coverage: NativeExportsCoverage,
        /// Recoverable table issues.
        issues: Vec<NativeExportIssue>,
        /// Scope and interpretation limitations.
        limitations: Vec<String>,
    },
}

/// Decode ELF name bytes using UTF-8 when valid and Latin-1 otherwise.
pub fn decode_elf_export_name(bytes: &[u8]) -> (String, bool, Option<String>) {
    let (name, utf8) = match std::str::from_utf8(bytes) {
        Ok(text) => (text.to_owned(), true),
        Err(_) => (bytes.iter().map(|byte| char::from(*byte)).collect(), false),
    };
    let encoded = bytes
        .iter()
        .any(|byte| *byte >= 0x80)
        .then(|| encode_base64(bytes));
    (name, utf8, encoded)
}

fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().saturating_add(2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk.first().copied().unwrap_or(0);
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(ALPHABET[usize::from(a >> 2)]));
        output.push(char::from(ALPHABET[usize::from(((a & 3) << 4) | (b >> 4))]));
        output.push(if chunk.len() > 1 {
            char::from(ALPHABET[usize::from(((b & 15) << 2) | (c >> 6))])
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            char::from(ALPHABET[usize::from(c & 63)])
        } else {
            '='
        });
    }
    output
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    #[test]
    fn input_defaults_and_rejects_unknown_members() {
        let parsed = InspectNativeExportsInput::parse(Some(&json!({"path":"/tmp/a"}))).unwrap();
        assert_eq!(
            parsed.max_file_bytes,
            DEFAULT_INSPECT_NATIVE_EXPORTS_FILE_BYTES
        );
        assert!(
            InspectNativeExportsInput::parse(Some(&json!({"path":"/tmp/a","detail":"summary"})))
                .is_err()
        );
    }

    #[test]
    fn elf_name_decoding_preserves_non_utf8_bytes() {
        assert_eq!(
            decode_elf_export_name("café".as_bytes()),
            ("café".to_owned(), true, Some("Y2Fmw6k=".to_owned()))
        );
        assert_eq!(
            decode_elf_export_name(&[0xff]),
            ("ÿ".to_owned(), false, Some("/w==".to_owned()))
        );
    }
}
