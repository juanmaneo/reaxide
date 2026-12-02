//! Result contract and caller input for `inspect_pe_resources`.
//!
//! Upstream reference: `upstream:src/domain/native/peResources.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::InputIssue;
use crate::input::InputObject;
use crate::native::elf::InspectedArtifact;

/// Hard ceiling on the caller-selected PE image read budget (512 MiB).
pub const MAX_INSPECT_PE_FILE_BYTES: u64 = 536_870_912;
/// Default stable artifact read budget (64 MiB).
pub const DEFAULT_INSPECT_PE_FILE_BYTES: u64 = 67_108_864;
/// Hard ceiling on resource-directory entries examined (65,536).
pub const MAX_INSPECT_PE_DIRECTORY_ENTRIES: u64 = 65_536;
/// Default resource-directory entry budget (16,384).
pub const DEFAULT_INSPECT_PE_DIRECTORY_ENTRIES: u64 = 16_384;
/// Maximum serialized result metadata (8 MiB).
pub const PE_RESOURCE_METADATA_BYTES: usize = 8 * 1024 * 1024;

/// Strict caller input for `inspect_pe_resources`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectPeResourcesInput {
    /// Absolute filesystem path to a PE image.
    pub path: String,
    /// Maximum stable artifact bytes to read.
    pub max_file_bytes: u64,
    /// Maximum resource-directory entries to examine.
    pub max_entries: u64,
}

impl InspectPeResourcesInput {
    /// Input for `path` with upstream default budgets.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            max_file_bytes: DEFAULT_INSPECT_PE_FILE_BYTES,
            max_entries: DEFAULT_INSPECT_PE_DIRECTORY_ENTRIES,
        }
    }

    /// Admit raw caller arguments; `None` means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let max_file_bytes = object.integer(
            "max_file_bytes",
            64,
            MAX_INSPECT_PE_FILE_BYTES,
            DEFAULT_INSPECT_PE_FILE_BYTES,
        );
        let max_entries = object.integer(
            "max_entries",
            1,
            MAX_INSPECT_PE_DIRECTORY_ENTRIES,
            DEFAULT_INSPECT_PE_DIRECTORY_ENTRIES,
        );
        object.finish()?;
        match (path, max_file_bytes, max_entries) {
            (Some(path), Some(max_file_bytes), Some(max_entries)) => Ok(Self {
                path,
                max_file_bytes,
                max_entries,
            }),
            _ => Err(Vec::new()),
        }
    }
}

/// A file span consumed by PE resource inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeResourceRange {
    /// Starting file offset.
    pub offset: u32,
    /// Span length in bytes.
    pub bytes: u32,
}

/// A resource-table identity, preserving numeric IDs and exact UTF-16 spelling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PeResourceIdentity {
    /// Numeric resource identifier, preserving all source bits.
    Id {
        /// The source identifier.
        id: u32,
    },
    /// UTF-16 resource name and its original bytes.
    Name {
        /// Decoded name using replacement for invalid UTF-16.
        name: String,
        /// Original UTF-16LE bytes in lowercase hexadecimal.
        utf16le_hex: String,
        /// File range of the length prefix and UTF-16LE payload.
        location: PeResourceRange,
    },
}

/// Location and declared span of the PE resource data directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeResourceDirectoryLocation {
    /// Resource directory RVA.
    pub rva: u32,
    /// Mapped resource interval in the file.
    pub location: PeResourceRange,
    /// File location of IMAGE_DIRECTORY_ENTRY_RESOURCE.
    pub data_directory_location: PeResourceRange,
}

/// One resource directory, including its path and incoming tree edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeResourceDirectory {
    /// Type/name identities leading to this directory; empty for the root.
    pub path: Vec<PeResourceIdentity>,
    /// Entry ranges corresponding to `path`.
    pub entry_locations: Vec<PeResourceRange>,
    /// Header and entry-table file range.
    pub location: PeResourceRange,
    /// IMAGE_RESOURCE_DIRECTORY characteristics.
    pub characteristics: u32,
    /// IMAGE_RESOURCE_DIRECTORY timestamp.
    pub timestamp: u32,
    /// Major resource-directory version.
    pub major_version: u16,
    /// Minor resource-directory version.
    pub minor_version: u16,
    /// Declared named-entry count.
    pub named_entries: u16,
    /// Declared numeric-ID entry count.
    pub id_entries: u16,
}

/// File-backed payload range and digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeResourcePayload {
    /// Payload RVA from IMAGE_RESOURCE_DATA_ENTRY.
    pub rva: u32,
    /// Mapped payload file range.
    pub location: PeResourceRange,
    /// SHA-256 of the exact payload bytes.
    pub sha256: String,
}

/// One complete type/name/language resource leaf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeResource {
    /// Stable index in traversal order.
    pub index: u32,
    /// Resource type identity.
    #[serde(rename = "type")]
    pub resource_type: PeResourceIdentity,
    /// Resource name identity.
    pub name: PeResourceIdentity,
    /// Resource language identity.
    pub language: PeResourceIdentity,
    /// Root-to-leaf entry file ranges.
    pub entry_locations: Vec<PeResourceRange>,
    /// IMAGE_RESOURCE_DATA_ENTRY file range.
    pub data_entry_location: PeResourceRange,
    /// Data-entry code page.
    pub code_page: u32,
    /// Data-entry reserved value.
    pub reserved: u32,
    /// Resource payload facts.
    pub payload: PeResourcePayload,
}

/// One 14-byte RT_GROUP_ICON image declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeResourceIconImage {
    /// File range of this group entry.
    pub location: PeResourceRange,
    /// Width byte as declared by the group.
    pub width: u8,
    /// Height byte as declared by the group.
    pub height: u8,
    /// Palette-color count byte.
    pub color_count: u8,
    /// Reserved byte.
    pub reserved: u8,
    /// Declared color planes.
    pub planes: u16,
    /// Declared bits per pixel.
    pub bit_count: u16,
    /// Declared image byte count.
    pub declared_bytes: u32,
    /// Referenced RT_ICON numeric resource ID.
    pub resource_id: u16,
    /// All matching RT_ICON resource indices, in resource order.
    pub candidate_resource_indices: Vec<u32>,
    /// Matching RT_ICON resource index in the group's language, if any.
    pub same_language_resource_index: Option<u32>,
    /// Whether the same-language payload length matches the declaration.
    pub size_matches: Option<bool>,
}

/// Static RT_GROUP_ICON relationships; no image decoding or loading is implied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeResourceIconGroup {
    /// Index of the RT_GROUP_ICON resource.
    pub resource_index: u32,
    /// Image declarations and their resource-table candidates.
    pub images: Vec<PeResourceIconImage>,
}

/// Complete traversal coverage for a PE resource tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeResourceCoverage {
    /// Coverage is complete; partial inventories are never returned.
    pub status: PeResourceCoverageStatus,
    /// Resource directory entries examined.
    pub examined_entries: u32,
    /// Resource leaves returned.
    pub resources: u32,
}

/// The only successful PE resource coverage state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeResourceCoverageStatus {
    /// All entries in the admitted resource tree were examined.
    #[serde(rename = "complete")]
    Complete,
}

/// Complete static PE32/PE32+ resource-tree inventory for one image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeResources {
    /// Stable-read artifact identity.
    pub artifact: InspectedArtifact,
    /// PE32 or PE32+ format label.
    pub format: String,
    /// COFF machine value.
    pub machine: u32,
    /// Resource directory, or null when absent.
    pub directory: Option<PeResourceDirectoryLocation>,
    /// Every traversed directory, including empty branches.
    pub directories: Vec<PeResourceDirectory>,
    /// Resource leaves in deterministic depth-first traversal order.
    pub resources: Vec<PeResource>,
    /// Static RT_GROUP_ICON references.
    pub icon_groups: Vec<PeResourceIconGroup>,
    /// Complete traversal counts.
    pub coverage: PeResourceCoverage,
    /// Scope and interpretation limitations.
    pub limitations: Vec<String>,
}

/// Fixed limitations for static PE resource inspection.
pub fn pe_resource_limitations() -> Vec<String> {
    vec![
        "Static PE32/PE32+ type/name/language resource inventory; payloads other than RT_GROUP_ICON remain opaque.".to_owned(),
        "Icon candidates are resource-table relationships. Language fallback, image decoding and actual shell/window loading are not observed.".to_owned(),
        "Exact shared byte ranges are retained; non-identical overlapping resource structures or payloads are rejected.".to_owned(),
    ]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use serde_json::json;

    use super::*;

    #[test]
    fn input_applies_upstream_defaults_and_rejects_unknown_members() {
        let input = InspectPeResourcesInput::parse(Some(&json!({"path":"/tmp/a.exe"})))
            .expect("valid input");
        assert_eq!(input.max_file_bytes, DEFAULT_INSPECT_PE_FILE_BYTES);
        assert_eq!(input.max_entries, DEFAULT_INSPECT_PE_DIRECTORY_ENTRIES);
        assert!(
            InspectPeResourcesInput::parse(Some(&json!({"path":"/tmp/a.exe","detail":"summary"})))
                .is_err()
        );
    }
}
