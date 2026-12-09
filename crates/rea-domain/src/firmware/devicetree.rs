//! Input and result contracts for `inspect_devicetree`.
//!
//! Upstream reference: `upstream:src/domain/firmware/devicetree.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::InputIssue;
use crate::input::InputObject;
use crate::native::elf::InspectedArtifact;

/// Hard ceiling on the stable DTB read budget (16 MiB).
pub const MAX_INSPECT_DEVICETREE_FILE_BYTES: u64 = 16_777_216;
/// Default stable DTB read budget (4 MiB).
pub const DEFAULT_INSPECT_DEVICETREE_FILE_BYTES: u64 = 4_194_304;
/// Hard ceiling on flat nodes examined.
pub const MAX_INSPECT_DEVICETREE_NODES: u64 = 65_536;
/// Default flat-node budget.
pub const DEFAULT_INSPECT_DEVICETREE_NODES: u64 = 8_192;
/// Hard ceiling on node properties examined.
pub const MAX_INSPECT_DEVICETREE_PROPERTIES: u64 = 262_144;
/// Default node-property budget.
pub const DEFAULT_INSPECT_DEVICETREE_PROPERTIES: u64 = 32_768;
/// Hard ceiling on nesting depth.
pub const MAX_INSPECT_DEVICETREE_DEPTH: u64 = 256;
/// Default nesting-depth budget.
pub const DEFAULT_INSPECT_DEVICETREE_DEPTH: u64 = 64;
/// Fixed decoded model allowance (32 MiB), independent of host memory.
pub const MAX_INSPECT_DEVICETREE_DECODED_BYTES: usize = 32 * 1024 * 1024;
/// Maximum raw preview retained for one property.
pub const DEVICETREE_PROPERTY_PREVIEW_BYTES: usize = 256;

/// Strict caller input for `inspect_devicetree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectDevicetreeInput {
    /// Absolute filesystem path to a flattened devicetree blob.
    pub path: String,
    /// Maximum stable artifact bytes to read.
    pub max_file_bytes: u64,
    /// Maximum flat nodes to examine.
    pub max_nodes: u64,
    /// Maximum node properties and memory reservations to examine.
    pub max_properties: u64,
    /// Maximum node nesting depth.
    pub max_depth: u64,
}

impl InspectDevicetreeInput {
    /// Input for `path` with upstream default budgets.
    #[must_use]
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            max_file_bytes: DEFAULT_INSPECT_DEVICETREE_FILE_BYTES,
            max_nodes: DEFAULT_INSPECT_DEVICETREE_NODES,
            max_properties: DEFAULT_INSPECT_DEVICETREE_PROPERTIES,
            max_depth: DEFAULT_INSPECT_DEVICETREE_DEPTH,
        }
    }

    /// Admit raw caller arguments; `None` means no arguments were supplied.
    ///
    /// # Errors
    ///
    /// Returns all input type, range, missing-argument, and unknown-member issues.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let max_file_bytes = object.integer(
            "max_file_bytes",
            40,
            MAX_INSPECT_DEVICETREE_FILE_BYTES,
            DEFAULT_INSPECT_DEVICETREE_FILE_BYTES,
        );
        let max_nodes = object.integer(
            "max_nodes",
            1,
            MAX_INSPECT_DEVICETREE_NODES,
            DEFAULT_INSPECT_DEVICETREE_NODES,
        );
        let max_properties = object.integer(
            "max_properties",
            1,
            MAX_INSPECT_DEVICETREE_PROPERTIES,
            DEFAULT_INSPECT_DEVICETREE_PROPERTIES,
        );
        let max_depth = object.integer(
            "max_depth",
            1,
            MAX_INSPECT_DEVICETREE_DEPTH,
            DEFAULT_INSPECT_DEVICETREE_DEPTH,
        );
        object.finish()?;
        match (path, max_file_bytes, max_nodes, max_properties, max_depth) {
            (
                Some(admitted_path),
                Some(admitted_max_file_bytes),
                Some(admitted_max_nodes),
                Some(admitted_max_properties),
                Some(admitted_max_depth),
            ) => Ok(Self {
                path: admitted_path,
                max_file_bytes: admitted_max_file_bytes,
                max_nodes: admitted_max_nodes,
                max_properties: admitted_max_properties,
                max_depth: admitted_max_depth,
            }),
            _ => Err(Vec::new()),
        }
    }
}

/// FDT header fields retained from the declared header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicetreeHeader {
    /// FDT magic (`0xd00dfeed`).
    pub magic: u32,
    /// Total declared FDT byte length.
    pub totalsize: u32,
    /// Structure block file offset.
    pub off_dt_struct: u32,
    /// Strings block file offset.
    pub off_dt_strings: u32,
    /// Memory-reservation block file offset.
    pub off_mem_rsvmap: u32,
    /// FDT format version (16 or 17).
    pub version: u32,
    /// Last compatible FDT version.
    pub last_comp_version: u32,
    /// Physical boot CPU id.
    pub boot_cpuid_phys: u32,
    /// Declared strings block byte length.
    pub size_dt_strings: u32,
    /// Declared structure block byte length; absent in version 16.
    pub size_dt_struct: Option<u32>,
}

/// One memory reservation from the FDT reservation map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicetreeReservation {
    /// File offset of this 16-byte reservation record.
    pub offset: u32,
    /// Reserved physical address as a lossless hexadecimal integer.
    pub address: String,
    /// Reserved byte length as a lossless hexadecimal integer.
    pub size: String,
}

/// Confidence assigned to values derived from binding-independent FDT fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DevicetreeConfidence {
    /// The value is derived from declared bytes, not observed at runtime.
    Derived,
}

/// A tuple in a node's `reg` property, decoded using its parent's cell counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicetreeReg {
    /// Bus-local address; null when `#address-cells` is zero.
    pub address: Option<String>,
    /// Byte length; null when `#size-cells` is zero.
    pub size: Option<String>,
}

/// Binding-independent interpretations of one complete property value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicetreePropertyDerived {
    /// Derived values are not runtime observations.
    pub confidence: DevicetreeConfidence,
    /// Decoded standard string list, or null when it is not an admitted string.
    pub strings: Option<Vec<String>>,
    /// One-cell values for selected standard properties, or null otherwise.
    pub cells: Option<Vec<u32>>,
    /// Decoded `reg` tuples, or null when this property is not `reg`.
    pub reg: Option<Vec<DevicetreeReg>>,
}

/// One FDT property with exact source range and a bounded raw-byte preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicetreeProperty {
    /// Property name from the FDT strings block.
    pub name: String,
    /// File offset of the complete property payload.
    pub offset: u32,
    /// Complete property payload byte length.
    pub bytes: u32,
    /// Lowercase hex preview of at most 256 payload bytes.
    pub hex: String,
    /// Whether the hex preview omits bytes from the complete value.
    pub truncated: bool,
    /// Binding-independent values derived from the payload.
    pub derived: DevicetreePropertyDerived,
}

/// One flattened FDT node with explicit parent identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicetreeNode {
    /// Absolute FDT node path; the root is `/`.
    pub path: String,
    /// Parent node path; null only for the root.
    pub parent: Option<String>,
    /// File offset of the `FDT_BEGIN_NODE` token.
    pub offset: u32,
    /// Properties in declaration order.
    pub properties: Vec<DevicetreeProperty>,
}

/// One selected single-cell property reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicetreeReference {
    /// Node declaring the reference.
    pub source: String,
    /// Reference property name.
    pub property: String,
    /// Referenced phandle value.
    pub phandle: u32,
    /// Unique declared target path, or null when unresolved or ambiguous.
    pub target: Option<String>,
    /// Reference identity is derived from FDT declarations.
    pub confidence: DevicetreeConfidence,
}

/// One summary alias whose target may not be a valid single string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicetreeAlias {
    /// Alias property name.
    pub name: String,
    /// Decoded alias path, or null when its value is not one admitted string.
    pub path: Option<String>,
}

/// Small derived summary of conventional root and `/chosen` properties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicetreeSummary {
    /// Summary values are derived, not runtime observations.
    pub confidence: DevicetreeConfidence,
    /// Root compatible string list, or null if unavailable.
    pub compatible: Option<Vec<String>>,
    /// Root model when it contains one admitted string.
    pub model: Option<String>,
    /// `/chosen/bootargs` when it contains one admitted string.
    pub bootargs: Option<String>,
    /// `/chosen/stdout-path` when it contains one admitted string.
    pub stdout_path: Option<String>,
    /// Aliases in the `/aliases` node, preserving declaration order.
    pub aliases: Vec<DevicetreeAlias>,
}

/// Complete structure-walk coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicetreeCoverage {
    /// Successful reports always contain complete coverage.
    pub status: DevicetreeCoverageStatus,
    /// FDT nodes examined.
    pub examined_nodes: u32,
    /// FDT properties examined.
    pub examined_properties: u32,
}

/// Successful FDT coverage states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DevicetreeCoverageStatus {
    /// The complete declared structure block was parsed.
    Complete,
}

/// Complete bounded FDT v16/v17 inventory for one stable-read artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Devicetree {
    /// Artifact path, digest, and byte length.
    pub artifact: InspectedArtifact,
    /// FDT header fields.
    pub header: DevicetreeHeader,
    /// Reserved physical-memory ranges.
    pub reservations: Vec<DevicetreeReservation>,
    /// Flat tree in FDT declaration order.
    pub nodes: Vec<DevicetreeNode>,
    /// Selected references to declared phandles.
    pub references: Vec<DevicetreeReference>,
    /// Conventional summary derived from selected properties.
    pub summary: DevicetreeSummary,
    /// Counts for the complete traversal.
    pub coverage: DevicetreeCoverage,
    /// Interpretation and binding limitations.
    pub limitations: Vec<String>,
}
