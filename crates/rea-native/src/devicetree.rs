//! Stable-read provider and bounded parser for flattened devicetree blobs.
//!
//! Upstream references: `upstream:src/firmware/devicetree/DevicetreeParser.ts`
//! and `DevicetreeProvider.ts`.

use std::collections::{HashMap, hash_map::Entry};
use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{
    AnalysisError, InputIssue, InputIssueReason, ResourceConstraintError,
    ResourceConstraintRecovery, ResourceKind,
};
use rea_domain::firmware::devicetree::{
    DEVICETREE_PROPERTY_PREVIEW_BYTES, Devicetree, DevicetreeAlias, DevicetreeConfidence,
    DevicetreeCoverage, DevicetreeCoverageStatus, DevicetreeHeader, DevicetreeNode,
    DevicetreeProperty, DevicetreePropertyDerived, DevicetreeReference, DevicetreeReg,
    DevicetreeReservation, DevicetreeSummary, InspectDevicetreeInput,
    MAX_INSPECT_DEVICETREE_DECODED_BYTES, MAX_INSPECT_DEVICETREE_DEPTH,
    MAX_INSPECT_DEVICETREE_FILE_BYTES, MAX_INSPECT_DEVICETREE_NODES,
    MAX_INSPECT_DEVICETREE_PROPERTIES,
};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::providers::{DEVICETREE_PROVIDER, ProviderIdentity};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use crate::artifact_read::{ReadSubject, invalid_format, read_failure};

const OPERATION: &str = "inspect_devicetree";
const HEADER_V16_BYTES: usize = 36;
const HEADER_V17_BYTES: usize = 40;
const MIN_HEADER_PREFIX_BYTES: usize = 28;
const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;
const PARSE_CANCELLATION_INTERVAL: usize = 4096;
const BASE_LIMITATIONS: [&str; 2] = [
    "Raw property previews are limited to 256 bytes; offsets and lengths identify complete values in the hashed artifact.",
    "Phandle references cover only single-cell interrupt-parent, remote-endpoint and msi-parent; binding-specific arrays and overlays are not resolved.",
];
const STRING_PROPERTIES: [&str; 5] = ["compatible", "model", "status", "bootargs", "stdout-path"];
const REFERENCE_PROPERTIES: [&str; 3] = ["interrupt-parent", "remote-endpoint", "msi-parent"];

/// Portable parser over one bounded, identity-checked regular file.
#[derive(Debug, Clone, Copy, Default)]
pub struct DevicetreeProvider;

impl DevicetreeProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = DEVICETREE_PROVIDER;

    /// Read the selected stable regular file once, then decode its FDT table.
    ///
    /// # Errors
    ///
    /// Returns typed input, file-read, cancellation, malformed-input, unsupported-
    /// target, or resource-constraint errors.
    pub fn inspect(
        &self,
        input: &InspectDevicetreeInput,
        signal: &CancellationSignal,
    ) -> Result<Devicetree, AnalysisError> {
        validate_input(input)?;
        let subject = ReadSubject {
            operation: OPERATION,
            noun: "Selected flattened devicetree blob",
            path: &input.path,
        };
        let snapshot = read_stable_artifact(Path::new(&input.path), input.max_file_bytes, signal)
            .map_err(|failure| {
            read_failure(failure, &subject, |message| {
                file_size_failure(message, input)
            })
        })?;
        let artifact_bytes = u32::try_from(snapshot.bytes.len()).map_err(|_| {
            file_size_failure(
                format!(
                    "Selected artifact exceeds {} bytes: {}",
                    input.max_file_bytes, input.path
                ),
                input,
            )
        })?;
        let artifact = InspectedArtifact {
            path: input.path.clone(),
            sha256: snapshot.sha256,
            bytes: artifact_bytes,
        };
        parse_devicetree(&snapshot.bytes, artifact, input, signal)
            .map_err(|failure| parse_failure(failure, input))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LimitBoundary {
    MaxFileBytes,
    MaxNodes,
    MaxProperties,
    MaxDepth,
    DecodedBytes,
}

impl LimitBoundary {
    const fn as_str(self) -> &'static str {
        match self {
            Self::MaxFileBytes => "max_file_bytes",
            Self::MaxNodes => "max_nodes",
            Self::MaxProperties => "max_properties",
            Self::MaxDepth => "max_depth",
            Self::DecodedBytes => "decoded_bytes",
        }
    }

    const fn resource(self) -> ResourceKind {
        match self {
            Self::MaxFileBytes => ResourceKind::FileSize,
            Self::MaxNodes | Self::MaxProperties | Self::MaxDepth => ResourceKind::Capacity,
            Self::DecodedBytes => ResourceKind::Memory,
        }
    }

    fn selected(self, input: &InspectDevicetreeInput) -> u64 {
        match self {
            Self::MaxFileBytes => input.max_file_bytes,
            Self::MaxNodes => input.max_nodes,
            Self::MaxProperties => input.max_properties,
            Self::MaxDepth => input.max_depth,
            Self::DecodedBytes => u64::from(32_u32 * 1024 * 1024),
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum DevicetreeFailure {
    #[error("{0}")]
    Malformed(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("{message}")]
    Limit {
        boundary: LimitBoundary,
        message: String,
    },
    #[error("inspection was cancelled")]
    Cancelled,
}

impl DevicetreeFailure {
    fn malformed(message: impl Into<String>) -> Self {
        Self::Malformed(message.into())
    }

    fn unsupported(message: impl Into<String>) -> Self {
        Self::Unsupported(message.into())
    }

    fn limit(boundary: LimitBoundary) -> Self {
        let message = if boundary == LimitBoundary::DecodedBytes {
            "Devicetree exceeds its fixed 32 MiB decoded representation allowance; select a smaller blob. This allowance has no runtime override.".to_owned()
        } else {
            format!(
                "Devicetree exceeds {}; raise that caller-selected limit within its schema ceiling or select a smaller blob.",
                boundary.as_str()
            )
        };
        Self::Limit { boundary, message }
    }
}

struct DecodedBudget {
    used: usize,
}

impl DecodedBudget {
    fn new() -> Self {
        Self { used: 0 }
    }

    fn admit(&mut self, amount: usize) -> Result<(), DevicetreeFailure> {
        let Some(next) = self.used.checked_add(amount) else {
            return Err(DevicetreeFailure::limit(LimitBoundary::DecodedBytes));
        };
        if next > MAX_INSPECT_DEVICETREE_DECODED_BYTES {
            return Err(DevicetreeFailure::limit(LimitBoundary::DecodedBytes));
        }
        self.used = next;
        Ok(())
    }

    fn admit_product(&mut self, count: usize, bytes_each: usize) -> Result<(), DevicetreeFailure> {
        let Some(amount) = count.checked_mul(bytes_each) else {
            return Err(DevicetreeFailure::limit(LimitBoundary::DecodedBytes));
        };
        self.admit(amount)
    }
}

#[derive(Clone, Copy)]
struct OpenNode {
    index: usize,
    has_children: bool,
}

#[derive(Clone, Copy)]
struct FileRange {
    start: usize,
    end: usize,
}

fn validate_input(input: &InspectDevicetreeInput) -> Result<(), AnalysisError> {
    let bounds = [
        (
            "max_file_bytes",
            input.max_file_bytes,
            40,
            MAX_INSPECT_DEVICETREE_FILE_BYTES,
        ),
        (
            "max_nodes",
            input.max_nodes,
            1,
            MAX_INSPECT_DEVICETREE_NODES,
        ),
        (
            "max_properties",
            input.max_properties,
            1,
            MAX_INSPECT_DEVICETREE_PROPERTIES,
        ),
        (
            "max_depth",
            input.max_depth,
            1,
            MAX_INSPECT_DEVICETREE_DEPTH,
        ),
    ];
    let issue_candidates = bounds
        .into_iter()
        .filter(|(_, value, minimum, maximum)| *value < *minimum || *value > *maximum)
        .map(|(member, _, minimum, maximum)| {
            InputIssue::new([member], InputIssueReason::InvalidValue).with_message(format!(
                "Expected an integer between {minimum} and {maximum}."
            ))
        });
    let issues = issue_candidates.collect::<Vec<_>>();
    if issues.is_empty() {
        Ok(())
    } else {
        Err(AnalysisError::input(OPERATION, issues))
    }
}

fn parse_failure(failure: DevicetreeFailure, input: &InspectDevicetreeInput) -> AnalysisError {
    match failure {
        DevicetreeFailure::Malformed(message) => invalid_format(OPERATION, message, None),
        DevicetreeFailure::Unsupported(message) => {
            AnalysisError::unsupported_target(OPERATION, input.path.clone(), message)
        }
        DevicetreeFailure::Limit {
            boundary: LimitBoundary::MaxFileBytes,
            message,
        } => file_size_failure(message, input),
        DevicetreeFailure::Limit { boundary, message } => {
            let mut limits = Map::new();
            limits.insert("limit".into(), boundary.as_str().into());
            limits.insert("selected".into(), Value::from(boundary.selected(input)));
            ResourceConstraintError::new(
                OPERATION,
                boundary.resource(),
                message.clone(),
                Some(limits),
            )
            .with_recovery(ResourceConstraintRecovery::non_retryable(message))
            .into()
        }
        DevicetreeFailure::Cancelled => AnalysisError::cancelled(OPERATION),
    }
}

fn file_size_failure(message: String, input: &InspectDevicetreeInput) -> AnalysisError {
    let mut limits = Map::new();
    limits.insert("max_file_bytes".into(), Value::from(input.max_file_bytes));
    let remediation = if input.max_file_bytes >= MAX_INSPECT_DEVICETREE_FILE_BYTES {
        format!(
            "Select a smaller DTB; the fixed {MAX_INSPECT_DEVICETREE_FILE_BYTES}-byte file-byte ceiling has been reached."
        )
    } else {
        format!(
            "Raise max_file_bytes within its schema ceiling or select a smaller DTB; the current limit is {} bytes.",
            input.max_file_bytes
        )
    };
    ResourceConstraintError::new(OPERATION, ResourceKind::FileSize, message, Some(limits))
        .with_recovery(ResourceConstraintRecovery::non_retryable(remediation))
        .into()
}

fn parse_devicetree(
    bytes: &[u8],
    artifact: InspectedArtifact,
    input: &InspectDevicetreeInput,
    signal: &CancellationSignal,
) -> Result<Devicetree, DevicetreeFailure> {
    ensure_active(signal)?;
    let bytes_len = u64::try_from(bytes.len())
        .map_err(|_| DevicetreeFailure::limit(LimitBoundary::MaxFileBytes))?;
    if bytes_len > input.max_file_bytes {
        return Err(DevicetreeFailure::limit(LimitBoundary::MaxFileBytes));
    }
    if bytes.len() < MIN_HEADER_PREFIX_BYTES {
        return Err(DevicetreeFailure::malformed("Truncated FDT header"));
    }
    let magic = read_u32_be(bytes, 0, "Truncated FDT header")?;
    if magic != FDT_MAGIC {
        return Err(DevicetreeFailure::unsupported(
            "Not a flattened devicetree blob",
        ));
    }
    let version = read_u32_be(bytes, 20, "Truncated FDT header")?;
    if version != 16 && version != 17 {
        return Err(DevicetreeFailure::unsupported(format!(
            "FDT version {version} is unsupported; supported versions are 16 and 17"
        )));
    }
    let header_bytes = if version == 17 {
        HEADER_V17_BYTES
    } else {
        HEADER_V16_BYTES
    };
    if bytes.len() < header_bytes {
        return Err(DevicetreeFailure::malformed("Truncated FDT header"));
    }
    let header = DevicetreeHeader {
        magic,
        totalsize: read_u32_be(bytes, 4, "Truncated FDT header")?,
        off_dt_struct: read_u32_be(bytes, 8, "Truncated FDT header")?,
        off_dt_strings: read_u32_be(bytes, 12, "Truncated FDT header")?,
        off_mem_rsvmap: read_u32_be(bytes, 16, "Truncated FDT header")?,
        version,
        last_comp_version: read_u32_be(bytes, 24, "Truncated FDT header")?,
        boot_cpuid_phys: read_u32_be(bytes, 28, "Truncated FDT header")?,
        size_dt_strings: read_u32_be(bytes, 32, "Truncated FDT header")?,
        size_dt_struct: if version == 17 {
            Some(read_u32_be(bytes, 36, "Truncated FDT header")?)
        } else {
            None
        },
    };
    let total = usize::try_from(header.totalsize).map_err(|_| {
        DevicetreeFailure::malformed("Invalid FDT header size or compatibility version")
    })?;
    if total > bytes.len()
        || total < header_bytes
        || header.last_comp_version > version
        || header.last_comp_version > 17
    {
        return Err(DevicetreeFailure::malformed(
            "Invalid FDT header size or compatibility version",
        ));
    }
    let struct_start = usize::try_from(header.off_dt_struct)
        .map_err(|_| DevicetreeFailure::malformed("FDT block outside totalsize"))?;
    let strings_start = usize::try_from(header.off_dt_strings)
        .map_err(|_| DevicetreeFailure::malformed("FDT block outside totalsize"))?;
    let reservation_start = usize::try_from(header.off_mem_rsvmap)
        .map_err(|_| DevicetreeFailure::malformed("FDT block outside totalsize"))?;
    if struct_start % 4 != 0 || reservation_start % 8 != 0 {
        return Err(DevicetreeFailure::malformed("Misaligned FDT block"));
    }

    let mut ranges = vec![FileRange {
        start: 0,
        end: header_bytes,
    }];
    add_range(
        &mut ranges,
        strings_start,
        usize::try_from(header.size_dt_strings)
            .map_err(|_| DevicetreeFailure::malformed("FDT block outside totalsize"))?,
        header_bytes,
        total,
    )?;
    let struct_end = match header.size_dt_struct {
        Some(size) => struct_start
            .checked_add(
                usize::try_from(size)
                    .map_err(|_| DevicetreeFailure::malformed("FDT block outside totalsize"))?,
            )
            .ok_or_else(|| DevicetreeFailure::malformed("FDT block outside totalsize"))?,
        None => {
            let mut end = total;
            if strings_start > struct_start {
                end = end.min(strings_start);
            }
            if reservation_start > struct_start {
                end = end.min(reservation_start);
            }
            end
        }
    };
    let struct_size = struct_end
        .checked_sub(struct_start)
        .ok_or_else(|| DevicetreeFailure::malformed("FDT block outside totalsize"))?;
    add_range(&mut ranges, struct_start, struct_size, header_bytes, total)?;

    let mut budget = DecodedBudget::new();
    let mut reservations = Vec::new();
    let mut cursor = reservation_start;
    let mut reservation_end = total;
    for next in [struct_start, strings_start] {
        if next >= cursor {
            reservation_end = reservation_end.min(next);
        }
    }
    if ranges
        .iter()
        .any(|range| cursor >= range.start && cursor < range.end)
    {
        return Err(DevicetreeFailure::malformed(
            "Reservation block overlaps another FDT block",
        ));
    }
    loop {
        ensure_active(signal)?;
        let remaining = reservation_end.checked_sub(cursor).ok_or_else(|| {
            DevicetreeFailure::malformed("Unterminated or overlapping FDT reservation block")
        })?;
        if remaining < 16 {
            return Err(DevicetreeFailure::malformed(
                "Unterminated or overlapping FDT reservation block",
            ));
        }
        let address = read_u64_be(
            bytes,
            cursor,
            "Unterminated or overlapping FDT reservation block",
        )?;
        let size = read_u64_be(
            bytes,
            cursor + 8,
            "Unterminated or overlapping FDT reservation block",
        )?;
        let record_offset = cursor;
        cursor = cursor.checked_add(16).ok_or_else(|| {
            DevicetreeFailure::malformed("Unterminated or overlapping FDT reservation block")
        })?;
        if address == 0 && size == 0 {
            break;
        }
        let reservation_count = u64::try_from(reservations.len())
            .map_err(|_| DevicetreeFailure::limit(LimitBoundary::MaxProperties))?;
        if reservation_count >= input.max_properties {
            return Err(DevicetreeFailure::limit(LimitBoundary::MaxProperties));
        }
        budget.admit(128)?;
        reservations.push(DevicetreeReservation {
            offset: u32::try_from(record_offset)
                .map_err(|_| DevicetreeFailure::malformed("FDT block outside totalsize"))?,
            address: format!("0x{address:x}"),
            size: format!("0x{size:x}"),
        });
    }
    add_range(
        &mut ranges,
        reservation_start,
        cursor - reservation_start,
        header_bytes,
        total,
    )?;

    let strings_end = strings_start
        .checked_add(
            usize::try_from(header.size_dt_strings)
                .map_err(|_| DevicetreeFailure::malformed("FDT block outside totalsize"))?,
        )
        .ok_or_else(|| DevicetreeFailure::malformed("FDT block outside totalsize"))?;
    let mut property_name_cache = HashMap::<u32, String>::new();
    let mut nodes = Vec::<DevicetreeNode>::new();
    let mut node_indices = HashMap::<String, usize>::new();
    let mut parent_indices = Vec::<Option<usize>>::new();
    let mut property_indices = Vec::<HashMap<String, usize>>::new();
    let mut stack = Vec::<OpenNode>::new();
    let mut property_count = 0_u64;
    let mut finished = false;
    cursor = struct_start;

    while cursor < struct_end {
        ensure_active(signal)?;
        require_structure(cursor, 4, struct_end)?;
        let token_offset = cursor;
        let token = read_u32_be(bytes, cursor, "Truncated FDT structure token or property")?;
        cursor += 4;
        match token {
            FDT_BEGIN_NODE => {
                let nesting_depth = u64::try_from(stack.len())
                    .map_err(|_| DevicetreeFailure::limit(LimitBoundary::MaxDepth))?;
                if nesting_depth >= input.max_depth {
                    return Err(DevicetreeFailure::limit(LimitBoundary::MaxDepth));
                }
                let node_count = u64::try_from(nodes.len())
                    .map_err(|_| DevicetreeFailure::limit(LimitBoundary::MaxNodes))?;
                if node_count >= input.max_nodes {
                    return Err(DevicetreeFailure::limit(LimitBoundary::MaxNodes));
                }
                let (name, name_end) =
                    read_ascii_name(bytes, cursor, struct_end, &mut budget, signal)?;
                cursor = align_four(name_end)?;
                require_structure(cursor, 0, struct_end)?;
                let parent = stack.last().map(|entry| entry.index);
                if name.contains('/')
                    || (parent.is_none() && (!nodes.is_empty() || !name.is_empty()))
                    || (parent.is_some() && name.is_empty())
                {
                    return Err(DevicetreeFailure::malformed(
                        "Invalid FDT node name or multiple roots",
                    ));
                }
                if let Some(parent_node) = stack.last_mut() {
                    parent_node.has_children = true;
                }
                if let Some(parent_index) = parent {
                    let parent_path = nodes
                        .get(parent_index)
                        .map(|node| node.path.as_str())
                        .ok_or_else(|| DevicetreeFailure::malformed("Invalid FDT node parent"))?;
                    budget.admit_product(parent_path.len(), 4)?;
                }
                budget.admit_product(name.len(), 2)?;
                budget.admit(128)?;
                let path = match parent {
                    Some(parent_index) => {
                        let parent_path = nodes
                            .get(parent_index)
                            .map(|node| node.path.as_str())
                            .ok_or_else(|| {
                                DevicetreeFailure::malformed("Invalid FDT node parent")
                            })?;
                        let mut path = String::new();
                        if parent_path != "/" {
                            path.push_str(parent_path);
                        }
                        path.push('/');
                        path.push_str(&name);
                        path
                    }
                    None => "/".to_owned(),
                };
                if node_indices.contains_key(&path) {
                    return Err(DevicetreeFailure::malformed("Duplicate FDT node path"));
                }
                let index = nodes.len();
                let node_offset = u32::try_from(token_offset)
                    .map_err(|_| DevicetreeFailure::malformed("FDT block outside totalsize"))?;
                let parent_path = match parent {
                    Some(parent_index) => Some(
                        nodes
                            .get(parent_index)
                            .map(|selected_parent| selected_parent.path.clone())
                            .ok_or_else(|| {
                                DevicetreeFailure::malformed("Invalid FDT node parent")
                            })?,
                    ),
                    None => None,
                };
                nodes.push(DevicetreeNode {
                    path: path.clone(),
                    parent: parent_path,
                    offset: node_offset,
                    properties: Vec::new(),
                });
                node_indices.insert(path, index);
                parent_indices.push(parent);
                property_indices.push(HashMap::new());
                stack.push(OpenNode {
                    index,
                    has_children: false,
                });
            }
            FDT_END_NODE => {
                if stack.pop().is_none() {
                    return Err(DevicetreeFailure::malformed("Unbalanced FDT_END_NODE"));
                }
            }
            FDT_PROP => {
                let owner = stack.last().copied().ok_or_else(|| {
                    DevicetreeFailure::malformed("FDT property outside node or after children")
                })?;
                if owner.has_children {
                    return Err(DevicetreeFailure::malformed(
                        "FDT property outside node or after children",
                    ));
                }
                require_structure(cursor, 8, struct_end)?;
                let length =
                    read_u32_be(bytes, cursor, "Truncated FDT structure token or property")?;
                let name_offset = read_u32_be(
                    bytes,
                    cursor + 4,
                    "Truncated FDT structure token or property",
                )?;
                cursor += 8;
                let length_usize = usize::try_from(length).map_err(|_| {
                    DevicetreeFailure::malformed("Truncated FDT structure token or property")
                })?;
                require_structure(cursor, length_usize, struct_end)?;
                property_count = property_count
                    .checked_add(1)
                    .ok_or_else(|| DevicetreeFailure::limit(LimitBoundary::MaxProperties))?;
                if property_count > input.max_properties {
                    return Err(DevicetreeFailure::limit(LimitBoundary::MaxProperties));
                }
                if name_offset >= header.size_dt_strings {
                    return Err(DevicetreeFailure::malformed(
                        "FDT property string offset out of range",
                    ));
                }
                let name = if let Some(name) = property_name_cache.get(&name_offset) {
                    name.clone()
                } else {
                    let name_start = strings_start
                        .checked_add(usize::try_from(name_offset).map_err(|_| {
                            DevicetreeFailure::malformed("FDT property string offset out of range")
                        })?)
                        .ok_or_else(|| {
                            DevicetreeFailure::malformed("FDT property string offset out of range")
                        })?;
                    let (name, _) =
                        read_ascii_name(bytes, name_start, strings_end, &mut budget, signal)?;
                    property_name_cache.insert(name_offset, name.clone());
                    name
                };
                let property_map = property_indices.get(owner.index).ok_or_else(|| {
                    DevicetreeFailure::malformed("FDT property outside node or after children")
                })?;
                if name.is_empty() || property_map.contains_key(&name) {
                    return Err(DevicetreeFailure::malformed(
                        "Empty or duplicate FDT property name",
                    ));
                }
                budget.admit_product(name.len(), 2)?;
                budget.admit_product(length_usize.min(DEVICETREE_PROPERTY_PREVIEW_BYTES), 2)?;
                budget.admit(256)?;
                let raw = bytes.get(cursor..cursor + length_usize).ok_or_else(|| {
                    DevicetreeFailure::malformed("Truncated FDT structure token or property")
                })?;
                let node_path = nodes
                    .get(owner.index)
                    .map(|node| node.path.as_str())
                    .ok_or_else(|| {
                        DevicetreeFailure::malformed("FDT property outside node or after children")
                    })?;
                let string_property =
                    STRING_PROPERTIES.contains(&name.as_str()) || node_path == "/aliases";
                let strings = if string_property {
                    decode_property_strings(raw, node_path, &name, &mut budget, signal)?
                } else {
                    None
                };
                let cells = if is_cell_property(&name) && raw.len() == 4 {
                    Some(vec![read_u32_be(
                        raw,
                        0,
                        "Truncated FDT structure token or property",
                    )?])
                } else {
                    None
                };
                let preview_length = raw.len().min(DEVICETREE_PROPERTY_PREVIEW_BYTES);
                let preview = raw.get(..preview_length).ok_or_else(|| {
                    DevicetreeFailure::malformed("Truncated FDT structure token or property")
                })?;
                let property = DevicetreeProperty {
                    name: name.clone(),
                    offset: u32::try_from(cursor)
                        .map_err(|_| DevicetreeFailure::malformed("FDT block outside totalsize"))?,
                    bytes: length,
                    hex: lower_hex(preview),
                    truncated: length_usize > DEVICETREE_PROPERTY_PREVIEW_BYTES,
                    derived: DevicetreePropertyDerived {
                        confidence: DevicetreeConfidence::Derived,
                        strings,
                        cells,
                        reg: None,
                    },
                };
                let property_index = nodes
                    .get(owner.index)
                    .map(|node| node.properties.len())
                    .ok_or_else(|| {
                        DevicetreeFailure::malformed("FDT property outside node or after children")
                    })?;
                nodes
                    .get_mut(owner.index)
                    .ok_or_else(|| {
                        DevicetreeFailure::malformed("FDT property outside node or after children")
                    })?
                    .properties
                    .push(property);
                property_indices
                    .get_mut(owner.index)
                    .ok_or_else(|| {
                        DevicetreeFailure::malformed("FDT property outside node or after children")
                    })?
                    .insert(name.clone(), property_index);
                cursor = align_four(cursor.checked_add(length_usize).ok_or_else(|| {
                    DevicetreeFailure::malformed("Truncated FDT structure token or property")
                })?)?;
                require_structure(cursor, 0, struct_end)?;
            }
            FDT_END => {
                if !stack.is_empty() || nodes.is_empty() {
                    return Err(DevicetreeFailure::malformed("Premature FDT_END"));
                }
                if header.size_dt_struct.is_some() && cursor != struct_end {
                    return Err(DevicetreeFailure::malformed(
                        "FDT_END does not terminate the declared structure block",
                    ));
                }
                finished = true;
                break;
            }
            FDT_NOP => {}
            _ => {
                return Err(DevicetreeFailure::malformed(format!(
                    "Unknown FDT token {token}"
                )));
            }
        }
    }
    if !finished {
        return Err(DevicetreeFailure::malformed("Missing FDT_END"));
    }

    let mut limitations = BASE_LIMITATIONS
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    let mut handles = HashMap::<u32, Option<String>>::new();
    for node_index in 0..nodes.len() {
        ensure_active(signal)?;
        let node = nodes
            .get(node_index)
            .ok_or_else(|| DevicetreeFailure::malformed("Invalid FDT node index"))?;
        let path = node.path.clone();
        let canonical_index = property_index(&property_indices, node_index, "phandle");
        let legacy_index = property_index(&property_indices, node_index, "linux,phandle");
        let canonical = canonical_index
            .and_then(|index| nodes.get(node_index)?.properties.get(index))
            .and_then(single_cell);
        let legacy = legacy_index
            .and_then(|index| nodes.get(node_index)?.properties.get(index))
            .and_then(single_cell);
        let malformed_canonical = canonical_index.is_some() && canonical.is_none();
        let conflict = canonical
            .zip(legacy)
            .is_some_and(|(left, right)| left != right);
        if malformed_canonical {
            budget.admit_product(path.len(), 2)?;
            budget.admit(256)?;
            limitations.push(format!(
                "phandle at {path} is not a single cell; this node's reference identity remains unresolved."
            ));
        }
        if let (Some(canonical_value), Some(legacy_value)) = (canonical, legacy)
            && canonical_value != legacy_value
        {
            budget.admit_product(path.len(), 2)?;
            budget.admit(256)?;
            limitations.push(format!(
                "phandle at {path} conflicts with linux,phandle (0x{canonical_value:x} vs 0x{legacy_value:x}); references to either value are unresolved."
            ));
        }
        let unambiguous = !malformed_canonical && !conflict;
        for handle in [canonical, legacy].into_iter().flatten() {
            if handle == 0 || handle == u32::MAX {
                continue;
            }
            match handles.entry(handle) {
                Entry::Vacant(entry) => {
                    entry.insert(unambiguous.then(|| path.clone()));
                }
                Entry::Occupied(mut entry) => {
                    if !unambiguous || entry.get().as_deref() != Some(path.as_str()) {
                        entry.insert(None);
                    }
                }
            }
        }
    }

    for node_index in 0..nodes.len() {
        ensure_active(signal)?;
        let Some(reg_index) = property_index(&property_indices, node_index, "reg") else {
            continue;
        };
        let Some(parent_index) = parent_indices.get(node_index).copied().flatten() else {
            continue;
        };
        let address_cells =
            parent_cell_count(&nodes, &property_indices, parent_index, "#address-cells", 2);
        let size_cells =
            parent_cell_count(&nodes, &property_indices, parent_index, "#size-cells", 1);
        let reg_property = nodes
            .get(node_index)
            .and_then(|node| node.properties.get(reg_index))
            .ok_or_else(|| DevicetreeFailure::malformed("Invalid FDT reg property"))?;
        let tuple_cells = match (address_cells, size_cells) {
            (Some(addresses), Some(sizes))
                if addresses <= 4 && sizes <= 4 && addresses + sizes > 0 =>
            {
                addresses + sizes
            }
            _ => {
                let path = nodes
                    .get(node_index)
                    .map(|node| node.path.as_str())
                    .ok_or_else(|| DevicetreeFailure::malformed("Invalid FDT node index"))?;
                budget.admit_product(path.len(), 2)?;
                budget.admit(256)?;
                limitations.push(format!(
                    "reg at {path} was not decoded: unsupported or malformed parent cell sizes or tuple length."
                ));
                continue;
            }
        };
        let tuple_cells_usize = usize::try_from(tuple_cells)
            .map_err(|_| DevicetreeFailure::malformed("Invalid FDT reg tuple size"))?;
        let tuple_bytes = tuple_cells_usize
            .checked_mul(4)
            .ok_or_else(|| DevicetreeFailure::malformed("Invalid FDT reg tuple size"))?;
        let reg_bytes = usize::try_from(reg_property.bytes)
            .map_err(|_| DevicetreeFailure::malformed("Invalid FDT reg payload length"))?;
        if reg_bytes % tuple_bytes != 0 {
            let path = nodes
                .get(node_index)
                .map(|node| node.path.as_str())
                .ok_or_else(|| DevicetreeFailure::malformed("Invalid FDT node index"))?;
            budget.admit_product(path.len(), 2)?;
            budget.admit(256)?;
            limitations.push(format!(
                "reg at {path} was not decoded: unsupported or malformed parent cell sizes or tuple length."
            ));
            continue;
        }
        let tuple_count = reg_bytes / tuple_bytes;
        budget.admit_product(tuple_count, 160)?;
        let start = usize::try_from(reg_property.offset)
            .map_err(|_| DevicetreeFailure::malformed("FDT block outside totalsize"))?;
        let end = start
            .checked_add(reg_bytes)
            .ok_or_else(|| DevicetreeFailure::malformed("FDT block outside totalsize"))?;
        let raw = bytes.get(start..end).ok_or_else(|| {
            DevicetreeFailure::malformed("Truncated FDT structure token or property")
        })?;
        let (addresses, sizes) = match (address_cells, size_cells) {
            (Some(addresses), Some(sizes)) => (addresses, sizes),
            _ => {
                return Err(DevicetreeFailure::malformed(
                    "Invalid FDT reg cell counts after validation",
                ));
            }
        };
        let mut decoded = Vec::with_capacity(tuple_count);
        for tuple in raw.chunks_exact(tuple_bytes) {
            ensure_active(signal)?;
            let address = read_cell_group(tuple, 0, addresses)?;
            let address_cells_usize = usize::try_from(addresses)
                .map_err(|_| DevicetreeFailure::malformed("Invalid FDT reg tuple size"))?;
            let size_offset = address_cells_usize
                .checked_mul(4)
                .ok_or_else(|| DevicetreeFailure::malformed("Invalid FDT reg tuple size"))?;
            let size = read_cell_group(tuple, size_offset, sizes)?;
            decoded.push(DevicetreeReg { address, size });
        }
        let property = nodes
            .get_mut(node_index)
            .and_then(|node| node.properties.get_mut(reg_index))
            .ok_or_else(|| DevicetreeFailure::malformed("Invalid FDT reg property"))?;
        property.derived.reg = Some(decoded);
    }

    let mut references = Vec::new();
    for node in &nodes {
        ensure_active(signal)?;
        for property in &node.properties {
            if !REFERENCE_PROPERTIES.contains(&property.name.as_str()) {
                continue;
            }
            let Some(phandle) = property
                .derived
                .cells
                .as_ref()
                .and_then(|cells| cells.first())
                .copied()
            else {
                continue;
            };
            let target = handles.get(&phandle).cloned().flatten();
            budget.admit(256)?;
            budget.admit_product(node.path.len(), 2)?;
            budget.admit_product(property.name.len(), 2)?;
            if let Some(path) = &target {
                budget.admit_product(path.len(), 2)?;
            }
            references.push(DevicetreeReference {
                source: node.path.clone(),
                property: property.name.clone(),
                phandle,
                target,
                confidence: DevicetreeConfidence::Derived,
            });
        }
    }

    let root = node_indices.get("/").copied();
    let chosen = node_indices.get("/chosen").copied();
    let aliases_node = node_indices
        .get("/aliases")
        .and_then(|index| nodes.get(*index));
    let aliases = match aliases_node {
        Some(node) => node
            .properties
            .iter()
            .map(|property| DevicetreeAlias {
                name: property.name.clone(),
                path: single_string_value(&property.derived.strings),
            })
            .collect(),
        None => Vec::new(),
    };
    let summary = DevicetreeSummary {
        confidence: DevicetreeConfidence::Derived,
        compatible: property_for(&nodes, &property_indices, root, "compatible")
            .and_then(|property| property.derived.strings.clone()),
        model: property_for(&nodes, &property_indices, root, "model")
            .and_then(|property| single_string_value(&property.derived.strings)),
        bootargs: property_for(&nodes, &property_indices, chosen, "bootargs")
            .and_then(|property| single_string_value(&property.derived.strings)),
        stdout_path: property_for(&nodes, &property_indices, chosen, "stdout-path")
            .and_then(|property| single_string_value(&property.derived.strings)),
        aliases,
    };
    let examined_nodes = u32::try_from(nodes.len())
        .map_err(|_| DevicetreeFailure::limit(LimitBoundary::MaxNodes))?;
    let examined_properties = u32::try_from(property_count)
        .map_err(|_| DevicetreeFailure::limit(LimitBoundary::MaxProperties))?;

    Ok(Devicetree {
        artifact,
        header,
        reservations,
        nodes,
        references,
        summary,
        coverage: DevicetreeCoverage {
            status: DevicetreeCoverageStatus::Complete,
            examined_nodes,
            examined_properties,
        },
        limitations,
    })
}

fn add_range(
    ranges: &mut Vec<FileRange>,
    start: usize,
    size: usize,
    header_bytes: usize,
    total: usize,
) -> Result<(), DevicetreeFailure> {
    let end = start
        .checked_add(size)
        .ok_or_else(|| DevicetreeFailure::malformed("FDT block outside totalsize"))?;
    if start < header_bytes || start > total || end > total {
        return Err(DevicetreeFailure::malformed("FDT block outside totalsize"));
    }
    if ranges
        .iter()
        .any(|other| start < other.end && other.start < end)
    {
        return Err(DevicetreeFailure::malformed("Overlapping FDT blocks"));
    }
    ranges.push(FileRange { start, end });
    Ok(())
}

fn read_ascii_name(
    bytes: &[u8],
    start: usize,
    stop: usize,
    budget: &mut DecodedBudget,
    signal: &CancellationSignal,
) -> Result<(String, usize), DevicetreeFailure> {
    if start > stop || stop > bytes.len() {
        return Err(DevicetreeFailure::malformed("Unterminated FDT name"));
    }
    let region = bytes
        .get(start..stop)
        .ok_or_else(|| DevicetreeFailure::malformed("Unterminated FDT name"))?;
    let mut terminator = None;
    for (index, byte) in region.iter().copied().enumerate() {
        if index % PARSE_CANCELLATION_INTERVAL == 0 {
            ensure_active(signal)?;
        }
        if byte == 0 {
            terminator = Some(index);
            break;
        }
    }
    let Some(length) = terminator else {
        return Err(DevicetreeFailure::malformed("Unterminated FDT name"));
    };
    let raw = region
        .get(..length)
        .ok_or_else(|| DevicetreeFailure::malformed("Unterminated FDT name"))?;
    if raw.iter().any(|byte| !(0x20..=0x7e).contains(byte)) {
        return Err(DevicetreeFailure::malformed("Non-ASCII FDT name"));
    }
    budget.admit_product(raw.len(), 2)?;
    let value = std::str::from_utf8(raw)
        .map_err(|_| DevicetreeFailure::malformed("Non-ASCII FDT name"))?
        .to_owned();
    let next = start
        .checked_add(length)
        .and_then(|end| end.checked_add(1))
        .ok_or_else(|| DevicetreeFailure::malformed("Unterminated FDT name"))?;
    Ok((value, next))
}

fn decode_property_strings(
    raw: &[u8],
    node_path: &str,
    name: &str,
    budget: &mut DecodedBudget,
    signal: &CancellationSignal,
) -> Result<Option<Vec<String>>, DevicetreeFailure> {
    budget.admit_product(raw.len(), 4)?;
    if raw.last() != Some(&0) {
        return Ok(None);
    }
    let mut entries = 0_usize;
    for (index, byte) in raw.iter().copied().enumerate() {
        if index % PARSE_CANCELLATION_INTERVAL == 0 {
            ensure_active(signal)?;
        }
        if byte == 0 {
            entries = entries
                .checked_add(1)
                .ok_or_else(|| DevicetreeFailure::limit(LimitBoundary::DecodedBytes))?;
        } else if !(0x20..=0x7e).contains(&byte) {
            return Ok(None);
        }
    }
    budget.admit_product(entries, 32)?;
    let repeated_in_summary = (node_path == "/" && name == "compatible")
        || (entries == 1
            && ((node_path == "/" && name == "model")
                || (node_path == "/chosen" && matches!(name, "bootargs" | "stdout-path"))
                || node_path == "/aliases"));
    if repeated_in_summary {
        budget.admit_product(raw.len(), 2)?;
        budget.admit_product(entries, 3)?;
        budget.admit(2)?;
    }
    let content = raw
        .get(..raw.len().saturating_sub(1))
        .ok_or_else(|| DevicetreeFailure::malformed("Truncated FDT property"))?;
    let mut strings = Vec::new();
    for value in content.split(|byte| *byte == 0) {
        ensure_active(signal)?;
        strings.push(
            std::str::from_utf8(value)
                .map_err(|_| DevicetreeFailure::malformed("Non-ASCII FDT string value"))?
                .to_owned(),
        );
    }
    Ok(Some(strings))
}

fn is_cell_property(name: &str) -> bool {
    matches!(
        name,
        "phandle"
            | "linux,phandle"
            | "#address-cells"
            | "#size-cells"
            | "interrupt-parent"
            | "remote-endpoint"
            | "msi-parent"
    )
}

fn property_index(
    property_indices: &[HashMap<String, usize>],
    node_index: usize,
    name: &str,
) -> Option<usize> {
    property_indices.get(node_index)?.get(name).copied()
}

fn property_for<'a>(
    nodes: &'a [DevicetreeNode],
    property_indices: &[HashMap<String, usize>],
    selected_node_index: Option<usize>,
    name: &str,
) -> Option<&'a DevicetreeProperty> {
    let node_index = selected_node_index?;
    let property_index = property_index(property_indices, node_index, name)?;
    nodes.get(node_index)?.properties.get(property_index)
}

fn single_cell(property: &DevicetreeProperty) -> Option<u32> {
    property.derived.cells.as_ref()?.first().copied()
}

fn single_string_value(strings: &Option<Vec<String>>) -> Option<String> {
    let values = strings.as_ref()?;
    if values.len() == 1 {
        values.first().cloned()
    } else {
        None
    }
}

fn parent_cell_count(
    nodes: &[DevicetreeNode],
    property_indices: &[HashMap<String, usize>],
    parent_index: usize,
    property_name: &str,
    fallback: u32,
) -> Option<u32> {
    match property_index(property_indices, parent_index, property_name) {
        None => Some(fallback),
        Some(index) => nodes
            .get(parent_index)?
            .properties
            .get(index)
            .and_then(single_cell),
    }
}

fn read_cell_group(
    bytes: &[u8],
    start: usize,
    count: u32,
) -> Result<Option<String>, DevicetreeFailure> {
    if count == 0 {
        return Ok(None);
    }
    let mut value = 0_u128;
    for index in 0..count {
        let index_usize = usize::try_from(index)
            .map_err(|_| DevicetreeFailure::malformed("Truncated FDT reg tuple"))?;
        let byte_offset = index_usize
            .checked_mul(4)
            .and_then(|offset| start.checked_add(offset))
            .ok_or_else(|| DevicetreeFailure::malformed("Truncated FDT reg tuple"))?;
        value =
            (value << 32) | u128::from(read_u32_be(bytes, byte_offset, "Truncated FDT reg tuple")?);
    }
    Ok(Some(format!("0x{value:x}")))
}

fn read_u32_be(
    bytes: &[u8],
    offset: usize,
    reason: &'static str,
) -> Result<u32, DevicetreeFailure> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| DevicetreeFailure::malformed(reason))?;
    let chunk = bytes
        .get(offset..end)
        .ok_or_else(|| DevicetreeFailure::malformed(reason))?;
    let value: [u8; 4] = chunk
        .try_into()
        .map_err(|_| DevicetreeFailure::malformed(reason))?;
    Ok(u32::from_be_bytes(value))
}

fn read_u64_be(
    bytes: &[u8],
    offset: usize,
    reason: &'static str,
) -> Result<u64, DevicetreeFailure> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| DevicetreeFailure::malformed(reason))?;
    let chunk = bytes
        .get(offset..end)
        .ok_or_else(|| DevicetreeFailure::malformed(reason))?;
    let value: [u8; 8] = chunk
        .try_into()
        .map_err(|_| DevicetreeFailure::malformed(reason))?;
    Ok(u64::from_be_bytes(value))
}

fn require_structure(cursor: usize, length: usize, end: usize) -> Result<(), DevicetreeFailure> {
    if cursor > end || length > end - cursor {
        return Err(DevicetreeFailure::malformed(
            "Truncated FDT structure token or property",
        ));
    }
    Ok(())
}

fn align_four(value: usize) -> Result<usize, DevicetreeFailure> {
    value
        .checked_add(3)
        .map(|aligned| aligned & !3)
        .ok_or_else(|| DevicetreeFailure::malformed("Truncated FDT structure token or property"))
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes.iter().copied() {
        text.push(hex_digit(byte >> 4));
        text.push(hex_digit(byte & 0x0f));
    }
    text
}

fn hex_digit(value: u8) -> char {
    match value {
        0..=9 => char::from(b'0' + value),
        _ => char::from(b'a' + (value - 10)),
    }
}

fn ensure_active(signal: &CancellationSignal) -> Result<(), DevicetreeFailure> {
    if signal.is_cancelled() {
        Err(DevicetreeFailure::Cancelled)
    } else {
        Ok(())
    }
}
