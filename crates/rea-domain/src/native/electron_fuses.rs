//! Electron fuse wire declarations and the runtime implications of version-1 bytes.
//!
//! Upstream reference: `upstream:src/domain/electron/electronFuses.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::digest::Sha256Digest;
use crate::error::InputIssue;
use crate::input::InputObject;

/// ASCII sentinel that introduces an Electron fuse wire.
pub const ELECTRON_FUSE_SENTINEL: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";

const STATE_DISABLED: u8 = 0x30;
const STATE_ENABLED: u8 = 0x31;
const STATE_REMOVED: u8 = 0x72;

/// FuseV1 index order. Indexes past this table keep a null name.
const V1_NAMES: [&str; 9] = [
    "RunAsNode",
    "EnableCookieEncryption",
    "EnableNodeOptionsEnvironmentVariable",
    "EnableNodeCliInspectArguments",
    "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
    "LoadBrowserProcessSpecificV8Snapshot",
    "GrantFileProtocolExtraPrivileges",
    "WasmTrapHandlers",
];

/// Decoded state of one fuse byte. Any byte other than the three wire values is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FuseState {
    /// Wire byte `0x31`.
    Enabled,
    /// Wire byte `0x30`.
    Disabled,
    /// Wire byte `0x72`.
    Removed,
    /// Any other byte.
    Unknown,
}

/// Decode one fuse wire byte.
pub fn fuse_state(byte: u8) -> FuseState {
    match byte {
        STATE_DISABLED => FuseState::Disabled,
        STATE_ENABLED => FuseState::Enabled,
        STATE_REMOVED => FuseState::Removed,
        _ => FuseState::Unknown,
    }
}

/// Pinned name for `index` on wire version 1; `None` for other versions or indexes.
pub fn fuse_name(wire_version: u8, index: usize) -> Option<&'static str> {
    if wire_version == 1 {
        V1_NAMES.get(index).copied()
    } else {
        None
    }
}

/// One observed fuse byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fuse {
    /// Position within the wire.
    pub index: usize,
    /// Version-1 name, or `None` when the wire version or index has no table entry.
    pub name: Option<String>,
    /// Decoded state of `raw_byte`.
    pub state: FuseState,
    /// The byte as observed.
    pub raw_byte: u8,
}

/// One sentinel occurrence and the wire bytes that follow it within its slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FuseWire {
    /// File-absolute offset of the sentinel.
    pub sentinel_offset: u64,
    /// Version byte, or `None` when the slice ends before it.
    pub wire_version: Option<u8>,
    /// Declared fuse count, or `None` when the slice ends before it.
    pub declared_length: Option<u8>,
    /// Fuse bytes present in the slice, at most `declared_length`.
    pub fuses: Vec<Fuse>,
    /// Whether every declared fuse byte is present.
    pub complete: bool,
}

impl FuseWire {
    /// Decode the wire that follows a sentinel at `sentinel_offset`.
    ///
    /// `after_sentinel` holds only bytes inside the containing slice; a short
    /// slice yields an incomplete wire rather than an error.
    pub fn decode(sentinel_offset: u64, after_sentinel: &[u8]) -> Self {
        let Some((&wire_version, rest)) = after_sentinel.split_first() else {
            return Self::truncated(sentinel_offset, None, None);
        };
        let Some((&declared, body)) = rest.split_first() else {
            return Self::truncated(sentinel_offset, Some(wire_version), None);
        };
        let present = body.len().min(usize::from(declared));
        let fuses = body
            .iter()
            .take(present)
            .enumerate()
            .map(|(index, &raw_byte)| Fuse {
                index,
                name: fuse_name(wire_version, index).map(str::to_owned),
                state: fuse_state(raw_byte),
                raw_byte,
            })
            .collect();
        Self {
            sentinel_offset,
            wire_version: Some(wire_version),
            declared_length: Some(declared),
            fuses,
            complete: present == usize::from(declared),
        }
    }

    fn truncated(sentinel_offset: u64, wire_version: Option<u8>, declared: Option<u8>) -> Self {
        Self {
            sentinel_offset,
            wire_version,
            declared_length: declared,
            fuses: Vec::new(),
            complete: false,
        }
    }
}

/// Runtime subject that a version-1 fuse byte derives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImplicationSubject {
    /// `--inspect` arguments are honored by Node.
    NodeCliInspectArguments,
    /// `ELECTRON_RUN_AS_NODE` is honored.
    ElectronRunAsNode,
    /// Embedded ASAR integrity is enforced.
    EmbeddedAsarIntegrityValidation,
    /// Only the app ASAR may be loaded.
    OnlyLoadAppFromAsar,
}

/// Outcome of one derived implication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImplicationOutcome {
    /// Node CLI inspect arguments and `RunAsNode` are honored.
    Honored,
    /// The corresponding fuse is not enabled.
    NotHonored,
    /// Embedded ASAR integrity is enforced.
    Enforced,
    /// Embedded ASAR integrity is not enforced.
    NotEnforced,
    /// Only the app ASAR may be loaded.
    RestrictedToAppAsar,
    /// Loading is not restricted to the app ASAR.
    NotRestrictedToAppAsar,
    /// The fuse byte does not establish the outcome.
    Unknown,
}

/// How an implication relates to the observed bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImplicationRelationship {
    /// Derived from an observed fuse byte by a pinned rule.
    Derivation,
}

/// A derivation from one observed fuse byte. The byte itself stays observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Implication {
    /// Always `derivation`; the byte itself stays observed.
    pub relationship: ImplicationRelationship,
    /// Slice that contains the wire.
    pub slice_index: usize,
    /// File-absolute offset of the wire's sentinel.
    pub sentinel_offset: u64,
    /// Derived subject.
    pub subject: ImplicationSubject,
    /// Fuse index the outcome came from.
    pub fuse_index: usize,
    /// Derived outcome.
    pub outcome: ImplicationOutcome,
}

struct ImplicationSpec {
    subject: ImplicationSubject,
    fuse_index: usize,
    enabled: ImplicationOutcome,
    inactive: ImplicationOutcome,
}

const IMPLICATIONS: [ImplicationSpec; 4] = [
    ImplicationSpec {
        subject: ImplicationSubject::NodeCliInspectArguments,
        fuse_index: 3,
        enabled: ImplicationOutcome::Honored,
        inactive: ImplicationOutcome::NotHonored,
    },
    ImplicationSpec {
        subject: ImplicationSubject::ElectronRunAsNode,
        fuse_index: 0,
        enabled: ImplicationOutcome::Honored,
        inactive: ImplicationOutcome::NotHonored,
    },
    ImplicationSpec {
        subject: ImplicationSubject::EmbeddedAsarIntegrityValidation,
        fuse_index: 4,
        enabled: ImplicationOutcome::Enforced,
        inactive: ImplicationOutcome::NotEnforced,
    },
    ImplicationSpec {
        subject: ImplicationSubject::OnlyLoadAppFromAsar,
        fuse_index: 5,
        enabled: ImplicationOutcome::RestrictedToAppAsar,
        inactive: ImplicationOutcome::NotRestrictedToAppAsar,
    },
];

/// Derive implications from one wire.
///
/// Only version-1 wires are interpreted. Embedded ASAR integrity is compiled
/// only for Mach-O and PE targets; pass `asar_integrity_compiled = false` for
/// ELF so that its outcome stays unknown. A missing fuse index yields no entry.
pub fn implications(
    slice_index: usize,
    wire: &FuseWire,
    asar_integrity_compiled: bool,
) -> Vec<Implication> {
    if wire.wire_version != Some(1) {
        return Vec::new();
    }
    IMPLICATIONS
        .iter()
        .filter_map(|spec| {
            let fuse = wire.fuses.get(spec.fuse_index)?;
            let applicable = spec.subject != ImplicationSubject::EmbeddedAsarIntegrityValidation
                || asar_integrity_compiled;
            let outcome = match (applicable, fuse.state) {
                (true, FuseState::Enabled) => spec.enabled,
                (true, FuseState::Unknown) | (false, _) => ImplicationOutcome::Unknown,
                (true, _) => spec.inactive,
            };
            Some(Implication {
                relationship: ImplicationRelationship::Derivation,
                slice_index,
                sentinel_offset: wire.sentinel_offset,
                subject: spec.subject,
                fuse_index: spec.fuse_index,
                outcome,
            })
        })
        .collect()
}

/// Container kind of the selected Electron file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FuseFormat {
    /// Thin Mach-O.
    #[serde(rename = "mach-o")]
    MachO,
    /// Universal Mach-O.
    #[serde(rename = "mach-o-universal")]
    MachOUniversal,
    /// PE.
    #[serde(rename = "pe")]
    Pe,
    /// ELF.
    #[serde(rename = "elf")]
    Elf,
}

impl FuseFormat {
    /// Electron compiles embedded ASAR integrity validation for Mach-O and PE only.
    #[must_use]
    pub fn asar_integrity_compiled(self) -> bool {
        self != Self::Elf
    }
}

/// One searched slice and every sentinel found in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FuseSlice {
    /// Position in the report.
    pub index: usize,
    /// File-absolute slice start.
    pub file_offset: u64,
    /// Slice length.
    pub size: u64,
    /// Architecture name when the container states one.
    pub architecture: Option<String>,
    /// Present only for a hidden universal slice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// Number of sentinels; always `sentinels.len()`.
    pub sentinel_count: usize,
    /// Wires in file order.
    pub sentinels: Vec<FuseWire>,
}

impl FuseSlice {
    /// A slice; `sentinel_count` is derived from `sentinels`.
    #[must_use]
    pub fn new(
        index: usize,
        file_offset: u64,
        size: u64,
        architecture: Option<String>,
        hidden: Option<bool>,
        sentinels: Vec<FuseWire>,
    ) -> Self {
        Self {
            index,
            file_offset,
            size,
            architecture,
            hidden,
            sentinel_count: sentinels.len(),
            sentinels,
        }
    }
}

const OTHER_MEANS_LIMITATION: &str = "Fuse state does not prove the application enables Inspector through other means, such as app.commandLine or a remote-debugging switch in application code.";
const MISSING_SENTINEL_LIMITATION: &str =
    "A missing sentinel means fuse state is unknown, not that every fuse is disabled.";

/// Derivations and reading limitations for all slices, choosing no sentinel.
#[must_use]
pub fn describe_findings(
    slices: &[FuseSlice],
    format: FuseFormat,
) -> (Vec<Implication>, Vec<String>) {
    let compiled = format.asar_integrity_compiled();
    let mut derived = Vec::new();
    let mut limitations = vec![
        OTHER_MEANS_LIMITATION.to_owned(),
        MISSING_SENTINEL_LIMITATION.to_owned(),
    ];
    for slice in slices {
        let (index, offset) = (slice.index, slice.file_offset);
        match slice.sentinel_count {
            0 => limitations.push(format!("Slice {index} at file offset {offset} contains no Electron fuse sentinel; fuse state for that slice is unknown, not disabled.")),
            1 => {}
            count => limitations.push(format!("Slice {index} at file offset {offset} contains {count} Electron fuse sentinels; every sentinel is reported and none is selected.")),
        }
        for wire in &slice.sentinels {
            describe_wire(wire, compiled, &mut limitations);
            derived.extend(implications(slice.index, wire, compiled));
        }
    }
    (derived, limitations)
}

fn describe_wire(wire: &FuseWire, compiled: bool, limitations: &mut Vec<String>) {
    let offset = wire.sentinel_offset;
    if !wire.complete {
        limitations.push(format!("Electron fuse wire at file offset {offset} is truncated; fuse bytes past the slice stay unknown."));
    }
    let Some(version) = wire.wire_version else {
        return;
    };
    if version != 1 {
        limitations.push(format!("Electron fuse wire at file offset {offset} uses wire version {version}; version 1 is the only pinned name table, so runtime implications for this wire are unknown."));
        return;
    }
    for spec in &IMPLICATIONS {
        if wire.fuses.get(spec.fuse_index).is_none() {
            limitations.push(format!("Electron fuse wire at file offset {offset} does not include fuse index {}; that runtime implication is unknown.", spec.fuse_index));
        } else if spec.subject == ImplicationSubject::EmbeddedAsarIntegrityValidation && !compiled {
            limitations.push(format!("Electron compiles embedded ASAR integrity validation only on macOS and Windows; the observed fuse byte at file offset {offset} does not establish enforcement."));
        }
    }
}

/// Input for `inspect_electron_fuses`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectElectronFusesInput {
    /// Caller-selected absolute filesystem path, preserved verbatim.
    pub path: String,
}

impl InspectElectronFusesInput {
    /// Create an input with the selected path.
    pub fn new(path: impl Into<String>) -> Self {
        Self { path: path.into() }
    }

    /// Parse strict raw caller arguments.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        object.finish()?;
        path.map(Self::new).ok_or_else(Vec::new)
    }
}

/// Resolved file identity and container classification for a fuse report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElectronFuseArtifact {
    /// Path the caller selected, unchanged.
    pub selected_path: String,
    /// Regular file that was actually read.
    pub resolved_path: String,
    /// SHA-256 of the complete file.
    pub sha256: Sha256Digest,
    /// Complete file size.
    pub bytes: u64,
    /// Detected binary container.
    pub format: FuseFormat,
}

/// Complete result of inspecting an Electron fuse-bearing image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElectronFuseReport {
    /// Selected and resolved artifact identity.
    pub artifact: ElectronFuseArtifact,
    /// One entry per container slice.
    pub slices: Vec<FuseSlice>,
    /// Runtime consequences derived from observed version-1 bytes.
    pub runtime_implications: Vec<Implication>,
    /// Scope and interpretation constraints.
    pub limitations: Vec<String>,
}

/// A report field violates the domain's structural or derivation invariants.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {message}")]
pub struct FuseReportValidationError {
    /// JSON-style path to the invalid member.
    pub path: String,
    /// Invariant that was violated.
    pub message: String,
}

impl FuseReportValidationError {
    fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

/// Validate bounds and ensure every derivation is supported by its observed wire.
pub fn validate_report(report: &ElectronFuseReport) -> Result<(), FuseReportValidationError> {
    let bytes = report.artifact.bytes;
    for (slice_index, slice) in report.slices.iter().enumerate() {
        let path = format!("slices[{slice_index}]");
        if slice.index != slice_index {
            return Err(FuseReportValidationError::new(
                format!("{path}.index"),
                "Slice index does not match its position in the report.",
            ));
        }
        if slice.sentinel_count != slice.sentinels.len() {
            return Err(FuseReportValidationError::new(
                format!("{path}.sentinel_count"),
                "Sentinel count does not match the reported sentinels.",
            ));
        }
        let Some(slice_end) = slice.file_offset.checked_add(slice.size) else {
            return Err(FuseReportValidationError::new(
                path.clone(),
                "Slice range extends outside the selected artifact.",
            ));
        };
        if slice.file_offset > bytes || slice_end > bytes {
            return Err(FuseReportValidationError::new(
                path.clone(),
                "Slice range extends outside the selected artifact.",
            ));
        }
        for (sentinel_index, wire) in slice.sentinels.iter().enumerate() {
            validate_wire(
                wire,
                slice.file_offset,
                slice_end,
                &format!("{path}.sentinels[{sentinel_index}]"),
            )?;
        }
    }
    let (expected, _) = describe_findings(&report.slices, report.artifact.format);
    for (index, implication) in report.runtime_implications.iter().enumerate() {
        let supported = expected.iter().any(|item| {
            item.relationship == implication.relationship
                && item.slice_index == implication.slice_index
                && item.sentinel_offset == implication.sentinel_offset
                && item.subject == implication.subject
                && item.fuse_index == implication.fuse_index
                && item.outcome == implication.outcome
        });
        if !supported {
            return Err(FuseReportValidationError::new(
                format!("runtime_implications[{index}]"),
                "Runtime implication is not supported by the reported fuse bytes and applicability.",
            ));
        }
        let references_sentinel = report
            .slices
            .get(implication.slice_index)
            .is_some_and(|slice| {
                slice
                    .sentinels
                    .iter()
                    .any(|wire| wire.sentinel_offset == implication.sentinel_offset)
            });
        if !references_sentinel {
            return Err(FuseReportValidationError::new(
                format!("runtime_implications[{index}]"),
                "Runtime implication does not reference a reported sentinel.",
            ));
        }
    }
    if report.limitations.iter().any(String::is_empty) {
        return Err(FuseReportValidationError::new(
            "limitations",
            "Limitations must be non-empty strings.",
        ));
    }
    Ok(())
}

fn validate_wire(
    wire: &FuseWire,
    slice_start: u64,
    slice_end: u64,
    path: &str,
) -> Result<(), FuseReportValidationError> {
    let sentinel_length =
        u64::try_from(ELECTRON_FUSE_SENTINEL.len()).map_err(|_length_overflow| {
            FuseReportValidationError::new(path, "Sentinel range overflows.")
        })?;
    let sentinel_end_result = wire.sentinel_offset.checked_add(sentinel_length);
    let Some(sentinel_end) = sentinel_end_result else {
        return Err(FuseReportValidationError::new(
            path,
            "Sentinel range overflows.",
        ));
    };
    let fuse_bytes = match u64::try_from(wire.fuses.len()) {
        Ok(bytes) => bytes,
        Err(_length_overflow) => {
            return Err(FuseReportValidationError::new(
                path,
                "Reported wire header or fuse bytes extend outside the slice.",
            ));
        }
    };
    let wire_end = sentinel_end
        .checked_add(u64::from(wire.wire_version.is_some()))
        .and_then(|end| end.checked_add(u64::from(wire.declared_length.is_some())))
        .and_then(|end| end.checked_add(fuse_bytes));
    if wire.sentinel_offset < slice_start || sentinel_end > slice_end {
        return Err(FuseReportValidationError::new(
            format!("{path}.sentinel_offset"),
            "Sentinel is outside its slice.",
        ));
    }
    if wire_end.is_none_or(|end| end > slice_end) {
        return Err(FuseReportValidationError::new(
            path,
            "Reported wire header or fuse bytes extend outside the slice.",
        ));
    }
    if wire.wire_version.is_none() && wire.declared_length.is_some() {
        return Err(FuseReportValidationError::new(
            format!("{path}.declared_length"),
            "A wire without a version byte cannot declare a fuse count.",
        ));
    }
    if wire.complete
        && (wire
            .declared_length
            .is_none_or(|declared| usize::from(declared) != wire.fuses.len()))
    {
        return Err(FuseReportValidationError::new(
            format!("{path}.complete"),
            "A complete wire must contain every declared fuse byte.",
        ));
    }
    if !wire.complete
        && wire
            .declared_length
            .is_some_and(|declared| wire.fuses.len() >= usize::from(declared))
    {
        return Err(FuseReportValidationError::new(
            format!("{path}.complete"),
            "An incomplete wire must omit at least one declared fuse byte.",
        ));
    }
    for (index, fuse) in wire.fuses.iter().enumerate() {
        if fuse.index != index {
            return Err(FuseReportValidationError::new(
                format!("{path}.fuses[{index}].index"),
                "Fuse index does not match its wire position.",
            ));
        }
        if fuse.state != fuse_state(fuse.raw_byte) {
            return Err(FuseReportValidationError::new(
                format!("{path}.fuses[{index}].state"),
                "Fuse state does not match its raw byte.",
            ));
        }
        if wire
            .wire_version
            .is_some_and(|version| fuse.name.as_deref() != fuse_name(version, index))
        {
            return Err(FuseReportValidationError::new(
                format!("{path}.fuses[{index}].name"),
                "Fuse name does not match the pinned version-1 table.",
            ));
        }
    }
    Ok(())
}
