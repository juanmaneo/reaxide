//! Result contract and caller input for `inspect_apple_ips`.
//!
//! Upstream reference: `upstream:src/domain/native/appleIps.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::InputIssue;
use crate::input::InputObject;
use crate::native::elf::InspectedArtifact;

/// Hard ceiling on the caller-selected input read budget.
pub const MAX_INSPECT_APPLE_IPS_FILE_BYTES: u64 = 16_777_216;
/// Hard ceiling on threads examined in one report.
pub const MAX_INSPECT_APPLE_IPS_THREADS: u64 = 4096;
/// Hard ceiling on frames across every thread.
pub const MAX_INSPECT_APPLE_IPS_FRAMES: u64 = 65_536;
/// Hard ceiling on usedImages rows.
pub const MAX_INSPECT_APPLE_IPS_IMAGES: u64 = 4096;
/// Hard ceiling on threadState register slots across every thread.
pub const MAX_INSPECT_APPLE_IPS_REGISTERS: u64 = 262_144;
/// Default retained integer-text allowance, measured in UTF-16 bytes.
pub const DEFAULT_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum retained integer-text allowance, measured in UTF-16 bytes.
pub const MAX_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES: u64 = 64 * 1024 * 1024;

/// Strict caller input for `inspect_apple_ips`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectAppleIpsInput {
    /// Absolute filesystem path to an Apple .ips crash report.
    pub path: String,
    /// Maximum stable artifact bytes to read.
    pub max_file_bytes: u64,
    /// Maximum threads to examine.
    pub max_threads: u64,
    /// Maximum frames across every thread.
    pub max_frames: u64,
    /// Maximum usedImages rows to examine.
    pub max_images: u64,
    /// Maximum threadState register slots across every thread.
    pub max_registers: u64,
    /// Maximum retained decimal and hexadecimal integer text in UTF-16 bytes.
    pub max_integer_text_bytes: u64,
}

impl InspectAppleIpsInput {
    /// Input for `path` with upstream default budgets.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            max_file_bytes: 1_048_576,
            max_threads: 256,
            max_frames: 8192,
            max_images: 1024,
            max_registers: 16_384,
            max_integer_text_bytes: DEFAULT_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES,
        }
    }

    /// Admit raw caller arguments; `None` means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let max_file_bytes = object.integer(
            "max_file_bytes",
            2,
            MAX_INSPECT_APPLE_IPS_FILE_BYTES,
            1_048_576,
        );
        let max_threads = object.integer("max_threads", 1, MAX_INSPECT_APPLE_IPS_THREADS, 256);
        let max_frames = object.integer("max_frames", 1, MAX_INSPECT_APPLE_IPS_FRAMES, 8192);
        let max_images = object.integer("max_images", 1, MAX_INSPECT_APPLE_IPS_IMAGES, 1024);
        let max_registers =
            object.integer("max_registers", 1, MAX_INSPECT_APPLE_IPS_REGISTERS, 16_384);
        let max_integer_text_bytes = object.integer(
            "max_integer_text_bytes",
            1,
            MAX_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES,
            DEFAULT_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES,
        );
        object.finish()?;
        match (
            path,
            max_file_bytes,
            max_threads,
            max_frames,
            max_images,
            max_registers,
            max_integer_text_bytes,
        ) {
            (
                Some(admitted_path),
                Some(admitted_max_file_bytes),
                Some(admitted_max_threads),
                Some(admitted_max_frames),
                Some(admitted_max_images),
                Some(admitted_max_registers),
                Some(admitted_max_integer_text_bytes),
            ) => Ok(Self {
                path: admitted_path,
                max_file_bytes: admitted_max_file_bytes,
                max_threads: admitted_max_threads,
                max_frames: admitted_max_frames,
                max_images: admitted_max_images,
                max_registers: admitted_max_registers,
                max_integer_text_bytes: admitted_max_integer_text_bytes,
            }),
            _ => Err(Vec::new()),
        }
    }
}

/// An integer retained in exact decimal form and canonical lowercase hexadecimal form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedInteger {
    /// Exact source decimal spelling.
    pub decimal: String,
    /// Canonical lowercase hexadecimal spelling, or `None` for negative values.
    pub hex: Option<String>,
}

/// An IPS exception record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsException {
    /// Recorded exception type.
    pub r#type: Option<String>,
    /// Recorded signal.
    pub signal: Option<String>,
    /// Recorded exception subtype.
    pub subtype: Option<String>,
    /// Recorded exception codes.
    pub codes: Option<String>,
    /// Recorded exception message.
    pub message: Option<String>,
    /// Uninterpreted keys in this object.
    pub unlisted_keys: Vec<String>,
}

/// Process termination information from the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsTermination {
    /// Recorded termination namespace.
    pub namespace: Option<String>,
    /// Recorded termination code.
    pub code: Option<RecordedInteger>,
    /// Recorded termination indicator.
    pub indicator: Option<String>,
    /// Recorded termination flags.
    pub flags: Option<RecordedInteger>,
    /// PID of the terminating process.
    pub by_pid: Option<RecordedInteger>,
    /// Name of the terminating process.
    pub by_proc: Option<String>,
    /// Recorded reason strings.
    pub reasons: Option<Vec<String>>,
    /// Uninterpreted keys in this object.
    pub unlisted_keys: Vec<String>,
}

/// A CPU register recorded in a thread state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsRegister {
    /// Register name, including the `rosetta.` prefix for translated registers.
    pub name: String,
    /// Recorded register value.
    pub value: RecordedInteger,
    /// Producer-supplied register description.
    pub description: Option<String>,
}

/// The semantic role assigned to a recorded frame row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppleIpsFrameRole {
    /// Frame zero of the recorded faulting thread.
    FaultingInstruction,
    /// Frame zero of another thread when a faulting thread is known.
    CurrentInstruction,
    /// Any frame after frame zero.
    ReturnAddress,
    /// Frame zero when no valid faulting thread is established.
    Unknown,
}

/// One recorded thread frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsFrame {
    /// Zero-based thread row index.
    pub thread_index: u32,
    /// Zero-based frame row index.
    pub frame_index: u32,
    /// Recorded usedImages index, even when unresolved.
    pub image_index: Option<u32>,
    /// Offset from the image base.
    pub image_offset: Option<RecordedInteger>,
    /// Derived runtime address when both base and offset are available.
    pub runtime_address: Option<RecordedInteger>,
    /// Recorded row's semantic role.
    pub role: AppleIpsFrameRole,
    /// Producer-reported inline marker.
    pub inline: Option<bool>,
    /// Producer-reported symbol claim.
    pub recorded_symbol: Option<String>,
    /// Byte offset into `recorded_symbol`.
    pub symbol_location: Option<RecordedInteger>,
}

/// One recorded thread and its selected state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsThread {
    /// Zero-based thread row index.
    pub index: u32,
    /// Recorded thread identifier.
    pub id: Option<RecordedInteger>,
    /// Whether the report marks this thread as triggered.
    pub triggered: Option<bool>,
    /// Recorded thread name.
    pub name: Option<String>,
    /// Recorded dispatch queue.
    pub queue: Option<String>,
    /// Recorded frames in source order.
    pub frames: Vec<AppleIpsFrame>,
    /// Producer-reported thread-state flavor.
    pub state_flavor: Option<String>,
    /// Retained register rows in source order.
    pub registers: Vec<AppleIpsRegister>,
}

/// One row in `usedImages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsImage {
    /// Zero-based image row index.
    pub index: u32,
    /// Producer source letter.
    pub source: Option<String>,
    /// Documented source-letter meaning, when known.
    pub source_meaning: Option<String>,
    /// Recorded architecture.
    pub arch: Option<String>,
    /// Recorded image base address.
    pub base: Option<RecordedInteger>,
    /// Recorded image size.
    pub size: Option<RecordedInteger>,
    /// Canonical uppercase UUID, or `None` when unknown/malformed.
    pub uuid: Option<String>,
    /// Whether a reliable UUID/architecture join is unavailable.
    pub uuid_unknown: bool,
    /// Recorded image name.
    pub name: Option<String>,
    /// Recorded image path.
    pub path: Option<String>,
}

/// One named field supporting a classification match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsClassificationField {
    /// Source field name.
    pub name: String,
    /// Non-empty source value.
    pub value: String,
}

/// A deterministic classification rule match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsClassificationMatch {
    /// Matched documented rule.
    pub rule: String,
    /// Recorded fields supporting the match.
    pub fields: Vec<AppleIpsClassificationField>,
}

/// Classification result, discriminated by whether any rule matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum AppleIpsClassification {
    /// One or more documented rules matched.
    Classified {
        /// Rules whose predicates matched the observed report fields.
        matches: Vec<AppleIpsClassificationMatch>,
    },
    /// No documented rules matched.
    Unclassified {
        /// Candidate rules evaluated for the report.
        matches: Vec<AppleIpsClassificationMatch>,
    },
}

/// A rejected or unresolved field interpretation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsTypeMismatch {
    /// JSON source path.
    pub path: String,
    /// Documented expected type or reference.
    pub expected: String,
    /// Observed JSON type or resolution failure.
    pub observed: String,
    /// Exact source spelling for a malformed formatted string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_value: Option<String>,
    /// Exact decimal spelling of a rejected integer lookup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_integer: Option<String>,
}

/// Coverage counters and type/reference diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsCoverage {
    /// Whether all selected fields were interpreted as documented.
    pub status: String,
    /// Explanation when coverage is partial.
    pub reason: Option<String>,
    /// Number of retained thread rows.
    pub threads: u32,
    /// Number of retained frame rows.
    pub frames: u32,
    /// Number of retained image rows.
    pub images: u32,
    /// Number of retained register rows.
    pub registers: u32,
    /// Type and reference mismatches.
    pub type_mismatches: Vec<AppleIpsTypeMismatch>,
}

/// Structured process OS version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", rename_all = "snake_case", deny_unknown_fields)]
pub enum AppleIpsOsVersion {
    /// Plain producer text.
    Text {
        /// Exact text supplied by the producer.
        text: String,
    },
    /// Producer dictionary form.
    Structured {
        /// Product train.
        train: Option<String>,
        /// Build identifier.
        build: Option<String>,
        /// Release type.
        release_type: Option<String>,
        /// Embedded-system marker.
        is_embedded: Option<bool>,
        /// Uninterpreted keys in this object.
        unlisted_keys: Vec<String>,
    },
}

/// Complete bounded inspection of one Apple .ips crash report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIps {
    /// Stable input artifact identity.
    pub artifact: InspectedArtifact,
    /// First-line report metadata.
    pub metadata: AppleIpsMetadata,
    /// Selected process identity and platform facts.
    pub process: AppleIpsProcess,
    /// Reported exception, when present.
    pub exception: Option<AppleIpsException>,
    /// Reported termination, when present.
    pub termination: Option<AppleIpsTermination>,
    /// Recorded faulting-thread index, even when unresolved.
    pub faulting_thread: Option<u32>,
    /// Retained thread rows.
    pub threads: Vec<AppleIpsThread>,
    /// Retained usedImages rows.
    pub images: Vec<AppleIpsImage>,
    /// Deterministic documented classification.
    pub classification: AppleIpsClassification,
    /// Retained selection coverage.
    pub coverage: AppleIpsCoverage,
    /// Uninterpreted keys at the body root.
    pub unlisted_body_keys: Vec<String>,
    /// Interpretation limitations.
    pub limitations: Vec<String>,
}

/// First-line metadata values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsMetadata {
    /// Supported IPS crash kind.
    pub bug_type: String,
    /// Report timestamp.
    pub timestamp: Option<String>,
    /// Recorded OS version text.
    pub os_version: Option<String>,
    /// Bundle identifier.
    pub bundle_id: Option<String>,
    /// Incident identifier.
    pub incident_id: Option<String>,
    /// Report name.
    pub name: Option<String>,
    /// Build version.
    pub build_version: Option<String>,
    /// Platform numeric identifier.
    pub platform: Option<RecordedInteger>,
    /// Uninterpreted metadata keys.
    pub unlisted_keys: Vec<String>,
}

/// Process identity and OS version facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleIpsProcess {
    /// Process name.
    pub name: Option<String>,
    /// Process path.
    pub path: Option<String>,
    /// Process identifier.
    pub pid: Option<RecordedInteger>,
    /// Parent process name.
    pub parent: Option<String>,
    /// Parent process identifier.
    pub parent_pid: Option<RecordedInteger>,
    /// Recorded CPU type text.
    pub cpu_type: Option<String>,
    /// Whether the process was translated.
    pub translated: Option<bool>,
    /// Recorded OS version.
    pub os_version: Option<AppleIpsOsVersion>,
}
