//! Binary hardening result contract and `inspect_binary_hardening` input.
//!
//! Struct fields are declared in the upstream zod shape order so serialized
//! JSON members match upstream output member order. Nullable members are
//! `Option` values that serialize as `null`; none are omitted.
//!
//! Upstream reference: `upstream:src/domain/native/binaryHardening.ts`.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::error::InputIssue;
use crate::evidence::BinaryArchitecture;
use crate::input::InputObject;

use super::elf::{ElfByteOrder, ElfFileRange, InspectedArtifact};

/// Hard ceiling on the caller-selected input read budget (512 MiB).
pub const MAX_INSPECT_BINARY_HARDENING_FILE_BYTES: u64 = 536_870_912;
/// Smallest accepted `max_file_bytes`.
pub const MIN_INSPECT_BINARY_HARDENING_FILE_BYTES: u64 = 64;
/// Default `max_file_bytes` (64 MiB).
pub const DEFAULT_INSPECT_BINARY_HARDENING_FILE_BYTES: u64 = 67_108_864;
/// Fixed dynamic-entry and symbol budget. This release has no runtime override.
pub const MAX_BINARY_HARDENING_TABLE_ENTRIES: u64 = 65_536;
/// Bytes examined for one symbol name. A longer run is not a terminated name.
pub const MAX_BINARY_HARDENING_SYMBOL_NAME_BYTES: usize = 65_536;
/// Aggregate string-table bytes examined while resolving symbol names.
pub const MAX_BINARY_HARDENING_SYMBOL_SCAN_BYTES: u64 = 16 * 1024 * 1024;

/// Return the canonical display name for a Mach-O CPU identity.
///
/// Subtype capability bits are excluded from the architecture name but remain
/// part of the raw `cpu_subtype` identity.
pub fn macho_architecture_name(cpu_type: u32, cpu_subtype: u32) -> String {
    let subtype = cpu_subtype & 0x00ff_ffff;
    match cpu_type {
        0x0100_000c => match subtype {
            12 => "arm64e.x1".to_owned(),
            2 => "arm64e".to_owned(),
            1 => "arm64v8".to_owned(),
            _ => "arm64".to_owned(),
        },
        0x0200_000c => "arm64_32".to_owned(),
        0x0100_0007 if subtype == 8 => "x86_64h".to_owned(),
        0x0100_0007 => "x86_64".to_owned(),
        7 => "i386".to_owned(),
        12 => "arm".to_owned(),
        _ => format!("cpu-{cpu_type:x}"),
    }
}

/// Facts this inspection does not establish. A missing import is not evidence
/// that the protection was left out of the build.
///
/// Upstream reference: `BINARY_HARDENING_LIMITATIONS` in
/// `upstream:src/domain/native/binaryHardening.ts`.
pub const BINARY_HARDENING_LIMITATIONS: [&str; 6] = [
    "This inspection reads headers, program tables, dynamic symbols, and imports. It does not execute the image or assess exploitability.",
    "A missing stack-protector or fortify symbol does not establish that the protection is absent.",
    "An undefined stack-protector or fortify symbol is a sign that some code uses the protection, not proof that all code does.",
    "Authenticode and Mach-O code-signature rows report table or load-command presence, not signature validity.",
    "PE control-flow guard state is the GuardFlags linker claim, not a check that CFG checks run.",
    "Mach-O hardened runtime is not read here. inspect_signature owns CodeDirectory flags.",
];

/// ELF rows, in report order.
pub const ELF_HARDENING_PROPERTIES: [BinaryHardeningProperty; 10] = [
    BinaryHardeningProperty::Pie,
    BinaryHardeningProperty::Nx,
    BinaryHardeningProperty::Relro,
    BinaryHardeningProperty::StackProtector,
    BinaryHardeningProperty::Fortify,
    BinaryHardeningProperty::CetIbtShstk,
    BinaryHardeningProperty::AarchBtiPac,
    BinaryHardeningProperty::Rpath,
    BinaryHardeningProperty::Runpath,
    BinaryHardeningProperty::Stripped,
];

/// Mach-O rows, in report order.
pub const MACHO_HARDENING_PROPERTIES: [BinaryHardeningProperty; 9] = [
    BinaryHardeningProperty::Pie,
    BinaryHardeningProperty::AllowStackExecution,
    BinaryHardeningProperty::NoHeapExecution,
    BinaryHardeningProperty::RestrictSegment,
    BinaryHardeningProperty::CodeSignaturePresent,
    BinaryHardeningProperty::Encrypted,
    BinaryHardeningProperty::Arm64e,
    BinaryHardeningProperty::StackProtector,
    BinaryHardeningProperty::HardenedRuntime,
];

/// PE rows, in report order.
pub const PE_HARDENING_PROPERTIES: [BinaryHardeningProperty; 9] = [
    BinaryHardeningProperty::DynamicBase,
    BinaryHardeningProperty::HighEntropyVa,
    BinaryHardeningProperty::NxCompat,
    BinaryHardeningProperty::ForceIntegrity,
    BinaryHardeningProperty::NoSeh,
    BinaryHardeningProperty::GuardCf,
    BinaryHardeningProperty::CfgInstrumented,
    BinaryHardeningProperty::AuthenticodePresent,
    BinaryHardeningProperty::DebugRecordPresent,
];

/// Caller input for `inspect_binary_hardening`.
///
/// [`InspectBinaryHardeningInput::parse`] is the only admission from raw
/// caller arguments; it applies the upstream defaults, ranges, and strictness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectBinaryHardeningInput {
    /// Absolute filesystem path to an ELF, PE, or Mach-O image.
    pub path: String,
    /// Maximum stable artifact bytes to read.
    pub max_file_bytes: u64,
}

impl InspectBinaryHardeningInput {
    /// Input for `path` with the upstream default read budget.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            max_file_bytes: DEFAULT_INSPECT_BINARY_HARDENING_FILE_BYTES,
        }
    }

    /// Admit raw caller arguments (`inspectBinaryHardeningInputSchema`); `None`
    /// means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let max_file_bytes = object.integer(
            "max_file_bytes",
            MIN_INSPECT_BINARY_HARDENING_FILE_BYTES,
            MAX_INSPECT_BINARY_HARDENING_FILE_BYTES,
            DEFAULT_INSPECT_BINARY_HARDENING_FILE_BYTES,
        );
        object.finish()?;
        match (path, max_file_bytes) {
            (Some(path), Some(max_file_bytes)) => Ok(Self {
                path,
                max_file_bytes,
            }),
            // `finish` reports an issue for every member that produced `None`.
            _ => Err(Vec::new()),
        }
    }
}

/// Image format a hardening report covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BinaryHardeningFormat {
    /// ELF.
    #[serde(rename = "elf")]
    Elf,
    /// Portable Executable.
    #[serde(rename = "pe")]
    Pe,
    /// Mach-O, including fat slices.
    #[serde(rename = "mach-o")]
    MachO,
}

/// Hardening property named by a row. Serialized names are the upstream
/// property identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryHardeningProperty {
    /// ELF or Mach-O position-independent executable.
    Pie,
    /// ELF non-executable stack.
    Nx,
    /// ELF read-only relocations after relocation.
    Relro,
    /// ELF and Mach-O stack-protector imports.
    StackProtector,
    /// ELF FORTIFY_SOURCE imports.
    Fortify,
    /// ELF x86 CET IBT and SHSTK notes.
    CetIbtShstk,
    /// ELF AArch64 BTI and PAC notes.
    #[serde(rename = "aarch64_bti_pac")]
    AarchBtiPac,
    /// ELF `DT_RPATH`.
    Rpath,
    /// ELF `DT_RUNPATH`.
    Runpath,
    /// ELF section-header table presence.
    Stripped,
    /// PE `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`.
    DynamicBase,
    /// PE high-entropy virtual address space.
    HighEntropyVa,
    /// PE NX compatibility.
    NxCompat,
    /// PE force-integrity flag.
    ForceIntegrity,
    /// PE no-SEH flag.
    NoSeh,
    /// PE control-flow guard linker claim.
    GuardCf,
    /// PE CFG instrumentation claim.
    CfgInstrumented,
    /// PE Authenticode table presence.
    AuthenticodePresent,
    /// PE debug directory presence.
    DebugRecordPresent,
    /// Mach-O allow-stack-execution entitlement presence.
    AllowStackExecution,
    /// Mach-O no-heap-execution presence.
    NoHeapExecution,
    /// Mach-O restrict-segment presence.
    RestrictSegment,
    /// Mach-O code-signature load-command presence.
    CodeSignaturePresent,
    /// Mach-O encryption-info presence.
    Encrypted,
    /// Mach-O arm64e identity.
    #[serde(rename = "arm64e")]
    Arm64e,
    /// Mach-O hardened runtime.
    HardenedRuntime,
}

/// Outcome of one hardening property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryHardeningState {
    /// The protection is present.
    Enabled,
    /// The protection is absent.
    Disabled,
    /// The protection is partly present.
    Partial,
    /// The inspection cannot establish the state.
    Unknown,
    /// The property does not apply to this image.
    NotApplicable,
}

/// How directly a row was established. Rows never use `inferred`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryHardeningConfidence {
    /// Read directly from the image.
    Observed,
    /// Computed deterministically from observations.
    Derived,
}

/// Status of one parsed image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryHardeningImageStatus {
    /// The image was parsed and its rows are complete.
    Parsed,
    /// The image is malformed.
    Malformed,
    /// The image could not be classified.
    Unknown,
}

/// ELF class or Mach-O bitness, serialized as the number `32` or `64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageBits {
    /// 32-bit image.
    Bits32,
    /// 64-bit image.
    Bits64,
}

impl ImageBits {
    /// The width in bits.
    pub const fn bits(self) -> u8 {
        match self {
            Self::Bits32 => 32,
            Self::Bits64 => 64,
        }
    }
}

impl Serialize for ImageBits {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.bits())
    }
}

impl<'de> Deserialize<'de> for ImageBits {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u8::deserialize(deserializer)? {
            32 => Ok(Self::Bits32),
            64 => Ok(Self::Bits64),
            _ => Err(serde::de::Error::custom("expected 32 or 64")),
        }
    }
}

/// A Mach-O fat slice. ELF images carry `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryHardeningSlice {
    /// Slice index in the fat header.
    pub index: u32,
    /// Declared slice file offset.
    pub file_offset: u64,
    /// Declared slice size.
    pub size: u64,
    /// Mach-O `cputype`.
    pub cpu_type: u32,
    /// Mach-O `cpusubtype`.
    pub cpu_subtype: u32,
    /// Architecture name for the slice.
    pub architecture: String,
}

/// One hardening property of an image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryHardeningRow {
    /// The property this row reports.
    pub property: BinaryHardeningProperty,
    /// Outcome of the property.
    pub state: BinaryHardeningState,
    /// How directly the outcome was established.
    pub confidence: BinaryHardeningConfidence,
    /// Why the state was reached, in plain text.
    pub basis: String,
    /// Source bytes that establish the row, when any.
    pub location: Option<ElfFileRange>,
    /// Extra context, such as the name that was found or why it is unknown.
    pub note: Option<String>,
    /// Suggested next step. Always `null` in this release.
    pub next_probe: Option<String>,
}

/// One parsed image, or one Mach-O slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryHardeningImage {
    /// Image format.
    pub format: BinaryHardeningFormat,
    /// Parse status.
    pub status: BinaryHardeningImageStatus,
    /// Why the image is not parsed, when it is not.
    pub reason: Option<String>,
    /// CPU family. `machine` and `slice.architecture` keep the exact identity.
    pub architecture: Option<BinaryArchitecture>,
    /// ELF class or Mach-O bitness.
    pub bits: Option<ImageBits>,
    /// ELF data encoding.
    pub byte_order: Option<ElfByteOrder>,
    /// `e_machine`.
    pub machine: Option<u32>,
    /// Mach-O fat slice, when the image is a slice.
    pub slice: Option<BinaryHardeningSlice>,
    /// Hardening rows in the format's report order.
    pub rows: Vec<BinaryHardeningRow>,
}

/// Observed hardening properties of one artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryHardening {
    /// Inspected artifact.
    pub artifact: InspectedArtifact,
    /// Format of the artifact.
    pub format: BinaryHardeningFormat,
    /// One image per file, or one per Mach-O slice.
    pub images: Vec<BinaryHardeningImage>,
    /// Facts this inspection does not establish.
    pub limitations: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::error::InputIssueReason;
    use serde_json::json;

    #[test]
    fn input_rejects_extra_arguments_and_applies_read_budget() {
        assert_eq!(
            InspectBinaryHardeningInput::parse(Some(
                &json!({"path": "/artifacts/demo.bin", "extra": true})
            )),
            Err(vec![InputIssue::new(
                ["extra"],
                InputIssueReason::UnknownArgument
            )])
        );
        let input =
            InspectBinaryHardeningInput::parse(Some(&json!({"path": "/artifacts/demo.bin"})))
                .unwrap();
        assert_eq!(
            input,
            InspectBinaryHardeningInput::new("/artifacts/demo.bin")
        );
        assert_eq!(
            serde_json::to_string(&input).unwrap(),
            r#"{"path":"/artifacts/demo.bin","max_file_bytes":67108864}"#
        );
    }

    #[test]
    fn property_names_match_upstream_identifiers() {
        let names: Vec<serde_json::Value> = [
            BinaryHardeningProperty::Pie,
            BinaryHardeningProperty::CetIbtShstk,
            BinaryHardeningProperty::AarchBtiPac,
            BinaryHardeningProperty::HighEntropyVa,
            BinaryHardeningProperty::Arm64e,
            BinaryHardeningProperty::HardenedRuntime,
        ]
        .into_iter()
        .map(|property| serde_json::to_value(property).unwrap())
        .collect();
        assert_eq!(
            names,
            [
                json!("pie"),
                json!("cet_ibt_shstk"),
                json!("aarch64_bti_pac"),
                json!("high_entropy_va"),
                json!("arm64e"),
                json!("hardened_runtime"),
            ]
        );
    }

    #[test]
    fn image_bits_serialize_as_numbers_and_refuse_other_widths() {
        assert_eq!(serde_json::to_value(ImageBits::Bits64).unwrap(), json!(64));
        assert!(serde_json::from_value::<ImageBits>(json!(16)).is_err());
        assert!(serde_json::from_value::<ImageBits>(json!("64")).is_err());
    }

    #[test]
    fn format_names_follow_the_upstream_enum() {
        assert_eq!(
            MACHO_HARDENING_PROPERTIES.map(|property| { serde_json::to_value(property).unwrap() }),
            [
                json!("pie"),
                json!("allow_stack_execution"),
                json!("no_heap_execution"),
                json!("restrict_segment"),
                json!("code_signature_present"),
                json!("encrypted"),
                json!("arm64e"),
                json!("stack_protector"),
                json!("hardened_runtime"),
            ]
        );
        assert_eq!(
            serde_json::to_value(BinaryHardeningFormat::MachO).unwrap(),
            json!("mach-o")
        );
        assert_eq!(
            serde_json::to_value(BinaryHardeningImageStatus::Parsed).unwrap(),
            json!("parsed")
        );
    }
}
