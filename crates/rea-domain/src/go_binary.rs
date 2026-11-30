//! Go binary inspection input and result contracts.
//!
//! Upstream reference: `upstream:src/domain/go/goBinary.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{InputIssue, InputIssueReason};
use crate::evidence::{BinaryArchitecture, SubjectFormat};
use crate::go::{GoBuildInfo, encode_go_bytes_base64, parse_go_module_bytes};
use crate::input::InputObject;
use crate::native::elf::InspectedArtifact;

/// Hard ceiling on the stable input read for `inspect_go_binary` (256 MiB).
pub const MAX_INSPECT_GO_BINARY_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// A caller-selected architecture for a universal Mach-O image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoBinaryArchitecture {
    /// 32-bit x86.
    X86,
    /// 64-bit x86.
    X86_64,
    /// 32-bit Arm.
    Arm,
    /// 64-bit Arm.
    Arm64,
}

impl GoBinaryArchitecture {
    /// The upstream input spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm => "arm",
            Self::Arm64 => "arm64",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "x86" => Some(Self::X86),
            "x86_64" => Some(Self::X86_64),
            "arm" => Some(Self::Arm),
            "arm64" => Some(Self::Arm64),
            _ => None,
        }
    }
}

/// Strict caller input for `inspect_go_binary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InspectGoBinaryInput {
    /// Caller-selected local artifact path.
    pub path: String,
    /// Architecture used to select a universal Mach-O slice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<GoBinaryArchitecture>,
}

impl InspectGoBinaryInput {
    /// Admit raw operation arguments; `None` means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let architecture = object.optional_string("architecture");
        let architecture = architecture.and_then(|value| {
            value.map_or(Some(None), |value| {
                GoBinaryArchitecture::parse(&value).map(Some).or_else(|| {
                    object.push_issue(
                        InputIssue::new(["architecture"], InputIssueReason::InvalidValue)
                            .with_expected(serde_json::json!(["x86", "x86_64", "arm", "arm64"])),
                    );
                    None
                })
            })
        });
        object.finish()?;
        match (path, architecture) {
            (Some(path), Some(architecture)) => Ok(Self { path, architecture }),
            _ => Err(Vec::new()),
        }
    }
}

/// Native executable format containing the observed Go build information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GoBinaryFormat {
    /// ELF image.
    Elf,
    /// Portable Executable image.
    Pe,
    /// Thin or selected universal Mach-O image.
    Macho,
}

/// Map a Go target architecture to REA's shared binary architecture family.
///
/// Unknown future architecture names deliberately remain unmapped.
pub fn binary_architecture(architecture: &str) -> Option<BinaryArchitecture> {
    match architecture {
        "386" | "x86" => Some(BinaryArchitecture::X86),
        "amd64" | "x86_64" => Some(BinaryArchitecture::X86_64),
        "arm" => Some(BinaryArchitecture::Arm),
        "arm64" => Some(BinaryArchitecture::Arm64),
        "arm64_32" => Some(BinaryArchitecture::Arm64_32),
        "mips" | "mipsle" | "mips64" | "mips64le" => Some(BinaryArchitecture::Mips),
        "ppc" | "ppc64" | "ppc64le" => Some(BinaryArchitecture::PowerPc),
        "riscv" | "riscv64" => Some(BinaryArchitecture::RiscV),
        "hexagon" => Some(BinaryArchitecture::Hexagon),
        _ => None,
    }
}

/// Map a Go report's format and slice selection to its Evidence subject format.
pub const fn subject_format(format: GoBinaryFormat, selected_slice: bool) -> SubjectFormat {
    match (format, selected_slice) {
        (GoBinaryFormat::Elf, _) => SubjectFormat::Elf,
        (GoBinaryFormat::Pe, _) => SubjectFormat::Pe,
        (GoBinaryFormat::Macho, false) => SubjectFormat::MachO,
        (GoBinaryFormat::Macho, true) => SubjectFormat::MachOUniversal,
    }
}

/// Validate the complete report contract before accepting retained Go Evidence.
///
/// This rechecks semantic constraints that serde's structural deserialization
/// cannot express, including source ranges, canonical base64, and parsed module
/// facts. It performs no artifact I/O.
pub fn validate_go_binary_report(report: &GoBinary) -> bool {
    let artifact_bytes = u64::from(report.artifact.bytes);
    artifact_bytes > 0
        && artifact_bytes <= MAX_INSPECT_GO_BINARY_FILE_BYTES
        && !report.architecture.is_empty()
        && matches!(report.bits, 32 | 64)
        && report
            .limitations
            .iter()
            .all(|limitation| !limitation.is_empty())
        && valid_selected_slice(report, artifact_bytes)
        && report.build_info.as_ref().is_none_or(|info| {
            valid_build_info(info, artifact_bytes, report.selected_slice.as_ref())
        })
}

fn valid_selected_slice(report: &GoBinary, artifact_bytes: u64) -> bool {
    let Some(slice) = &report.selected_slice else {
        return true;
    };
    let Ok(offset) = u64::try_from(slice.offset) else {
        return false;
    };
    let Ok(length) = u64::try_from(slice.byte_length) else {
        return false;
    };
    let expected = match report.architecture.as_str() {
        "386" => Some((7, 32)),
        "amd64" => Some((0x0100_0007, 64)),
        "arm" => Some((12, 32)),
        "arm64" => Some((0x0100_000c, 64)),
        _ => None,
    };
    slice.kind == "macho-selected-image-v1"
        && slice.container == "fat"
        && report.format == GoBinaryFormat::Macho
        && expected == Some((slice.cpu_type, report.bits))
        && length > 0
        && offset <= artifact_bytes
        && length <= artifact_bytes - offset
        && is_lower_sha256(&slice.container_table_sha256)
}

fn valid_build_info(
    info: &GoBuildInfo,
    artifact_bytes: u64,
    selected_slice: Option<&GoBinarySelectedSlice>,
) -> bool {
    let in_artifact = |offset: usize, bytes: usize| {
        let (Ok(offset), Ok(bytes)) = (u64::try_from(offset), u64::try_from(bytes)) else {
            return false;
        };
        offset <= artifact_bytes && bytes <= artifact_bytes - offset
    };
    let in_selected_slice = |offset: usize, bytes: usize| {
        let Some(slice) = selected_slice else {
            return true;
        };
        let (Ok(slice_offset), Ok(slice_length), Ok(offset), Ok(bytes)) = (
            u64::try_from(slice.offset),
            u64::try_from(slice.byte_length),
            u64::try_from(offset),
            u64::try_from(bytes),
        ) else {
            return false;
        };
        let Some(slice_end) = slice_offset.checked_add(slice_length) else {
            return false;
        };
        offset >= slice_offset && offset <= slice_end && bytes <= slice_end - offset
    };
    let Some(header_end) = info.header_offset.checked_add(32) else {
        return false;
    };
    if !in_artifact(info.header_offset, 32)
        || !in_selected_slice(info.header_offset, 32)
        || !in_artifact(info.version_location.offset, info.version_location.bytes)
        || !in_artifact(info.module_location.offset, info.module_location.bytes)
        || !in_selected_slice(info.version_location.offset, info.version_location.bytes)
        || !in_selected_slice(info.module_location.offset, info.module_location.bytes)
        || info.version_location.bytes == 0
        || u64::try_from(header_end).is_err()
    {
        return false;
    }

    let Some(version_bytes) =
        decode_canonical_base64(&info.go_version_bytes_base64, info.version_location.bytes)
    else {
        return false;
    };
    let Some(module_bytes) =
        decode_canonical_base64(&info.module_bytes_base64, info.module_location.bytes)
    else {
        return false;
    };
    if info.go_version.as_deref() != std::str::from_utf8(&version_bytes).ok() {
        return false;
    }

    let module_body = if module_bytes.is_empty() {
        &module_bytes[..]
    } else {
        const MODULE_START: &[u8; 16] = &[
            0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6,
            0x18, 0xe6,
        ];
        const MODULE_END: &[u8; 16] = &[
            0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16,
            0xd8, 0xf2,
        ];
        if module_bytes.len() < 33
            || module_bytes.get(..16) != Some(MODULE_START.as_slice())
            || module_bytes.get(module_bytes.len() - 16..) != Some(MODULE_END.as_slice())
            || module_bytes.get(module_bytes.len() - 17) != Some(&b'\n')
        {
            return false;
        }
        &module_bytes[16..module_bytes.len() - 16]
    };
    info.module_text.as_deref() == std::str::from_utf8(module_body).ok()
        && info.module == parse_go_module_bytes(module_body)
}

fn decode_canonical_base64(encoded: &str, expected_bytes: usize) -> Option<Vec<u8>> {
    let expected_encoded = expected_bytes
        .checked_add(2)?
        .checked_div(3)?
        .checked_mul(4)?;
    if encoded.len() != expected_encoded || !encoded.is_ascii() {
        return None;
    }
    let mut decoded = Vec::with_capacity(expected_bytes);
    let chunks = encoded.as_bytes().as_chunks::<4>().0;
    for (chunk_index, chunk) in chunks.iter().enumerate() {
        let final_chunk = chunk_index + 1 == chunks.len();
        let a = base64_value(chunk[0])?;
        let b = base64_value(chunk[1])?;
        let c = if chunk[2] == b'=' {
            if !final_chunk || chunk[3] != b'=' || b & 0x0f != 0 {
                return None;
            }
            None
        } else {
            Some(base64_value(chunk[2])?)
        };
        let d = if chunk[3] == b'=' {
            if !final_chunk || c.is_some_and(|value| value & 0x03 != 0) {
                return None;
            }
            None
        } else {
            Some(base64_value(chunk[3])?)
        };
        decoded.push((a << 2) | (b >> 4));
        if let Some(c) = c {
            decoded.push((b << 4) | (c >> 2));
        }
        if let Some(d) = d {
            decoded.push((c? << 6) | d);
        }
    }
    (decoded.len() == expected_bytes && encode_go_bytes_base64(&decoded) == encoded)
        .then_some(decoded)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Byte order declared by the native image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GoBinaryByteOrder {
    /// Least-significant byte first.
    Little,
    /// Most-significant byte first.
    Big,
}

/// Identity of the one slice selected from a universal Mach-O container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoBinarySelectedSlice {
    /// Selection contract version.
    pub kind: String,
    /// Container format, currently always `fat`.
    pub container: String,
    /// Selected slice's byte offset in the original artifact.
    pub offset: usize,
    /// Selected slice length in bytes.
    pub byte_length: usize,
    /// Raw Mach-O CPU type from the FAT table.
    pub cpu_type: u32,
    /// Raw Mach-O CPU subtype, including capability bits.
    pub cpu_subtype: u32,
    /// SHA-256 of the original artifact's FAT header and architecture table.
    pub container_table_sha256: String,
}

/// Complete bounded Go build-information observation for one artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoBinary {
    /// Stable-read artifact identity.
    pub artifact: InspectedArtifact,
    /// Native image format.
    pub format: GoBinaryFormat,
    /// Architecture name declared by the image.
    pub architecture: String,
    /// Image width in bits.
    pub bits: u8,
    /// Image byte order.
    pub byte_order: GoBinaryByteOrder,
    /// Selected universal Mach-O slice, omitted for thin images and other formats.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_slice: Option<GoBinarySelectedSlice>,
    /// Build information, or `None` when no recognized record was found.
    pub build_info: Option<GoBuildInfo>,
    /// Limits and unknowns that constrain interpretation.
    pub limitations: Vec<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{GoBinaryArchitecture, InspectGoBinaryInput};

    #[test]
    fn parses_required_path_and_optional_architecture_strictly() {
        let value = json!({"path": "/tmp/app", "architecture": "arm64"});
        let input = InspectGoBinaryInput::parse(Some(&value)).unwrap();
        assert_eq!(input.path, "/tmp/app");
        assert_eq!(input.architecture, Some(GoBinaryArchitecture::Arm64));
        assert_eq!(
            serde_json::to_value(input).unwrap(),
            json!({"path": "/tmp/app", "architecture": "arm64"})
        );
    }

    #[test]
    fn rejects_unknown_architecture_and_unknown_members() {
        let value = json!({"path": "/tmp/app", "architecture": "mips", "extra": true});
        let issues = InspectGoBinaryInput::parse(Some(&value)).unwrap_err();
        assert_eq!(issues.len(), 2);
        assert_eq!(issues[0].reason.as_str(), "invalid_value");
        assert_eq!(issues[1].reason.as_str(), "unknown_argument");
    }

    #[test]
    fn missing_architecture_is_omitted_on_serialization() {
        let input = InspectGoBinaryInput::parse(Some(&json!({"path": "/tmp/app"}))).unwrap();
        let value = serde_json::to_value(input).unwrap();
        assert_eq!(value, json!({"path": "/tmp/app"}));
        assert!(matches!(value, Value::Object(_)));
    }
}
