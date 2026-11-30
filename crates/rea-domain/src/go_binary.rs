//! Go binary inspection input and result contracts.
//!
//! Upstream reference: `upstream:src/domain/go/goBinary.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{InputIssue, InputIssueReason};
use crate::go::GoBuildInfo;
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
