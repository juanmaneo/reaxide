//! `inspect_go_binary`: caller validation, metadata checks, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/go/GoBinaryService.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    BinaryArchitecture, Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::go::{GoBuildInfo, encode_go_bytes_base64, parse_go_module_bytes};
use rea_domain::go_binary::{
    GoBinary, GoBinaryFormat, GoBinarySelectedSlice, InspectGoBinaryInput,
    MAX_INSPECT_GO_BINARY_FILE_BYTES,
};
use rea_domain::providers::{GO_BINARY_PROVIDER, ProviderIdentity};
use rea_native::GoBinaryProvider;
use serde_json::Value;

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_go_binary";

const MALFORMED_OUTPUT: &str = "Go build-information reader returned malformed metadata or changed the selected artifact identity.";

/// Stable local artifact reader for Go build information.
pub trait GoBinaryPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Inspect the admitted artifact without executing it.
    fn inspect(
        &self,
        input: &InspectGoBinaryInput,
        signal: &CancellationSignal,
    ) -> Result<GoBinary, AnalysisError>;
}

impl GoBinaryPort for GoBinaryProvider {
    fn identity(&self) -> ProviderIdentity {
        GO_BINARY_PROVIDER
    }

    fn inspect(
        &self,
        input: &InspectGoBinaryInput,
        signal: &CancellationSignal,
    ) -> Result<GoBinary, AnalysisError> {
        GoBinaryProvider::inspect(self, input, signal)
    }
}

/// The `inspect_go_binary` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct GoBinaryService<P = GoBinaryProvider> {
    provider: P,
}

impl<P: GoBinaryPort> GoBinaryService<P> {
    /// A service over `provider`.
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Validate raw caller arguments, inspect the artifact, and record Evidence.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectGoBinaryInput::parse(raw)
            .map_err(|issues| AnalysisError::input(OPERATION, issues))?;
        if !Path::new(&input.path).is_absolute() {
            return Err(AnalysisError::input(
                OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidFormat)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }
        let report = self.provider.inspect(&input, signal)?;
        if !valid_report(&report, &input) {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        }
        let evidence = evidence(&report, &input, self.provider.identity())?;
        complete_provider_evidence(evidence, signal)
    }
}

fn evidence(
    report: &GoBinary,
    input: &InspectGoBinaryInput,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let malformed = |_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT);
    let Value::Object(parameters) = serde_json::to_value(input).map_err(malformed)? else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report).map_err(malformed)?;
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report.limitations.clone();
    observation.locations = std::iter::once(EvidenceLocation::ArtifactPath {
        path: report.artifact.path.clone(),
    })
    .chain(
        report
            .build_info
            .as_ref()
            .map(|info| EvidenceLocation::FileOffsetRange {
                start: info.header_offset as u64,
                end: info.header_offset as u64 + 32,
            }),
    )
    .collect();
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: match (report.format, report.selected_slice.is_some()) {
            (GoBinaryFormat::Elf, _) => SubjectFormat::Elf,
            (GoBinaryFormat::Pe, _) => SubjectFormat::Pe,
            (GoBinaryFormat::Macho, false) => SubjectFormat::MachO,
            (GoBinaryFormat::Macho, true) => SubjectFormat::MachOUniversal,
        },
        architecture: go_architecture(&report.architecture),
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

fn valid_report(report: &GoBinary, input: &InspectGoBinaryInput) -> bool {
    let artifact_bytes = u64::from(report.artifact.bytes);
    report.artifact.path == input.path
        && artifact_bytes > 0
        && artifact_bytes <= MAX_INSPECT_GO_BINARY_FILE_BYTES
        && !report.architecture.is_empty()
        && matches!(report.bits, 32 | 64)
        && report
            .limitations
            .iter()
            .all(|limitation| !limitation.is_empty())
        && valid_selected_slice(report, input, artifact_bytes)
        && report.build_info.as_ref().is_none_or(|info| {
            valid_build_info(info, artifact_bytes, report.selected_slice.as_ref())
        })
}

fn valid_selected_slice(
    report: &GoBinary,
    input: &InspectGoBinaryInput,
    artifact_bytes: u64,
) -> bool {
    match (&report.selected_slice, input.architecture) {
        (None, None) => true,
        (Some(slice), Some(architecture)) => {
            let Ok(offset) = u64::try_from(slice.offset) else {
                return false;
            };
            let Ok(length) = u64::try_from(slice.byte_length) else {
                return false;
            };
            slice.kind == "macho-selected-image-v1"
                && slice.container == "fat"
                && report.format == GoBinaryFormat::Macho
                && length > 0
                && offset <= artifact_bytes
                && length <= artifact_bytes - offset
                && slice.cpu_type == macho_cpu_type(architecture)
                && report.architecture == macho_go_architecture(architecture)
                && report.bits == macho_bits(architecture)
                && is_lower_sha256(&slice.container_table_sha256)
        }
        _ => false,
    }
}

fn macho_go_architecture(
    architecture: rea_domain::go_binary::GoBinaryArchitecture,
) -> &'static str {
    match architecture {
        rea_domain::go_binary::GoBinaryArchitecture::X86 => "386",
        rea_domain::go_binary::GoBinaryArchitecture::X86_64 => "amd64",
        rea_domain::go_binary::GoBinaryArchitecture::Arm => "arm",
        rea_domain::go_binary::GoBinaryArchitecture::Arm64 => "arm64",
    }
}

fn macho_bits(architecture: rea_domain::go_binary::GoBinaryArchitecture) -> u8 {
    match architecture {
        rea_domain::go_binary::GoBinaryArchitecture::X86
        | rea_domain::go_binary::GoBinaryArchitecture::Arm => 32,
        rea_domain::go_binary::GoBinaryArchitecture::X86_64
        | rea_domain::go_binary::GoBinaryArchitecture::Arm64 => 64,
    }
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn macho_cpu_type(architecture: rea_domain::go_binary::GoBinaryArchitecture) -> u32 {
    match architecture {
        rea_domain::go_binary::GoBinaryArchitecture::X86 => 7,
        rea_domain::go_binary::GoBinaryArchitecture::X86_64 => 0x0100_0007,
        rea_domain::go_binary::GoBinaryArchitecture::Arm => 12,
        rea_domain::go_binary::GoBinaryArchitecture::Arm64 => 0x0100_000c,
    }
}

fn valid_build_info(
    info: &GoBuildInfo,
    artifact_bytes: u64,
    selected_slice: Option<&GoBinarySelectedSlice>,
) -> bool {
    let in_artifact = |offset: usize, bytes: usize| {
        let Ok(offset) = u64::try_from(offset) else {
            return false;
        };
        let Ok(bytes) = u64::try_from(bytes) else {
            return false;
        };
        offset <= artifact_bytes && bytes <= artifact_bytes - offset
    };
    let Some(header_end) = info.header_offset.checked_add(32) else {
        return false;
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
        offset >= slice_offset
            && offset <= slice_offset.saturating_add(slice_length)
            && bytes <= slice_offset.saturating_add(slice_length) - offset
    };
    let header_range_valid =
        in_artifact(info.header_offset, 32) && in_selected_slice(info.header_offset, 32);
    if !header_range_valid
        || !in_artifact(info.version_location.offset, info.version_location.bytes)
        || !in_artifact(info.module_location.offset, info.module_location.bytes)
        || !in_selected_slice(info.version_location.offset, info.version_location.bytes)
        || !in_selected_slice(info.module_location.offset, info.module_location.bytes)
        || info.version_location.bytes == 0
        || header_end > usize::try_from(artifact_bytes).unwrap_or(usize::MAX)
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

/// Decode canonical RFC 4648 base64 and require the decoded size to match the source range.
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

fn go_architecture(architecture: &str) -> Option<BinaryArchitecture> {
    match architecture {
        "386" => Some(BinaryArchitecture::X86),
        "amd64" => Some(BinaryArchitecture::X86_64),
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
