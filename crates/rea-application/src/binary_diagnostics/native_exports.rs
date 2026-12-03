//! `inspect_native_exports`: caller validation, output checks, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/NativeExportsService.ts`
//! and `NativeExportsPort.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    BinaryArchitecture, Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::native::native_exports::{
    ElfExport, ElfExportVersion, InspectNativeExportsInput, MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES,
    MAX_NATIVE_EXPORT_ROWS, NativeExportIssue, NativeExports, NativeExportsCoverage,
    NativeExportsCoverageStatus, PeExport,
};
use rea_domain::providers::ProviderIdentity;
use rea_native::NativeExportsProvider;
use serde_json::Value;

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_native_exports";

const MALFORMED_OUTPUT: &str =
    "Native export reader returned malformed output or changed artifact identity.";

/// Stable read and export-table decoding, independent of an active engine session.
pub trait NativeExportsPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Decode the export tables of the admitted input.
    fn inspect(
        &self,
        input: &InspectNativeExportsInput,
        signal: &CancellationSignal,
    ) -> Result<NativeExports, AnalysisError>;
}

impl NativeExportsPort for NativeExportsProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }

    fn inspect(
        &self,
        input: &InspectNativeExportsInput,
        signal: &CancellationSignal,
    ) -> Result<NativeExports, AnalysisError> {
        NativeExportsProvider::inspect(self, input, signal)
    }
}

/// The `inspect_native_exports` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct NativeExportsService<P = NativeExportsProvider> {
    provider: P,
}

impl<P: NativeExportsPort> NativeExportsService<P> {
    /// A service over `provider`.
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Validate caller arguments, run the provider, and record Evidence.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectNativeExportsInput::parse(raw)
            .map_err(|issues| AnalysisError::input(OPERATION, issues))?;
        if !Path::new(&input.path).is_absolute() {
            return Err(AnalysisError::input(
                OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidFormat)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }

        let report = self.provider.inspect(&input, signal)?;
        if report_artifact_path(&report) != input.path
            || report_artifact_bytes(&report) > input.max_file_bytes
            || !valid_report(&report)
        {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        }

        let evidence = evidence(&report, &input, self.provider.identity())?;
        complete_provider_evidence(evidence, signal)
    }
}

fn evidence(
    report: &NativeExports,
    input: &InspectNativeExportsInput,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let malformed = |_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT);
    let Value::Object(parameters) = serde_json::to_value(input).map_err(malformed)? else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report).map_err(malformed)?;
    let artifact = report_artifact(report);
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report_limitations(report).to_vec();
    observation.locations = vec![EvidenceLocation::ArtifactPath {
        path: artifact.path.clone(),
    }];
    let target = EvidenceSubjectTarget {
        path: artifact.path.clone(),
        sha256: artifact.sha256,
        format: match report {
            NativeExports::Pe { .. } => SubjectFormat::Pe,
            NativeExports::Elf { .. } => SubjectFormat::Elf,
        },
        architecture: subject_architecture(report),
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

fn valid_report(report: &NativeExports) -> bool {
    match report {
        NativeExports::Pe {
            architecture,
            bits,
            export_directory,
            exports,
            coverage,
            issues,
            limitations,
            ..
        } => {
            valid_pe_architecture(architecture, *bits)
                && valid_coverage(coverage, issues, exports.len(), false)
                && valid_issues(issues, true)
                && limitations.iter().all(|limitation| !limitation.is_empty())
                && valid_pe_exports(exports, coverage, export_directory.as_ref())
        }
        NativeExports::Elf {
            architecture,
            bits,
            byte_order,
            exports,
            coverage,
            issues,
            limitations,
            ..
        } => {
            valid_elf_architecture(architecture, *bits)
                && matches!(byte_order.as_str(), "little" | "big")
                && valid_coverage(coverage, issues, exports.len(), true)
                && usize::try_from(coverage.examined_entries)
                    .is_ok_and(|examined| examined >= exports.len())
                && valid_issues(issues, false)
                && limitations.iter().all(|limitation| !limitation.is_empty())
                && valid_elf_exports(exports)
        }
    }
}

fn valid_coverage(
    coverage: &NativeExportsCoverage,
    issues: &[NativeExportIssue],
    row_count: usize,
    allows_unsupported: bool,
) -> bool {
    if row_count > MAX_NATIVE_EXPORT_ROWS
        || usize::try_from(coverage.exports).ok() != Some(row_count)
    {
        return false;
    }
    match coverage.status {
        NativeExportsCoverageStatus::Complete => issues.is_empty() && coverage.reason.is_none(),
        NativeExportsCoverageStatus::Partial => {
            !issues.is_empty()
                && coverage
                    .reason
                    .as_deref()
                    .is_some_and(|reason| !reason.is_empty())
        }
        NativeExportsCoverageStatus::Unsupported => {
            allows_unsupported
                && issues.is_empty()
                && row_count == 0
                && coverage.examined_entries == 0
                && coverage
                    .reason
                    .as_deref()
                    .is_some_and(|reason| !reason.is_empty())
        }
    }
}

fn valid_issues(issues: &[NativeExportIssue], pe: bool) -> bool {
    issues.iter().all(|issue| {
        let known_code = match issue.code.as_str() {
            "malformed_entry" | "name_unreadable" => true,
            "version_unresolved" => !pe,
            "table_unavailable" => true,
            _ => false,
        };
        known_code
            && !issue.message.is_empty()
            && issue
                .location
                .as_deref()
                .is_none_or(|location| !location.is_empty())
    })
}

fn valid_pe_exports(
    exports: &[PeExport],
    coverage: &NativeExportsCoverage,
    directory: Option<&rea_domain::native::native_exports::PeExportDirectory>,
) -> bool {
    let mut retained_text = 0usize;
    if directory.is_none()
        && (!exports.is_empty()
            || coverage.examined_entries != 0
            || !matches!(coverage.status, NativeExportsCoverageStatus::Complete))
    {
        return false;
    }
    if directory.is_some_and(|directory| directory.rva == 0) {
        return false;
    }

    exports.iter().all(|export| {
        let fields_valid = export.name.as_deref().is_none_or(|name| !name.is_empty())
            && match (export.address.as_deref(), export.forwarder.as_deref()) {
                (Some(address), None) => valid_hexadecimal(address),
                (None, Some(forwarder)) => !forwarder.is_empty(),
                _ => false,
            }
            && directory.is_some_and(|directory| {
                export.ordinal >= u64::from(directory.ordinal_base)
                    && export.ordinal - u64::from(directory.ordinal_base)
                        < u64::from(coverage.examined_entries)
            });
        fields_valid
            && export
                .name
                .as_deref()
                .is_none_or(|name| add_retained_text(&mut retained_text, name))
            && export
                .forwarder
                .as_deref()
                .is_none_or(|forwarder| add_retained_text(&mut retained_text, forwarder))
    }) && retained_text <= MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES
}

fn valid_elf_exports(exports: &[ElfExport]) -> bool {
    let mut retained_text = 0usize;
    exports.iter().all(|export| {
        let row_valid = !export.name.is_empty()
            && valid_elf_name(
                &export.name,
                export.name_bytes_base64.as_deref(),
                export.name_utf8_decodable,
            )
            && valid_hexadecimal(&export.value)
            && valid_decimal(&export.size)
            && matches!(
                export.symbol_type.as_str(),
                "function" | "ifunc" | "object" | "tls" | "other"
            )
            && matches!(export.binding.as_str(), "global" | "weak" | "unique")
            && matches!(export.visibility.as_str(), "default" | "protected")
            && export.version.as_ref().is_none_or(valid_elf_export_version);
        row_valid
            && add_retained_text(&mut retained_text, &export.name)
            && export
                .name_bytes_base64
                .as_deref()
                .is_none_or(|text| add_retained_text(&mut retained_text, text))
            && export
                .version
                .as_ref()
                .is_none_or(|version| add_version_retained_text(&mut retained_text, version))
    }) && retained_text <= MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES
}

fn valid_elf_export_version(version: &ElfExportVersion) -> bool {
    match version {
        ElfExportVersion::Unknown(_) => true,
        ElfExportVersion::Record(record) => {
            (2..=0x7fff).contains(&record.index)
                && match (
                    record.name.as_deref(),
                    record.name_utf8_decodable,
                    record.name_bytes_base64.as_deref(),
                ) {
                    (None, None, None) => true,
                    (Some(name), Some(utf8), encoded) => {
                        !name.is_empty() && valid_elf_name(name, encoded, utf8)
                    }
                    _ => false,
                }
        }
    }
}

fn add_version_retained_text(total: &mut usize, version: &ElfExportVersion) -> bool {
    let ElfExportVersion::Record(record) = version else {
        return true;
    };
    record
        .name
        .as_deref()
        .is_none_or(|name| add_retained_text(total, name))
        && record
            .name_bytes_base64
            .as_deref()
            .is_none_or(|text| add_retained_text(total, text))
}

fn valid_elf_name(name: &str, encoded: Option<&str>, utf8: bool) -> bool {
    if name.len() > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES
        || encoded.is_some_and(|text| text.len() > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES)
    {
        return false;
    }
    match encoded {
        None => name.is_ascii() && utf8,
        Some(encoded) => decode_base64(encoded).is_some_and(|bytes| {
            let (decoded_name, decoded_utf8, decoded_base64) =
                rea_domain::native::native_exports::decode_elf_export_name(&bytes);
            decoded_name == name
                && decoded_utf8 == utf8
                && decoded_base64.as_deref() == Some(encoded)
        }),
    }
}

fn decode_base64(encoded: &str) -> Option<Vec<u8>> {
    let input = encoded.as_bytes();
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }
    let capacity = input.len().checked_div(4)?.checked_mul(3)?;
    let mut decoded = Vec::new();
    decoded.try_reserve_exact(capacity).ok()?;

    for (chunk_index, chunk) in input.as_chunks::<4>().0.iter().enumerate() {
        let final_chunk = chunk_index + 1 == input.len() / 4;
        let a = base64_digit(chunk[0])?;
        let b = base64_digit(chunk[1])?;
        let c_padding = chunk[2] == b'=';
        let d_padding = chunk[3] == b'=';
        let c = if c_padding {
            0
        } else {
            base64_digit(chunk[2])?
        };
        let d = if d_padding {
            0
        } else {
            base64_digit(chunk[3])?
        };
        if (c_padding && !d_padding)
            || ((c_padding || d_padding) && !final_chunk)
            || (c_padding && b & 0x0f != 0)
            || (!c_padding && d_padding && c & 0x03 != 0)
        {
            return None;
        }
        decoded.push((a << 2) | (b >> 4));
        if !c_padding {
            decoded.push((b << 4) | (c >> 2));
        }
        if !d_padding {
            decoded.push((c << 6) | d);
        }
    }
    Some(decoded)
}

fn base64_digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn add_retained_text(total: &mut usize, value: &str) -> bool {
    let Some(next) = total.checked_add(value.len()) else {
        return false;
    };
    if next > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES {
        return false;
    }
    *total = next;
    true
}

fn valid_hexadecimal(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(|digits| {
        !digits.is_empty()
            && digits
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn valid_decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn valid_pe_architecture(architecture: &str, bits: u8) -> bool {
    match architecture {
        "386" | "arm" => bits == 32,
        "amd64" | "arm64" => bits == 64,
        _ => {
            matches!(bits, 32 | 64)
                && architecture
                    .strip_prefix("pe-machine-")
                    .and_then(|machine| machine.parse::<u16>().ok())
                    .is_some()
        }
    }
}

fn valid_elf_architecture(architecture: &str, bits: u8) -> bool {
    match architecture {
        "386" | "ppc" | "arm" => bits == 32,
        "amd64" | "ppc64" | "arm64" | "loongarch" => bits == 64,
        "mips" | "riscv" | "s390" => matches!(bits, 32 | 64),
        _ => {
            matches!(bits, 32 | 64)
                && architecture
                    .strip_prefix("elf-machine-")
                    .and_then(|machine| machine.parse::<u16>().ok())
                    .is_some()
        }
    }
}

fn subject_architecture(report: &NativeExports) -> Option<BinaryArchitecture> {
    match report {
        NativeExports::Pe { architecture, .. } => match architecture.as_str() {
            "386" => Some(BinaryArchitecture::X86),
            "amd64" => Some(BinaryArchitecture::X86_64),
            "arm" => Some(BinaryArchitecture::Arm),
            "arm64" => Some(BinaryArchitecture::Arm64),
            _ => architecture
                .strip_prefix("pe-machine-")
                .and_then(|machine| machine.parse::<u16>().ok())
                .and_then(BinaryArchitecture::from_pe_machine),
        },
        NativeExports::Elf { architecture, .. } => match architecture.as_str() {
            "386" => Some(BinaryArchitecture::X86),
            "amd64" => Some(BinaryArchitecture::X86_64),
            "ppc" | "ppc64" => Some(BinaryArchitecture::PowerPc),
            "arm" => Some(BinaryArchitecture::Arm),
            "arm64" => Some(BinaryArchitecture::Arm64),
            "mips" => Some(BinaryArchitecture::Mips),
            "riscv" => Some(BinaryArchitecture::RiscV),
            _ => architecture
                .strip_prefix("elf-machine-")
                .and_then(|machine| machine.parse::<u16>().ok())
                .and_then(BinaryArchitecture::from_elf_machine),
        },
    }
}

fn report_artifact(report: &NativeExports) -> &rea_domain::native::elf::InspectedArtifact {
    match report {
        NativeExports::Pe { artifact, .. } | NativeExports::Elf { artifact, .. } => artifact,
    }
}

fn report_artifact_path(report: &NativeExports) -> &str {
    &report_artifact(report).path
}

fn report_artifact_bytes(report: &NativeExports) -> u64 {
    u64::from(report_artifact(report).bytes)
}

fn report_limitations(report: &NativeExports) -> &[String] {
    match report {
        NativeExports::Pe { limitations, .. } | NativeExports::Elf { limitations, .. } => {
            limitations
        }
    }
}
