//! `inspect_native_exports`: caller validation, output checks, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/NativeExportsService.ts`
//! and `NativeExportsPort.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason, ResourceKind};
use rea_domain::evidence::{
    BinaryArchitecture, Confidence, Evidence, EvidenceLocation, EvidenceObservation,
    EvidenceSubjectTarget, SubjectFormat,
};
use rea_domain::native::native_exports::{
    ElfExport, ElfExportVersion, InspectNativeExportsInput, MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES,
    MAX_NATIVE_EXPORT_ROWS, NativeExportIssue, NativeExports, NativeExportsCoverage,
    NativeExportsCoverageStatus, PeExport,
};
use rea_domain::native_exports_view::{NativeExportsView, project_native_exports_view};
use rea_domain::providers::{ANALYSIS_VIEW_PROVIDER, ProviderIdentity};
use rea_native::NativeExportsProvider;
use serde_json::{Map, Value, json};

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_native_exports";

const MALFORMED_OUTPUT: &str =
    "Native export reader returned malformed output or changed artifact identity.";

#[derive(Debug)]
enum NativeExportsValidationError {
    MalformedMachineLabel,
    Memory(std::collections::TryReserveError),
}

fn native_exports_validation_error(error: NativeExportsValidationError) -> AnalysisError {
    match error {
        NativeExportsValidationError::MalformedMachineLabel => {
            AnalysisError::output(OPERATION, MALFORMED_OUTPUT)
        }
        NativeExportsValidationError::Memory(reserve_error) => AnalysisError::resource_constraint(
            OPERATION,
            ResourceKind::Memory,
            format!("Could not reserve memory to validate native export names: {reserve_error}"),
            None,
        ),
    }
}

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

/// Complete parent Evidence and its linked summary view.
#[derive(Debug, Clone, PartialEq)]
pub struct RetainedNativeExportsSummary {
    /// Complete Evidence to retain for subsequent projections.
    pub parent: Evidence,
    /// Summary Evidence linked to the parent.
    pub view: Evidence,
}

/// Project a selector over retained native-export Evidence without reopening the artifact.
///
/// # Errors
/// Returns an error for cancellation, invalid selectors or parent Evidence, or Evidence creation.
pub fn project_view(
    parent: &Evidence,
    raw_view: &Value,
    signal: &CancellationSignal,
) -> Result<Evidence, AnalysisError> {
    const VIEW_OPERATION: &str = "inspect_analysis_view";
    if signal.is_cancelled() {
        return Err(AnalysisError::cancelled(VIEW_OPERATION));
    }
    let view = NativeExportsView::parse(raw_view)?;
    let mut projection = project_native_exports_view(parent, &view)?;
    let digest = rea_domain::json::canonical_digest(&projection.result).to_string();
    let Some(result) = projection.result.as_object_mut() else {
        return Err(AnalysisError::evidence_integrity(
            "Native export projection is not an object.",
        ));
    };
    result.insert("view_digest".to_owned(), json!(digest));
    let Some(subject) = parent.subject.as_ref() else {
        return Err(AnalysisError::evidence_integrity(
            "Native export parent has no artifact subject.",
        ));
    };
    let target = EvidenceSubjectTarget {
        path: subject.local_path.clone(),
        sha256: subject.digest.sha256,
        format: subject.format,
        architecture: subject.architecture,
    };
    let parameters = Map::from_iter([
        (
            "parent_evidence_id".to_owned(),
            json!(parent.evidence_id.to_string()),
        ),
        ("view".to_owned(), view.normalized()),
    ]);
    let mut observation = EvidenceObservation::new(VIEW_OPERATION, parameters, projection.result);
    observation.predicate_type = Some("rea.analysis-view".to_owned());
    observation.confidence = match parent.confidence {
        Confidence::Inferred => Confidence::Inferred,
        Confidence::Observed | Confidence::Derived => Confidence::Derived,
    };
    observation.authority = parent.authority;
    observation.environment = parent.environment.clone();
    observation.limitations = projection.limitations;
    observation.locations = vec![EvidenceLocation::ArtifactPath {
        path: subject.local_path.clone(),
    }];
    observation.evidence_links.push(parent.evidence_id);
    let evidence = Evidence::create(
        Some(&target),
        &ANALYSIS_VIEW_PROVIDER.to_evidence_provider(),
        observation,
    )
    .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))?;
    complete_provider_evidence(evidence, signal)
}

/// Link a summary view to a retained parent without reopening the artifact.
///
/// # Errors
/// Returns an error for cancellation, projection, or Evidence creation failures.
/// On failure the complete parent is retained as the partial observation. If a
/// view was completed, the observation contains both `parent` and `view`.
pub fn summarize_retained(
    parent: Evidence,
    signal: &CancellationSignal,
) -> Result<RetainedNativeExportsSummary, AnalysisError> {
    match project_view(&parent, &json!({"kind": "summary"}), signal) {
        Ok(view) => Ok(RetainedNativeExportsSummary { parent, view }),
        Err(error) => Err(retain_parent(error, &parent)),
    }
}

fn retain_parent(mut error: AnalysisError, parent: &Evidence) -> AnalysisError {
    match serde_json::to_value(parent) {
        Ok(parent_observation) => {
            let observation = match error.partial_observation() {
                Some(view_observation) => json!({
                    "parent": parent_observation,
                    "view": view_observation,
                }),
                None => parent_observation,
            };
            error.with_partial_observation(observation)
        }
        Err(source) => {
            error.retain_secondary_failure(
                AnalysisError::evidence_integrity(format!(
                    "Native export parent could not be serialized: {source}"
                )),
                None,
            );
            error
        }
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

    /// Inspect once and return complete parent Evidence and its linked summary.
    ///
    /// # Errors
    /// Returns an error if inspection, projection, Evidence creation, or cancellation fails.
    pub fn inspect_summary(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<RetainedNativeExportsSummary, AnalysisError> {
        let parent = self.inspect(raw, signal)?;
        summarize_retained(parent, signal)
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
        {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        }
        let report_is_valid = valid_report(&report).map_err(native_exports_validation_error)?;
        if !report_is_valid {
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
    let architecture = subject_architecture(report).map_err(native_exports_validation_error)?;
    let target = EvidenceSubjectTarget {
        path: artifact.path.clone(),
        sha256: artifact.sha256,
        format: match report {
            NativeExports::Pe { .. } => SubjectFormat::Pe,
            NativeExports::Elf { .. } => SubjectFormat::Elf,
        },
        architecture,
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

fn valid_report(report: &NativeExports) -> Result<bool, NativeExportsValidationError> {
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
            let architecture_is_valid = valid_pe_architecture(architecture, *bits)?;
            Ok(architecture_is_valid
                && valid_coverage(coverage, issues, exports.len(), false)
                && valid_issues(issues, true)
                && limitations.iter().all(|limitation| !limitation.is_empty())
                && valid_pe_exports(exports, coverage, export_directory.as_ref()))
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
            let Ok(examined_entries) = usize::try_from(coverage.examined_entries) else {
                return Ok(false);
            };
            let architecture_is_valid = valid_elf_architecture(architecture, *bits)?;
            let fields_are_valid = architecture_is_valid
                && matches!(byte_order.as_str(), "little" | "big")
                && valid_coverage(coverage, issues, exports.len(), true)
                && examined_entries >= exports.len()
                && valid_issues(issues, false)
                && limitations.iter().all(|limitation| !limitation.is_empty());
            if !fields_are_valid {
                return Ok(false);
            }
            valid_elf_exports(exports).map_err(NativeExportsValidationError::Memory)
        }
    }
}

fn valid_coverage(
    coverage: &NativeExportsCoverage,
    issues: &[NativeExportIssue],
    row_count: usize,
    allows_unsupported: bool,
) -> bool {
    let Ok(reported_exports) = usize::try_from(coverage.exports) else {
        return false;
    };
    if row_count > MAX_NATIVE_EXPORT_ROWS || reported_exports != row_count {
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
    if directory.is_some_and(|export_directory| export_directory.rva == 0) {
        return false;
    }

    exports.iter().all(|export| {
        let fields_valid = export.name.as_deref().is_none_or(|name| !name.is_empty())
            && match (export.address.as_deref(), export.forwarder.as_deref()) {
                (Some(address), None) => valid_hexadecimal(address),
                (None, Some(forwarder)) => !forwarder.is_empty(),
                _ => false,
            }
            && directory.is_some_and(|export_directory| {
                export.ordinal >= u64::from(export_directory.ordinal_base)
                    && export.ordinal - u64::from(export_directory.ordinal_base)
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

fn valid_elf_exports(exports: &[ElfExport]) -> Result<bool, std::collections::TryReserveError> {
    let mut retained_text = 0usize;
    for export in exports {
        let row_fields_valid = !export.name.is_empty()
            && valid_elf_name(
                &export.name,
                export.name_bytes_base64.as_deref(),
                export.name_utf8_decodable,
            )?
            && valid_hexadecimal(&export.value)
            && valid_decimal(&export.size)
            && matches!(
                export.symbol_type.as_str(),
                "function" | "ifunc" | "object" | "tls" | "other"
            )
            && matches!(export.binding.as_str(), "global" | "weak" | "unique")
            && matches!(export.visibility.as_str(), "default" | "protected");
        if !row_fields_valid {
            return Ok(false);
        }
        let version_valid = match export.version.as_ref() {
            Some(version) => valid_elf_export_version(version)?,
            None => true,
        };
        if !version_valid
            || !add_retained_text(&mut retained_text, &export.name)
            || match export.name_bytes_base64.as_deref() {
                Some(encoded_name) => !add_retained_text(&mut retained_text, encoded_name),
                None => false,
            }
            || match export.version.as_ref() {
                Some(version) => !add_version_retained_text(&mut retained_text, version),
                None => false,
            }
        {
            return Ok(false);
        }
    }
    Ok(retained_text <= MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES)
}

fn valid_elf_export_version(
    version: &ElfExportVersion,
) -> Result<bool, std::collections::TryReserveError> {
    match version {
        ElfExportVersion::Unknown(_) => Ok(true),
        ElfExportVersion::Record(record) => {
            if !(2..=0x7fff).contains(&record.index) {
                return Ok(false);
            }
            let name_valid = match (
                record.name.as_deref(),
                record.name_utf8_decodable,
                record.name_bytes_base64.as_deref(),
            ) {
                (None, None, None) => true,
                (Some(name), Some(utf8), encoded_name) => {
                    !name.is_empty() && valid_elf_name(name, encoded_name, utf8)?
                }
                _ => false,
            };
            Ok(name_valid)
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

fn valid_elf_name(
    name: &str,
    encoded: Option<&str>,
    utf8: bool,
) -> Result<bool, std::collections::TryReserveError> {
    if name.len() > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES
        || encoded.is_some_and(|text| text.len() > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES)
    {
        return Ok(false);
    }
    match encoded {
        None => Ok(name.is_ascii() && utf8),
        Some(encoded_name) => {
            let Some(bytes) = decode_base64(encoded_name)? else {
                return Ok(false);
            };
            let (decoded_name, decoded_utf8, decoded_base64) =
                rea_domain::native::native_exports::decode_elf_export_name(&bytes);
            Ok(decoded_name == name
                && decoded_utf8 == utf8
                && decoded_base64.as_deref() == Some(encoded_name))
        }
    }
}

fn decode_base64(encoded: &str) -> Result<Option<Vec<u8>>, std::collections::TryReserveError> {
    let input = encoded.as_bytes();
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return Ok(None);
    }
    let capacity = (input.len() / 4) * 3;
    let mut decoded = Vec::new();
    decoded.try_reserve_exact(capacity)?;

    for (chunk_index, chunk) in input.as_chunks::<4>().0.iter().enumerate() {
        let final_chunk = chunk_index + 1 == input.len() / 4;
        let Some(a) = base64_digit(chunk[0]) else {
            return Ok(None);
        };
        let Some(b) = base64_digit(chunk[1]) else {
            return Ok(None);
        };
        let c_padding = chunk[2] == b'=';
        let d_padding = chunk[3] == b'=';
        let c = if c_padding {
            0
        } else {
            let Some(digit) = base64_digit(chunk[2]) else {
                return Ok(None);
            };
            digit
        };
        let d = if d_padding {
            0
        } else {
            let Some(digit) = base64_digit(chunk[3]) else {
                return Ok(None);
            };
            digit
        };
        if (c_padding && !d_padding)
            || ((c_padding || d_padding) && !final_chunk)
            || (c_padding && b & 0x0f != 0)
            || (!c_padding && d_padding && c & 0x03 != 0)
        {
            return Ok(None);
        }
        decoded.push((a << 2) | (b >> 4));
        if !c_padding {
            decoded.push((b << 4) | (c >> 2));
        }
        if !d_padding {
            decoded.push((c << 6) | d);
        }
    }
    Ok(Some(decoded))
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

fn valid_pe_architecture(
    architecture: &str,
    bits: u8,
) -> Result<bool, NativeExportsValidationError> {
    match architecture {
        "386" | "arm" => Ok(bits == 32),
        "amd64" | "arm64" => Ok(bits == 64),
        _ => {
            if !matches!(bits, 32 | 64) {
                return Ok(false);
            }
            let Some(machine_text) = architecture.strip_prefix("pe-machine-") else {
                return Ok(false);
            };
            machine_text
                .parse::<u16>()
                .map(|_| true)
                .map_err(|_parse_error| NativeExportsValidationError::MalformedMachineLabel)
        }
    }
}

fn valid_elf_architecture(
    architecture: &str,
    bits: u8,
) -> Result<bool, NativeExportsValidationError> {
    match architecture {
        "386" | "ppc" | "arm" => Ok(bits == 32),
        "amd64" | "ppc64" | "arm64" | "loongarch" => Ok(bits == 64),
        "mips" | "riscv" | "s390" => Ok(matches!(bits, 32 | 64)),
        _ => {
            if !matches!(bits, 32 | 64) {
                return Ok(false);
            }
            let Some(machine_text) = architecture.strip_prefix("elf-machine-") else {
                return Ok(false);
            };
            machine_text
                .parse::<u16>()
                .map(|_| true)
                .map_err(|_parse_error| NativeExportsValidationError::MalformedMachineLabel)
        }
    }
}

fn subject_architecture(
    report: &NativeExports,
) -> Result<Option<BinaryArchitecture>, NativeExportsValidationError> {
    match report {
        NativeExports::Pe { architecture, .. } => match architecture.as_str() {
            "386" => Ok(Some(BinaryArchitecture::X86)),
            "amd64" => Ok(Some(BinaryArchitecture::X86_64)),
            "arm" => Ok(Some(BinaryArchitecture::Arm)),
            "arm64" => Ok(Some(BinaryArchitecture::Arm64)),
            _ => architecture_from_machine_label(
                architecture,
                "pe-machine-",
                BinaryArchitecture::from_pe_machine,
            ),
        },
        NativeExports::Elf { architecture, .. } => match architecture.as_str() {
            "386" => Ok(Some(BinaryArchitecture::X86)),
            "amd64" => Ok(Some(BinaryArchitecture::X86_64)),
            "ppc" | "ppc64" => Ok(Some(BinaryArchitecture::PowerPc)),
            "arm" => Ok(Some(BinaryArchitecture::Arm)),
            "arm64" => Ok(Some(BinaryArchitecture::Arm64)),
            "mips" => Ok(Some(BinaryArchitecture::Mips)),
            "riscv" => Ok(Some(BinaryArchitecture::RiscV)),
            _ => architecture_from_machine_label(
                architecture,
                "elf-machine-",
                BinaryArchitecture::from_elf_machine,
            ),
        },
    }
}

fn architecture_from_machine_label(
    architecture: &str,
    prefix: &str,
    from_machine: fn(u16) -> Option<BinaryArchitecture>,
) -> Result<Option<BinaryArchitecture>, NativeExportsValidationError> {
    let Some(machine_text) = architecture.strip_prefix(prefix) else {
        return Ok(None);
    };
    let machine_number = machine_text
        .parse::<u16>()
        .map_err(|_parse_error| NativeExportsValidationError::MalformedMachineLabel)?;
    Ok(from_machine(machine_number))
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
