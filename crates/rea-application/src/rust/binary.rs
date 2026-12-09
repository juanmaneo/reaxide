//! `inspect_rust_binary`: caller validation, metadata checks, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/rust/RustBinaryService.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
};
use rea_domain::providers::{ProviderIdentity, RUST_BINARY_PROVIDER};
use rea_domain::rust_binary::{
    InspectRustBinaryInput, RustBinary, RustBinaryArchitecture, RustBinaryFormat,
    binary_architecture, subject_format, validate_rust_binary_report,
};
use rea_native::RustBinaryProvider;
use serde_json::Value;

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_rust_binary";

const MALFORMED_OUTPUT: &str =
    "Rust dependency reader returned malformed metadata or changed the selected artifact identity.";

/// Stable local artifact reader for Rust metadata.
pub trait RustBinaryPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Inspect the admitted artifact without executing it.
    fn inspect(
        &self,
        input: &InspectRustBinaryInput,
        signal: &CancellationSignal,
    ) -> Result<RustBinary, AnalysisError>;
}

impl RustBinaryPort for RustBinaryProvider {
    fn identity(&self) -> ProviderIdentity {
        RUST_BINARY_PROVIDER
    }

    fn inspect(
        &self,
        input: &InspectRustBinaryInput,
        signal: &CancellationSignal,
    ) -> Result<RustBinary, AnalysisError> {
        RustBinaryProvider::inspect(self, input, signal)
    }
}

/// The `inspect_rust_binary` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct RustBinaryService<P = RustBinaryProvider> {
    provider: P,
}

impl<P: RustBinaryPort> RustBinaryService<P> {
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
        let input = InspectRustBinaryInput::parse(raw)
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
    report: &RustBinary,
    input: &InspectRustBinaryInput,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let malformed = |_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT);
    let Value::Object(parameters) = serde_json::to_value(input).map_err(malformed)? else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report).map_err(malformed)?;
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report.limitations.clone();
    let mut locations = vec![EvidenceLocation::ArtifactPath {
        path: report.artifact.path.clone(),
    }];
    if let Some(metadata) = report.auditable_metadata.as_ref() {
        let start = u64::try_from(metadata.file_offset)
            .map_err(|_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
        let section_bytes = u64::try_from(metadata.section_bytes)
            .map_err(|_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
        let end = start
            .checked_add(section_bytes)
            .ok_or_else(|| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
        locations.push(EvidenceLocation::FileOffsetRange { start, end });
    }
    observation.locations = locations;
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: subject_format(report.format, report.selected_slice.is_some()),
        architecture: binary_architecture(&report.architecture),
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

fn valid_report(report: &RustBinary, input: &InspectRustBinaryInput) -> bool {
    report.artifact.path == input.path
        && validate_rust_binary_report(report)
        && match (report.selected_slice.as_ref(), input.architecture) {
            (None, None) => true,
            (Some(slice), Some(architecture)) => {
                slice.cpu_type == macho_cpu_type(architecture)
                    && report.architecture == macho_architecture(architecture)
                    && report.bits == macho_bits(architecture)
                    && report.format == RustBinaryFormat::Macho
                    && selected_slice_contains_report_ranges(
                        report,
                        slice.offset,
                        slice.byte_length,
                    )
            }
            _ => false,
        }
}

fn selected_slice_contains_report_ranges(
    report: &RustBinary,
    offset: usize,
    length: usize,
) -> bool {
    let Some(end) = offset.checked_add(length) else {
        return false;
    };
    let contains = |range_offset: usize, range_length: usize| {
        range_offset >= offset
            && range_offset
                .checked_add(range_length)
                .is_some_and(|range_end| range_end <= end)
    };
    report
        .auditable_metadata
        .as_ref()
        .is_none_or(|metadata| contains(metadata.file_offset, metadata.section_bytes))
        && report.rustc_commit.as_ref().is_none_or(|commit| {
            commit
                .hashes
                .iter()
                .all(|hash| contains(hash.file_offset, 48))
        })
}

fn macho_architecture(architecture: RustBinaryArchitecture) -> &'static str {
    match architecture {
        RustBinaryArchitecture::X86 => "386",
        RustBinaryArchitecture::X86_64 => "amd64",
        RustBinaryArchitecture::Arm => "arm",
        RustBinaryArchitecture::Arm64 => "arm64",
    }
}

fn macho_bits(architecture: RustBinaryArchitecture) -> u8 {
    match architecture {
        RustBinaryArchitecture::X86 | RustBinaryArchitecture::Arm => 32,
        RustBinaryArchitecture::X86_64 | RustBinaryArchitecture::Arm64 => 64,
    }
}

fn macho_cpu_type(architecture: RustBinaryArchitecture) -> u32 {
    match architecture {
        RustBinaryArchitecture::X86 => 7,
        RustBinaryArchitecture::X86_64 => 0x0100_0007,
        RustBinaryArchitecture::Arm => 12,
        RustBinaryArchitecture::Arm64 => 0x0100_000c,
    }
}
