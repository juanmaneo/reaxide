//! `inspect_go_binary`: caller validation, metadata checks, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/go/GoBinaryService.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
};
use rea_domain::go_binary::{
    GoBinary, GoBinaryArchitecture, InspectGoBinaryInput, binary_architecture, subject_format,
    validate_go_binary_report,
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
    let mut locations = vec![EvidenceLocation::ArtifactPath {
        path: report.artifact.path.clone(),
    }];
    if let Some(info) = report.build_info.as_ref() {
        let start = u64::try_from(info.header_offset)
            .map_err(|_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
        let end = start
            .checked_add(32)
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

fn valid_report(report: &GoBinary, input: &InspectGoBinaryInput) -> bool {
    report.artifact.path == input.path
        && validate_go_binary_report(report)
        && match (&report.selected_slice, input.architecture) {
            (None, None) => true,
            (Some(slice), Some(architecture)) => {
                slice.cpu_type == macho_cpu_type(architecture)
                    && report.architecture == macho_go_architecture(architecture)
                    && report.bits == macho_bits(architecture)
            }
            _ => false,
        }
}

fn macho_go_architecture(architecture: GoBinaryArchitecture) -> &'static str {
    match architecture {
        GoBinaryArchitecture::X86 => "386",
        GoBinaryArchitecture::X86_64 => "amd64",
        GoBinaryArchitecture::Arm => "arm",
        GoBinaryArchitecture::Arm64 => "arm64",
    }
}

fn macho_bits(architecture: GoBinaryArchitecture) -> u8 {
    match architecture {
        GoBinaryArchitecture::X86 | GoBinaryArchitecture::Arm => 32,
        GoBinaryArchitecture::X86_64 | GoBinaryArchitecture::Arm64 => 64,
    }
}

fn macho_cpu_type(architecture: GoBinaryArchitecture) -> u32 {
    match architecture {
        GoBinaryArchitecture::X86 => 7,
        GoBinaryArchitecture::X86_64 => 0x0100_0007,
        GoBinaryArchitecture::Arm => 12,
        GoBinaryArchitecture::Arm64 => 0x0100_000c,
    }
}
