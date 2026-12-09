//! `inspect_electron_fuses`: strict input, report validation, and Evidence.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    BinaryArchitecture, Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::native::electron_fuses::ELECTRON_FUSE_SENTINEL;
use rea_domain::native::electron_fuses::{
    ElectronFuseReport, FuseFormat, InspectElectronFusesInput, validate_report,
};
use rea_domain::providers::ProviderIdentity;
use rea_native::ElectronFuseProvider;
use serde_json::Value;

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_electron_fuses";
const MALFORMED_OUTPUT: &str =
    "Electron fuse reader returned malformed output or changed artifact identity.";

/// Provider boundary shared by CLI and MCP workflows.
pub trait ElectronFusePort {
    /// Provider identity recorded in Evidence.
    fn identity(&self) -> ProviderIdentity;
    /// Inspect the selected artifact.
    fn inspect(
        &self,
        input: &InspectElectronFusesInput,
        signal: &CancellationSignal,
    ) -> Result<ElectronFuseReport, AnalysisError>;
}

impl ElectronFusePort for ElectronFuseProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }
    fn inspect(
        &self,
        input: &InspectElectronFusesInput,
        signal: &CancellationSignal,
    ) -> Result<ElectronFuseReport, AnalysisError> {
        ElectronFuseProvider::inspect(self, input, signal)
    }
}

/// Application workflow for one selected Electron executable or app bundle.
#[derive(Debug, Clone, Default)]
pub struct ElectronFuseService<P = ElectronFuseProvider> {
    provider: P,
}

impl<P: ElectronFusePort> ElectronFuseService<P> {
    /// Create a service over `provider`.
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Validate raw caller arguments, inspect, and bind the report to Evidence.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectElectronFusesInput::parse(raw)
            .map_err(|issues| AnalysisError::input(OPERATION, issues))?;
        if !Path::new(&input.path).is_absolute() {
            return Err(AnalysisError::input(
                OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidFormat)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }
        let report = self.provider.inspect(&input, signal)?;
        if report.artifact.selected_path != input.path || !valid_report(&report) {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        }
        let evidence = build_evidence(&input, &report, self.provider.identity())?;
        complete_provider_evidence(evidence, signal)
    }
}

fn valid_report(report: &ElectronFuseReport) -> bool {
    if validate_report(report).is_err()
        || report.artifact.resolved_path.is_empty()
        || report.artifact.selected_path.is_empty()
    {
        return false;
    }
    let Ok(sentinel_length) = u64::try_from(ELECTRON_FUSE_SENTINEL.len()) else {
        return false;
    };
    report.slices.iter().all(|slice| {
        slice.sentinels.iter().all(|wire| {
            wire.sentinel_offset
                .checked_add(sentinel_length)
                .is_some_and(|end| end <= report.artifact.bytes)
        })
    })
}

fn build_evidence(
    input: &InspectElectronFusesInput,
    report: &ElectronFuseReport,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let malformed = |_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT);
    let Value::Object(parameters) = serde_json::to_value(input).map_err(malformed)? else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report).map_err(malformed)?;
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report.limitations.clone();
    observation.locations = vec![EvidenceLocation::ArtifactPath {
        path: report.artifact.resolved_path.clone(),
    }];
    let architecture = report
        .slices
        .iter()
        .find_map(|slice| slice.architecture.as_deref().and_then(parse_architecture));
    let subject = EvidenceSubjectTarget {
        path: report.artifact.resolved_path.clone(),
        sha256: report.artifact.sha256,
        format: subject_format(report.artifact.format),
        architecture,
    };
    Evidence::create(
        Some(&subject),
        &provider.to_evidence_provider(),
        observation,
    )
    .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

fn subject_format(format: FuseFormat) -> SubjectFormat {
    match format {
        FuseFormat::MachO | FuseFormat::MachOUniversal => SubjectFormat::MachO,
        FuseFormat::Pe => SubjectFormat::Pe,
        FuseFormat::Elf => SubjectFormat::Elf,
    }
}

fn parse_architecture(value: &str) -> Option<BinaryArchitecture> {
    match value {
        "x86" => Some(BinaryArchitecture::X86),
        "x86_64" => Some(BinaryArchitecture::X86_64),
        "arm" => Some(BinaryArchitecture::Arm),
        "arm64" => Some(BinaryArchitecture::Arm64),
        "arm64_32" => Some(BinaryArchitecture::Arm64_32),
        "mips" => Some(BinaryArchitecture::Mips),
        "powerpc" => Some(BinaryArchitecture::PowerPc),
        "riscv" => Some(BinaryArchitecture::RiscV),
        _ => None,
    }
}
