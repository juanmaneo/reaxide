//! `inspect_pe_load_config`: strict input, output validation, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/PeLoadConfigService.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    BinaryArchitecture, Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::native::pe_load_config::{
    InspectPeLoadConfigInput, PeLoadConfig, PeLoadConfigDirectoryLocation, PeLoadConfigRange,
};
use rea_domain::providers::ProviderIdentity;
use rea_native::pe::PeLoadConfigProvider;
use serde_json::Value;

use crate::evidence::{checked_machine_architecture, complete_provider_evidence};

/// Public operation name.
pub const OPERATION: &str = "inspect_pe_load_config";
const MALFORMED_OUTPUT: &str =
    "PE TLS/load-config provider returned malformed output or changed artifact identity.";

/// Stable read and PE TLS/load-config decoding, independent of a disassembler session.
pub trait PeLoadConfigPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;
    /// Decode TLS and load-config directories of the admitted input.
    fn inspect(
        &self,
        input: &InspectPeLoadConfigInput,
        signal: &CancellationSignal,
    ) -> Result<PeLoadConfig, AnalysisError>;
}
impl PeLoadConfigPort for PeLoadConfigProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }
    fn inspect(
        &self,
        input: &InspectPeLoadConfigInput,
        signal: &CancellationSignal,
    ) -> Result<PeLoadConfig, AnalysisError> {
        PeLoadConfigProvider::inspect(self, input, signal)
    }
}

/// The `inspect_pe_load_config` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct PeLoadConfigService<P = PeLoadConfigProvider> {
    provider: P,
}
impl<P: PeLoadConfigPort> PeLoadConfigService<P> {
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
        let input = InspectPeLoadConfigInput::parse(raw)
            .map_err(|issues| AnalysisError::input(OPERATION, issues))?;
        if !Path::new(&input.path).is_absolute() {
            return Err(AnalysisError::input(
                OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidFormat)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }
        let report = self.provider.inspect(&input, signal)?;
        if report.artifact.path != input.path || !valid_report(&report, &input) {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        }
        let parameters_value = serde_json::to_value(&input)
            .map_err(|_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
        let Value::Object(parameters) = parameters_value else {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        };
        let result = serde_json::to_value(&report)
            .map_err(|_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
        let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
        observation.limitations = report.limitations.clone();
        observation.locations = std::iter::once(EvidenceLocation::ArtifactPath {
            path: report.artifact.path.clone(),
        })
        .chain(directory_range(
            report.tls.as_ref().map(|tls| &tls.directory),
        ))
        .chain(directory_range(
            report.load_config.as_ref().map(|config| &config.directory),
        ))
        .chain(structure_range(
            report
                .load_config
                .as_ref()
                .map(|config| &config.structure_location),
        ))
        .chain(
            report
                .tls
                .iter()
                .flat_map(|tls| tls.callback_array_locations.iter())
                .map(file_range),
        )
        .collect();
        let target = EvidenceSubjectTarget {
            path: report.artifact.path.clone(),
            sha256: report.artifact.sha256,
            format: SubjectFormat::Pe,
            architecture: checked_machine_architecture(
                report.machine,
                BinaryArchitecture::from_pe_machine,
                OPERATION,
                MALFORMED_OUTPUT,
            )?,
        };
        let evidence = Evidence::create(
            Some(&target),
            &self.provider.identity().to_evidence_provider(),
            observation,
        )
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))?;
        complete_provider_evidence(evidence, signal)
    }
}

fn file_range(range: &PeLoadConfigRange) -> EvidenceLocation {
    EvidenceLocation::FileOffsetRange {
        start: u64::from(range.offset),
        end: u64::from(range.offset) + u64::from(range.bytes),
    }
}
fn directory_range(
    directory_location: Option<&PeLoadConfigDirectoryLocation>,
) -> Option<EvidenceLocation> {
    directory_location.map(|location| EvidenceLocation::FileOffsetRange {
        start: u64::from(location.file_offset),
        end: u64::from(location.file_offset) + u64::from(location.size),
    })
}
fn structure_range(structure_location: Option<&PeLoadConfigRange>) -> Option<EvidenceLocation> {
    structure_location
        .filter(|location| location.bytes != 0)
        .map(file_range)
}
fn valid_report(report: &PeLoadConfig, input: &InspectPeLoadConfigInput) -> bool {
    let bytes = report.artifact.bytes;
    let in_bounds = |offset: u32, length: u32| offset <= bytes && length <= bytes - offset;
    let callback_count = report.tls.as_ref().map_or(0, |tls| tls.callbacks.len());
    let Ok(examined_callbacks) = usize::try_from(report.examined_callbacks) else {
        return false;
    };
    let directories_fit = report
        .tls
        .as_ref()
        .is_none_or(|tls| in_bounds(tls.directory.file_offset, tls.directory.size))
        && report
            .load_config
            .as_ref()
            .is_none_or(|config| in_bounds(config.directory.file_offset, config.directory.size));
    let structure_fit = report.load_config.as_ref().is_none_or(|config| {
        config.structure_location.offset == config.directory.file_offset
            && config.structure_location.bytes == config.size
            && in_bounds(
                config.structure_location.offset,
                config.structure_location.bytes,
            )
    });
    let callback_ranges_fit = report.tls.as_ref().is_none_or(|tls| {
        tls.callback_array_locations
            .iter()
            .all(|range| in_bounds(range.offset, range.bytes))
            && tls
                .callbacks
                .iter()
                .all(|callback| callback.file_offset.is_none_or(|offset| offset < bytes))
    });
    u64::from(bytes) <= input.max_file_bytes
        && examined_callbacks == callback_count
        && u64::from(report.examined_callbacks) <= input.max_callbacks
        && report.bits
            == if report.format == "pe32" {
                32
            } else if report.format == "pe32-plus" {
                64
            } else {
                return false;
            }
        && directories_fit
        && structure_fit
        && callback_ranges_fit
}
