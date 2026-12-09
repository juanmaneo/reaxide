//! `inspect_erlang_beam`: caller validation, output checks, and Evidence
//! provenance shared by the CLI and MCP adapters.
//!
//! Upstream reference: `upstream:src/application/erlang/BeamService.ts` and
//! `upstream:src/application/erlang/BeamPort.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::erlang::beam::{ErlangBeam, InspectErlangBeamInput};
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget, SubjectFormat,
};
use rea_domain::native::elf::ElfFileRange;
use rea_domain::providers::ProviderIdentity;
use rea_native::erlang::BeamProvider;
use serde_json::Value;

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_erlang_beam";

const MALFORMED_OUTPUT: &str =
    "BEAM provider returned malformed output or changed artifact identity.";

/// Stable read and BEAM container decoding, independent of a disassembler
/// session.
pub trait BeamPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Decode the BEAM container of the admitted input.
    fn inspect(
        &self,
        input: &InspectErlangBeamInput,
        signal: &CancellationSignal,
    ) -> Result<ErlangBeam, AnalysisError>;
}

impl BeamPort for BeamProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }

    fn inspect(
        &self,
        input: &InspectErlangBeamInput,
        signal: &CancellationSignal,
    ) -> Result<ErlangBeam, AnalysisError> {
        BeamProvider::inspect(self, input, signal)
    }
}

/// The `inspect_erlang_beam` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct BeamService<P = BeamProvider> {
    provider: P,
}

impl<P: BeamPort> BeamService<P> {
    /// A service over `provider`.
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Validate raw caller arguments, run the provider, and record Evidence.
    ///
    /// `raw` of `None` means the caller supplied no arguments.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectErlangBeamInput::parse(raw)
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
        let evidence = evidence(&report, &input, self.provider.identity())?;
        complete_provider_evidence(evidence, signal)
    }
}

fn evidence(
    report: &ErlangBeam,
    input: &InspectErlangBeamInput,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let malformed = |_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT);
    let Value::Object(parameters) = serde_json::to_value(input).map_err(malformed)? else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report).map_err(malformed)?;
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report.limitations.clone();
    let form_start = u64::from(report.form.location.offset);
    observation.locations = vec![
        EvidenceLocation::ArtifactPath {
            path: report.artifact.path.clone(),
        },
        EvidenceLocation::FileOffsetRange {
            start: form_start,
            end: form_start + u64::from(report.form.location.bytes),
        },
    ];
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: SubjectFormat::File,
        architecture: None,
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

/// Counts and ranges stay within the admitted budgets and artifact.
fn valid_report(report: &ErlangBeam, input: &InspectErlangBeamInput) -> bool {
    let artifact_bytes = report.artifact.bytes;
    let inside = |range: &ElfFileRange| {
        range.bytes <= artifact_bytes && range.offset <= artifact_bytes - range.bytes
    };
    let atoms_within_budget = match report.atoms.as_ref() {
        None => true,
        Some(atoms) => match u64::try_from(atoms.len()) {
            Ok(atom_count) => atom_count <= input.max_atoms,
            Err(_) => false,
        },
    };
    let Ok(chunk_count) = u64::try_from(report.chunks.len()) else {
        return false;
    };
    u64::from(artifact_bytes) <= input.max_file_bytes
        && u64::from(report.coverage.examined_chunks) <= input.max_chunks
        && chunk_count <= input.max_chunks
        && u64::from(report.coverage.atoms) <= input.max_atoms
        && atoms_within_budget
        && inside(&report.form.location)
        && report
            .code
            .as_ref()
            .is_none_or(|code| inside(&code.instructions))
        && report
            .chunks
            .iter()
            .all(|chunk| inside(&chunk.location) && inside(&chunk.payload.location))
}
