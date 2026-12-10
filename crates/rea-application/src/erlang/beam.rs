//! `inspect_erlang_beam`: caller validation, output checks, and Evidence
//! provenance shared by the CLI and MCP adapters.
//!
//! Upstream reference: `upstream:src/application/erlang/BeamService.ts` and
//! `upstream:src/application/erlang/BeamPort.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::erlang::beam::{ErlangBeam, InspectErlangBeamInput};
use rea_domain::erlang_beam_view::{ErlangBeamView, project_erlang_beam_view};
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Confidence, Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::json::canonical_digest;
use rea_domain::native::elf::ElfFileRange;
use rea_domain::providers::{ANALYSIS_VIEW_PROVIDER, ProviderIdentity};
use rea_native::erlang::BeamProvider;
use serde_json::{Map, Value, json};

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

/// Complete parent Evidence and its linked summary view.
#[derive(Debug, Clone, PartialEq)]
pub struct RetainedBeamSummary {
    /// Complete Evidence to retain for subsequent projections.
    pub parent: Evidence,
    /// Summary Evidence linked to the parent.
    pub view: Evidence,
}

/// Project a selector over retained BEAM Evidence without reopening the artifact.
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
    let view = ErlangBeamView::parse(raw_view)?;
    let mut projection = project_erlang_beam_view(parent, &view)?;
    let digest = canonical_digest(&projection.result).to_string();
    let Some(result) = projection.result.as_object_mut() else {
        return Err(AnalysisError::evidence_integrity(
            "BEAM projection is not an object.",
        ));
    };
    result.insert("view_digest".to_owned(), json!(digest));
    let Some(subject) = parent.subject.as_ref() else {
        return Err(AnalysisError::evidence_integrity(
            "BEAM parent has no artifact subject.",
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
) -> Result<RetainedBeamSummary, AnalysisError> {
    match project_view(&parent, &json!({"kind": "summary"}), signal) {
        Ok(view) => Ok(RetainedBeamSummary { parent, view }),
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
                    "BEAM parent could not be serialized: {source}"
                )),
                None,
            );
            error
        }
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

    /// Inspect once and return complete parent Evidence and its linked summary.
    ///
    /// # Errors
    /// Returns an error if inspection, projection, Evidence creation, or cancellation fails.
    pub fn inspect_summary(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<RetainedBeamSummary, AnalysisError> {
        let parent = self.inspect(raw, signal)?;
        summarize_retained(parent, signal)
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
