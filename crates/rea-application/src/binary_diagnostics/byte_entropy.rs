//! `inspect_byte_entropy`: caller validation, output checks, and Evidence
//! provenance shared by the CLI and MCP adapters.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/ByteEntropyService.ts`
//! and `upstream:src/domain/native/byteEntropy.ts`.

use std::path::Path;

use rea_domain::byte_entropy_view::{ByteEntropySummaryProjection, project_byte_entropy_summary};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Confidence, Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::native::byte_entropy::{
    ByteEntropy, InspectByteEntropyInput, validate_byte_entropy_report,
};
use rea_domain::providers::{ANALYSIS_VIEW_PROVIDER, ProviderIdentity};
use rea_native::byte_entropy::ByteEntropyProvider;
use serde_json::{Map, Value, json};

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_byte_entropy";

const MALFORMED_OUTPUT: &str =
    "Byte-entropy provider returned malformed output or changed artifact identity.";

/// Stable read and byte-entropy profiling, independent of a disassembler session.
pub trait ByteEntropyPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Profile the admitted input.
    fn inspect(
        &self,
        input: &InspectByteEntropyInput,
        signal: &CancellationSignal,
    ) -> Result<ByteEntropy, AnalysisError>;
}

impl ByteEntropyPort for ByteEntropyProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }

    fn inspect(
        &self,
        input: &InspectByteEntropyInput,
        signal: &CancellationSignal,
    ) -> Result<ByteEntropy, AnalysisError> {
        ByteEntropyProvider::inspect(self, input, signal)
    }
}

/// Complete parent Evidence and its compact, retained summary view.
#[derive(Debug, Clone, PartialEq)]
pub struct RetainedByteEntropySummary {
    /// Full byte-entropy Evidence retained for later same-session views.
    pub parent: Evidence,
    /// Summary Evidence linked to `parent`.
    pub view: Evidence,
}

/// The `inspect_byte_entropy` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct ByteEntropyService<P = ByteEntropyProvider> {
    provider: P,
}

impl<P: ByteEntropyPort> ByteEntropyService<P> {
    /// A service over `provider`.
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Validate raw caller arguments, run the provider, and record complete Evidence.
    ///
    /// `raw` of `None` means the caller supplied no arguments.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        self.inspect_report(raw, signal)
            .map(|(complete_evidence, _report)| complete_evidence)
    }

    /// Inspect once and return the complete parent plus its compact summary view.
    ///
    /// The caller must retain `parent` for later same-session views.
    ///
    /// # Errors
    /// Returns an analysis error when input admission, provider inspection,
    /// report validation, Evidence creation, or cancellation fails.
    pub fn inspect_summary(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<RetainedByteEntropySummary, AnalysisError> {
        let (parent, report) = self.inspect_report(raw, signal)?;
        let projection = project_byte_entropy_summary(&parent, &report)?;
        let view = analysis_view_evidence(&parent, projection)?;
        Ok(RetainedByteEntropySummary { parent, view })
    }

    fn inspect_report(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<(Evidence, ByteEntropy), AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectByteEntropyInput::parse(raw)
            .map_err(|issues| AnalysisError::input(OPERATION, issues))?;
        if !Path::new(&input.path).is_absolute() {
            return Err(AnalysisError::input(
                OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidValue)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }
        let report = self.provider.inspect(&input, signal)?;
        if !validate_byte_entropy_report(&report, &input) {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        }
        let evidence = evidence(&report, &input, self.provider.identity())?;
        let complete_evidence = complete_provider_evidence(evidence, signal)?;
        Ok((complete_evidence, report))
    }
}

fn evidence(
    report: &ByteEntropy,
    input: &InspectByteEntropyInput,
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
        path: report.artifact.path.clone(),
    }];
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: SubjectFormat::File,
        architecture: None,
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

fn analysis_view_evidence(
    parent: &Evidence,
    projection: ByteEntropySummaryProjection,
) -> Result<Evidence, AnalysisError> {
    let Some(subject) = parent.subject.as_ref() else {
        return Err(AnalysisError::evidence_integrity(
            "A byte-entropy summary parent has no artifact subject.",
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
        ("view".to_owned(), json!({"kind": "summary"})),
    ]);
    let mut observation =
        EvidenceObservation::new("inspect_analysis_view", parameters, projection.result);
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
    Evidence::create(
        Some(&target),
        &ANALYSIS_VIEW_PROVIDER.to_evidence_provider(),
        observation,
    )
    .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}
