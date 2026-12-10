//! Compact summary projection over verified byte-entropy Evidence.
//!
//! Upstream reference: `upstream:src/domain/analysisView/byteEntropyView.ts`.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::error::{AnalysisError, InputIssue, InputIssueReason};
use crate::evidence::{ANALYSIS_EVIDENCE_PREDICATE, Evidence, SubjectFormat};
use crate::native::byte_entropy::{
    ByteEntropy, EntropyRun, InspectByteEntropyInput, validate_byte_entropy_report,
};

const OPERATION: &str = "inspect_byte_entropy";
const VIEW_OPERATION: &str = "inspect_analysis_view";
const INVALID_PARENT: &str =
    "The byte-entropy parent Evidence is invalid or does not identify this report.";
const TOP_RUN_LIMIT: usize = 10;

/// A projected view and the limitations that belong on its Evidence envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct ByteEntropySummaryProjection {
    /// The serialized summary view.
    pub result: Value,
    /// Unique, sorted limitations inherited from the parent and report.
    pub limitations: Vec<String>,
}

/// Project the ten longest classified runs without changing the retained report.
///
/// The parent Evidence must be a complete `inspect_byte_entropy` observation,
/// and `report` must exactly match its normalized result and artifact identity.
///
/// # Errors
/// Returns an input error when the parent Evidence, its admitted parameters,
/// report, or subject identity does not match this projection.
pub fn project_byte_entropy_summary(
    parent: &Evidence,
    report: &ByteEntropy,
) -> Result<ByteEntropySummaryProjection, AnalysisError> {
    parent
        .verify()
        .map_err(|_| invalid_parent_issue("evidence_id"))?;
    if parent.operation != OPERATION || parent.predicate_type != ANALYSIS_EVIDENCE_PREDICATE {
        return Err(invalid_parent_issue("operation"));
    }

    let raw_parameters = Value::Object(parent.parameters.clone());
    let input = InspectByteEntropyInput::parse(Some(&raw_parameters))
        .map_err(|_| invalid_parent_issue("parameters"))?;
    if !validate_byte_entropy_report(report, &input) {
        return Err(invalid_parent_issue("normalized_result"));
    }
    let subject_matches = parent.subject.as_ref().is_some_and(|subject| {
        subject.local_path == report.artifact.path
            && subject.digest.sha256 == report.artifact.sha256
            && subject.format == SubjectFormat::File
            && subject.architecture.is_none()
    });
    if !subject_matches {
        return Err(invalid_parent_issue("subject"));
    }
    let normalized_report =
        serde_json::to_value(report).map_err(|_| invalid_parent_issue("normalized_result"))?;
    if parent.normalized_result != normalized_report {
        return Err(invalid_parent_issue("normalized_result"));
    }

    let mut top_runs: Vec<EntropyRun> = report.runs.to_vec();
    top_runs.sort_by(|left, right| {
        right
            .length
            .cmp(&left.length)
            .then_with(|| left.offset.cmp(&right.offset))
    });
    top_runs.truncate(TOP_RUN_LIMIT);

    let limitations: Vec<String> = parent
        .limitations
        .iter()
        .chain(&report.limitations)
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let result = json!({
        "kind": "summary",
        "view": {"kind": "summary"},
        "parent_evidence_id": parent.evidence_id.to_string(),
        "parent_operation": OPERATION,
        "parent_digest": parent.evidence_id.digest().to_string(),
        "artifact": {
            "path": report.artifact.path,
            "sha256": report.artifact.sha256,
        },
        "summary": {
            "artifact": &report.artifact,
            "block_size": report.block_size,
            "window": report.window,
            "file_entropy": report.file_entropy,
            "thresholds": report.thresholds,
            "block_count": report.blocks.len(),
            "run_count": report.runs.len(),
            "top_runs": top_runs,
        },
        "coverage": {
            "status": "complete-within-view",
            "examined": report.blocks.len(),
            "total": report.blocks.len(),
            "next_offset": null,
            "exhausted": true,
        },
        "limitations": &limitations,
        "unknowns": Vec::<String>::new(),
    });

    Ok(ByteEntropySummaryProjection {
        result,
        limitations,
    })
}

fn invalid_parent_issue(field: &str) -> AnalysisError {
    AnalysisError::input(
        VIEW_OPERATION,
        [
            InputIssue::new(["source", field], InputIssueReason::InvalidValue)
                .with_message(INVALID_PARENT),
        ],
    )
}
