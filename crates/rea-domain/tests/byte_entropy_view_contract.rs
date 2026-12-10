//! Contract tests for summary views over byte-entropy Evidence.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::byte_entropy_view::project_byte_entropy_summary;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::evidence::{Evidence, EvidenceObservation, EvidenceSubjectTarget, SubjectFormat};
use rea_domain::native::byte_entropy::{
    ByteEntropy, ByteEntropyArtifact, ByteRange, EntropyBlock, EntropyThresholds,
    HIGH_ENTROPY_THRESHOLD, LOW_ENTROPY_THRESHOLD, merge_runs,
};
use rea_domain::providers::BYTE_ENTROPY_PROVIDER;
use serde_json::{Map, Value, json};

const PATH: &str = "/artifacts/sample.bin";
const BLOCK_SIZE: u64 = 256;

fn sample_report() -> ByteEntropy {
    let thresholds = EntropyThresholds {
        high: HIGH_ENTROPY_THRESHOLD,
        low: LOW_ENTROPY_THRESHOLD,
    };
    let blocks: Vec<EntropyBlock> = (0..13_u64)
        .map(|index| EntropyBlock {
            offset: index * BLOCK_SIZE,
            length: BLOCK_SIZE,
            entropy: if index % 2 == 0 && index != 12 {
                8.0
            } else {
                0.0
            },
        })
        .collect();
    let bytes =
        u64::try_from(blocks.len()).expect("the fixture block count should fit u64") * BLOCK_SIZE;
    ByteEntropy {
        artifact: ByteEntropyArtifact {
            path: PATH.to_owned(),
            bytes,
            sha256: Sha256Digest::of(b"fixture byte entropy artifact"),
        },
        block_size: BLOCK_SIZE,
        window: ByteRange {
            offset: 0,
            length: bytes,
        },
        file_entropy: 4.0,
        thresholds,
        runs: merge_runs(&blocks, thresholds),
        blocks,
        limitations: vec![
            "Report limitation.".to_owned(),
            "Shared limitation.".to_owned(),
        ],
    }
}

fn parameters() -> Map<String, Value> {
    Map::from_iter([
        ("path".to_owned(), json!(PATH)),
        ("block_size".to_owned(), json!(BLOCK_SIZE)),
        ("offset".to_owned(), json!(0)),
    ])
}

fn parent_for(
    report: &ByteEntropy,
    operation: &str,
    subject_path: &str,
    subject_sha256: Sha256Digest,
    parameters: Map<String, Value>,
) -> Evidence {
    let target = EvidenceSubjectTarget {
        path: subject_path.to_owned(),
        sha256: subject_sha256,
        format: SubjectFormat::File,
        architecture: None,
    };
    let mut observation = EvidenceObservation::new(
        operation,
        parameters,
        serde_json::to_value(report).expect("the fixture report should serialize"),
    );
    observation.limitations = vec![
        "Parent limitation.".to_owned(),
        "Shared limitation.".to_owned(),
    ];
    let provider = BYTE_ENTROPY_PROVIDER.to_evidence_provider();
    Evidence::create(Some(&target), &provider, observation)
        .expect("the fixture parent Evidence should be created")
}

fn parent_evidence(report: &ByteEntropy) -> Evidence {
    parent_for(
        report,
        "inspect_byte_entropy",
        PATH,
        report.artifact.sha256,
        parameters(),
    )
}

fn first_issue_path(error: &AnalysisError) -> Value {
    let AnalysisErrorKind::Input(input) = error.kind() else {
        panic!("the projection should reject invalid parents as input errors")
    };
    Value::Array(input.issues[0].path.iter().map(Value::from).collect())
}

#[test]
fn summary_keeps_parent_evidence_and_ranks_at_most_ten_runs() {
    let report = sample_report();
    let parent = parent_evidence(&report);
    let projection = project_byte_entropy_summary(&parent, &report)
        .expect("the complete parent should produce a summary view");

    assert_eq!(projection.result["kind"], "summary");
    assert_eq!(
        projection.result["parent_evidence_id"],
        parent.evidence_id.to_string()
    );
    assert_eq!(
        projection.result["parent_digest"],
        parent.evidence_id.digest().to_string()
    );
    assert_eq!(projection.result["summary"]["block_count"], 13);
    assert_eq!(projection.result["summary"]["run_count"], 12);
    assert_eq!(
        projection.result["summary"]["top_runs"],
        json!([
            {"offset": 2816, "length": 512, "classification": "low"},
            {"offset": 0, "length": 256, "classification": "high"},
            {"offset": 256, "length": 256, "classification": "low"},
            {"offset": 512, "length": 256, "classification": "high"},
            {"offset": 768, "length": 256, "classification": "low"},
            {"offset": 1024, "length": 256, "classification": "high"},
            {"offset": 1280, "length": 256, "classification": "low"},
            {"offset": 1536, "length": 256, "classification": "high"},
            {"offset": 1792, "length": 256, "classification": "low"},
            {"offset": 2048, "length": 256, "classification": "high"},
        ]),
        "the summary should rank by descending length, then ascending offset"
    );
    assert_eq!(
        projection.result["coverage"],
        json!({
            "status": "complete-within-view",
            "examined": 13,
            "total": 13,
            "next_offset": null,
            "exhausted": true,
        })
    );
    assert_eq!(projection.result["unknowns"], json!([]));
    assert_eq!(
        projection.limitations,
        vec![
            "Parent limitation.".to_owned(),
            "Report limitation.".to_owned(),
            "Shared limitation.".to_owned(),
        ]
    );
    assert_eq!(
        parent.normalized_result["blocks"].as_array().unwrap().len(),
        13,
        "the complete block series should remain in parent Evidence"
    );
}

#[test]
fn refuses_a_parent_with_a_changed_semantic_identifier() {
    let report = sample_report();
    let mut parent = parent_evidence(&report);
    parent.normalized_result["file_entropy"] = json!(3.5);

    let error = project_byte_entropy_summary(&parent, &report)
        .expect_err("a parent changed after Evidence creation should be refused");

    assert_eq!(first_issue_path(&error), json!(["source", "evidence_id"]));
}

#[test]
fn refuses_a_parent_from_another_operation() {
    let report = sample_report();
    let parent = parent_for(
        &report,
        "inspect_other",
        PATH,
        report.artifact.sha256,
        parameters(),
    );

    let error = project_byte_entropy_summary(&parent, &report)
        .expect_err("a different parent operation should be refused");

    assert_eq!(first_issue_path(&error), json!(["source", "operation"]));
}

#[test]
fn refuses_invalid_parent_parameters() {
    let report = sample_report();
    let mut invalid_parameters = parameters();
    invalid_parameters.insert("block_size".to_owned(), json!(0));
    let parent = parent_for(
        &report,
        "inspect_byte_entropy",
        PATH,
        report.artifact.sha256,
        invalid_parameters,
    );

    let error = project_byte_entropy_summary(&parent, &report)
        .expect_err("parent parameters outside admission should be refused");

    assert_eq!(first_issue_path(&error), json!(["source", "parameters"]));
}

#[test]
fn refuses_a_report_that_differs_from_parent_evidence() {
    let original = sample_report();
    let parent = parent_evidence(&original);
    let mut changed_report = original;
    changed_report.file_entropy = 3.5;

    let error = project_byte_entropy_summary(&parent, &changed_report)
        .expect_err("the view report should match the normalized parent result");

    assert_eq!(
        first_issue_path(&error),
        json!(["source", "normalized_result"])
    );
}

#[test]
fn refuses_report_runs_that_do_not_match_the_block_series() {
    let mut report = sample_report();
    report.runs.clear();
    let parent = parent_evidence(&report);

    let error = project_byte_entropy_summary(&parent, &report)
        .expect_err("inconsistent classifications should be refused");

    assert_eq!(
        first_issue_path(&error),
        json!(["source", "normalized_result"])
    );
}

#[test]
fn refuses_a_subject_that_does_not_identify_the_report_artifact() {
    let report = sample_report();
    let parent = parent_for(
        &report,
        "inspect_byte_entropy",
        PATH,
        Sha256Digest::of(b"different artifact"),
        parameters(),
    );

    let error = project_byte_entropy_summary(&parent, &report)
        .expect_err("an artifact identity mismatch should be refused");

    assert_eq!(first_issue_path(&error), json!(["source", "subject"]));
}
