//! `inspect_byte_entropy` through the shared service with a fake provider.
//!
//! The service must refuse provider output that does not describe the
//! admitted input; the real provider cannot produce such output, so these
//! cases use hand-built reports.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;

use rea_application::binary_diagnostics::byte_entropy::{ByteEntropyPort, ByteEntropyService};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::native::byte_entropy::{
    ByteEntropy, ByteEntropyArtifact, ByteRange, EntropyBlock, EntropyThresholds,
    HIGH_ENTROPY_THRESHOLD, InspectByteEntropyInput, LOW_ENTROPY_THRESHOLD, merge_runs,
};
use rea_domain::providers::{ANALYSIS_VIEW_PROVIDER, BYTE_ENTROPY_PROVIDER, ProviderIdentity};
use serde_json::{Value, json};

const PATH: &str = "/artifacts/sample.bin";

struct FakeProvider {
    report: ByteEntropy,
    calls: Cell<usize>,
}

impl ByteEntropyPort for &FakeProvider {
    fn identity(&self) -> ProviderIdentity {
        BYTE_ENTROPY_PROVIDER
    }

    fn inspect(
        &self,
        _input: &InspectByteEntropyInput,
        _signal: &CancellationSignal,
    ) -> Result<ByteEntropy, AnalysisError> {
        self.calls.set(self.calls.get() + 1);
        Ok(self.report.clone())
    }
}

/// A 512-byte file whose two 256-byte blocks tile the whole window.
fn report() -> ByteEntropy {
    let thresholds = EntropyThresholds {
        high: HIGH_ENTROPY_THRESHOLD,
        low: LOW_ENTROPY_THRESHOLD,
    };
    let blocks = vec![
        EntropyBlock {
            offset: 0,
            length: 256,
            entropy: 0.0,
        },
        EntropyBlock {
            offset: 256,
            length: 256,
            entropy: 0.0,
        },
    ];
    ByteEntropy {
        artifact: ByteEntropyArtifact {
            path: PATH.to_owned(),
            bytes: 512,
            sha256: Sha256Digest::of(&[0_u8; 512]),
        },
        block_size: 256,
        window: ByteRange {
            offset: 0,
            length: 512,
        },
        file_entropy: 0.0,
        thresholds,
        runs: merge_runs(&blocks, thresholds),
        blocks,
        limitations: vec!["Fixture limitation.".to_owned()],
    }
}

type Mutation = fn(&mut ByteEntropy);

fn run(provider: &FakeProvider, raw: &Value) -> Result<Value, AnalysisError> {
    ByteEntropyService::new(provider)
        .inspect(Some(raw), &CancellationSignal::new())
        .map(|evidence| serde_json::to_value(evidence).unwrap())
}

#[test]
fn records_a_report_for_the_admitted_input_as_evidence() {
    let provider = FakeProvider {
        report: report(),
        calls: Cell::new(0),
    };

    let evidence = run(&provider, &json!({"path": PATH, "block_size": 256})).unwrap();

    assert_eq!(provider.calls.get(), 1);
    assert_eq!(evidence["operation"], "inspect_byte_entropy");
    assert_eq!(evidence["subject"]["local_path"], PATH);
    assert_eq!(evidence["normalized_result"]["block_size"], 256);
    assert_eq!(
        evidence["normalized_result"]["limitations"],
        json!(["Fixture limitation."])
    );
}

#[test]
fn summary_returns_a_linked_view_and_preserves_complete_parent_evidence() {
    let provider = FakeProvider {
        report: report(),
        calls: Cell::new(0),
    };

    let summary = ByteEntropyService::new(&provider)
        .inspect_summary(
            Some(&json!({"path": PATH, "block_size": 256})),
            &CancellationSignal::new(),
        )
        .expect("a valid report should produce complete parent and summary Evidence");

    assert_eq!(provider.calls.get(), 1, "the provider should run only once");
    assert_eq!(summary.parent.operation, "inspect_byte_entropy");
    assert_eq!(summary.view.operation, "inspect_analysis_view");
    assert_eq!(summary.view.provider.id, ANALYSIS_VIEW_PROVIDER.id);
    assert_eq!(
        summary.view.normalized_result["parent_evidence_id"],
        summary.parent.evidence_id.to_string()
    );
    assert_eq!(
        summary.view.evidence_links.as_slice(),
        &[summary.parent.evidence_id],
        "the summary Evidence should link its complete parent"
    );
    assert_eq!(
        summary.parent.normalized_result["blocks"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "the complete block series should remain in parent Evidence"
    );
    summary
        .parent
        .verify()
        .expect("the retained parent Evidence should verify");
    summary
        .view
        .verify()
        .expect("the summary Evidence should verify");
}

#[test]
fn refuses_provider_output_that_does_not_describe_the_admitted_input() {
    let mutations: [(&str, Mutation); 6] = [
        ("another path", |report| {
            report.artifact.path = "/artifacts/other.bin".to_owned();
        }),
        ("another block size", |report| report.block_size = 512),
        ("a shorter window", |report| report.window.length = 256),
        ("a missing block", |report| {
            report.blocks.pop();
        }),
        ("an entropy outside 0..=8", |report| {
            report.file_entropy = 9.0
        }),
        ("runs that disagree with blocks", |report| {
            report.runs.clear()
        }),
    ];
    for (label, mutate) in mutations {
        let mut changed = report();
        mutate(&mut changed);
        let provider = FakeProvider {
            report: changed,
            calls: Cell::new(0),
        };

        let error = ByteEntropyService::new(&provider)
            .inspect(
                Some(&json!({"path": PATH, "block_size": 256})),
                &CancellationSignal::new(),
            )
            .unwrap_err();

        assert!(
            matches!(error.kind(), AnalysisErrorKind::Output(_)),
            "{label} should be malformed output, got {:?}",
            error.kind()
        );
    }
}

#[test]
fn refuses_a_relative_path_before_the_provider_runs() {
    let provider = FakeProvider {
        report: report(),
        calls: Cell::new(0),
    };

    let error = run(&provider, &json!({"path": "relative/sample.bin"})).unwrap_err();

    assert_eq!(provider.calls.get(), 0);
    assert!(matches!(error.kind(), AnalysisErrorKind::Input(_)));
}
