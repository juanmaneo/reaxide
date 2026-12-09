//! `inspect_apple_ips`: strict input, output validation, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/AppleIpsService.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget, SubjectFormat,
};
use rea_domain::native::apple_ips::{
    AppleIps, AppleIpsClassification, InspectAppleIpsInput, RecordedInteger,
};
use rea_domain::providers::ProviderIdentity;
use rea_native::apple_ips::AppleIpsProvider;
use serde_json::Value;

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_apple_ips";
const MALFORMED_OUTPUT: &str =
    "Apple IPS provider returned malformed output or changed artifact identity.";

/// Stable read and Apple .ips decoding, independent of a disassembler session.
pub trait AppleIpsPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;
    /// Decode the admitted crash report.
    fn inspect(
        &self,
        input: &InspectAppleIpsInput,
        signal: &CancellationSignal,
    ) -> Result<AppleIps, AnalysisError>;
}

impl AppleIpsPort for AppleIpsProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }

    fn inspect(
        &self,
        input: &InspectAppleIpsInput,
        signal: &CancellationSignal,
    ) -> Result<AppleIps, AnalysisError> {
        AppleIpsProvider::inspect(self, input, signal)
    }
}

/// The `inspect_apple_ips` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct AppleIpsService<P = AppleIpsProvider> {
    provider: P,
}

impl<P: AppleIpsPort> AppleIpsService<P> {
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
        let input = InspectAppleIpsInput::parse(raw)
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
        let malformed = |_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT);
        let Value::Object(parameters) = serde_json::to_value(&input).map_err(malformed)? else {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        };
        let result = serde_json::to_value(&report).map_err(malformed)?;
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
        let evidence = Evidence::create(
            Some(&target),
            &self.provider.identity().to_evidence_provider(),
            observation,
        )
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))?;
        complete_provider_evidence(evidence, signal)
    }
}

fn valid_report(report: &AppleIps, input: &InspectAppleIpsInput) -> bool {
    let coverage = &report.coverage;
    let frames = report
        .threads
        .iter()
        .map(|thread| thread.frames.len())
        .sum::<usize>();
    let registers = report
        .threads
        .iter()
        .map(|thread| thread.registers.len())
        .sum::<usize>();
    let Ok(thread_count) = usize::try_from(coverage.threads) else {
        return false;
    };
    let Ok(image_count) = usize::try_from(coverage.images) else {
        return false;
    };
    let Ok(frame_count) = usize::try_from(coverage.frames) else {
        return false;
    };
    let Ok(register_count) = usize::try_from(coverage.registers) else {
        return false;
    };
    let classification_matches = match &report.classification {
        AppleIpsClassification::Classified { matches } => !matches.is_empty(),
        AppleIpsClassification::Unclassified { matches } => matches.is_empty(),
    };
    let faulting_thread_valid = report.faulting_thread.is_none_or(|index| {
        let thread_mismatch = coverage
            .type_mismatches
            .iter()
            .any(|mismatch| mismatch.path == format!("body.threads[{index}]"));
        let faulting_thread_mismatch = coverage
            .type_mismatches
            .iter()
            .any(|mismatch| mismatch.path == "body.faultingThread");
        let thread_index_matches = match usize::try_from(index) {
            Ok(thread_index) => report
                .threads
                .get(thread_index)
                .is_some_and(|thread| thread.index == index),
            Err(_) => false,
        };
        (thread_index_matches && !thread_mismatch) || faulting_thread_mismatch
    });
    report.metadata.bug_type == "309"
        && u64::from(report.artifact.bytes) <= input.max_file_bytes
        && thread_count == report.threads.len()
        && image_count == report.images.len()
        && frame_count == frames
        && register_count == registers
        && u64::from(coverage.threads) <= input.max_threads
        && u64::from(coverage.frames) <= input.max_frames
        && u64::from(coverage.images) <= input.max_images
        && u64::from(coverage.registers) <= input.max_registers
        && coverage.status
            == if coverage.type_mismatches.is_empty() {
                "complete"
            } else {
                "partial"
            }
        && faulting_thread_valid
        && classification_matches
        && integer_text_bytes(report) <= input.max_integer_text_bytes
}

fn integer_text_bytes(report: &AppleIps) -> u64 {
    fn bytes(value: Option<&RecordedInteger>) -> u64 {
        value.map_or(0, |integer| {
            saturating_text_bytes(
                integer
                    .decimal
                    .len()
                    .saturating_add(integer.hex.as_ref().map_or(0, String::len)),
            )
        })
    }
    let mut total = bytes(report.metadata.platform.as_ref())
        .saturating_add(bytes(report.process.pid.as_ref()))
        .saturating_add(bytes(report.process.parent_pid.as_ref()));
    if let Some(termination) = &report.termination {
        total = total
            .saturating_add(bytes(termination.code.as_ref()))
            .saturating_add(bytes(termination.flags.as_ref()))
            .saturating_add(bytes(termination.by_pid.as_ref()));
    }
    for image in &report.images {
        total = total
            .saturating_add(bytes(image.base.as_ref()))
            .saturating_add(bytes(image.size.as_ref()));
    }
    for thread in &report.threads {
        total = total.saturating_add(bytes(thread.id.as_ref()));
        for register in &thread.registers {
            total = total.saturating_add(bytes(Some(&register.value)));
        }
        for frame in &thread.frames {
            total = total
                .saturating_add(bytes(frame.image_offset.as_ref()))
                .saturating_add(bytes(frame.runtime_address.as_ref()))
                .saturating_add(bytes(frame.symbol_location.as_ref()));
        }
    }
    for mismatch in &report.coverage.type_mismatches {
        total = total.saturating_add(saturating_text_bytes(
            mismatch.recorded_integer.as_ref().map_or(0, String::len),
        ));
    }
    total
}

fn saturating_text_bytes(length: usize) -> u64 {
    // An unrepresentable text length must exceed the caller's byte budget, not wrap.
    match u64::try_from(length) {
        Ok(bytes) => bytes.saturating_mul(2),
        Err(_) => u64::MAX,
    }
}
