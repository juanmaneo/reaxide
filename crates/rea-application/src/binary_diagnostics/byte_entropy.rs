//! `inspect_byte_entropy`: caller validation, output checks, and Evidence
//! provenance shared by the CLI and MCP adapters.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/ByteEntropyService.ts`
//! and `upstream:src/domain/native/byteEntropy.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget, SubjectFormat,
};
use rea_domain::native::byte_entropy::{ByteEntropy, InspectByteEntropyInput};
use rea_domain::providers::ProviderIdentity;
use rea_native::byte_entropy::ByteEntropyProvider;
use serde_json::Value;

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
        if !valid_report(&report, &input) {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        }
        let evidence = evidence(&report, &input, self.provider.identity())?;
        complete_provider_evidence(evidence, signal)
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

/// The report describes the admitted input: same path and block size, a
/// window that resolves inside the file, and blocks that tile that window.
fn valid_report(report: &ByteEntropy, input: &InspectByteEntropyInput) -> bool {
    let window = report.window;
    let Some(available) = report.artifact.bytes.checked_sub(input.offset) else {
        return false;
    };
    let window_end = window.offset.saturating_add(window.length);
    let Ok(block_count) = u64::try_from(report.blocks.len()) else {
        return false;
    };
    let entropy_in_range = |value: f64| (0.0..=8.0).contains(&value);
    report.artifact.path == input.path
        && report.block_size == input.block_size
        && window.offset == input.offset
        && window.length == input.length.unwrap_or(available)
        && window.length <= available
        && entropy_in_range(report.file_entropy)
        && block_count == window.length.div_ceil(input.block_size)
        && report.blocks.iter().all(|block| {
            block.length <= input.block_size
                && block.offset >= window.offset
                && block.offset.saturating_add(block.length) <= window_end
                && entropy_in_range(block.entropy)
        })
}
