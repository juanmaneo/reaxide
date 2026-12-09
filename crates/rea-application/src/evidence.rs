//! Completion of provider Evidence.
//!
//! Upstream reference: `completeProviderEvidence` in
//! `upstream:src/application/ProviderOperationExecution.ts`.

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::AnalysisError;
use rea_domain::evidence::{BinaryArchitecture, Evidence};

/// Classify completion after Evidence assembly, preserving the assembled
/// facts as a partial observation when cancellation arrived late.
pub fn complete_provider_evidence(
    evidence: Evidence,
    signal: &CancellationSignal,
) -> Result<Evidence, AnalysisError> {
    if !signal.is_cancelled() {
        return Ok(evidence);
    }
    let error = AnalysisError::cancelled(evidence.operation.clone());
    Err(match serde_json::to_value(&evidence) {
        Ok(observation) => error.with_partial_observation(observation),
        Err(_) => error,
    })
}

/// Convert a format machine value while preserving unknown in-range architectures as `None`.
pub(crate) fn checked_machine_architecture(
    machine: u32,
    from_machine: fn(u16) -> Option<BinaryArchitecture>,
    operation: &str,
    malformed_output: &str,
) -> Result<Option<BinaryArchitecture>, AnalysisError> {
    let machine_number = u16::try_from(machine).map_err(|error| {
        AnalysisError::output(
            operation,
            format!("{malformed_output} Machine value {machine} does not fit in 16 bits: {error}"),
        )
    })?;
    Ok(from_machine(machine_number))
}
