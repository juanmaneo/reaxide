//! The `inspect_erlang_beam` provider: one stable read, then the BEAM parser.
//!
//! Upstream reference: `upstream:src/erlang/BeamProvider.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::erlang::beam::{
    ErlangBeam, InspectErlangBeamInput, MAX_INSPECT_ERLANG_BEAM_ATOMS,
    MAX_INSPECT_ERLANG_BEAM_CHUNKS, MAX_INSPECT_ERLANG_BEAM_FILE_BYTES,
    MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS,
};
use rea_domain::error::{
    AnalysisError, ResourceConstraintError, ResourceConstraintRecovery, ResourceKind,
};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::providers::{ERLANG_BEAM_PROVIDER, ProviderIdentity};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use super::{ErlangBeamFailure, parse_erlang_beam};
use crate::artifact_read::{ReadSubject, invalid_format, read_failure};

const OPERATION: &str = "inspect_erlang_beam";

/// Portable parser over one bounded, identity-checked regular file.
///
/// The work is synchronous; asynchronous callers run it as blocking work.
#[derive(Debug, Clone, Copy, Default)]
pub struct BeamProvider;

impl BeamProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = ERLANG_BEAM_PROVIDER;

    /// Read `input.path` once and decode its BEAM container.
    pub fn inspect(
        &self,
        input: &InspectErlangBeamInput,
        signal: &CancellationSignal,
    ) -> Result<ErlangBeam, AnalysisError> {
        let subject = ReadSubject {
            operation: OPERATION,
            noun: "Selected BEAM file",
            path: &input.path,
        };
        let snapshot = read_stable_artifact(Path::new(&input.path), input.max_file_bytes, signal)
            .map_err(|failure| {
            read_failure(failure, &subject, |message| {
                file_size_failure(message, input)
            })
        })?;
        let Ok(bytes) = u32::try_from(snapshot.bytes.len()) else {
            // The stable read admits at most `max_file_bytes`, which input
            // validation bounds well below `u32::MAX`.
            return Err(file_size_failure(
                format!(
                    "Selected artifact exceeds {} bytes: {}",
                    input.max_file_bytes, input.path
                ),
                input,
            ));
        };
        let artifact = InspectedArtifact {
            path: input.path.clone(),
            sha256: snapshot.sha256,
            bytes,
        };
        parse_erlang_beam(&snapshot.bytes, artifact, input)
            .map_err(|failure| parse_failure(failure, input))
    }
}

fn parse_failure(failure: ErlangBeamFailure, input: &InspectErlangBeamInput) -> AnalysisError {
    let message = failure.to_string();
    match failure {
        ErlangBeamFailure::Malformed { .. } => invalid_format(OPERATION, message, None),
        ErlangBeamFailure::FileSize { .. } => file_size_failure(message, input),
        ErlangBeamFailure::AtomBudget { .. } => budget_failure(
            ResourceKind::Capacity,
            message,
            input,
            if input.max_atoms >= MAX_INSPECT_ERLANG_BEAM_ATOMS {
                format!(
                    "The file exceeds the {MAX_INSPECT_ERLANG_BEAM_ATOMS}-atom ceiling this operation accepts; select a smaller artifact."
                )
            } else {
                format!(
                    "Raise max_atoms above {} or select a smaller artifact; the limit is the caller-selected atom budget.",
                    input.max_atoms
                )
            },
        ),
        ErlangBeamFailure::ChunkBudget { .. } => budget_failure(
            ResourceKind::Capacity,
            message,
            input,
            if input.max_chunks >= MAX_INSPECT_ERLANG_BEAM_CHUNKS {
                format!(
                    "The file exceeds the {MAX_INSPECT_ERLANG_BEAM_CHUNKS}-chunk ceiling this operation accepts; select a smaller artifact."
                )
            } else {
                format!(
                    "Raise max_chunks above {} or select a smaller artifact; the limit is the caller-selected chunk budget.",
                    input.max_chunks
                )
            },
        ),
        ErlangBeamFailure::RowBudget { .. } => budget_failure(
            ResourceKind::Capacity,
            message,
            input,
            format!(
                "The file exceeds the {MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS}-row ceiling this operation accepts; select a smaller artifact."
            ),
        ),
    }
}

fn file_size_failure(message: String, input: &InspectErlangBeamInput) -> AnalysisError {
    budget_failure(
        ResourceKind::FileSize,
        message,
        input,
        if input.max_file_bytes >= MAX_INSPECT_ERLANG_BEAM_FILE_BYTES {
            format!(
                "The file exceeds the {MAX_INSPECT_ERLANG_BEAM_FILE_BYTES}-byte input ceiling this operation accepts; select a smaller artifact."
            )
        } else {
            format!(
                "Raise max_file_bytes above {} bytes or select a smaller artifact; the limit is the caller-selected input read budget.",
                input.max_file_bytes
            )
        },
    )
}

/// A caller-selected read or decode budget names the bound to raise.
fn budget_failure(
    resource: ResourceKind,
    message: String,
    input: &InspectErlangBeamInput,
    remediation: String,
) -> AnalysisError {
    let mut limits = Map::new();
    limits.insert("max_file_bytes".into(), Value::from(input.max_file_bytes));
    limits.insert("max_chunks".into(), Value::from(input.max_chunks));
    limits.insert("max_atoms".into(), Value::from(input.max_atoms));
    ResourceConstraintError::new(OPERATION, resource, message, Some(limits))
        .with_recovery(ResourceConstraintRecovery::non_retryable(remediation))
        .into()
}
