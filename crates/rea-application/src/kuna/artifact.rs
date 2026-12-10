//! Stable private snapshots shared by Kuna operations.

use std::io::Write;
use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, ArtifactOperationReason};
use rea_filesystem::{StableReadError, StreamEvent, StreamFailure, stream_stable_artifact};
use tempfile::NamedTempFile;

pub(super) struct StagedInput {
    pub(super) file: NamedTempFile,
    pub(super) sha256: Sha256Digest,
}

pub(super) fn stage_stable_input(
    source_path: &Path,
    operation: &str,
    signal: &CancellationSignal,
) -> Result<StagedInput, AnalysisError> {
    let mut file = NamedTempFile::new().map_err(|error| {
        AnalysisError::artifact_operation(
            operation,
            ArtifactOperationReason::Io,
            Some(format!(
                "could not create a private Kuna input snapshot: {error}"
            )),
        )
    })?;
    let digest_result = stream_stable_artifact(source_path, signal, |event| match event {
        StreamEvent::Admitted(size) => file.as_file_mut().set_len(size),
        StreamEvent::Bytes(bytes) => file.as_file_mut().write_all(bytes),
    });
    let sha256 = match digest_result {
        Ok(digest) => digest,
        Err(StreamFailure::Read(StableReadError::Cancelled)) => {
            return Err(AnalysisError::cancelled(operation));
        }
        Err(StreamFailure::Read(error @ StableReadError::Changed { .. })) => {
            return Err(AnalysisError::artifact_changed(
                operation,
                source_path.display().to_string(),
                error.to_string(),
            ));
        }
        Err(StreamFailure::Read(error)) => {
            return Err(AnalysisError::artifact_operation(
                operation,
                error.reason(),
                Some(error.to_string()),
            ));
        }
        Err(StreamFailure::Visit(error)) => {
            return Err(AnalysisError::artifact_operation(
                operation,
                ArtifactOperationReason::Io,
                Some(format!(
                    "could not stage a private Kuna input snapshot: {error}"
                )),
            ));
        }
    };
    file.as_file().sync_all().map_err(|error| {
        AnalysisError::artifact_operation(
            operation,
            ArtifactOperationReason::Io,
            Some(format!(
                "could not sync the private Kuna input snapshot: {error}"
            )),
        )
    })?;
    Ok(StagedInput { file, sha256 })
}
