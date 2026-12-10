//! Typed projection of supervised Kuna command outcomes.

use std::process::ExitStatus;
use std::time::Duration;

use rea_domain::error::{AnalysisError, ArtifactOperationReason, CapturedOutput, ResourceKind};
use rea_process::{BoundedCommandFailure, BoundedCommandFailureReason, BoundedCommandOutput};
use serde_json::{Map, Value};
use tempfile::NamedTempFile;

const PROVIDER_ID: &str = "kuna";

pub(super) fn process_failure(
    failure: BoundedCommandFailure,
    staged: NamedTempFile,
    operation: &str,
    timeout_ms: u64,
    output_limit_message: String,
) -> AnalysisError {
    let BoundedCommandFailure {
        reason,
        output,
        cleanup_error: recorded_cleanup_error,
        owner: reported_owner,
    } = failure;
    let error = match &reason {
        BoundedCommandFailureReason::Spawn(_) => {
            AnalysisError::provider_adapter(PROVIDER_ID, operation)
        }
        BoundedCommandFailureReason::Cancelled => AnalysisError::cancelled(operation),
        BoundedCommandFailureReason::Timeout => AnalysisError::timeout(operation, timeout_ms),
        BoundedCommandFailureReason::OutputLimit => AnalysisError::resource_constraint(
            operation,
            ResourceKind::Capacity,
            output_limit_message,
            None,
        ),
        BoundedCommandFailureReason::Wait(_) | BoundedCommandFailureReason::Read(_) => {
            AnalysisError::provider_adapter(PROVIDER_ID, operation)
        }
    };
    let mut diagnostics = Map::new();
    diagnostics.insert("failure".into(), reason.to_string().into());
    diagnostics.insert("cleanup_complete".into(), output.cleanup_complete.into());
    diagnostics.insert("stdout_bytes".into(), output.stdout_bytes.into());
    diagnostics.insert("stderr_bytes".into(), output.stderr_bytes.into());
    if let Some(cleanup_detail) = &recorded_cleanup_error {
        diagnostics.insert("cleanup_error".into(), cleanup_detail.to_string().into());
    }
    if let Some(process_owner) = reported_owner {
        let process_id = process_owner.id();
        let mut cleanup_outcome = process_owner.kill_and_wait(Duration::from_secs(2));
        let mut cleanup_attempts = 0_u64;
        loop {
            match cleanup_outcome {
                rea_process::CleanupOutcome::AlreadyExited(_)
                | rea_process::CleanupOutcome::Killed(_) => break,
                rea_process::CleanupOutcome::Incomplete(cleanup) => {
                    diagnostics.insert("cleanup_process_id".into(), process_id.into());
                    diagnostics.insert("last_cleanup_failure".into(), cleanup.to_string().into());
                    cleanup_attempts = cleanup_attempts.saturating_add(1);
                    std::thread::sleep(Duration::from_millis(100));
                    cleanup_outcome = cleanup.retry(Duration::from_secs(2));
                }
            }
        }
        diagnostics.insert("cleanup_retry".into(), "completed".into());
        diagnostics.insert("cleanup_retry_attempts".into(), cleanup_attempts.into());
    }

    let mut annotated_error = error
        .with_diagnostics(diagnostics)
        .with_captured_output(captured_output(&output));
    if !output.cleanup_complete {
        // Keep the staged input available while process or reader cleanup is unconfirmed.
        let mut resources = vec!["Kuna process or output-reader cleanup".to_owned()];
        match staged.keep() {
            Ok((_, path)) => resources.push(format!("staged Kuna input {}", path.display())),
            Err(retention_error) => {
                let retention_failure = AnalysisError::artifact_operation(
                    operation,
                    ArtifactOperationReason::Io,
                    Some(format!(
                        "could not retain the private Kuna input snapshot: {retention_error}"
                    )),
                );
                annotated_error.retain_secondary_failure(retention_failure, None);
                resources.push(format!(
                    "staged Kuna input retention failed: {retention_error}"
                ));
            }
        }
        annotated_error = annotated_error.with_cleanup(rea_domain::error::CleanupObservation::new(
            "Kuna process cleanup could not be confirmed.",
            resources,
        ));
    }
    annotated_error
}

pub(super) fn nonzero_exit(output: BoundedCommandOutput, operation: &str) -> AnalysisError {
    let mut diagnostics = Map::new();
    diagnostics.insert("reason".into(), "Kuna exited unsuccessfully".into());
    diagnostics.insert("exit_code".into(), status_code(output.status.as_ref()));
    AnalysisError::provider_adapter(PROVIDER_ID, operation)
        .with_diagnostics(diagnostics)
        .with_captured_output(captured_output(&output))
}

fn captured_output(output: &BoundedCommandOutput) -> CapturedOutput {
    let mut captured = CapturedOutput::new(
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.exceeded_limit,
    );
    captured.stdout_bytes = Some(output.stdout_bytes);
    captured.stderr_bytes = Some(output.stderr_bytes);
    captured.exit_code = Some(
        output
            .status
            .as_ref()
            .and_then(ExitStatus::code)
            .map(i64::from),
    );
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        captured.signal = Some(
            output
                .status
                .as_ref()
                .and_then(ExitStatusExt::signal)
                .map(|value| value.to_string()),
        );
    }
    #[cfg(not(unix))]
    {
        captured.signal = Some(None);
    }
    captured
}

fn status_code(status: Option<&ExitStatus>) -> Value {
    status
        .and_then(ExitStatus::code)
        .map_or(Value::Null, Value::from)
}
