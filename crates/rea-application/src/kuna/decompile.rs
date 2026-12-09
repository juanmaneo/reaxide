//! One-function pseudocode from a caller-supplied Kuna executable.
//!
//! This is intentionally narrower than the upstream provider: it does not
//! build or cache project exports, resolve names, or claim verified Kuna
//! release parity.

use std::io::Write;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::time::Duration;

use rea_config::KunaSettings;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{
    AnalysisError, ArtifactOperationReason, CapturedOutput, InputIssue, InputIssueReason,
    ResourceKind,
};
use rea_domain::evidence::{
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceProvider, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::input::InputObject;
use rea_filesystem::{StableReadError, StreamEvent, StreamFailure, stream_stable_artifact};
use rea_process::{
    BoundedCommandFailure, BoundedCommandFailureReason, BoundedCommandOutput, run_bounded_command,
};
use serde_json::{Map, Value, json};
use tempfile::NamedTempFile;

use crate::evidence::complete_provider_evidence;

/// Public operation and Evidence predicate name.
pub const OPERATION: &str = "decompile_function";
/// Captured stdout and stderr are retained under a shared 16 MiB budget.
pub const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

const PROVIDER_ID: &str = "kuna";
const PROVIDER_NAME: &str = "Kuna (caller-supplied local executable)";
const SINGLE_FUNCTION_LIMITATION: &str = "Single-function Kuna pseudocode lacks the project-wide prototype context available from a project export.";

/// Shared application workflow for one Kuna decompile.
#[derive(Debug, Clone)]
pub struct KunaDecompileService {
    settings: KunaSettings,
}

impl KunaDecompileService {
    /// Create a decompile service from already admitted local Kuna settings.
    pub fn new(settings: KunaSettings) -> Self {
        Self { settings }
    }

    /// Validate input, take a stable streamed snapshot, invoke Kuna, and bind
    /// the result and source digest into Evidence.
    pub fn decompile(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = DecompileFunctionInput::parse(raw)
            .map_err(|issues| AnalysisError::input(OPERATION, issues))?;
        let source_path = Path::new(&input.path);
        if !source_path.is_absolute() {
            return Err(AnalysisError::input(
                OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidValue)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }

        let (staged, sha256) = stage_stable_input(source_path, signal)?;
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }

        let mut command = Command::new(&self.settings.command);
        command
            .arg("decompile")
            .arg(staged.path())
            .arg(&input.address)
            .arg("--addr");
        let output = match run_bounded_command(
            &mut command,
            signal,
            Duration::from_millis(self.settings.timeout_ms),
            MAX_OUTPUT_BYTES,
        ) {
            Ok(output) => output,
            Err(failure) => {
                return Err(process_failure(*failure, staged, self.settings.timeout_ms));
            }
        };
        if !output.status.is_some_and(|status| status.success()) {
            return Err(nonzero_exit(output));
        }
        let pseudocode = String::from_utf8(output.stdout).map_err(|_| {
            AnalysisError::output(
                OPERATION,
                "Kuna returned pseudocode that was not valid UTF-8.",
            )
        })?;
        let mut parameters = Map::new();
        parameters.insert("path".into(), input.path.clone().into());
        parameters.insert("address".into(), input.address.clone().into());
        let result = json!({
            "address": input.address,
            "pseudocode": pseudocode,
            "source": "single-function",
        });
        let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
        observation.raw_result = Some(json!({"source": "single-function"}));
        observation
            .limitations
            .push(SINGLE_FUNCTION_LIMITATION.to_owned());
        observation.locations = vec![
            EvidenceLocation::ArtifactPath {
                path: input.path.clone(),
            },
            EvidenceLocation::Address {
                address: input.address,
            },
        ];
        let target = EvidenceSubjectTarget {
            path: input.path,
            sha256,
            format: SubjectFormat::File,
            architecture: None,
        };
        let provider = EvidenceProvider {
            id: PROVIDER_ID.to_owned(),
            name: PROVIDER_NAME.to_owned(),
            version: None,
        };
        let evidence = Evidence::create(Some(&target), &provider, observation)
            .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))?;
        complete_provider_evidence(evidence, signal)
    }
}

#[derive(Debug, serde::Serialize)]
struct DecompileFunctionInput {
    path: String,
    address: String,
}

impl DecompileFunctionInput {
    fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let address_value = raw.and_then(|value| value.get("address"));
        let address = if matches!(address_value, Some(Value::Number(_))) {
            match object.optional_integer("address", 0, u64::MAX) {
                None => None,
                Some(Some(value)) => Some(value.to_string()),
                Some(None) => {
                    object.push_issue(InputIssue::new(
                        ["address"],
                        InputIssueReason::MissingArgument,
                    ));
                    None
                }
            }
        } else {
            match object.optional_string("address") {
                None => None,
                Some(Some(value)) => match parse_address(&value) {
                    Ok(_) => Some(value),
                    Err(AddressParseError::InvalidFormat | AddressParseError::OutOfRange) => {
                        object.push_issue(
                            InputIssue::new(["address"], InputIssueReason::InvalidValue)
                                .with_message("Expected a decimal or 0x-prefixed hexadecimal address that fits in 64 bits."),
                        );
                        None
                    }
                },
                Some(None) => {
                    object.push_issue(InputIssue::new(
                        ["address"],
                        InputIssueReason::MissingArgument,
                    ));
                    None
                }
            }
        };
        object.finish()?;
        match (path, address) {
            (Some(selected_path), Some(parsed_address)) => Ok(Self {
                path: selected_path,
                address: parsed_address,
            }),
            _ => Err(Vec::new()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressParseError {
    InvalidFormat,
    OutOfRange,
}

fn parse_address(value: &str) -> Result<u64, AddressParseError> {
    let (digits, radix) = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(AddressParseError::InvalidFormat);
        }
        (hex, 16)
    } else if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        (value, 10)
    } else {
        return Err(AddressParseError::InvalidFormat);
    };

    u64::from_str_radix(digits, radix).map_err(|error| {
        if error.kind() == &std::num::IntErrorKind::PosOverflow {
            AddressParseError::OutOfRange
        } else {
            AddressParseError::InvalidFormat
        }
    })
}

fn stage_stable_input(
    source_path: &Path,
    signal: &CancellationSignal,
) -> Result<(NamedTempFile, rea_domain::digest::Sha256Digest), AnalysisError> {
    let mut staged = NamedTempFile::new().map_err(|error| {
        AnalysisError::artifact_operation(
            OPERATION,
            ArtifactOperationReason::Io,
            Some(format!(
                "could not create a private Kuna input snapshot: {error}"
            )),
        )
    })?;
    let digest_result = stream_stable_artifact(source_path, signal, |event| match event {
        StreamEvent::Admitted(size) => staged.as_file_mut().set_len(size),
        StreamEvent::Bytes(bytes) => staged.as_file_mut().write_all(bytes),
    });
    let digest = match digest_result {
        Ok(digest) => digest,
        Err(StreamFailure::Read(StableReadError::Cancelled)) => {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        Err(StreamFailure::Read(error @ StableReadError::Changed { .. })) => {
            return Err(AnalysisError::artifact_changed(
                OPERATION,
                source_path.display().to_string(),
                error.to_string(),
            ));
        }
        Err(StreamFailure::Read(error)) => {
            return Err(AnalysisError::artifact_operation(
                OPERATION,
                error.reason(),
                Some(error.to_string()),
            ));
        }
        Err(StreamFailure::Visit(error)) => {
            return Err(AnalysisError::artifact_operation(
                OPERATION,
                ArtifactOperationReason::Io,
                Some(format!(
                    "could not stage a private Kuna input snapshot: {error}"
                )),
            ));
        }
    };
    staged.as_file().sync_all().map_err(|error| {
        AnalysisError::artifact_operation(
            OPERATION,
            ArtifactOperationReason::Io,
            Some(format!(
                "could not sync the private Kuna input snapshot: {error}"
            )),
        )
    })?;
    Ok((staged, digest))
}

fn process_failure(
    failure: BoundedCommandFailure,
    staged: NamedTempFile,
    timeout_ms: u64,
) -> AnalysisError {
    let BoundedCommandFailure {
        reason,
        output,
        cleanup_error: recorded_cleanup_error,
        owner: reported_owner,
    } = failure;
    let error = match &reason {
        BoundedCommandFailureReason::Spawn(_) => {
            AnalysisError::provider_adapter(PROVIDER_ID, OPERATION)
        }
        BoundedCommandFailureReason::Cancelled => AnalysisError::cancelled(OPERATION),
        BoundedCommandFailureReason::Timeout => AnalysisError::timeout(OPERATION, timeout_ms),
        BoundedCommandFailureReason::OutputLimit => AnalysisError::resource_constraint(
            OPERATION,
            ResourceKind::Capacity,
            format!("Kuna output exceeded the retained {MAX_OUTPUT_BYTES}-byte limit."),
            None,
        ),
        BoundedCommandFailureReason::Wait(_) | BoundedCommandFailureReason::Read(_) => {
            AnalysisError::provider_adapter(PROVIDER_ID, OPERATION)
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
                    OPERATION,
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

fn nonzero_exit(output: BoundedCommandOutput) -> AnalysisError {
    let mut diagnostics = Map::new();
    diagnostics.insert("reason".into(), "Kuna exited unsuccessfully".into());
    diagnostics.insert("exit_code".into(), status_code(output.status.as_ref()));
    AnalysisError::provider_adapter(PROVIDER_ID, OPERATION)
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
