//! One-function pseudocode from a caller-supplied Kuna executable.
//!
//! This is intentionally narrower than the upstream provider: it does not
//! build or cache project exports, resolve names, or claim verified Kuna
//! release parity.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use rea_config::KunaSettings;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceProvider, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::input::InputObject;
use rea_process::run_bounded_command;
use serde_json::{Map, Value, json};

use crate::evidence::complete_provider_evidence;

use super::artifact::stage_stable_input;
use super::command::{nonzero_exit, process_failure};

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

        let staged_input = stage_stable_input(source_path, OPERATION, signal)?;
        let staged = staged_input.file;
        let sha256 = staged_input.sha256;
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
                let output_limit_message =
                    format!("Kuna output exceeded the retained {MAX_OUTPUT_BYTES}-byte limit.");
                return Err(process_failure(
                    *failure,
                    staged,
                    OPERATION,
                    self.settings.timeout_ms,
                    output_limit_message,
                ));
            }
        };
        if !output.status.is_some_and(|status| status.success()) {
            return Err(nonzero_exit(output, OPERATION));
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
