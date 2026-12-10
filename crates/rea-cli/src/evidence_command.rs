//! One file-selecting Evidence command: raw input from the operator's
//! arguments, the shared workflow, caller-path binding, and one result
//! document.
//!
//! Upstream reference: `upstream:src/cli/binaryDiagnosticsCommands.ts` and
//! `upstream:src/cli/cliEvidenceCallerPath.ts`.

use std::process::ExitCode;
use std::time::Instant;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, CallerLifetime, InputIssue, InputIssueReason};
use rea_domain::evidence::{Evidence, EvidenceError};
use rea_filesystem::absolute_caller_path;
use serde_json::{Map, Value, json};

use crate::arguments::OutputControls;
use crate::interrupt::Interrupts;
use crate::output::{elapsed_ms, write_document};

/// The operator's selection for one command.
pub struct Selection<'a> {
    /// The CLI command name, as upstream reports it in `meta.command`.
    pub command: &'static str,
    /// Public operation name, for input errors raised before the workflow.
    pub operation: &'static str,
    /// The selected path as the operator wrote it.
    pub path: &'a str,
    /// Optional members, as text, keyed by their input member name.
    pub options: &'a [(&'static str, &'a Option<String>)],
    /// Required or optional string members forwarded without numeric coercion.
    pub text_options: &'a [(&'static str, &'a str)],
    /// Boolean members forwarded without string coercion.
    pub boolean_options: &'a [(&'static str, bool)],
}

/// Run `workflow` over the selection and write its one result document.
pub fn run(
    selection: &Selection<'_>,
    controls: OutputControls,
    workflow: impl FnOnce(&Value, &CancellationSignal) -> Result<Evidence, AnalysisError>,
) -> ExitCode {
    let started = Instant::now();
    let interrupts = match Interrupts::install() {
        Ok(interrupts) => interrupts,
        Err(error) => {
            eprintln!("rea: could not install interrupt handlers: {error}");
            return ExitCode::FAILURE;
        }
    };
    let outcome = inspect(selection, &interrupts, workflow);
    let (result, succeeded) = match outcome {
        Ok(evidence) => match serde_json::to_value(&evidence) {
            Ok(document) => (document, true),
            Err(error) => {
                eprintln!("rea: could not serialize Evidence: {error}");
                return ExitCode::FAILURE;
            }
        },
        Err(error) => (error.project(CallerLifetime::Invocation).to_value(), false),
    };
    let document = if controls.full_output {
        let meta = json!({
            "command": selection.command,
            "duration": format!("{}ms", elapsed_ms(started)),
        });
        if succeeded {
            json!({"ok": true, "data": result, "meta": meta})
        } else {
            json!({"ok": false, "error": result, "meta": meta})
        }
    } else {
        result
    };
    if let Err(error) = write_document(&document, controls) {
        eprintln!("rea: could not write the result: {error}");
        return ExitCode::FAILURE;
    }
    match (interrupts.exit_code(), succeeded) {
        (Some(code), _) => ExitCode::from(code),
        (None, true) => ExitCode::SUCCESS,
        (None, false) => ExitCode::FAILURE,
    }
}

fn inspect(
    selection: &Selection<'_>,
    interrupts: &Interrupts,
    workflow: impl FnOnce(&Value, &CancellationSignal) -> Result<Evidence, AnalysisError>,
) -> Result<Evidence, AnalysisError> {
    let raw = raw_input(selection)?;
    match workflow(&raw, interrupts.signal()) {
        Ok(evidence) => bind_caller_path(evidence, selection.path),
        Err(error) => Err(bind_partial_observation(error, selection.path)),
    }
}

/// The caller's arguments as the shared workflow's raw input. Path admission
/// and every budget range belong to the workflow, so values that are not
/// numbers are forwarded as text for it to refuse.
fn raw_input(selection: &Selection<'_>) -> Result<Value, AnalysisError> {
    let mut raw = Map::new();
    raw.insert(
        "path".into(),
        absolute_path(selection.operation, selection.path)?.into(),
    );
    for (key, value) in selection.options {
        if let Some(text) = value {
            raw.insert((*key).into(), number_or_text(text));
        }
    }
    for (key, value) in selection.text_options {
        raw.insert((*key).into(), Value::String((*value).to_owned()));
    }
    for (key, value) in selection.boolean_options {
        raw.insert((*key).into(), Value::Bool(*value));
    }
    Ok(Value::Object(raw))
}

/// Decimal digits become integers, as upstream's `cliDecimalField` admits.
/// Any other text, including signs, exponents, and digits beyond `u64`, is
/// forwarded as text for the workflow to refuse.
fn number_or_text(text: &str) -> Value {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Value::from(text);
    }
    match text.parse::<u64>() {
        Ok(integer) => Value::from(integer),
        Err(_) => Value::from(text),
    }
}

/// Make the selection absolute, leaving empty and NUL-bearing text for the
/// workflow's path admission to refuse.
fn absolute_path(operation: &'static str, path: &str) -> Result<String, AnalysisError> {
    if path.is_empty() || path.contains('\0') {
        return Ok(path.to_owned());
    }
    let path_error = |message: String| {
        AnalysisError::input(
            operation,
            [InputIssue::new(["path"], InputIssueReason::InvalidValue).with_message(message)],
        )
    };
    let working_directory = if path.starts_with('/') {
        None
    } else {
        let directory = std::env::current_dir().map_err(|error| {
            path_error(format!(
                "The working directory is unavailable to resolve a relative path: {error}"
            ))
        })?;
        let Some(directory_text) = directory.to_str() else {
            return Err(path_error(
                "The working directory is not valid UTF-8 and cannot resolve a relative path."
                    .to_owned(),
            ));
        };
        Some(directory_text.to_owned())
    };
    absolute_caller_path(path, || working_directory).map_err(|error| path_error(error.to_string()))
}

/// Bind the operator's selection before anything can retain the Evidence.
fn bind_caller_path(evidence: Evidence, selected: &str) -> Result<Evidence, AnalysisError> {
    evidence
        .with_caller_input_path(selected)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

/// A partial observation that is not Evidence keeps its original form.
fn bind_partial_observation(mut error: AnalysisError, selected: &str) -> AnalysisError {
    let Some(original_observation) = error.partial_observation().cloned() else {
        return error;
    };
    let parsed_evidence = match serde_json::from_value::<Evidence>(original_observation) {
        Ok(parsed) => parsed,
        // Malformed partial Evidence stays in its original, caller-visible form.
        Err(_) => return error,
    };
    let caller_bound_evidence = match parsed_evidence.with_caller_input_path(selected) {
        Ok(bound) => bound,
        Err(EvidenceError::NulInPath) => return error,
        Err(binding_error) => {
            error.retain_secondary_failure(
                AnalysisError::evidence_integrity(format!(
                    "Could not bind the CLI caller path to partial Evidence: {binding_error}"
                )),
                None,
            );
            return error;
        }
    };
    match serde_json::to_value(caller_bound_evidence) {
        Ok(observation) => error.with_partial_observation(observation),
        Err(serialization_error) => {
            error.retain_secondary_failure(
                AnalysisError::evidence_integrity(format!(
                    "Could not serialize caller-bound partial Evidence: {serialization_error}"
                )),
                None,
            );
            error
        }
    }
}
