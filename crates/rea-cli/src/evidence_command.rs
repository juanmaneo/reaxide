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
use rea_domain::evidence::Evidence;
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
}

/// Run `workflow` over the selection and write its one result document.
pub fn run(
    selection: &Selection<'_>,
    controls: OutputControls,
    workflow: impl FnOnce(&Value, &CancellationSignal) -> Result<Evidence, AnalysisError>,
) -> ExitCode {
    let started = Instant::now();
    let interrupts = Interrupts::install();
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
    Ok(Value::Object(raw))
}

/// Decimal digits become integers, as upstream's `cliDecimalField` admits.
/// Any other text, including signs, exponents, and digits beyond `u64`, is
/// forwarded as text for the workflow to refuse.
fn number_or_text(text: &str) -> Value {
    if text.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(integer) = text.parse::<u64>()
    {
        Value::from(integer)
    } else {
        Value::from(text)
    }
}

/// Make the selection absolute, leaving empty and NUL-bearing text for the
/// workflow's path admission to refuse.
fn absolute_path(operation: &'static str, path: &str) -> Result<String, AnalysisError> {
    if path.is_empty() || path.contains('\0') {
        return Ok(path.to_owned());
    }
    absolute_caller_path(path, || {
        std::env::current_dir()
            .ok()
            .and_then(|directory| directory.to_str().map(str::to_owned))
    })
    .map_err(|_| {
        AnalysisError::input(
            operation,
            [InputIssue::new(["path"], InputIssueReason::InvalidValue)
                .with_message("The working directory is unavailable to resolve a relative path.")],
        )
    })
}

/// Bind the operator's selection before anything can retain the Evidence.
fn bind_caller_path(evidence: Evidence, selected: &str) -> Result<Evidence, AnalysisError> {
    evidence
        .with_caller_input_path(selected)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

/// A partial observation that is not Evidence keeps its original form.
fn bind_partial_observation(error: AnalysisError, selected: &str) -> AnalysisError {
    let rebound = error
        .partial_observation()
        .and_then(|observation| serde_json::from_value::<Evidence>(observation.clone()).ok())
        .and_then(|evidence| evidence.with_caller_input_path(selected).ok())
        .and_then(|evidence| serde_json::to_value(evidence).ok());
    match rebound {
        Some(observation) => error.with_partial_observation(observation),
        None => error,
    }
}
