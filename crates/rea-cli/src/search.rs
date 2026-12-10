//! `rea search`, routed to the implemented Kuna string or procedure inventory.

use std::process::ExitCode;

use rea_application::kuna::procedures::{KunaProcedureService, SEARCH_PROCEDURES_OPERATION};
use rea_application::kuna::strings::{KunaStringService, SEARCH_STRINGS_OPERATION};
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};

use crate::arguments::{OutputControls, SearchArguments};
use crate::evidence_command::{self, Selection};
use crate::kuna_config::kuna_settings;

/// Run one literal or regex Kuna inventory search and write its Evidence document.
pub fn run(arguments: &SearchArguments, controls: OutputControls) -> ExitCode {
    let operation = match arguments.kind.as_str() {
        "procedures" => SEARCH_PROCEDURES_OPERATION,
        _ => SEARCH_STRINGS_OPERATION,
    };
    let pattern_text = arguments
        .named_pattern
        .as_deref()
        .or(arguments.positional_pattern.as_deref())
        .unwrap_or("");
    let text_options = [("pattern", pattern_text), ("mode", arguments.mode.as_str())];
    let boolean_options = [("case_sensitive", arguments.case_sensitive)];
    let selection = Selection {
        command: "search",
        operation,
        path: &arguments.path,
        options: &[],
        text_options: &text_options,
        boolean_options: &boolean_options,
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        resolve_pattern(arguments, operation)?;
        match arguments.kind.as_str() {
            "strings" => {
                let settings = kuna_settings()?;
                let mut service = KunaStringService::new(settings);
                service.search(Some(raw), signal)
            }
            "procedures" => {
                let settings = kuna_settings()?;
                let mut service = KunaProcedureService::new(settings);
                service.search(Some(raw), signal)
            }
            _ => Err(AnalysisError::input(
                SEARCH_STRINGS_OPERATION,
                [InputIssue::new(["kind"], InputIssueReason::InvalidValue)
                    .with_expected("strings | procedures")],
            )),
        }
    })
}

fn resolve_pattern<'a>(
    arguments: &'a SearchArguments,
    operation: &'static str,
) -> Result<&'a str, AnalysisError> {
    match (
        arguments.positional_pattern.as_deref(),
        arguments.named_pattern.as_deref(),
    ) {
        (Some(positional), Some(named)) if positional != named => Err(AnalysisError::input(
            operation,
            [InputIssue::new(["pattern"], InputIssueReason::InvalidValue).with_message(
                "The positional selector and --pattern select different objects; supply one selector.",
            )],
        )),
        (Some(positional), _) => Ok(positional),
        (_, Some(named)) => Ok(named),
        (None, None) => Err(AnalysisError::input(
            operation,
            [InputIssue::new(["pattern"], InputIssueReason::MissingArgument)
                .with_expected("string")
                .with_message(
                    "Supply a positional selector or --pattern=<value>. Use the named option for values beginning with a dash.",
                )],
        )),
    }
}
