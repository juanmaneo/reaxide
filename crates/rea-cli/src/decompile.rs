//! `rea decompile`, routed to the configured deep-analysis provider.

use std::process::ExitCode;

use rea_application::kuna::decompile::{KunaDecompileService, OPERATION};
use rea_config::AnalysisProviderSelector;
use rea_domain::error::AnalysisError;

use crate::arguments::{DecompileArguments, OutputControls};
use crate::evidence_command::{self, Selection};
use crate::kuna_config::{kuna_settings, selected_provider};

/// Run one function decompile and write its Evidence document.
pub fn run(arguments: &DecompileArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "decompile",
        operation: OPERATION,
        path: &arguments.path,
        options: &[],
        text_options: &[("address", &arguments.address)],
        boolean_options: &[],
    };
    evidence_command::run(&selection, controls, |raw, signal| {
        let selected_provider = selected_provider(arguments.provider.as_deref())?;
        match selected_provider {
            AnalysisProviderSelector::Auto => {}
            AnalysisProviderSelector::Provider(provider_id) if provider_id == "kuna" => {}
            AnalysisProviderSelector::Provider(unsupported_provider) => {
                return Err(AnalysisError::capability_unavailable(
                    unsupported_provider,
                    OPERATION,
                    "This command currently supports only the Kuna deep-analysis backend.",
                ));
            }
        }
        let settings = kuna_settings()?;
        KunaDecompileService::new(settings).decompile(Some(raw), signal)
    })
}
