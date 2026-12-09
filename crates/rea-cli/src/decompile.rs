//! `rea decompile`, routed to the configured deep-analysis provider.

use std::process::ExitCode;

use rea_application::kuna::decompile::{KunaDecompileService, OPERATION};
use rea_config::{
    AnalysisProviderSelector, ConfigurationError, KunaSettings, parse_analysis_provider_setting,
    parse_kuna_settings,
};
use rea_domain::error::{AnalysisError, ConfigurationSettingIssue};

use crate::arguments::{DecompileArguments, OutputControls};
use crate::evidence_command::{self, Selection};

/// Run one function decompile and write its Evidence document.
pub fn run(arguments: &DecompileArguments, controls: OutputControls) -> ExitCode {
    let selection = Selection {
        command: "decompile",
        operation: OPERATION,
        path: &arguments.path,
        options: &[],
        text_options: &[("address", &arguments.address)],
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

fn selected_provider(
    explicit_provider: Option<&str>,
) -> Result<AnalysisProviderSelector, AnalysisError> {
    let provider = if let Some(provider_name) = explicit_provider {
        parse_analysis_provider_setting(Some(provider_name))
    } else {
        match std::env::var_os("REA_ANALYSIS_PROVIDER") {
            None => parse_analysis_provider_setting(None),
            Some(provider_os) => match provider_os.to_str() {
                Some(provider_text) => parse_analysis_provider_setting(Some(provider_text)),
                None => parse_analysis_provider_setting(Some("\0")),
            },
        }
    };
    provider.map_err(|error| configuration_error(error, explicit_provider.is_some()))
}

fn kuna_settings() -> Result<KunaSettings, AnalysisError> {
    let command = std::env::var_os("REA_KUNA_COMMAND");
    let timeout_setting = std::env::var_os("REA_KUNA_TIMEOUT_MS");
    let timeout = match timeout_setting.as_deref() {
        None => None,
        Some(timeout_os) => match timeout_os.to_str() {
            Some(timeout_text) => Some(timeout_text),
            None => Some("\0"),
        },
    };
    parse_kuna_settings(command.as_deref(), timeout)
        .map_err(|error| configuration_error(error, false))
}

fn configuration_error(error: ConfigurationError, cli_provider: bool) -> AnalysisError {
    let settings = error.settings.into_iter().map(|issue| {
        let setting = if cli_provider {
            "--provider".to_owned()
        } else {
            issue.setting
        };
        ConfigurationSettingIssue {
            setting,
            constraint: issue.constraint,
        }
    });
    AnalysisError::configuration(error.message, settings)
}
