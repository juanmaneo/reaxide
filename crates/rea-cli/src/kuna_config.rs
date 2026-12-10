//! Shared Kuna provider selection and command settings for CLI workflows.

use rea_config::{
    AnalysisProviderSelector, ConfigurationError, KunaSettings, kuna_settings_from_environment,
    parse_analysis_provider_setting,
};
use rea_domain::error::{AnalysisError, ConfigurationSettingIssue};

pub(super) fn selected_provider(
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

pub(super) fn kuna_settings() -> Result<KunaSettings, AnalysisError> {
    kuna_settings_from_environment().map_err(|error| configuration_error(error, false))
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
