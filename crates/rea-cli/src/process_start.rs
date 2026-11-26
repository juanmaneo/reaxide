//! Process-start admission of `REA_LOG_LEVEL`.
//!
//! Upstream's CLI refuses an invalid log level before it parses arguments or
//! prints the version, so every command except `doctor` stops here. The check
//! covers only this setting; the full environment is not parsed at start.
//!
//! Upstream reference: `upstream:src/cliConfiguration.ts`.

use std::ffi::OsStr;

use rea_config::{ConfigurationError, parse_process_start};
use rea_domain::error::{AnalysisError, CallerLifetime, ConfigurationSettingIssue};

/// The stderr message for a refused `REA_LOG_LEVEL`, or `None` when it is admitted.
pub fn refusal(log_level: Option<&OsStr>) -> Option<String> {
    let error = parse_process_start(log_level).err()?;
    Some(project(error))
}

fn project(error: ConfigurationError) -> String {
    let settings = error
        .settings
        .into_iter()
        .map(|issue| ConfigurationSettingIssue {
            setting: issue.setting,
            constraint: issue.constraint,
        });
    AnalysisError::configuration(error.message, settings)
        .project(CallerLifetime::Invocation)
        .message
}
