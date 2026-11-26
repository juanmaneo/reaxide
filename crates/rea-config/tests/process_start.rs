//! Process-start admission of `REA_LOG_LEVEL`, ported from upstream
//! `src/cliConfiguration.ts` and `src/config/processStart.ts`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsStr;

use rea_config::{ConfigurationError, ConfigurationSettingIssue, LogLevel, parse_process_start};

const INVALID_ENVIRONMENT: &str = "Invalid REA environment configuration";
const LOG_LEVEL_CONSTRAINT: &str =
    "REA_LOG_LEVEL must be one of: trace, debug, info, warn, error, fatal, silent";

fn refused(raw: &OsStr) -> ConfigurationError {
    parse_process_start(Some(raw)).unwrap_err()
}

fn assert_refused_log_level(error: &ConfigurationError) {
    assert_eq!(error.message, INVALID_ENVIRONMENT);
    assert_eq!(
        error.settings,
        vec![ConfigurationSettingIssue {
            setting: "REA_LOG_LEVEL".to_owned(),
            constraint: LOG_LEVEL_CONSTRAINT.to_owned(),
        }]
    );
}

#[test]
fn unset_log_level_is_info() {
    assert_eq!(parse_process_start(None), Ok(LogLevel::Info));
}

#[test]
fn every_supported_log_level_is_admitted() {
    let levels = [
        ("trace", LogLevel::Trace),
        ("debug", LogLevel::Debug),
        ("info", LogLevel::Info),
        ("warn", LogLevel::Warn),
        ("error", LogLevel::Error),
        ("fatal", LogLevel::Fatal),
        ("silent", LogLevel::Silent),
    ];
    for (raw, level) in levels {
        assert_eq!(
            parse_process_start(Some(OsStr::new(raw))),
            Ok(level),
            "{raw}"
        );
    }
}

#[test]
fn unknown_or_differently_cased_log_levels_are_refused() {
    for raw in ["", "Info", "verbose", " info"] {
        assert_refused_log_level(&refused(OsStr::new(raw)));
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_log_level_is_refused_without_lossy_conversion() {
    use std::os::unix::ffi::OsStrExt;

    assert_refused_log_level(&refused(OsStr::from_bytes(b"\xff")));
}
