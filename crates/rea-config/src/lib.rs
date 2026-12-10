//! rea-config: environment admission and application configuration for REA.
//!
//! Ports upstream `src/config/`. [`parse_environment`] admits each REA setting
//! in upstream's stage order, and [`parse_config`] projects the admitted values
//! into [`AppConfig`], with defaults applied and related settings grouped.

mod environment;
mod host;
mod settings;
mod types;

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::PathBuf;

use settings::{
    DEFAULT_BRIDGE_MAX_REQUEST_BYTES, DEFAULT_HOPPER_CALLER_SCAN_BUDGET_MS,
    DEFAULT_REGEX_MATCHING_DEADLINE_MS, DEFAULT_REGEX_WORKER_HEAP_REQUEST_MIB,
};

pub use environment::{Environment, parse_environment};
pub use types::{
    AnalysisProviderSelector, AppConfig, GhidraLanguageOverride, GhidraProjectSelection,
    HopperTargetKind, LogLevel, MCP_TOOL_FAMILY_IDS, McpInputSchemaProfile, McpOutputSchemaProfile,
    McpToolCatalogProfile, McpToolFamily, ResolvedValue, ValueSource,
};

/// Settings admitted for local Kuna invocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KunaSettings {
    /// Absolute executable path supplied by the caller.
    pub command: PathBuf,
    /// Maximum wall-clock duration for one function decompile.
    pub timeout_ms: u64,
    /// Maximum wall-clock duration for project-wide scans such as `strings`.
    pub project_timeout_ms: u64,
}

/// One refused setting and the first constraint it failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurationSettingIssue {
    /// The refused setting's name, such as `REA_LOG_LEVEL`.
    pub setting: String,
    /// The first constraint the setting failed.
    pub constraint: String,
}

impl ConfigurationSettingIssue {
    pub(crate) fn new(setting: impl Into<String>, constraint: impl Into<String>) -> Self {
        Self {
            setting: setting.into(),
            constraint: constraint.into(),
        }
    }
}

/// A refused configuration. The message summarises the stage that refused it;
/// `settings` lists each refused setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ConfigurationError {
    /// The stage-level summary, such as `Invalid REA environment configuration`.
    pub message: String,
    /// Each refused setting, in the order the stage reports them.
    pub settings: Vec<ConfigurationSettingIssue>,
}

impl ConfigurationError {
    pub(crate) fn new(
        message: impl Into<String>,
        settings: Vec<ConfigurationSettingIssue>,
    ) -> Self {
        Self {
            message: message.into(),
            settings,
        }
    }
}

/// Parse the single analysis-provider selector without admitting unrelated
/// settings. `None` selects `auto`; explicit provider IDs retain their text so
/// capability routers can fail closed for providers they do not implement.
pub fn parse_analysis_provider_setting(
    raw: Option<&str>,
) -> Result<AnalysisProviderSelector, ConfigurationError> {
    let parsed = raw.map_or(
        Ok(AnalysisProviderSelector::Auto),
        settings::analysis_provider,
    );
    parsed.map_err(|constraint| {
        ConfigurationError::new(
            environment::INVALID_ENVIRONMENT,
            vec![ConfigurationSettingIssue::new(
                "REA_ANALYSIS_PROVIDER",
                constraint,
            )],
        )
    })
}

/// Admit Kuna's local executable and bounded one-function/project deadlines
/// without admitting unrelated REA settings.
///
/// # Errors
/// Returns every invalid executable or deadline setting in admission order.
pub fn parse_kuna_settings(
    raw_command: Option<&OsStr>,
    raw_timeout_ms: Option<&str>,
    raw_project_timeout_ms: Option<&str>,
) -> Result<KunaSettings, ConfigurationError> {
    const DEFAULT_TIMEOUT_MS: u64 = 120_000;
    const DEFAULT_PROJECT_TIMEOUT_MS: u64 = 1_800_000;
    const MAX_TIMEOUT_MS: u64 = 2_147_483_647;
    const COMMAND_CONSTRAINT: &str =
        "REA_KUNA_COMMAND must be an absolute path to a caller-supplied Kuna executable.";
    const TIMEOUT_CONSTRAINT: &str = "REA_KUNA_TIMEOUT_MS must be a decimal millisecond count from 1 to 2147483647; the default is 120000 ms.";
    const PROJECT_TIMEOUT_CONSTRAINT: &str = "REA_KUNA_PROJECT_TIMEOUT_MS must be a decimal millisecond count from 1 to 2147483647; the default is 1800000 ms.";

    let mut issues = Vec::new();
    let admitted_command = match raw_command {
        Some(value) => {
            let path = PathBuf::from(value);
            if path.is_absolute() && !value.to_string_lossy().contains('\0') {
                Some(path)
            } else {
                issues.push(ConfigurationSettingIssue::new(
                    "REA_KUNA_COMMAND",
                    COMMAND_CONSTRAINT,
                ));
                None
            }
        }
        None => {
            issues.push(ConfigurationSettingIssue::new(
                "REA_KUNA_COMMAND",
                COMMAND_CONSTRAINT,
            ));
            None
        }
    };
    let admitted_timeout_ms = match raw_timeout_ms {
        None => Some(DEFAULT_TIMEOUT_MS),
        Some(raw) => match raw.parse::<u64>() {
            Ok(value)
                if !raw.is_empty()
                    && raw.bytes().all(|byte| byte.is_ascii_digit())
                    && (1..=MAX_TIMEOUT_MS).contains(&value) =>
            {
                Some(value)
            }
            Ok(_) | Err(_) => {
                issues.push(ConfigurationSettingIssue::new(
                    "REA_KUNA_TIMEOUT_MS",
                    TIMEOUT_CONSTRAINT,
                ));
                None
            }
        },
    };
    let admitted_project_timeout_ms = match raw_project_timeout_ms {
        None => Some(DEFAULT_PROJECT_TIMEOUT_MS),
        Some(raw) => match raw.parse::<u64>() {
            Ok(value)
                if !raw.is_empty()
                    && raw.bytes().all(|byte| byte.is_ascii_digit())
                    && (1..=MAX_TIMEOUT_MS).contains(&value) =>
            {
                Some(value)
            }
            Ok(_) | Err(_) => {
                issues.push(ConfigurationSettingIssue::new(
                    "REA_KUNA_PROJECT_TIMEOUT_MS",
                    PROJECT_TIMEOUT_CONSTRAINT,
                ));
                None
            }
        },
    };

    if !issues.is_empty() {
        return Err(ConfigurationError::new(
            environment::INVALID_ENVIRONMENT,
            issues,
        ));
    }
    match (
        admitted_command,
        admitted_timeout_ms,
        admitted_project_timeout_ms,
    ) {
        (Some(command_path), Some(timeout_value), Some(project_timeout_value)) => {
            Ok(KunaSettings {
                command: command_path,
                timeout_ms: timeout_value,
                project_timeout_ms: project_timeout_value,
            })
        }
        _ => Err(ConfigurationError::new(
            environment::INVALID_ENVIRONMENT,
            Vec::new(),
        )),
    }
}

/// Read and admit Kuna settings from the process environment.
///
/// # Errors
/// Returns every invalid executable or deadline setting in admission order.
pub fn kuna_settings_from_environment() -> Result<KunaSettings, ConfigurationError> {
    let command = std::env::var_os("REA_KUNA_COMMAND");
    let timeout_setting = std::env::var_os("REA_KUNA_TIMEOUT_MS");
    let timeout_ms = match timeout_setting.as_deref() {
        None => None,
        Some(timeout_os) => match timeout_os.to_str() {
            Some(timeout_text) => Some(timeout_text),
            None => Some("\0"),
        },
    };
    let project_timeout_setting = std::env::var_os("REA_KUNA_PROJECT_TIMEOUT_MS");
    let project_timeout_ms = match project_timeout_setting.as_deref() {
        None => None,
        Some(timeout_os) => match timeout_os.to_str() {
            Some(timeout_text) => Some(timeout_text),
            None => Some("\0"),
        },
    };
    parse_kuna_settings(command.as_deref(), timeout_ms, project_timeout_ms)
}

/// Admit `REA_LOG_LEVEL` alone, the one setting that stops CLI commands at
/// process start. Upstream's `parseLogLevel`. A value that is not UTF-8 is
/// refused as an unknown level.
pub fn parse_process_start(log_level: Option<&OsStr>) -> Result<LogLevel, ConfigurationError> {
    let Some(raw) = log_level else {
        return Ok(LogLevel::Info);
    };
    raw.to_str()
        .ok_or_else(|| settings::LOG_LEVEL_CONSTRAINT.to_owned())
        .and_then(settings::log_level)
        .map_err(|constraint| {
            ConfigurationError::new(
                environment::INVALID_ENVIRONMENT,
                vec![ConfigurationSettingIssue::new("REA_LOG_LEVEL", constraint)],
            )
        })
}

/// Admit the REA environment and resolve the application configuration.
///
/// `values` is the process environment. The Hopper launcher is probed on the
/// host only when `HOPPER_LAUNCHER_PATH` is unset.
pub fn parse_config(values: &HashMap<String, String>) -> Result<AppConfig, ConfigurationError> {
    let env = parse_environment(values)?;

    let hopper_launcher_path = match env.hopper_launcher_path {
        Some(launcher_path) => launcher_path,
        None => {
            let home = host::home_directory(values).map_err(|non_unicode_home| {
                ConfigurationError::new(
                    environment::INVALID_ENVIRONMENT,
                    vec![ConfigurationSettingIssue::new(
                        "HOME",
                        format!(
                            "Host home directory is not representable as UTF-8: {non_unicode_home:?}. Set HOPPER_LAUNCHER_PATH explicitly."
                        ),
                    )],
                )
            })?;
            host::default_hopper_launcher_path(
                std::env::consts::OS,
                &home,
                host::is_executable_file,
            )
            .map_err(|error| {
                ConfigurationError::new(
                    environment::INVALID_ENVIRONMENT,
                    vec![ConfigurationSettingIssue::new(
                        "HOPPER_LAUNCHER_PATH",
                        format!(
                            "Could not inspect a default Hopper launcher candidate: {error}. Set HOPPER_LAUNCHER_PATH explicitly."
                        ),
                    )],
                )
            })?
        }
    };
    let ghidra_existing_project = env.ghidra_project_path.map(|path| GhidraProjectSelection {
        path,
        program_name: env.ghidra_program_name,
    });
    let ghidra_language_override =
        env.ghidra_language_id
            .map(|language_id| GhidraLanguageOverride {
                language_id,
                compiler_spec_id: env.ghidra_compiler_spec_id,
            });

    Ok(AppConfig {
        mcp_tool_families: env.mcp_tool_families,
        mcp_max_response_bytes: env.mcp_max_response_bytes,
        mcp_max_input_elements: env.mcp_max_input_elements,
        mcp_input_schema_profile: env.mcp_input_schema_profile,
        mcp_output_schema_profile: env.mcp_output_schema_profile,
        mcp_tool_catalog_profile: env.mcp_tool_catalog_profile,
        analysis_provider: env.analysis_provider,
        ida_mcp_config_path: env.ida_mcp_config,
        ghidra_install_dir: env.ghidra_install_dir,
        ghidra_java_home: env.java_home,
        ghidra_startup_timeout_ms: env.ghidra_startup_timeout_ms,
        ghidra_decompile_timeout_seconds: env.ghidra_decompile_timeout_seconds,
        ghidra_language_override,
        ghidra_disabled_analyzers: env.ghidra_disabled_analyzers,
        ghidra_seed_file: env.ghidra_seed_file,
        ghidra_existing_project,
        ghidra_native_aot_jar: env.ghidra_nativeaot_jar,
        ilspy_cmd_path: env.ilspy_cmd_path,
        hopper_launcher_path,
        hopper_startup_timeout_ms: env.hopper_startup_timeout_ms,
        hopper_caller_scan_budget_ms: ResolvedValue::resolve(
            env.hopper_caller_scan_budget_ms,
            DEFAULT_HOPPER_CALLER_SCAN_BUDGET_MS,
        ),
        hopper_target_path: env.hopper_target_path,
        hopper_target_kind: env.hopper_target_kind,
        hopper_loader_args: env.hopper_loader_args,
        log_level: env.log_level,
        reference_secret_patterns: env.reference_secret_patterns,
        bridge_max_request_bytes: ResolvedValue::resolve(
            env.bridge_max_request_bytes,
            DEFAULT_BRIDGE_MAX_REQUEST_BYTES,
        ),
        regex_matching_deadline_ms: ResolvedValue::resolve(
            env.regex_matching_deadline_ms,
            DEFAULT_REGEX_MATCHING_DEADLINE_MS,
        ),
        regex_worker_heap_request_mib: ResolvedValue::resolve(
            env.regex_worker_heap_request_mib,
            DEFAULT_REGEX_WORKER_HEAP_REQUEST_MIB,
        ),
    })
}
