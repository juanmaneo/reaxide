//! Environment admission in upstream's stage order (`src/config/environment.ts`).
//!
//! Stage 1 admits each known setting and reports every refusal, in upstream's
//! schema order, each with its first failed constraint. Stage 2 decodes the
//! JSON arrays and stops at the first refusal. Stage 3 checks cross-setting
//! rules and runs only once stages 1 and 2 pass.

use std::collections::HashMap;

use crate::settings::{
    self, Bounds, DEFAULT_GHIDRA_STARTUP_TIMEOUT_MS, DEFAULT_HOPPER_STARTUP_TIMEOUT_MS,
    DEFAULT_SWIFTC_COMPILE_TIMEOUT_MS,
};
use crate::types::{
    AnalysisProviderSelector, HopperTargetKind, LogLevel, McpInputSchemaProfile,
    McpOutputSchemaProfile, McpToolCatalogProfile, McpToolFamily,
};
use crate::{ConfigurationError, ConfigurationSettingIssue};

pub(crate) const INVALID_ENVIRONMENT: &str = "Invalid REA environment configuration";
const INVALID_GHIDRA_PROJECT: &str = "Invalid existing Ghidra project configuration";
const NUL_CONSTRAINT: &str = "Environment variable names and values must not contain NUL bytes";
const OVERRIDE_CONFLICT: &str =
    "Import and analysis overrides cannot be combined with an existing project";

/// JEB settings are validated by its provider composition, not at startup, so
/// they are ignored here and cannot block unrelated CLI or MCP startup.
const JEB_SETTINGS: [&str; 2] = ["REA_JEB_MCP_TIMEOUT_MS", "REA_JEB_MCP_URL"];

/// Admitted environment settings. Field names are the setting name without its
/// `REA_` prefix, lowercased; `GHIDRA_INSTALL_DIR`, `JAVA_HOME`, and
/// `HOPPER_*` keep their names. Upstream's `.optional()` settings are `Option`;
/// its `.default(...)` settings are concrete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    /// `REA_DEBUGGER_COMMAND_DEADLINE_MS`, when set.
    pub debugger_command_deadline_ms: Option<u64>,
    /// `REA_DEBUGGER_MAX_SESSIONS`, when set.
    pub debugger_max_sessions: Option<u64>,
    /// `REA_DEBUGGER_MAX_PENDING_COMMANDS`, when set.
    pub debugger_max_pending_commands: Option<u64>,
    /// `REA_DEBUGGER_MAX_COMMAND_OUTPUT_BYTES`, when set.
    pub debugger_max_command_output_bytes: Option<u64>,
    /// `REA_ANALYSIS_PROVIDER`; `Auto` when unset.
    pub analysis_provider: AnalysisProviderSelector,
    /// `REA_BRIDGE_MAX_REQUEST_BYTES`, when set.
    pub bridge_max_request_bytes: Option<u64>,
    /// `REA_MCP_MAX_RESPONSE_BYTES`, when set.
    pub mcp_max_response_bytes: Option<u64>,
    /// `REA_MCP_MAX_INPUT_ELEMENTS`, when set.
    pub mcp_max_input_elements: Option<u64>,
    /// `REA_ASAR_MAX_HEADER_BYTES`, when set.
    pub asar_max_header_bytes: Option<u64>,
    /// `REA_CAPTURE_DECODER_OLD_GENERATION_MIB`, when set.
    pub capture_decoder_old_generation_mib: Option<u64>,
    /// `REA_REGEX_MATCHING_DEADLINE_MS`, when set.
    pub regex_matching_deadline_ms: Option<u64>,
    /// `REA_REGEX_WORKER_HEAP_REQUEST_MIB`, when set.
    pub regex_worker_heap_request_mib: Option<u64>,
    /// `REA_WINDOWS_CHANGE_TIME_DRIFT_MS`, when set.
    pub windows_change_time_drift_ms: Option<u64>,
    /// `REA_WINDOWS_CHANGE_TIME_SETTLE_POLL_MS`, when set.
    pub windows_change_time_settle_poll_ms: Option<u64>,
    /// `REA_WINDOWS_CHANGE_TIME_SETTLE_MAX_POLLS`, when set.
    pub windows_change_time_settle_max_polls: Option<u64>,
    /// `REA_MCP_INITIALIZE_BUDGET_MS`, when set.
    pub mcp_initialize_budget_ms: Option<u64>,
    /// `REA_MCP_TOOLS_LIST_BUDGET_MS`, when set.
    pub mcp_tools_list_budget_ms: Option<u64>,
    /// `REA_MCP_FIRST_CATALOG_BUDGET_MS`, when set.
    pub mcp_first_catalog_budget_ms: Option<u64>,
    /// `REA_MCP_DOCTOR_DEADLINE_MS`, when set.
    pub mcp_doctor_deadline_ms: Option<u64>,
    /// `REA_MCP_INPUT_SCHEMA_PROFILE`, when set.
    pub mcp_input_schema_profile: Option<McpInputSchemaProfile>,
    /// `REA_MCP_TOOL_FAMILIES`, when set.
    pub mcp_tool_families: Option<Vec<McpToolFamily>>,
    /// `REA_MCP_OUTPUT_SCHEMA_PROFILE`, when set.
    pub mcp_output_schema_profile: Option<McpOutputSchemaProfile>,
    /// `REA_MCP_TOOL_CATALOG_PROFILE`, when set.
    pub mcp_tool_catalog_profile: Option<McpToolCatalogProfile>,
    /// `REA_IDA_MCP_CONFIG`, when set.
    pub ida_mcp_config: Option<String>,
    /// `GHIDRA_INSTALL_DIR`, when set.
    pub ghidra_install_dir: Option<String>,
    /// `JAVA_HOME`, when set.
    pub java_home: Option<String>,
    /// `REA_GHIDRA_NATIVEAOT_JAR`, when set.
    pub ghidra_nativeaot_jar: Option<String>,
    /// `REA_GHIDRA_STARTUP_TIMEOUT_MS`; its default when unset.
    pub ghidra_startup_timeout_ms: u64,
    /// `REA_HOPPER_STARTUP_TIMEOUT_MS`; its default when unset.
    pub hopper_startup_timeout_ms: u64,
    /// `REA_HOPPER_CALLER_SCAN_BUDGET_MS`, when set. Upstream defaults this
    /// setting, but it stays `Option` so the projection can record whether the
    /// environment supplied it.
    pub hopper_caller_scan_budget_ms: Option<u64>,
    /// `REA_SWIFTC_COMPILE_TIMEOUT_MS`; its default when unset.
    pub swiftc_compile_timeout_ms: u64,
    /// `REA_GHIDRA_DECOMPILE_TIMEOUT_SECONDS`, when set.
    pub ghidra_decompile_timeout_seconds: Option<u64>,
    /// `REA_GHIDRA_PROJECT_PATH`, when set.
    pub ghidra_project_path: Option<String>,
    /// `REA_GHIDRA_PROGRAM_NAME`, when set.
    pub ghidra_program_name: Option<String>,
    /// `REA_GHIDRA_LANGUAGE_ID`, when set.
    pub ghidra_language_id: Option<String>,
    /// `REA_GHIDRA_COMPILER_SPEC_ID`, when set.
    pub ghidra_compiler_spec_id: Option<String>,
    /// `REA_GHIDRA_DISABLED_ANALYZERS`, when set. `None` when the list is blank,
    /// which selects no override.
    pub ghidra_disabled_analyzers: Option<Vec<String>>,
    /// `REA_GHIDRA_SEED_FILE`, when set.
    pub ghidra_seed_file: Option<String>,
    /// `REA_ILSPY_CMD_PATH`, when set.
    pub ilspy_cmd_path: Option<String>,
    /// `HOPPER_LAUNCHER_PATH`, when set.
    pub hopper_launcher_path: Option<String>,
    /// `HOPPER_TARGET_PATH`, when set.
    pub hopper_target_path: Option<String>,
    /// `HOPPER_TARGET_KIND`; `Executable` when unset.
    pub hopper_target_kind: HopperTargetKind,
    /// `HOPPER_LOADER_ARGS_JSON`, decoded; empty when unset.
    pub hopper_loader_args: Vec<String>,
    /// `REA_LOG_LEVEL`; `Info` when unset.
    pub log_level: LogLevel,
    /// `REA_REFERENCE_SECRET_PATTERNS_JSON`, decoded; empty when unset.
    pub reference_secret_patterns: Vec<String>,
}

/// Parse and cross-check the REA environment. Values are never included in the
/// returned error, except the Windows ChangeTime message, which names its value.
pub fn parse_environment(
    values: &HashMap<String, String>,
) -> Result<Environment, ConfigurationError> {
    check_nul_bytes(values)?;

    let mut reader = Reader {
        values,
        issues: Vec::new(),
    };
    let debugger_command_deadline_ms = reader.counted(settings::DEBUGGER_COMMAND_DEADLINE_MS);
    let debugger_max_sessions = reader.counted(settings::DEBUGGER_MAX_SESSIONS);
    let debugger_max_pending_commands = reader.counted(settings::DEBUGGER_MAX_PENDING_COMMANDS);
    let debugger_max_command_output_bytes =
        reader.counted(settings::DEBUGGER_MAX_COMMAND_OUTPUT_BYTES);
    let analysis_provider = reader
        .admit("REA_ANALYSIS_PROVIDER", settings::analysis_provider)
        .unwrap_or(AnalysisProviderSelector::Auto);
    let bridge_max_request_bytes = reader.admit(
        "REA_BRIDGE_MAX_REQUEST_BYTES",
        settings::bridge_max_request_bytes,
    );
    let mcp_max_response_bytes = reader.admit(
        "REA_MCP_MAX_RESPONSE_BYTES",
        settings::mcp_max_response_bytes,
    );
    let mcp_max_input_elements = reader.admit(
        "REA_MCP_MAX_INPUT_ELEMENTS",
        settings::mcp_max_input_elements,
    );
    let asar_max_header_bytes =
        reader.admit("REA_ASAR_MAX_HEADER_BYTES", settings::asar_max_header_bytes);
    let capture_decoder_old_generation_mib = reader.admit(
        "REA_CAPTURE_DECODER_OLD_GENERATION_MIB",
        settings::capture_decoder_old_generation_mib,
    );
    let regex_matching_deadline_ms = reader.counted(settings::REGEX_MATCHING_DEADLINE_MS);
    let regex_worker_heap_request_mib = reader.admit(
        "REA_REGEX_WORKER_HEAP_REQUEST_MIB",
        settings::regex_worker_heap_request_mib,
    );
    let windows_change_time_drift_ms = reader.echoing(settings::WINDOWS_CHANGE_TIME_DRIFT_MS);
    let windows_change_time_settle_poll_ms =
        reader.echoing(settings::WINDOWS_CHANGE_TIME_SETTLE_POLL_MS);
    let windows_change_time_settle_max_polls =
        reader.echoing(settings::WINDOWS_CHANGE_TIME_SETTLE_MAX_POLLS);
    let mcp_initialize_budget_ms = reader.counted(settings::MCP_INITIALIZE_BUDGET_MS);
    let mcp_tools_list_budget_ms = reader.counted(settings::MCP_TOOLS_LIST_BUDGET_MS);
    let mcp_first_catalog_budget_ms = reader.counted(settings::MCP_FIRST_CATALOG_BUDGET_MS);
    let mcp_doctor_deadline_ms = reader.counted(settings::MCP_DOCTOR_DEADLINE_MS);
    let mcp_input_schema_profile = reader.admit(
        "REA_MCP_INPUT_SCHEMA_PROFILE",
        settings::mcp_input_schema_profile,
    );
    let mcp_tool_families = reader.admit("REA_MCP_TOOL_FAMILIES", settings::mcp_tool_families);
    let mcp_output_schema_profile = reader.admit(
        "REA_MCP_OUTPUT_SCHEMA_PROFILE",
        settings::mcp_output_schema_profile,
    );
    let mcp_tool_catalog_profile = reader.admit(
        "REA_MCP_TOOL_CATALOG_PROFILE",
        settings::mcp_tool_catalog_profile,
    );
    let ida_mcp_config = reader.absolute_path("REA_IDA_MCP_CONFIG");
    let ghidra_install_dir = reader.absolute_path("GHIDRA_INSTALL_DIR");
    let java_home = reader.absolute_path("JAVA_HOME");
    let ghidra_nativeaot_jar = reader.absolute_path("REA_GHIDRA_NATIVEAOT_JAR");
    let ghidra_startup_timeout_ms = reader.provider_timeout("REA_GHIDRA_STARTUP_TIMEOUT_MS");
    let hopper_startup_timeout_ms = reader.provider_timeout("REA_HOPPER_STARTUP_TIMEOUT_MS");
    let hopper_caller_scan_budget_ms = reader.provider_timeout("REA_HOPPER_CALLER_SCAN_BUDGET_MS");
    let swiftc_compile_timeout_ms = reader.provider_timeout("REA_SWIFTC_COMPILE_TIMEOUT_MS");
    let ghidra_decompile_timeout_seconds = reader.admit(
        "REA_GHIDRA_DECOMPILE_TIMEOUT_SECONDS",
        settings::ghidra_decompile_timeout_seconds,
    );
    let ghidra_project_path =
        reader.admit("REA_GHIDRA_PROJECT_PATH", settings::ghidra_project_path);
    let ghidra_program_name =
        reader.admit("REA_GHIDRA_PROGRAM_NAME", settings::ghidra_program_name);
    let ghidra_language_id = reader.admit("REA_GHIDRA_LANGUAGE_ID", settings::ghidra_language_id);
    let ghidra_compiler_spec_id = reader.admit(
        "REA_GHIDRA_COMPILER_SPEC_ID",
        settings::ghidra_compiler_spec_id,
    );
    let ghidra_disabled_analyzers = reader
        .admit(
            "REA_GHIDRA_DISABLED_ANALYZERS",
            settings::ghidra_disabled_analyzers,
        )
        .flatten();
    let ghidra_seed_file = reader.absolute_path("REA_GHIDRA_SEED_FILE");
    let ilspy_cmd_path = reader.absolute_path("REA_ILSPY_CMD_PATH");
    let hopper_launcher_path = reader.non_empty("HOPPER_LAUNCHER_PATH");
    let hopper_target_path = reader.non_empty("HOPPER_TARGET_PATH");
    let hopper_target_kind = reader
        .admit("HOPPER_TARGET_KIND", settings::hopper_target_kind)
        .unwrap_or(HopperTargetKind::Executable);
    let log_level = reader
        .admit("REA_LOG_LEVEL", settings::log_level)
        .unwrap_or(LogLevel::Info);

    if !reader.issues.is_empty() {
        return Err(ConfigurationError::new(INVALID_ENVIRONMENT, reader.issues));
    }

    let hopper_loader_args = json_string_array(
        "HOPPER_LOADER_ARGS_JSON",
        encoded_or_empty(values, "HOPPER_LOADER_ARGS_JSON"),
        "must encode an array of strings without NUL bytes",
        |item| !item.contains('\0'),
    )?;
    let reference_secret_patterns = json_string_array(
        "REA_REFERENCE_SECRET_PATTERNS_JSON",
        encoded_or_empty(values, "REA_REFERENCE_SECRET_PATTERNS_JSON"),
        "must encode an array of strings",
        |item| !item.is_empty(),
    )?;

    if ghidra_project_path.is_none() {
        if ghidra_program_name.is_some() {
            return Err(ConfigurationError::new(
                INVALID_GHIDRA_PROJECT,
                vec![ConfigurationSettingIssue::new(
                    "REA_GHIDRA_PROGRAM_NAME",
                    "requires REA_GHIDRA_PROJECT_PATH",
                )],
            ));
        }
    } else {
        let overrides = [
            ("REA_GHIDRA_LANGUAGE_ID", ghidra_language_id.is_some()),
            (
                "REA_GHIDRA_COMPILER_SPEC_ID",
                ghidra_compiler_spec_id.is_some(),
            ),
            ("REA_GHIDRA_SEED_FILE", ghidra_seed_file.is_some()),
            (
                "REA_GHIDRA_DISABLED_ANALYZERS",
                ghidra_disabled_analyzers.is_some(),
            ),
            ("REA_GHIDRA_NATIVEAOT_JAR", ghidra_nativeaot_jar.is_some()),
        ];
        let conflicts: Vec<ConfigurationSettingIssue> = overrides
            .into_iter()
            .filter(|(_, present)| *present)
            .map(|(setting, _)| ConfigurationSettingIssue::new(setting, OVERRIDE_CONFLICT))
            .collect();
        if !conflicts.is_empty() {
            return Err(ConfigurationError::new(INVALID_GHIDRA_PROJECT, conflicts));
        }
    }

    // Ghidra's analyzeHeadless accepts -cspec only together with -processor.
    if ghidra_compiler_spec_id.is_some() && ghidra_language_id.is_none() {
        return Err(ConfigurationError::new(
            INVALID_ENVIRONMENT,
            vec![ConfigurationSettingIssue::new(
                "REA_GHIDRA_COMPILER_SPEC_ID",
                "requires REA_GHIDRA_LANGUAGE_ID",
            )],
        ));
    }

    Ok(Environment {
        debugger_command_deadline_ms,
        debugger_max_sessions,
        debugger_max_pending_commands,
        debugger_max_command_output_bytes,
        analysis_provider,
        bridge_max_request_bytes,
        mcp_max_response_bytes,
        mcp_max_input_elements,
        asar_max_header_bytes,
        capture_decoder_old_generation_mib,
        regex_matching_deadline_ms,
        regex_worker_heap_request_mib,
        windows_change_time_drift_ms,
        windows_change_time_settle_poll_ms,
        windows_change_time_settle_max_polls,
        mcp_initialize_budget_ms,
        mcp_tools_list_budget_ms,
        mcp_first_catalog_budget_ms,
        mcp_doctor_deadline_ms,
        mcp_input_schema_profile,
        mcp_tool_families,
        mcp_output_schema_profile,
        mcp_tool_catalog_profile,
        ida_mcp_config,
        ghidra_install_dir,
        java_home,
        ghidra_nativeaot_jar,
        ghidra_startup_timeout_ms: ghidra_startup_timeout_ms
            .unwrap_or(DEFAULT_GHIDRA_STARTUP_TIMEOUT_MS),
        hopper_startup_timeout_ms: hopper_startup_timeout_ms
            .unwrap_or(DEFAULT_HOPPER_STARTUP_TIMEOUT_MS),
        hopper_caller_scan_budget_ms,
        swiftc_compile_timeout_ms: swiftc_compile_timeout_ms
            .unwrap_or(DEFAULT_SWIFTC_COMPILE_TIMEOUT_MS),
        ghidra_decompile_timeout_seconds,
        ghidra_project_path,
        ghidra_program_name,
        ghidra_language_id,
        ghidra_compiler_spec_id,
        ghidra_disabled_analyzers,
        ghidra_seed_file,
        ilspy_cmd_path,
        hopper_launcher_path,
        hopper_target_path,
        hopper_target_kind,
        hopper_loader_args,
        log_level,
        reference_secret_patterns,
    })
}

/// Refuse NUL bytes in any setting name or value, before schema admission.
/// Issues are sorted by name because the environment map has no stable order.
fn check_nul_bytes(values: &HashMap<String, String>) -> Result<(), ConfigurationError> {
    let mut settings: Vec<ConfigurationSettingIssue> = values
        .iter()
        .filter(|(name, _)| !JEB_SETTINGS.contains(&name.as_str()))
        .filter(|(name, value)| name.contains('\0') || value.contains('\0'))
        .map(|(name, _)| ConfigurationSettingIssue::new(name.as_str(), NUL_CONSTRAINT))
        .collect();
    if settings.is_empty() {
        return Ok(());
    }
    settings.sort_by(|left, right| left.setting.cmp(&right.setting));
    Err(ConfigurationError::new(INVALID_ENVIRONMENT, settings))
}

/// Records stage-1 refusals in admission order. Each setting reports only the
/// first constraint it fails.
struct Reader<'a> {
    values: &'a HashMap<String, String>,
    issues: Vec<ConfigurationSettingIssue>,
}

impl Reader<'_> {
    /// Admit `setting` when present, recording its constraint when refused.
    fn admit<T>(
        &mut self,
        setting: &str,
        admit: impl FnOnce(&str) -> Result<T, String>,
    ) -> Option<T> {
        let raw = self.values.get(setting)?;
        match admit(raw) {
            Ok(value) => Some(value),
            Err(constraint) => {
                self.issues
                    .push(ConfigurationSettingIssue::new(setting, constraint));
                None
            }
        }
    }

    fn counted(&mut self, bounds: Bounds) -> Option<u64> {
        self.admit(bounds.setting, |raw| bounds.admit(raw))
    }

    fn echoing(&mut self, bounds: Bounds) -> Option<u64> {
        self.admit(bounds.setting, |raw| bounds.admit_echoing(raw))
    }

    fn provider_timeout(&mut self, setting: &str) -> Option<u64> {
        self.admit(setting, |raw| settings::provider_timeout_ms(setting, raw))
    }

    fn absolute_path(&mut self, setting: &str) -> Option<String> {
        self.admit(setting, |raw| settings::absolute_path(setting, raw))
    }

    fn non_empty(&mut self, setting: &str) -> Option<String> {
        self.admit(setting, |raw| settings::non_empty(setting, raw))
    }
}

/// The encoded value, with an absent setting decoding as an empty array.
fn encoded_or_empty<'a>(values: &'a HashMap<String, String>, setting: &str) -> &'a str {
    values.get(setting).map_or("[]", String::as_str)
}

/// Decode a JSON array of strings, refusing at the first malformed element.
/// Upstream's message and setting constraint are the same `{setting} {requirement}`.
fn json_string_array(
    setting: &str,
    encoded: &str,
    requirement: &str,
    admits_item: impl Fn(&str) -> bool,
) -> Result<Vec<String>, ConfigurationError> {
    let refuse = |refusal_detail: &str| {
        let constraint = format!("{setting} {refusal_detail}");
        ConfigurationError::new(
            constraint.clone(),
            vec![ConfigurationSettingIssue::new(setting, constraint)],
        )
    };
    let decoded: serde_json::Value =
        serde_json::from_str(encoded).map_err(|_| refuse("must be valid JSON"))?;
    let serde_json::Value::Array(items) = decoded else {
        return Err(refuse(requirement));
    };
    items
        .into_iter()
        .map(|item| match item {
            serde_json::Value::String(text) if admits_item(&text) => Ok(text),
            _ => Err(refuse(requirement)),
        })
        .collect()
}
