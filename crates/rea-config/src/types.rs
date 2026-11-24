//! Typed configuration values shared by the parsed environment and the
//! application configuration projection. Mirrors upstream `src/config/types.ts`
//! and the value types its parsers produce.

/// Whether a resolved value came from the environment or the built-in default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueSource {
    /// The built-in default; the setting was unset.
    Default,
    /// The environment setting.
    Setting,
}

/// A resolved numeric limit and where it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedValue {
    /// The effective value.
    pub value: u64,
    /// Whether `value` is the default or the environment setting.
    pub source: ValueSource,
}

impl ResolvedValue {
    /// Use the configured value when present, otherwise the built-in default.
    pub(crate) fn resolve(configured: Option<u64>, default: u64) -> Self {
        match configured {
            Some(value) => Self {
                value,
                source: ValueSource::Setting,
            },
            None => Self {
                value: default,
                source: ValueSource::Default,
            },
        }
    }
}

/// Supported structured log levels at the process boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// `trace`.
    Trace,
    /// `debug`.
    Debug,
    /// `info`, the default.
    Info,
    /// `warn`.
    Warn,
    /// `error`.
    Error,
    /// `fatal`.
    Fatal,
    /// `silent`.
    Silent,
}

/// Analysis provider selection: automatic policy or one explicit provider ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalysisProviderSelector {
    /// `auto`, the default: choose a provider by policy.
    Auto,
    /// A provider ID named by the setting.
    Provider(String),
}

/// Whether a Hopper target is an executable or a Hopper database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopperTargetKind {
    /// `executable`, the default.
    Executable,
    /// `database`.
    Database,
}

/// `REA_MCP_INPUT_SCHEMA_PROFILE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpInputSchemaProfile {
    /// `compact`, the default.
    Compact,
    /// `full`.
    Full,
}

/// `REA_MCP_OUTPUT_SCHEMA_PROFILE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpOutputSchemaProfile {
    /// `full`, the default.
    Full,
    /// `compact`.
    Compact,
    /// `off`: output schemas are omitted.
    Off,
}

/// `REA_MCP_TOOL_CATALOG_PROFILE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpToolCatalogProfile {
    /// `full`, the default.
    Full,
    /// `hot-cold`.
    HotCold,
}

/// Tool family ids in upstream's published order (`src/contracts/toolFamilyIds.ts`).
pub const MCP_TOOL_FAMILY_IDS: [&str; 18] = [
    "direct",
    "enhanced",
    "native",
    "artifact",
    "managed",
    "firmware",
    "android",
    "pcap",
    "flutter",
    "frida",
    "apktool",
    "jeb",
    "adb",
    "browser",
    "electron",
    "javascript-runtime",
    "application",
    "session",
];

/// One advertised MCP tool family, admitted from `MCP_TOOL_FAMILY_IDS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpToolFamily(&'static str);

impl McpToolFamily {
    pub(crate) fn parse(id: &str) -> Option<Self> {
        MCP_TOOL_FAMILY_IDS
            .into_iter()
            .find(|known| *known == id)
            .map(Self)
    }

    /// The family ID as the setting names it.
    pub fn id(self) -> &'static str {
        self.0
    }
}

/// A Ghidra language selection from `REA_GHIDRA_LANGUAGE_ID` and, optionally,
/// `REA_GHIDRA_COMPILER_SPEC_ID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhidraLanguageOverride {
    /// The Ghidra language ID, such as `x86:LE:32:default`.
    pub language_id: String,
    /// Absent selects the language's default compiler spec.
    pub compiler_spec_id: Option<String>,
}

/// An existing Ghidra project from `REA_GHIDRA_PROJECT_PATH` and, optionally,
/// `REA_GHIDRA_PROGRAM_NAME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhidraProjectSelection {
    /// Absolute path to the expanded `.gpr` project marker.
    pub path: String,
    /// The exact program name in the project root, when selected.
    pub program_name: Option<String>,
}

/// Application configuration resolved from the environment at startup.
/// Projection of `Environment` with defaults applied and related settings grouped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    /// `REA_MCP_TOOL_FAMILIES`, when set.
    pub mcp_tool_families: Option<Vec<McpToolFamily>>,
    /// `REA_MCP_MAX_RESPONSE_BYTES`, when set.
    pub mcp_max_response_bytes: Option<u64>,
    /// `REA_MCP_MAX_INPUT_ELEMENTS`, when set.
    pub mcp_max_input_elements: Option<u64>,
    /// `REA_MCP_INPUT_SCHEMA_PROFILE`, when set.
    pub mcp_input_schema_profile: Option<McpInputSchemaProfile>,
    /// `REA_MCP_OUTPUT_SCHEMA_PROFILE`, when set.
    pub mcp_output_schema_profile: Option<McpOutputSchemaProfile>,
    /// `REA_MCP_TOOL_CATALOG_PROFILE`, when set.
    pub mcp_tool_catalog_profile: Option<McpToolCatalogProfile>,
    /// `REA_ANALYSIS_PROVIDER`; `Auto` when unset.
    pub analysis_provider: AnalysisProviderSelector,
    /// `REA_IDA_MCP_CONFIG`, when set.
    pub ida_mcp_config_path: Option<String>,
    /// `GHIDRA_INSTALL_DIR`, when set.
    pub ghidra_install_dir: Option<String>,
    /// `JAVA_HOME`, when set.
    pub ghidra_java_home: Option<String>,
    /// `REA_GHIDRA_STARTUP_TIMEOUT_MS`, or its default.
    pub ghidra_startup_timeout_ms: u64,
    /// `REA_GHIDRA_DECOMPILE_TIMEOUT_SECONDS`, when set.
    pub ghidra_decompile_timeout_seconds: Option<u64>,
    /// `REA_GHIDRA_LANGUAGE_ID`, when set.
    pub ghidra_language_override: Option<GhidraLanguageOverride>,
    /// `REA_GHIDRA_DISABLED_ANALYZERS`, when it names at least one analyzer.
    pub ghidra_disabled_analyzers: Option<Vec<String>>,
    /// `REA_GHIDRA_SEED_FILE`, when set.
    pub ghidra_seed_file: Option<String>,
    /// `REA_GHIDRA_PROJECT_PATH`, when set.
    pub ghidra_existing_project: Option<GhidraProjectSelection>,
    /// `REA_GHIDRA_NATIVEAOT_JAR`, when set.
    pub ghidra_native_aot_jar: Option<String>,
    /// `REA_ILSPY_CMD_PATH`, when set.
    pub ilspy_cmd_path: Option<String>,
    /// `HOPPER_LAUNCHER_PATH`, or the launcher found on the host.
    pub hopper_launcher_path: String,
    /// `REA_HOPPER_STARTUP_TIMEOUT_MS`, or its default.
    pub hopper_startup_timeout_ms: u64,
    /// Cooperative per-operation budget for forward caller reconciliation.
    pub hopper_caller_scan_budget_ms: ResolvedValue,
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
    /// Hopper and Cutter request payload ceiling resolved at startup.
    pub bridge_max_request_bytes: ResolvedValue,
    /// Supervised ECMAScript matching deadline resolved at startup.
    pub regex_matching_deadline_ms: ResolvedValue,
    /// Regex worker old-generation request resolved at startup.
    pub regex_worker_heap_request_mib: ResolvedValue,
}
