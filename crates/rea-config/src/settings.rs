//! Admission rules for individual settings. Each function parses one raw value
//! and returns either the typed value or the constraint text that refuses it.
//! The texts mirror upstream `src/config/*.ts`; PORTING.md lists the few that
//! are ours.

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::types::{
    AnalysisProviderSelector, HopperTargetKind, LogLevel, McpInputSchemaProfile,
    McpOutputSchemaProfile, McpToolCatalogProfile, McpToolFamily,
};

/// `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
/// Largest delay Node schedules exactly. A larger `setTimeout` delay fires after 1 ms.
const MAX_TIMER_DELAY_MS: u64 = 2_147_483_647;
/// V8's single-string ceiling on the Node version upstream targets.
const NODE_MAX_STRING_LENGTH: u64 = 536_870_888;
/// Debugger output retention whose worst-case JSON escaping (six code units per
/// byte) still fits under the string ceiling after the evidence envelope.
const MAX_DEBUGGER_COMMAND_OUTPUT_BYTES: u64 = (NODE_MAX_STRING_LENGTH - 1024 * 1024) / 6;
const MAX_GHIDRA_DECOMPILE_TIMEOUT_SECONDS: u64 = MAX_TIMER_DELAY_MS / 1000;
/// One byte is reserved for the framing LF of the encoded request.
const MAX_BRIDGE_REQUEST_BYTES: u64 = NODE_MAX_STRING_LENGTH - 1;
const MIN_BRIDGE_REQUEST_BYTES: u64 = 7_464;
const MIN_MCP_RESPONSE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_ASAR_HEADER_BYTES: u64 = 268_435_456;

pub(crate) const DEFAULT_GHIDRA_STARTUP_TIMEOUT_MS: u64 = 330_000;
pub(crate) const DEFAULT_HOPPER_STARTUP_TIMEOUT_MS: u64 = 120_000;
pub(crate) const DEFAULT_HOPPER_CALLER_SCAN_BUDGET_MS: u64 = 2_000;
pub(crate) const DEFAULT_SWIFTC_COMPILE_TIMEOUT_MS: u64 = 120_000;
pub(crate) const DEFAULT_BRIDGE_MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const DEFAULT_REGEX_MATCHING_DEADLINE_MS: u64 = 5_000;
pub(crate) const DEFAULT_REGEX_WORKER_HEAP_REQUEST_MIB: u64 = 128;

/// A counted setting: a positive decimal integer within `minimum..=maximum`.
#[derive(Clone, Copy)]
pub(crate) struct Bounds {
    pub(crate) setting: &'static str,
    pub(crate) minimum: u64,
    pub(crate) maximum: u64,
    pub(crate) default_value: u64,
    pub(crate) unit: &'static str,
}

impl Bounds {
    fn in_range(self, raw: &str) -> Option<u64> {
        positive_decimal(raw).filter(|value| (self.minimum..=self.maximum).contains(value))
    }

    pub(crate) fn admit(self, raw: &str) -> Result<u64, String> {
        self.in_range(raw).ok_or_else(|| {
            let delay = if self.unit == "ms" {
                " Node schedules a delay above that maximum as 1 ms, so a larger value is refused."
            } else {
                ""
            };
            format!(
                "{setting} must be a positive decimal integer from {minimum} to {maximum} {unit}; the default is {default_value} {unit}.{delay}",
                setting = self.setting,
                minimum = self.minimum,
                maximum = self.maximum,
                unit = self.unit,
                default_value = self.default_value,
            )
        })
    }

    /// Windows ChangeTime settle values echo the rejected value: the operator
    /// needs it to find the environment that set it.
    pub(crate) fn admit_echoing(self, raw: &str) -> Result<u64, String> {
        self.in_range(raw).ok_or_else(|| {
            format!(
                "The effective {setting} value is {raw} {unit} (source setting; default {default_value} {unit}, floor {minimum} {unit}, maximum {maximum} {unit}). Set {setting} in the environment that starts REA to a positive decimal integer from {minimum} to {maximum}, then restart REA.",
                setting = self.setting,
                unit = self.unit,
                default_value = self.default_value,
                minimum = self.minimum,
                maximum = self.maximum,
            )
        })
    }
}

pub(crate) const DEBUGGER_COMMAND_DEADLINE_MS: Bounds = Bounds {
    setting: "REA_DEBUGGER_COMMAND_DEADLINE_MS",
    minimum: 1,
    maximum: MAX_TIMER_DELAY_MS,
    default_value: 120_000,
    unit: "ms",
};
pub(crate) const DEBUGGER_MAX_SESSIONS: Bounds = Bounds {
    setting: "REA_DEBUGGER_MAX_SESSIONS",
    minimum: 1,
    maximum: 64,
    default_value: 8,
    unit: "sessions",
};
pub(crate) const DEBUGGER_MAX_PENDING_COMMANDS: Bounds = Bounds {
    setting: "REA_DEBUGGER_MAX_PENDING_COMMANDS",
    minimum: 1,
    maximum: 256,
    default_value: 16,
    unit: "commands",
};
pub(crate) const DEBUGGER_MAX_COMMAND_OUTPUT_BYTES: Bounds = Bounds {
    setting: "REA_DEBUGGER_MAX_COMMAND_OUTPUT_BYTES",
    minimum: 1,
    maximum: MAX_DEBUGGER_COMMAND_OUTPUT_BYTES,
    default_value: 16 * 1024 * 1024,
    unit: "bytes",
};
pub(crate) const REGEX_MATCHING_DEADLINE_MS: Bounds = Bounds {
    setting: "REA_REGEX_MATCHING_DEADLINE_MS",
    minimum: 1,
    maximum: MAX_TIMER_DELAY_MS,
    default_value: DEFAULT_REGEX_MATCHING_DEADLINE_MS,
    unit: "ms",
};
pub(crate) const MCP_INITIALIZE_BUDGET_MS: Bounds = Bounds {
    setting: "REA_MCP_INITIALIZE_BUDGET_MS",
    minimum: 1,
    maximum: MAX_TIMER_DELAY_MS,
    default_value: 15_000,
    unit: "ms",
};
pub(crate) const MCP_TOOLS_LIST_BUDGET_MS: Bounds = Bounds {
    setting: "REA_MCP_TOOLS_LIST_BUDGET_MS",
    minimum: 1,
    maximum: MAX_TIMER_DELAY_MS,
    default_value: 5_000,
    unit: "ms",
};
pub(crate) const MCP_FIRST_CATALOG_BUDGET_MS: Bounds = Bounds {
    setting: "REA_MCP_FIRST_CATALOG_BUDGET_MS",
    minimum: 1,
    maximum: MAX_TIMER_DELAY_MS,
    default_value: 20_000,
    unit: "ms",
};
pub(crate) const MCP_DOCTOR_DEADLINE_MS: Bounds = Bounds {
    setting: "REA_MCP_DOCTOR_DEADLINE_MS",
    minimum: 1,
    maximum: MAX_TIMER_DELAY_MS,
    default_value: 30_000,
    unit: "ms",
};
pub(crate) const WINDOWS_CHANGE_TIME_DRIFT_MS: Bounds = Bounds {
    setting: "REA_WINDOWS_CHANGE_TIME_DRIFT_MS",
    minimum: 1,
    maximum: 60_000,
    default_value: 2_000,
    unit: "ms",
};
pub(crate) const WINDOWS_CHANGE_TIME_SETTLE_POLL_MS: Bounds = Bounds {
    setting: "REA_WINDOWS_CHANGE_TIME_SETTLE_POLL_MS",
    minimum: 1,
    maximum: 1_000,
    default_value: 25,
    unit: "ms",
};
pub(crate) const WINDOWS_CHANGE_TIME_SETTLE_MAX_POLLS: Bounds = Bounds {
    setting: "REA_WINDOWS_CHANGE_TIME_SETTLE_MAX_POLLS",
    minimum: 1,
    maximum: 1_000,
    default_value: 40,
    unit: "polls",
};

/// A positive decimal integer as upstream's `^[1-9]\d*$` admits it. Values
/// beyond `u64` are refused, which callers treat as out of range.
fn positive_decimal(raw: &str) -> Option<u64> {
    let well_formed = raw.starts_with(|c: char| matches!(c, '1'..='9'))
        && raw.bytes().all(|byte| byte.is_ascii_digit());
    if well_formed { raw.parse().ok() } else { None }
}

pub(crate) fn provider_timeout_ms(setting: &str, raw: &str) -> Result<u64, String> {
    positive_decimal(raw)
        .filter(|value| (1..=MAX_TIMER_DELAY_MS).contains(value))
        .ok_or_else(|| {
            format!(
                "{setting} must be a positive decimal integer from 1 to {MAX_TIMER_DELAY_MS} ms; Node schedules a delay above that maximum as 1 ms, so a larger value is refused."
            )
        })
}

pub(crate) fn ghidra_decompile_timeout_seconds(raw: &str) -> Result<u64, String> {
    positive_decimal(raw)
        .filter(|value| (1..=MAX_GHIDRA_DECOMPILE_TIMEOUT_SECONDS).contains(value))
        .ok_or_else(|| {
            format!(
                "REA_GHIDRA_DECOMPILE_TIMEOUT_SECONDS must be a positive decimal integer from 1 to {MAX_GHIDRA_DECOMPILE_TIMEOUT_SECONDS} seconds."
            )
        })
}

pub(crate) fn bridge_max_request_bytes(raw: &str) -> Result<u64, String> {
    positive_decimal(raw)
        .filter(|value| (MIN_BRIDGE_REQUEST_BYTES..=MAX_BRIDGE_REQUEST_BYTES).contains(value))
        .ok_or_else(|| {
            format!(
                "REA_BRIDGE_MAX_REQUEST_BYTES must be a positive decimal integer from {MIN_BRIDGE_REQUEST_BYTES} to {MAX_BRIDGE_REQUEST_BYTES} bytes; the default is {DEFAULT_BRIDGE_MAX_REQUEST_BYTES} bytes (16 MiB). A value below {MIN_BRIDGE_REQUEST_BYTES} bytes cannot carry the largest admitted symbol-name command, and a larger value is refused so the encoded payload plus its framing LF stays one string under Node's single-string ceiling."
            )
        })
}

pub(crate) fn mcp_max_response_bytes(raw: &str) -> Result<u64, String> {
    positive_decimal(raw)
        .filter(|value| (MIN_MCP_RESPONSE_BYTES..=MAX_SAFE_INTEGER).contains(value))
        .ok_or_else(|| {
            format!(
                "REA_MCP_MAX_RESPONSE_BYTES must be a decimal safe integer at least {MIN_MCP_RESPONSE_BYTES} bytes, the default stdio receive-buffer size."
            )
        })
}

pub(crate) fn mcp_max_input_elements(raw: &str) -> Result<u64, String> {
    positive_decimal(raw)
        .filter(|value| (1..=MAX_SAFE_INTEGER).contains(value))
        .ok_or_else(|| {
            "REA_MCP_MAX_INPUT_ELEMENTS must be a positive decimal safe integer counting combined array elements and object members; the default is 1024.".to_owned()
        })
}

pub(crate) fn asar_max_header_bytes(raw: &str) -> Result<u64, String> {
    positive_decimal(raw)
        .filter(|value| (1..=MAX_ASAR_HEADER_BYTES).contains(value))
        .ok_or_else(|| {
            "REA_ASAR_MAX_HEADER_BYTES must be a positive decimal integer of at most 268435456 bytes (256 MiB); the default is 16777216 bytes (16 MiB).".to_owned()
        })
}

pub(crate) fn capture_decoder_old_generation_mib(raw: &str) -> Result<u64, String> {
    positive_decimal(raw)
        .filter(|value| (8..=16_384).contains(value))
        .ok_or_else(|| {
            "REA_CAPTURE_DECODER_OLD_GENERATION_MIB must be a decimal integer from 8 to 16384 MiB; the default is 192 MiB. An old generation below the decoder's 8 MiB semi-space aborts Node during startup instead of enforcing a limit, and a larger value is refused.".to_owned()
        })
}

pub(crate) fn regex_worker_heap_request_mib(raw: &str) -> Result<u64, String> {
    positive_decimal(raw)
        .filter(|value| (7..=16_384).contains(value))
        .ok_or_else(|| {
            "REA_REGEX_WORKER_HEAP_REQUEST_MIB must be a decimal integer from 7 to 16384 MiB; the default is 128 MiB. A request below 7 MiB aborts the worker during startup, and a larger value is refused.".to_owned()
        })
}

pub(crate) fn analysis_provider(raw: &str) -> Result<AnalysisProviderSelector, String> {
    if raw == "auto" {
        return Ok(AnalysisProviderSelector::Auto);
    }
    let well_formed = raw.starts_with(|c: char| c.is_ascii_lowercase())
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if well_formed {
        Ok(AnalysisProviderSelector::Provider(raw.to_owned()))
    } else {
        Err(r#"REA_ANALYSIS_PROVIDER must be "auto" or a provider ID of lowercase letters, digits, and hyphens that starts with a letter."#.to_owned())
    }
}

pub(crate) fn mcp_tool_families(raw: &str) -> Result<Vec<McpToolFamily>, String> {
    const CONSTRAINT: &str = "REA_MCP_TOOL_FAMILIES must be a non-empty comma-separated subset of the tool family ids: direct, enhanced, native, artifact, managed, firmware, android, pcap, flutter, frida, apktool, jeb, adb, browser, electron, javascript-runtime, application, session.";

    let mut families = Vec::new();
    for id in raw.split(',').map(str::trim).filter(|id| !id.is_empty()) {
        let family = McpToolFamily::parse(id).ok_or(CONSTRAINT)?;
        if !families.contains(&family) {
            families.push(family);
        }
    }
    if families.is_empty() {
        Err(CONSTRAINT.to_owned())
    } else {
        Ok(families)
    }
}

pub(crate) fn mcp_input_schema_profile(raw: &str) -> Result<McpInputSchemaProfile, String> {
    match raw {
        "compact" => Ok(McpInputSchemaProfile::Compact),
        "full" => Ok(McpInputSchemaProfile::Full),
        _ => Err(r#"REA_MCP_INPUT_SCHEMA_PROFILE must be "compact" (default) or "full". The compact profile advertises bounded input schemas with fewer nested annotations; full preserves complete advertised input guidance."#.to_owned()),
    }
}

pub(crate) fn mcp_output_schema_profile(raw: &str) -> Result<McpOutputSchemaProfile, String> {
    match raw {
        "full" => Ok(McpOutputSchemaProfile::Full),
        "compact" => Ok(McpOutputSchemaProfile::Compact),
        "off" => Ok(McpOutputSchemaProfile::Off),
        _ => Err(r#"REA_MCP_OUTPUT_SCHEMA_PROFILE must be "full" (default), "compact", or "off". The compact profile advertises every output schema within a 4,096-byte budget; the off profile omits output schemas. Both keep canonical server-side validation and complete structured content."#.to_owned()),
    }
}

pub(crate) fn mcp_tool_catalog_profile(raw: &str) -> Result<McpToolCatalogProfile, String> {
    match raw {
        "full" => Ok(McpToolCatalogProfile::Full),
        "hot-cold" => Ok(McpToolCatalogProfile::HotCold),
        _ => Err(r#"REA_MCP_TOOL_CATALOG_PROFILE must be "full" (default) or "hot-cold". Hot/cold requires a client that refreshes tools after notifications/tools/list_changed."#.to_owned()),
    }
}

pub(crate) fn absolute_path(setting: &str, raw: &str) -> Result<String, String> {
    if Path::new(raw).is_absolute() {
        Ok(raw.to_owned())
    } else {
        Err(format!("{setting} must be absolute"))
    }
}

pub(crate) fn non_empty(setting: &str, raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        Err(format!("{setting} must be non-empty"))
    } else {
        Ok(raw.to_owned())
    }
}

pub(crate) fn hopper_target_kind(raw: &str) -> Result<HopperTargetKind, String> {
    match raw {
        "executable" => Ok(HopperTargetKind::Executable),
        "database" => Ok(HopperTargetKind::Database),
        _ => Err(r#"HOPPER_TARGET_KIND must be "executable" or "database""#.to_owned()),
    }
}

pub(crate) const LOG_LEVEL_CONSTRAINT: &str =
    "REA_LOG_LEVEL must be one of: trace, debug, info, warn, error, fatal, silent";

pub(crate) fn log_level(raw: &str) -> Result<LogLevel, String> {
    match raw {
        "trace" => Ok(LogLevel::Trace),
        "debug" => Ok(LogLevel::Debug),
        "info" => Ok(LogLevel::Info),
        "warn" => Ok(LogLevel::Warn),
        "error" => Ok(LogLevel::Error),
        "fatal" => Ok(LogLevel::Fatal),
        "silent" => Ok(LogLevel::Silent),
        _ => Err(LOG_LEVEL_CONSTRAINT.to_owned()),
    }
}

/// Ghidra's project path must name an expanded `.gpr` marker. The packed
/// `.gzf` and `.grez` archives get their own recovery text.
pub(crate) fn ghidra_project_path(raw: &str) -> Result<String, String> {
    const PACKED_PROGRAM_RECOVERY: &str = "A .gzf is a packed program, not a .gpr project. Import it into a new project with Ghidra analyzeHeadless <project-directory> <project-name> -import <file.gzf> -noanalysis; select its .gpr and, if needed, set REA_GHIDRA_PROGRAM_NAME to the imported program name.";

    if !Path::new(raw).is_absolute() {
        return Err("Ghidra project path must be absolute".to_owned());
    }
    let marker_name = raw.rsplit('/').next().unwrap_or(raw);
    if raw.ends_with(".gpr") && marker_name.encode_utf16().count() > 4 {
        Ok(raw.to_owned())
    } else if raw.to_lowercase().ends_with(".gzf") {
        Err(PACKED_PROGRAM_RECOVERY.to_owned())
    } else {
        Err("Select an expanded .gpr project marker; restore .grez archives first".to_owned())
    }
}

/// Headless `-process` accepts globs and flags, so the selection must be one
/// exact program name in the project root. The untrimmed name is kept.
pub(crate) fn ghidra_program_name(raw: &str) -> Result<String, String> {
    let well_formed = !raw.trim().is_empty()
        && !raw.starts_with('-')
        && !raw.contains(['\\', '/', '\0', '*', '?']);
    if well_formed {
        Ok(raw.to_owned())
    } else {
        Err(
            "Select one exact program name in the project root, without paths, flags or wildcards"
                .to_owned(),
        )
    }
}

/// Upstream's `^[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*:(?:LE|BE|LEBE):[1-9]\d*:...`.
/// Variants may contain spaces but never leading or trailing ones.
#[allow(
    clippy::expect_used,
    reason = "the pattern is a fixed literal that the module's unit tests compile"
)]
static GHIDRA_LANGUAGE_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*:(?:LE|BE|LEBE):[1-9][0-9]*:[A-Za-z0-9_.+-](?:[A-Za-z0-9_.+ -]*[A-Za-z0-9_.+-])?$",
    )
    .expect("the Ghidra language ID pattern is a valid regular expression")
});

pub(crate) fn ghidra_language_id(raw: &str) -> Result<String, String> {
    if GHIDRA_LANGUAGE_ID.is_match(raw) {
        Ok(raw.to_owned())
    } else {
        Err("must be a Ghidra language ID such as x86:LE:32:default".to_owned())
    }
}

pub(crate) fn ghidra_compiler_spec_id(raw: &str) -> Result<String, String> {
    let well_formed = !raw.is_empty()
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'+' | b'-'));
    if well_formed {
        Ok(raw.to_owned())
    } else {
        Err("must be a Ghidra compiler-spec ID such as default or borlandcpp".to_owned())
    }
}

const MAX_DISABLED_ANALYZERS: usize = 32;
const MAX_DISABLED_ANALYZER_NAME_UNITS: usize = 120;

/// Blank entries are dropped, and a list without names selects no override.
pub(crate) fn ghidra_disabled_analyzers(raw: &str) -> Result<Option<Vec<String>>, String> {
    let names: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    if names.len() > MAX_DISABLED_ANALYZERS {
        return Err(format!(
            "must list at most {MAX_DISABLED_ANALYZERS} analyzer names"
        ));
    }
    if names
        .iter()
        .any(|name| name.encode_utf16().count() > MAX_DISABLED_ANALYZER_NAME_UNITS)
    {
        return Err(format!(
            "must keep every analyzer name at most {MAX_DISABLED_ANALYZER_NAME_UNITS} characters"
        ));
    }
    if !names.iter().all(|name| is_analyzer_name(name)) {
        return Err("must be Ghidra analyzer names starting with a letter or digit and containing only letters, digits, spaces, periods, underscores, and hyphens".to_owned());
    }
    Ok((!names.is_empty()).then_some(names))
}

fn is_analyzer_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positive_decimal_admits_only_canonical_positive_integers() {
        assert_eq!(positive_decimal("1"), Some(1));
        assert_eq!(positive_decimal("2147483647"), Some(2_147_483_647));
        assert_eq!(positive_decimal("0"), None);
        assert_eq!(positive_decimal("007"), None);
        assert_eq!(positive_decimal("+7"), None);
        assert_eq!(positive_decimal("-7"), None);
        assert_eq!(positive_decimal(""), None);
        assert_eq!(positive_decimal("7 "), None);
        assert_eq!(positive_decimal("18446744073709551616"), None);
    }

    #[test]
    fn debugger_output_ceiling_matches_upstream_derivation() {
        assert_eq!(MAX_DEBUGGER_COMMAND_OUTPUT_BYTES, 89_303_718);
    }

    #[test]
    fn ghidra_language_pattern_compiles() {
        assert!(GHIDRA_LANGUAGE_ID.is_match("x86:LE:32:default"));
        assert!(GHIDRA_LANGUAGE_ID.is_match("M16C/60:BE:16:Real Mode"));
        assert!(!GHIDRA_LANGUAGE_ID.is_match("x86:LE:32:"));
    }
}
