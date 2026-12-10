//! Environment admission and configuration projection behavior, ported from
//! upstream `src/config/environment.ts`, `src/config/parseConfig.ts`, the
//! per-setting `src/config/*.test.ts` boundaries, and
//! `src/ghidra/GhidraDisabledAnalyzers.test.ts`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::PathBuf;

use rea_config::{
    AnalysisProviderSelector, AppConfig, ConfigurationError, ConfigurationSettingIssue,
    Environment, GhidraLanguageOverride, GhidraProjectSelection, HopperTargetKind, LogLevel,
    McpInputSchemaProfile, McpOutputSchemaProfile, McpToolCatalogProfile, ResolvedValue,
    ValueSource, parse_analysis_provider_setting, parse_config, parse_environment,
    parse_kuna_settings,
};

const INVALID_ENVIRONMENT: &str = "Invalid REA environment configuration";
const INVALID_GHIDRA_PROJECT: &str = "Invalid existing Ghidra project configuration";
const OVERRIDE_CONFLICT: &str =
    "Import and analysis overrides cannot be combined with an existing project";
const NUL_CONSTRAINT: &str = "Environment variable names and values must not contain NUL bytes";
const PROJECT: &str = "/abs/demo.gpr";
const LAUNCHER: &str = "/opt/test/hopper";

fn values(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn issue(setting: &str, constraint: &str) -> ConfigurationSettingIssue {
    ConfigurationSettingIssue {
        setting: setting.to_owned(),
        constraint: constraint.to_owned(),
    }
}

fn environment(pairs: &[(&str, &str)]) -> Environment {
    parse_environment(&values(pairs)).expect("the environment should be admitted")
}

/// Projects the configuration with the launcher pinned, so no host probe runs.
fn config(pairs: &[(&str, &str)]) -> AppConfig {
    let mut map = values(pairs);
    map.entry("HOPPER_LAUNCHER_PATH".to_owned())
        .or_insert_with(|| LAUNCHER.to_owned());
    parse_config(&map).expect("the configuration should be admitted")
}

fn assert_refused(pairs: &[(&str, &str)], message: &str, settings: &[(&str, &str)]) {
    let error = parse_environment(&values(pairs)).expect_err("the environment should be refused");
    assert_eq!(error.message, message);
    let expected: Vec<ConfigurationSettingIssue> = settings
        .iter()
        .map(|(setting, constraint)| issue(setting, constraint))
        .collect();
    assert_eq!(error.settings, expected);
}

/// A single-setting refusal from the startup stage.
fn assert_refused_setting(pairs: &[(&str, &str)], setting: &str, constraint: &str) {
    assert_refused(pairs, INVALID_ENVIRONMENT, &[(setting, constraint)]);
}

#[test]
fn unset_environment_applies_upstream_defaults() {
    let env = environment(&[]);

    assert_eq!(env.debugger_max_sessions, None);
    assert_eq!(env.analysis_provider, AnalysisProviderSelector::Auto);
    assert_eq!(env.ghidra_startup_timeout_ms, 330_000);
    assert_eq!(env.hopper_startup_timeout_ms, 120_000);
    assert_eq!(env.hopper_caller_scan_budget_ms, None);
    assert_eq!(env.swiftc_compile_timeout_ms, 120_000);
    assert_eq!(env.ghidra_disabled_analyzers, None);
    assert_eq!(env.hopper_target_kind, HopperTargetKind::Executable);
    assert_eq!(env.log_level, LogLevel::Info);
    assert!(env.hopper_loader_args.is_empty());
    assert!(env.reference_secret_patterns.is_empty());
}

#[test]
fn unset_configuration_reports_default_sources() {
    let app = config(&[]);

    assert_eq!(
        app.bridge_max_request_bytes,
        ResolvedValue {
            value: 16 * 1024 * 1024,
            source: ValueSource::Default,
        }
    );
    assert_eq!(
        app.regex_matching_deadline_ms,
        ResolvedValue {
            value: 5_000,
            source: ValueSource::Default,
        }
    );
    assert_eq!(
        app.regex_worker_heap_request_mib,
        ResolvedValue {
            value: 128,
            source: ValueSource::Default,
        }
    );
    assert_eq!(
        app.hopper_caller_scan_budget_ms,
        ResolvedValue {
            value: 2_000,
            source: ValueSource::Default,
        }
    );
    assert_eq!(app.hopper_launcher_path, LAUNCHER);
    assert_eq!(app.analysis_provider, AnalysisProviderSelector::Auto);
    assert_eq!(app.ghidra_language_override, None);
    assert_eq!(app.ghidra_existing_project, None);
}

#[test]
fn counted_settings_refuse_values_outside_their_bounds() {
    let cases = [
        (
            "REA_DEBUGGER_COMMAND_DEADLINE_MS",
            "0",
            "REA_DEBUGGER_COMMAND_DEADLINE_MS must be a positive decimal integer from 1 to 2147483647 ms; the default is 120000 ms. Node schedules a delay above that maximum as 1 ms, so a larger value is refused.",
        ),
        (
            "REA_DEBUGGER_MAX_SESSIONS",
            "65",
            "REA_DEBUGGER_MAX_SESSIONS must be a positive decimal integer from 1 to 64 sessions; the default is 8 sessions.",
        ),
        (
            "REA_DEBUGGER_MAX_PENDING_COMMANDS",
            "00",
            "REA_DEBUGGER_MAX_PENDING_COMMANDS must be a positive decimal integer from 1 to 256 commands; the default is 16 commands.",
        ),
        (
            "REA_DEBUGGER_MAX_COMMAND_OUTPUT_BYTES",
            "89303719",
            "REA_DEBUGGER_MAX_COMMAND_OUTPUT_BYTES must be a positive decimal integer from 1 to 89303718 bytes; the default is 16777216 bytes.",
        ),
        (
            "REA_REGEX_MATCHING_DEADLINE_MS",
            "2147483648",
            "REA_REGEX_MATCHING_DEADLINE_MS must be a positive decimal integer from 1 to 2147483647 ms; the default is 5000 ms. Node schedules a delay above that maximum as 1 ms, so a larger value is refused.",
        ),
        (
            "REA_MCP_DOCTOR_DEADLINE_MS",
            "+5",
            "REA_MCP_DOCTOR_DEADLINE_MS must be a positive decimal integer from 1 to 2147483647 ms; the default is 30000 ms. Node schedules a delay above that maximum as 1 ms, so a larger value is refused.",
        ),
        (
            "REA_WINDOWS_CHANGE_TIME_SETTLE_POLL_MS",
            "1001",
            "The effective REA_WINDOWS_CHANGE_TIME_SETTLE_POLL_MS value is 1001 ms (source setting; default 25 ms, floor 1 ms, maximum 1000 ms). Set REA_WINDOWS_CHANGE_TIME_SETTLE_POLL_MS in the environment that starts REA to a positive decimal integer from 1 to 1000, then restart REA.",
        ),
    ];

    for (setting, value, constraint) in cases {
        assert_refused_setting(&[(setting, value)], setting, constraint);
    }
}

#[test]
fn counted_settings_accept_their_exact_bounds() {
    assert_eq!(
        environment(&[("REA_DEBUGGER_MAX_COMMAND_OUTPUT_BYTES", "89303718")])
            .debugger_max_command_output_bytes,
        Some(89_303_718)
    );
    assert_eq!(
        environment(&[("REA_DEBUGGER_COMMAND_DEADLINE_MS", "2147483647")])
            .debugger_command_deadline_ms,
        Some(2_147_483_647)
    );
    assert_eq!(
        environment(&[("REA_DEBUGGER_MAX_SESSIONS", "64")]).debugger_max_sessions,
        Some(64)
    );
    assert_eq!(
        environment(&[("REA_DEBUGGER_MAX_PENDING_COMMANDS", "1")]).debugger_max_pending_commands,
        Some(1)
    );
    assert_eq!(
        environment(&[("REA_MCP_MAX_INPUT_ELEMENTS", "9007199254740991")]).mcp_max_input_elements,
        Some(9_007_199_254_740_991)
    );
    assert_eq!(
        environment(&[("REA_ASAR_MAX_HEADER_BYTES", "268435456")]).asar_max_header_bytes,
        Some(268_435_456)
    );
    assert_eq!(
        environment(&[("REA_CAPTURE_DECODER_OLD_GENERATION_MIB", "8")])
            .capture_decoder_old_generation_mib,
        Some(8)
    );
    assert_eq!(
        environment(&[("REA_REGEX_WORKER_HEAP_REQUEST_MIB", "7")]).regex_worker_heap_request_mib,
        Some(7)
    );
}

#[test]
fn bridge_request_ceiling_admits_only_its_bounded_range() {
    let error = parse_environment(&values(&[("REA_BRIDGE_MAX_REQUEST_BYTES", "7463")]))
        .expect_err("a ceiling below the largest admitted request is refused");
    assert_eq!(error.settings.len(), 1);
    assert!(
        error.settings[0].constraint.starts_with(
            "REA_BRIDGE_MAX_REQUEST_BYTES must be a positive decimal integer from 7464 to 536870887 bytes;"
        ),
        "unexpected constraint: {}",
        error.settings[0].constraint
    );

    assert_eq!(
        environment(&[("REA_BRIDGE_MAX_REQUEST_BYTES", "7464")]).bridge_max_request_bytes,
        Some(7_464)
    );
    assert_eq!(
        environment(&[("REA_BRIDGE_MAX_REQUEST_BYTES", "536870887")]).bridge_max_request_bytes,
        Some(536_870_887)
    );
    assert!(parse_environment(&values(&[("REA_BRIDGE_MAX_REQUEST_BYTES", "536870888")])).is_err());
}

#[test]
fn mcp_response_budget_has_a_stdio_buffer_floor() {
    let error = parse_environment(&values(&[("REA_MCP_MAX_RESPONSE_BYTES", "10485759")]))
        .expect_err("a response budget below the stdio buffer is refused");
    assert_eq!(
        error.settings[0].constraint,
        "REA_MCP_MAX_RESPONSE_BYTES must be a decimal safe integer at least 10485760 bytes, the default stdio receive-buffer size."
    );
    assert_eq!(
        environment(&[("REA_MCP_MAX_RESPONSE_BYTES", "10485760")]).mcp_max_response_bytes,
        Some(10_485_760)
    );
}

#[test]
fn provider_timeouts_use_the_node_timer_ceiling() {
    assert_refused_setting(
        &[("REA_GHIDRA_STARTUP_TIMEOUT_MS", "2147483648")],
        "REA_GHIDRA_STARTUP_TIMEOUT_MS",
        "REA_GHIDRA_STARTUP_TIMEOUT_MS must be a positive decimal integer from 1 to 2147483647 ms; Node schedules a delay above that maximum as 1 ms, so a larger value is refused.",
    );
    assert_eq!(
        environment(&[("REA_HOPPER_STARTUP_TIMEOUT_MS", "2147483647")]).hopper_startup_timeout_ms,
        2_147_483_647
    );
    assert_refused_setting(
        &[("REA_GHIDRA_DECOMPILE_TIMEOUT_SECONDS", "2147484")],
        "REA_GHIDRA_DECOMPILE_TIMEOUT_SECONDS",
        "REA_GHIDRA_DECOMPILE_TIMEOUT_SECONDS must be a positive decimal integer from 1 to 2147483 seconds.",
    );
    assert_eq!(
        environment(&[("REA_GHIDRA_DECOMPILE_TIMEOUT_SECONDS", "2147483")])
            .ghidra_decompile_timeout_seconds,
        Some(2_147_483)
    );
}

#[test]
fn windows_change_time_refusals_echo_the_source_value() {
    assert_refused_setting(
        &[("REA_WINDOWS_CHANGE_TIME_SETTLE_MAX_POLLS", "0")],
        "REA_WINDOWS_CHANGE_TIME_SETTLE_MAX_POLLS",
        "The effective REA_WINDOWS_CHANGE_TIME_SETTLE_MAX_POLLS value is 0 polls (source setting; default 40 polls, floor 1 polls, maximum 1000 polls). Set REA_WINDOWS_CHANGE_TIME_SETTLE_MAX_POLLS in the environment that starts REA to a positive decimal integer from 1 to 1000, then restart REA.",
    );
    assert_refused_setting(
        &[("REA_WINDOWS_CHANGE_TIME_DRIFT_MS", "60001")],
        "REA_WINDOWS_CHANGE_TIME_DRIFT_MS",
        "The effective REA_WINDOWS_CHANGE_TIME_DRIFT_MS value is 60001 ms (source setting; default 2000 ms, floor 1 ms, maximum 60000 ms). Set REA_WINDOWS_CHANGE_TIME_DRIFT_MS in the environment that starts REA to a positive decimal integer from 1 to 60000, then restart REA.",
    );
}

#[test]
fn analysis_provider_admits_auto_or_a_lowercase_provider_id() {
    assert_eq!(
        environment(&[("REA_ANALYSIS_PROVIDER", "auto")]).analysis_provider,
        AnalysisProviderSelector::Auto
    );
    assert_eq!(
        environment(&[("REA_ANALYSIS_PROVIDER", "ghidra-12")]).analysis_provider,
        AnalysisProviderSelector::Provider("ghidra-12".to_owned())
    );
    for refused in ["Ghidra", "1ghidra", "ghi dra", ""] {
        assert!(
            parse_environment(&values(&[("REA_ANALYSIS_PROVIDER", refused)])).is_err(),
            "{refused:?} should be refused"
        );
    }
}

#[test]
fn local_kuna_settings_admit_an_absolute_executable_and_default_deadlines() {
    let settings = parse_kuna_settings(Some(OsStr::new("/opt/kuna/bin/kuna")), None, None)
        .expect("absolute caller-supplied Kuna path should be admitted");

    assert_eq!(settings.command, PathBuf::from("/opt/kuna/bin/kuna"));
    assert_eq!(settings.timeout_ms, 120_000);
    assert_eq!(settings.project_timeout_ms, 1_800_000);
}

#[test]
fn local_kuna_settings_refuse_missing_or_relative_executable_paths() {
    for command in [None, Some(OsStr::new("kuna"))] {
        let error = parse_kuna_settings(command, None, None)
            .expect_err("Kuna command must be an absolute caller-supplied path");
        assert_eq!(error.settings[0].setting, "REA_KUNA_COMMAND");
    }
}

#[test]
fn local_kuna_settings_refuse_nonpositive_nondecimal_and_overflowing_timeouts() {
    for timeout in ["", "0", "-1", "12ms", "2147483648", "18446744073709551616"] {
        let error = parse_kuna_settings(Some(OsStr::new("/opt/kuna")), Some(timeout), None)
            .expect_err("timeout must be a positive decimal integer within the timer range");
        assert_eq!(error.settings[0].setting, "REA_KUNA_TIMEOUT_MS");
    }
}

#[test]
fn local_kuna_settings_admit_and_refuse_project_deadline_bounds() {
    for (raw, expected) in [
        ("1", 1),
        ("1800000", 1_800_000),
        ("2147483647", 2_147_483_647),
    ] {
        let settings = parse_kuna_settings(Some(OsStr::new("/opt/kuna")), None, Some(raw))
            .expect("valid project deadline should be admitted");
        assert_eq!(settings.project_timeout_ms, expected);
    }

    for raw in ["", "0", "-1", "1ms", "2147483648", "18446744073709551616"] {
        let error = parse_kuna_settings(Some(OsStr::new("/opt/kuna")), None, Some(raw))
            .expect_err("invalid project deadline should fail closed");
        assert_eq!(error.settings[0].setting, "REA_KUNA_PROJECT_TIMEOUT_MS");
    }
}

#[test]
fn analysis_provider_setting_defaults_to_auto_and_preserves_unknown_ids() {
    assert_eq!(
        parse_analysis_provider_setting(None).expect("missing provider should select auto"),
        AnalysisProviderSelector::Auto
    );
    assert_eq!(
        parse_analysis_provider_setting(Some("kuna"))
            .expect("Kuna is a valid explicit provider ID"),
        AnalysisProviderSelector::Provider("kuna".to_owned())
    );
    assert_eq!(
        parse_analysis_provider_setting(Some("ghidra"))
            .expect("valid but unimplemented IDs remain available to fail-closed routers"),
        AnalysisProviderSelector::Provider("ghidra".to_owned())
    );
    assert!(
        parse_analysis_provider_setting(Some("Kuna")).is_err(),
        "provider IDs must follow the lowercase ID grammar"
    );
}

#[test]
fn mcp_tool_families_keep_first_occurrence_order() {
    let families = environment(&[("REA_MCP_TOOL_FAMILIES", " session, direct ,session,, ")])
        .mcp_tool_families
        .expect("families are set");
    let ids: Vec<&str> = families.iter().map(|family| family.id()).collect();

    assert_eq!(ids, ["session", "direct"]);
}

#[test]
fn mcp_tool_families_refuse_unknown_and_empty_lists() {
    let constraint = "REA_MCP_TOOL_FAMILIES must be a non-empty comma-separated subset of the tool family ids: direct, enhanced, native, artifact, managed, firmware, android, pcap, flutter, frida, apktool, jeb, adb, browser, electron, javascript-runtime, application, session.";

    assert_refused_setting(
        &[("REA_MCP_TOOL_FAMILIES", "direct,bogus")],
        "REA_MCP_TOOL_FAMILIES",
        constraint,
    );
    assert_refused_setting(
        &[("REA_MCP_TOOL_FAMILIES", " , ")],
        "REA_MCP_TOOL_FAMILIES",
        constraint,
    );
}

#[test]
fn mcp_profiles_admit_only_their_published_values() {
    assert_eq!(
        environment(&[("REA_MCP_INPUT_SCHEMA_PROFILE", "full")]).mcp_input_schema_profile,
        Some(McpInputSchemaProfile::Full)
    );
    assert_eq!(
        environment(&[("REA_MCP_OUTPUT_SCHEMA_PROFILE", "off")]).mcp_output_schema_profile,
        Some(McpOutputSchemaProfile::Off)
    );
    assert_eq!(
        environment(&[("REA_MCP_TOOL_CATALOG_PROFILE", "hot-cold")]).mcp_tool_catalog_profile,
        Some(McpToolCatalogProfile::HotCold)
    );
    assert_refused_setting(
        &[("REA_MCP_TOOL_CATALOG_PROFILE", "hot")],
        "REA_MCP_TOOL_CATALOG_PROFILE",
        r#"REA_MCP_TOOL_CATALOG_PROFILE must be "full" (default) or "hot-cold". Hot/cold requires a client that refreshes tools after notifications/tools/list_changed."#,
    );
}

#[test]
fn nul_bytes_refuse_the_environment_in_name_order_without_echoing_values() {
    let error = parse_environment(&values(&[
        ("REA_LOG_LEVEL", "info\0x"),
        ("REA_B\0", "x"),
        ("REA_A", "a\0"),
    ]))
    .expect_err("NUL bytes are refused");

    assert_eq!(error.message, INVALID_ENVIRONMENT);
    assert_eq!(
        error.settings,
        [
            issue("REA_A", NUL_CONSTRAINT),
            issue("REA_B\0", NUL_CONSTRAINT),
            issue("REA_LOG_LEVEL", NUL_CONSTRAINT),
        ]
    );
    assert!(!format!("{error:?}").contains("info"));
}

#[test]
fn jeb_settings_are_ignored_by_startup_admission() {
    let env = environment(&[
        ("REA_JEB_MCP_TIMEOUT_MS", "x\0"),
        ("REA_JEB_MCP_URL", "not a url"),
    ]);

    assert_eq!(env.log_level, LogLevel::Info);
}

#[test]
fn stage_one_reports_every_refusal_in_schema_order() {
    assert_refused(
        &[
            ("REA_LOG_LEVEL", "loud"),
            ("REA_DEBUGGER_MAX_SESSIONS", "0"),
        ],
        INVALID_ENVIRONMENT,
        &[
            (
                "REA_DEBUGGER_MAX_SESSIONS",
                "REA_DEBUGGER_MAX_SESSIONS must be a positive decimal integer from 1 to 64 sessions; the default is 8 sessions.",
            ),
            (
                "REA_LOG_LEVEL",
                "REA_LOG_LEVEL must be one of: trace, debug, info, warn, error, fatal, silent",
            ),
        ],
    );
}

#[test]
fn json_arrays_are_decoded_only_after_stage_one_passes() {
    let error = parse_environment(&values(&[
        ("REA_LOG_LEVEL", "loud"),
        ("HOPPER_LOADER_ARGS_JSON", "not json"),
    ]))
    .expect_err("stage one refuses the log level");
    assert_eq!(error.message, INVALID_ENVIRONMENT);
    assert_eq!(error.settings.len(), 1);
    assert_eq!(error.settings[0].setting, "REA_LOG_LEVEL");

    assert_refused(
        &[("HOPPER_LOADER_ARGS_JSON", "not json")],
        "HOPPER_LOADER_ARGS_JSON must be valid JSON",
        &[(
            "HOPPER_LOADER_ARGS_JSON",
            "HOPPER_LOADER_ARGS_JSON must be valid JSON",
        )],
    );
}

#[test]
fn loader_args_keep_empty_entries_and_refuse_nul_or_non_string_items() {
    assert_eq!(
        environment(&[("HOPPER_LOADER_ARGS_JSON", r#"["", "--flag"]"#)]).hopper_loader_args,
        ["", "--flag"]
    );
    for encoded in [r"{}", "[1]", r#"["a\u0000b"]"#] {
        assert_refused(
            &[("HOPPER_LOADER_ARGS_JSON", encoded)],
            "HOPPER_LOADER_ARGS_JSON must encode an array of strings without NUL bytes",
            &[(
                "HOPPER_LOADER_ARGS_JSON",
                "HOPPER_LOADER_ARGS_JSON must encode an array of strings without NUL bytes",
            )],
        );
    }
}

#[test]
fn secret_patterns_decode_as_non_empty_strings() {
    assert_eq!(
        environment(&[("REA_REFERENCE_SECRET_PATTERNS_JSON", r#"["token-[0-9]+"]"#)])
            .reference_secret_patterns,
        ["token-[0-9]+"]
    );
    assert_refused(
        &[("REA_REFERENCE_SECRET_PATTERNS_JSON", r#"[""]"#)],
        "REA_REFERENCE_SECRET_PATTERNS_JSON must encode an array of strings",
        &[(
            "REA_REFERENCE_SECRET_PATTERNS_JSON",
            "REA_REFERENCE_SECRET_PATTERNS_JSON must encode an array of strings",
        )],
    );
    assert_refused(
        &[("REA_REFERENCE_SECRET_PATTERNS_JSON", "not json")],
        "REA_REFERENCE_SECRET_PATTERNS_JSON must be valid JSON",
        &[(
            "REA_REFERENCE_SECRET_PATTERNS_JSON",
            "REA_REFERENCE_SECRET_PATTERNS_JSON must be valid JSON",
        )],
    );
}

#[test]
fn ghidra_program_name_requires_a_project() {
    assert_refused(
        &[("REA_GHIDRA_PROGRAM_NAME", "Foo")],
        INVALID_GHIDRA_PROJECT,
        &[(
            "REA_GHIDRA_PROGRAM_NAME",
            "requires REA_GHIDRA_PROJECT_PATH",
        )],
    );
}

#[test]
fn ghidra_overrides_conflict_with_an_existing_project() {
    assert_refused(
        &[
            ("REA_GHIDRA_PROJECT_PATH", PROJECT),
            ("REA_GHIDRA_LANGUAGE_ID", "x86:LE:32:default"),
            ("REA_GHIDRA_DISABLED_ANALYZERS", "Foo"),
        ],
        INVALID_GHIDRA_PROJECT,
        &[
            ("REA_GHIDRA_LANGUAGE_ID", OVERRIDE_CONFLICT),
            ("REA_GHIDRA_DISABLED_ANALYZERS", OVERRIDE_CONFLICT),
        ],
    );
}

#[test]
fn ghidra_project_admits_blank_analyzers_and_a_program_name() {
    let env = environment(&[
        ("REA_GHIDRA_PROJECT_PATH", PROJECT),
        ("REA_GHIDRA_DISABLED_ANALYZERS", " , "),
        ("REA_GHIDRA_PROGRAM_NAME", "Foo"),
    ]);

    assert_eq!(env.ghidra_disabled_analyzers, None);
    assert_eq!(env.ghidra_program_name.as_deref(), Some("Foo"));
}

#[test]
fn compiler_spec_requires_a_language() {
    assert_refused(
        &[("REA_GHIDRA_COMPILER_SPEC_ID", "default")],
        INVALID_ENVIRONMENT,
        &[(
            "REA_GHIDRA_COMPILER_SPEC_ID",
            "requires REA_GHIDRA_LANGUAGE_ID",
        )],
    );
}

#[test]
fn ghidra_project_path_must_name_an_expanded_project_marker() {
    assert_refused_setting(
        &[("REA_GHIDRA_PROJECT_PATH", "relative/demo.gpr")],
        "REA_GHIDRA_PROJECT_PATH",
        "Ghidra project path must be absolute",
    );

    let error = parse_environment(&values(&[("REA_GHIDRA_PROJECT_PATH", "/abs/program.gzf")]))
        .expect_err("a packed program is refused");
    assert_eq!(error.message, INVALID_ENVIRONMENT);
    assert_eq!(error.settings[0].setting, "REA_GHIDRA_PROJECT_PATH");
    assert!(
        error.settings[0]
            .constraint
            .starts_with("A .gzf is a packed program, not a .gpr project."),
        "unexpected constraint: {}",
        error.settings[0].constraint
    );
}

#[test]
fn ghidra_language_and_compiler_spec_ids_are_pattern_checked() {
    assert_eq!(
        environment(&[("REA_GHIDRA_LANGUAGE_ID", "M16C/60:BE:16:Real Mode")])
            .ghidra_language_id
            .as_deref(),
        Some("M16C/60:BE:16:Real Mode")
    );
    assert_refused_setting(
        &[("REA_GHIDRA_LANGUAGE_ID", "x86:LE:32:")],
        "REA_GHIDRA_LANGUAGE_ID",
        "must be a Ghidra language ID such as x86:LE:32:default",
    );
    assert_refused_setting(
        &[
            ("REA_GHIDRA_LANGUAGE_ID", "x86:LE:32:default"),
            ("REA_GHIDRA_COMPILER_SPEC_ID", "bad spec"),
        ],
        "REA_GHIDRA_COMPILER_SPEC_ID",
        "must be a Ghidra compiler-spec ID such as default or borlandcpp",
    );
}

#[test]
fn disabled_analyzers_admit_the_published_name_grammar() {
    assert_eq!(
        environment(&[(
            "REA_GHIDRA_DISABLED_ANALYZERS",
            " Objective-C Message Analyzer , Stack.Check_1 ,, "
        )])
        .ghidra_disabled_analyzers,
        Some(vec![
            "Objective-C Message Analyzer".to_owned(),
            "Stack.Check_1".to_owned(),
        ])
    );
    assert_eq!(
        environment(&[("REA_GHIDRA_DISABLED_ANALYZERS", " , ")]).ghidra_disabled_analyzers,
        None
    );
}

#[test]
fn disabled_analyzers_refuse_too_many_names() {
    let thirty_three = (0..33)
        .map(|index| format!("analyzer {index}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_refused_setting(
        &[("REA_GHIDRA_DISABLED_ANALYZERS", &thirty_three)],
        "REA_GHIDRA_DISABLED_ANALYZERS",
        "must list at most 32 analyzer names",
    );

    let thirty_two = (0..32)
        .map(|index| format!("analyzer {index}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        environment(&[("REA_GHIDRA_DISABLED_ANALYZERS", &thirty_two)])
            .ghidra_disabled_analyzers
            .map(|names| names.len()),
        Some(32)
    );
}

#[test]
fn disabled_analyzer_names_count_utf16_units() {
    assert_refused_setting(
        &[("REA_GHIDRA_DISABLED_ANALYZERS", &"a".repeat(121))],
        "REA_GHIDRA_DISABLED_ANALYZERS",
        "must keep every analyzer name at most 120 characters",
    );
    // Sixty-one emoji are 122 UTF-16 units, above the limit although only 61 characters.
    assert_refused_setting(
        &[("REA_GHIDRA_DISABLED_ANALYZERS", &"😀".repeat(61))],
        "REA_GHIDRA_DISABLED_ANALYZERS",
        "must keep every analyzer name at most 120 characters",
    );
    assert_eq!(
        environment(&[("REA_GHIDRA_DISABLED_ANALYZERS", &"a".repeat(120))])
            .ghidra_disabled_analyzers
            .map(|names| names[0].encode_utf16().count()),
        Some(120)
    );
}

#[test]
fn disabled_analyzer_names_refuse_leading_dashes_and_foreign_characters() {
    let grammar = "must be Ghidra analyzer names starting with a letter or digit and containing only letters, digits, spaces, periods, underscores, and hyphens";

    for refused in ["-Foo", "Foo;Bar", "Foo/Bar"] {
        assert_refused_setting(
            &[("REA_GHIDRA_DISABLED_ANALYZERS", refused)],
            "REA_GHIDRA_DISABLED_ANALYZERS",
            grammar,
        );
    }
    // A comma splits the list, so the leading dash is refused on the second name.
    assert_refused_setting(
        &[("REA_GHIDRA_DISABLED_ANALYZERS", "Foo,-Bar")],
        "REA_GHIDRA_DISABLED_ANALYZERS",
        grammar,
    );
}

#[test]
fn path_settings_must_be_absolute() {
    assert_refused_setting(
        &[("REA_IDA_MCP_CONFIG", "ida.json")],
        "REA_IDA_MCP_CONFIG",
        "REA_IDA_MCP_CONFIG must be absolute",
    );
    assert_refused_setting(
        &[("JAVA_HOME", "jdk")],
        "JAVA_HOME",
        "JAVA_HOME must be absolute",
    );
}

#[test]
fn hopper_and_log_enums_admit_only_their_values() {
    assert_eq!(
        environment(&[("HOPPER_TARGET_KIND", "database")]).hopper_target_kind,
        HopperTargetKind::Database
    );
    assert_refused_setting(
        &[("HOPPER_TARGET_KIND", "binary")],
        "HOPPER_TARGET_KIND",
        r#"HOPPER_TARGET_KIND must be "executable" or "database""#,
    );
    assert_eq!(
        environment(&[("REA_LOG_LEVEL", "silent")]).log_level,
        LogLevel::Silent
    );
}

#[test]
fn explicit_launcher_path_is_used_and_empty_is_refused() {
    let app = parse_config(&values(&[("HOPPER_LAUNCHER_PATH", "/custom/hopper")]))
        .expect("the configuration should be admitted");
    assert_eq!(app.hopper_launcher_path, "/custom/hopper");

    assert_refused_setting(
        &[("HOPPER_LAUNCHER_PATH", "")],
        "HOPPER_LAUNCHER_PATH",
        "HOPPER_LAUNCHER_PATH must be non-empty",
    );
}

#[test]
fn configuration_projects_settings_with_their_sources() {
    let app = config(&[
        ("REA_BRIDGE_MAX_REQUEST_BYTES", "8192"),
        ("REA_REGEX_MATCHING_DEADLINE_MS", "250"),
        ("REA_REGEX_WORKER_HEAP_REQUEST_MIB", "64"),
        ("REA_HOPPER_CALLER_SCAN_BUDGET_MS", "250"),
        ("HOPPER_TARGET_KIND", "database"),
        ("HOPPER_TARGET_PATH", "/abs/target.hop"),
        ("HOPPER_LOADER_ARGS_JSON", r#"["-noAnalysis"]"#),
        ("REA_REFERENCE_SECRET_PATTERNS_JSON", r#"["secret"]"#),
        ("REA_LOG_LEVEL", "debug"),
    ]);

    assert_eq!(
        app.bridge_max_request_bytes,
        ResolvedValue {
            value: 8_192,
            source: ValueSource::Setting,
        }
    );
    assert_eq!(
        app.regex_matching_deadline_ms,
        ResolvedValue {
            value: 250,
            source: ValueSource::Setting,
        }
    );
    assert_eq!(
        app.regex_worker_heap_request_mib,
        ResolvedValue {
            value: 64,
            source: ValueSource::Setting,
        }
    );
    assert_eq!(
        app.hopper_caller_scan_budget_ms,
        ResolvedValue {
            value: 250,
            source: ValueSource::Setting,
        }
    );
    assert_eq!(app.hopper_target_kind, HopperTargetKind::Database);
    assert_eq!(app.hopper_target_path.as_deref(), Some("/abs/target.hop"));
    assert_eq!(app.hopper_loader_args, ["-noAnalysis"]);
    assert_eq!(app.reference_secret_patterns, ["secret"]);
    assert_eq!(app.log_level, LogLevel::Debug);
}

#[test]
fn ghidra_selections_group_their_companion_settings() {
    let project_config = config(&[
        ("REA_GHIDRA_PROJECT_PATH", PROJECT),
        ("REA_GHIDRA_PROGRAM_NAME", "Foo"),
    ]);
    assert_eq!(
        project_config.ghidra_existing_project,
        Some(GhidraProjectSelection {
            path: PROJECT.to_owned(),
            program_name: Some("Foo".to_owned()),
        })
    );

    let compiler_config = config(&[
        ("REA_GHIDRA_LANGUAGE_ID", "x86:LE:32:default"),
        ("REA_GHIDRA_COMPILER_SPEC_ID", "borlandcpp"),
    ]);
    assert_eq!(
        compiler_config.ghidra_language_override,
        Some(GhidraLanguageOverride {
            language_id: "x86:LE:32:default".to_owned(),
            compiler_spec_id: Some("borlandcpp".to_owned()),
        })
    );

    let language_only_config = config(&[("REA_GHIDRA_LANGUAGE_ID", "x86:LE:32:default")]);
    assert_eq!(
        language_only_config.ghidra_language_override,
        Some(GhidraLanguageOverride {
            language_id: "x86:LE:32:default".to_owned(),
            compiler_spec_id: None,
        })
    );
}

#[test]
fn parse_config_returns_the_first_refusal_of_the_environment() {
    let error: ConfigurationError = parse_config(&values(&[
        ("REA_LOG_LEVEL", "loud"),
        ("REA_BRIDGE_MAX_REQUEST_BYTES", "1"),
    ]))
    .expect_err("the environment is refused");

    assert_eq!(error.message, INVALID_ENVIRONMENT);
    assert_eq!(error.settings.len(), 2);
}
