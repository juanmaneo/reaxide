//! Contract tests for the `inspect_pe_imports` caller input.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::native::pe_imports::InspectPeImportsInput;
use serde_json::json;

fn path_only_input() -> InspectPeImportsInput {
    InspectPeImportsInput::parse(Some(&json!({"path": "/tmp/a.exe"})))
        .expect("a path-only input should be admitted")
}

#[test]
fn input_defaults_the_read_budget_to_64_mib() {
    assert_eq!(
        path_only_input().max_file_bytes,
        67_108_864,
        "an omitted read budget should be 64 MiB"
    );
}

#[test]
fn input_defaults_the_descriptor_budget_to_256() {
    assert_eq!(
        path_only_input().max_dlls,
        256,
        "an omitted descriptor budget should be 256"
    );
}

#[test]
fn input_defaults_the_function_budget_to_8192() {
    assert_eq!(
        path_only_input().max_functions,
        8192,
        "an omitted function budget should be 8192"
    );
}

#[test]
fn input_rejects_unknown_members() {
    assert!(
        InspectPeImportsInput::parse(Some(&json!({"path": "/tmp/a.exe", "detail": "summary"})))
            .is_err(),
        "an unknown member should be rejected"
    );
}
