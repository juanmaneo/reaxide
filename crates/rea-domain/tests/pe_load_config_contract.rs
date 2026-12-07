//! Contract tests for the `inspect_pe_load_config` caller input.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::native::pe_load_config::{
    DEFAULT_INSPECT_PE_LOAD_CONFIG_CALLBACKS, DEFAULT_INSPECT_PE_LOAD_CONFIG_FILE_BYTES,
    InspectPeLoadConfigInput,
};
use serde_json::json;

fn path_only_input() -> InspectPeLoadConfigInput {
    InspectPeLoadConfigInput::parse(Some(&json!({"path": "/tmp/a.exe"})))
        .expect("a path-only input should be admitted")
}

#[test]
fn input_applies_the_default_read_budget() {
    assert_eq!(
        path_only_input().max_file_bytes,
        DEFAULT_INSPECT_PE_LOAD_CONFIG_FILE_BYTES,
        "an omitted read budget should take the default"
    );
}

#[test]
fn input_applies_the_default_callback_budget() {
    assert_eq!(
        path_only_input().max_callbacks,
        DEFAULT_INSPECT_PE_LOAD_CONFIG_CALLBACKS,
        "an omitted callback budget should take the default"
    );
}

#[test]
fn input_rejects_unknown_members() {
    assert!(
        InspectPeLoadConfigInput::parse(Some(&json!({"path": "/tmp/a.exe", "detail": "summary"})))
            .is_err(),
        "an unknown member should be rejected"
    );
}
