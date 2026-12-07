//! Contract tests for the `inspect_pe_resources` caller input.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::native::pe_resources::{
    DEFAULT_INSPECT_PE_DIRECTORY_ENTRIES, DEFAULT_INSPECT_PE_FILE_BYTES, InspectPeResourcesInput,
};
use serde_json::json;

fn path_only_input() -> InspectPeResourcesInput {
    InspectPeResourcesInput::parse(Some(&json!({"path": "/tmp/a.exe"})))
        .expect("a path-only input should be admitted")
}

#[test]
fn input_applies_the_default_read_budget() {
    assert_eq!(
        path_only_input().max_file_bytes,
        DEFAULT_INSPECT_PE_FILE_BYTES,
        "an omitted read budget should take the default"
    );
}

#[test]
fn input_applies_the_default_directory_entry_budget() {
    assert_eq!(
        path_only_input().max_entries,
        DEFAULT_INSPECT_PE_DIRECTORY_ENTRIES,
        "an omitted entry budget should take the default"
    );
}

#[test]
fn input_rejects_unknown_members() {
    assert!(
        InspectPeResourcesInput::parse(Some(&json!({"path": "/tmp/a.exe", "detail": "summary"})))
            .is_err(),
        "an unknown member should be rejected"
    );
}
