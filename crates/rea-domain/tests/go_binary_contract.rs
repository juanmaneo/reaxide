//! Contract tests for strict `inspect_go_binary` input admission.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::go_binary::{GoBinaryArchitecture, InspectGoBinaryInput};
use serde_json::json;

#[test]
fn path_and_architecture_are_parsed() {
    let value = json!({"path": "/tmp/app", "architecture": "arm64"});
    let input = InspectGoBinaryInput::parse(Some(&value))
        .expect("a path with a known architecture should be admitted");
    assert_eq!(
        (input.path.as_str(), input.architecture),
        ("/tmp/app", Some(GoBinaryArchitecture::Arm64)),
        "the path and the arm64 architecture should be kept"
    );
}

#[test]
fn admitted_input_serializes_back_to_the_same_json() {
    let value = json!({"path": "/tmp/app", "architecture": "arm64"});
    let input = InspectGoBinaryInput::parse(Some(&value))
        .expect("a path with a known architecture should be admitted");
    assert_eq!(
        serde_json::to_value(input).expect("admitted input should serialize"),
        value,
        "admitted input should serialize to the JSON it was parsed from"
    );
}

#[test]
fn unknown_architecture_and_unknown_member_are_both_reported() {
    let value = json!({"path": "/tmp/app", "architecture": "mips", "extra": true});
    let issues = InspectGoBinaryInput::parse(Some(&value))
        .expect_err("an unknown architecture and an unknown member should be rejected");
    let reasons: Vec<&str> = issues.iter().map(|issue| issue.reason.as_str()).collect();
    assert_eq!(
        reasons,
        ["invalid_value", "unknown_argument"],
        "both the invalid architecture and the unknown member should be reported in order"
    );
}

#[test]
fn missing_architecture_is_omitted_on_serialization() {
    let input = InspectGoBinaryInput::parse(Some(&json!({"path": "/tmp/app"})))
        .expect("a path-only input should be admitted");
    assert_eq!(
        serde_json::to_value(input).expect("admitted input should serialize"),
        json!({"path": "/tmp/app"}),
        "an absent architecture should be omitted rather than serialized as null"
    );
}
