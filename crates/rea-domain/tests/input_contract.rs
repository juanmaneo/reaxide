//! Public argument parsing contracts.

#![allow(
    clippy::expect_used,
    reason = "typed input failures are asserted as test outcomes"
)]

use rea_domain::error::InputIssueReason;
use rea_domain::input::InputObject;
use serde_json::json;

#[test]
fn optional_boolean_preserves_absence_and_both_boolean_values() {
    let absent = json!({});
    let mut absent_object = InputObject::new(Some(&absent)).expect("object input should parse");
    assert_eq!(
        absent_object.optional_boolean("case_sensitive"),
        Some(None),
        "an omitted optional boolean should remain absent"
    );
    absent_object
        .finish()
        .expect("a declared optional boolean may be omitted");

    for (raw, expected) in [
        (json!({"case_sensitive": true}), true),
        (json!({"case_sensitive": false}), false),
    ] {
        let mut boolean_object = InputObject::new(Some(&raw)).expect("object input should parse");
        assert_eq!(
            boolean_object.optional_boolean("case_sensitive"),
            Some(Some(expected)),
            "a valid boolean should retain its exact value"
        );
        boolean_object
            .finish()
            .expect("a declared boolean should not be reported as unknown");
    }
}

#[test]
fn optional_boolean_rejects_non_boolean_values_with_a_typed_issue() {
    let raw = json!({"case_sensitive": "yes"});
    let mut object = InputObject::new(Some(&raw)).expect("object input should parse");

    assert_eq!(
        object.optional_boolean("case_sensitive"),
        None,
        "a non-boolean value should not be converted"
    );
    let issues = object
        .finish()
        .expect_err("a non-boolean value should be rejected");
    assert_eq!(
        issues.first().map(|issue| issue.reason),
        Some(InputIssueReason::InvalidType),
        "the refused boolean should report an invalid-type issue"
    );
}
