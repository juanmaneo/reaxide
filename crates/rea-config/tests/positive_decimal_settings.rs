//! Counted settings admit only canonical positive decimal integers, observed
//! through `parse_environment` on `REA_MCP_MAX_INPUT_ELEMENTS`.
// Tests assert by panicking.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use rea_config::{ConfigurationSettingIssue, parse_environment};

const SETTING: &str = "REA_MCP_MAX_INPUT_ELEMENTS";
const CONSTRAINT: &str = "REA_MCP_MAX_INPUT_ELEMENTS must be a positive decimal safe integer counting combined array elements and object members; the default is 1024.";

fn assert_refused(value: &str, why: &str) {
    let values = HashMap::from([(SETTING.to_owned(), value.to_owned())]);

    let error = parse_environment(&values)
        .expect_err("a non-canonical or out-of-range count should be refused");

    assert_eq!(
        error.settings,
        [ConfigurationSettingIssue {
            setting: SETTING.to_owned(),
            constraint: CONSTRAINT.to_owned(),
        }],
        "{value:?} should be refused with the setting's constraint: {why}"
    );
}

#[test]
fn leading_zeros_are_refused() {
    assert_refused("007", "leading zeros are not canonical");
}

#[test]
fn a_negative_sign_is_refused() {
    assert_refused("-7", "a count cannot be negative");
}

#[test]
fn an_empty_value_is_refused() {
    assert_refused("", "an empty value holds no digits");
}

#[test]
fn trailing_whitespace_is_refused() {
    assert_refused("7 ", "only digits are admitted");
}

#[test]
fn a_value_beyond_u64_is_refused_without_panicking() {
    assert_refused("18446744073709551616", "2^64 is out of range");
}
