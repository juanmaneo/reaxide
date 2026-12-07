//! Behavioral tests for the unlisted-key allowance of the Apple .ips parser.

// Tests assert by panicking, so the panic-family lints are allowed here.
#![allow(clippy::expect_used, clippy::panic)]

use rea_domain::digest::Sha256Digest;
use rea_domain::native::apple_ips::{AppleIps, InspectAppleIpsInput};
use rea_domain::native::elf::InspectedArtifact;
use rea_native::apple_ips::{AppleIpsFailure, parse_apple_ips};

const MAX_UNLISTED_KEYS: usize = 1024;
const EMPTY_BODY: &str = r#"{"threads":[],"usedImages":[]}"#;
const PLAIN_METADATA: &str = r#"{"bug_type":"309"}"#;
const LIMIT_MESSAGE: &str = "Crash report lists more than 1024 unlisted keys in one object";

fn extra_members(count: usize) -> String {
    (0..count)
        .map(|index| format!("\"extra_{index}\":0"))
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_report(metadata: &str, body: &str) -> Result<AppleIps, AppleIpsFailure> {
    let bytes = format!("{metadata}\n{body}").into_bytes();
    let artifact = InspectedArtifact {
        path: "/report.ips".into(),
        sha256: Sha256Digest::of(&bytes),
        bytes: u32::try_from(bytes.len()).expect("fixture length fits in u32"),
    };
    parse_apple_ips(&bytes, artifact, &InspectAppleIpsInput::new("/report.ips"))
}

fn assert_unlisted_key_limit(metadata: &str, body: &str) {
    let failure = parse_report(metadata, body).expect_err("exceeding the key limit must fail");
    assert!(
        matches!(
            &failure,
            AppleIpsFailure::Limit {
                boundary: "unlisted_keys",
                maximum: 1024,
                ..
            }
        ),
        "the failure should be an unlisted_keys limit of 1024, got {failure:?}"
    );
    assert_eq!(
        failure.to_string(),
        LIMIT_MESSAGE,
        "the failure should carry the upstream limit message"
    );
}

#[test]
fn limits_unlisted_keys_on_the_metadata_object() {
    let extras = extra_members(MAX_UNLISTED_KEYS + 1);
    let metadata = format!(r#"{{"bug_type":"309",{extras}}}"#);

    assert_unlisted_key_limit(&metadata, EMPTY_BODY);
}

#[test]
fn limits_unlisted_keys_on_the_body_object() {
    let extras = extra_members(MAX_UNLISTED_KEYS + 1);
    let body = format!(r#"{{"threads":[],"usedImages":[],{extras}}}"#);

    assert_unlisted_key_limit(PLAIN_METADATA, &body);
}

#[test]
fn limits_unlisted_keys_on_the_exception_object() {
    let extras = extra_members(MAX_UNLISTED_KEYS + 1);
    let body = format!(r#"{{"threads":[],"usedImages":[],"exception":{{{extras}}}}}"#);

    assert_unlisted_key_limit(PLAIN_METADATA, &body);
}

#[test]
fn limits_unlisted_keys_on_the_termination_object() {
    let extras = extra_members(MAX_UNLISTED_KEYS + 1);
    let body = format!(r#"{{"threads":[],"usedImages":[],"termination":{{{extras}}}}}"#);

    assert_unlisted_key_limit(PLAIN_METADATA, &body);
}

#[test]
fn limits_unlisted_keys_on_the_os_version_object() {
    let extras = extra_members(MAX_UNLISTED_KEYS + 1);
    let body = format!(r#"{{"threads":[],"usedImages":[],"osVersion":{{{extras}}}}}"#);

    assert_unlisted_key_limit(PLAIN_METADATA, &body);
}

#[test]
fn accepts_the_exact_unlisted_key_limit() {
    let extras = extra_members(MAX_UNLISTED_KEYS);
    let metadata = format!(r#"{{"bug_type":"309",{extras}}}"#);

    let report =
        parse_report(&metadata, EMPTY_BODY).expect("exactly 1024 unlisted keys should be allowed");

    assert_eq!(
        report.metadata.unlisted_keys.len(),
        MAX_UNLISTED_KEYS,
        "every unlisted metadata key at the limit should be retained"
    );
}
