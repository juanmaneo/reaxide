//! Contract tests for the `inspect_native_exports` input and ELF export-name decoding.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::native::native_exports::{
    DEFAULT_INSPECT_NATIVE_EXPORTS_FILE_BYTES, InspectNativeExportsInput, decode_elf_export_name,
};
use serde_json::json;

#[test]
fn input_applies_the_default_read_budget() {
    let parsed = InspectNativeExportsInput::parse(Some(&json!({"path": "/tmp/a"})))
        .expect("a path-only input should be admitted");
    assert_eq!(
        parsed.max_file_bytes, DEFAULT_INSPECT_NATIVE_EXPORTS_FILE_BYTES,
        "an omitted read budget should take the default"
    );
}

#[test]
fn input_rejects_unknown_members() {
    assert!(
        InspectNativeExportsInput::parse(Some(&json!({"path": "/tmp/a", "detail": "summary"})))
            .is_err(),
        "an unknown member should be rejected"
    );
}

#[test]
fn utf8_export_names_keep_text_and_encode_their_bytes() {
    assert_eq!(
        decode_elf_export_name("café".as_bytes()),
        ("café".to_owned(), true, Some("Y2Fmw6k=".to_owned())),
        "valid non-ASCII UTF-8 should decode to text and keep its exact bytes as base64"
    );
}

#[test]
fn non_utf8_export_names_fall_back_to_latin1_and_encode_their_bytes() {
    assert_eq!(
        decode_elf_export_name(&[0xff]),
        ("ÿ".to_owned(), false, Some("/w==".to_owned())),
        "invalid UTF-8 should decode as Latin-1 and keep its exact bytes as base64"
    );
}

#[test]
fn ascii_export_names_carry_no_base64_bytes() {
    assert_eq!(
        decode_elf_export_name(b"main"),
        ("main".to_owned(), true, None),
        "pure ASCII names should not carry a base64 copy of their bytes"
    );
}
