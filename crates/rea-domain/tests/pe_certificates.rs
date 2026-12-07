//! Public PE certificate input admission and wire names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::native::pe_certificates::{
    DEFAULT_INSPECT_PE_CERTIFICATE_ENTRIES, DEFAULT_INSPECT_PE_CERTIFICATE_FILE_BYTES,
    InspectPeCertificatesInput, PeCertificateType,
};
use serde_json::json;

#[test]
fn input_applies_defaults_and_rejects_unknown_members() {
    let input = InspectPeCertificatesInput::parse(Some(&json!({"path":"/tmp/a.exe"})))
        .expect("path-only input should be admitted with upstream defaults");
    assert_eq!(
        input.max_file_bytes, DEFAULT_INSPECT_PE_CERTIFICATE_FILE_BYTES,
        "omitted max_file_bytes should take the default budget"
    );
    assert_eq!(
        input.max_entries, DEFAULT_INSPECT_PE_CERTIFICATE_ENTRIES,
        "omitted max_entries should take the default budget"
    );
    assert!(
        InspectPeCertificatesInput::parse(Some(&json!({
            "path":"/tmp/a.exe",
            "detail":"summary"
        })))
        .is_err(),
        "an unknown member should be rejected, not ignored"
    );
}

#[test]
fn certificate_type_names_are_wire_compatible() {
    assert_eq!(
        serde_json::to_value(PeCertificateType::X509).expect("type serializes"),
        "x509",
        "X.509 wire name should match upstream"
    );
    assert_eq!(
        serde_json::to_value(PeCertificateType::TsStackSigned).expect("type serializes"),
        "ts_stack_signed",
        "TS stack-signed wire name should match upstream"
    );
}
