//! Contract tests for the `inspect_binary_hardening` input and result vocabulary.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::error::{InputIssue, InputIssueReason};
use rea_domain::native::binary_hardening::{
    BinaryHardeningFormat, BinaryHardeningImageStatus, BinaryHardeningProperty, ImageBits,
    InspectBinaryHardeningInput, MACHO_HARDENING_PROPERTIES,
};
use serde_json::{Value, json};

fn property_name(property: BinaryHardeningProperty) -> Value {
    serde_json::to_value(property).expect("a hardening property should serialize")
}

#[test]
fn input_rejects_unknown_members() {
    assert_eq!(
        InspectBinaryHardeningInput::parse(Some(
            &json!({"path": "/artifacts/demo.bin", "extra": true})
        )),
        Err(vec![InputIssue::new(
            ["extra"],
            InputIssueReason::UnknownArgument
        )]),
        "an unknown member should be reported as an unknown argument"
    );
}

#[test]
fn input_applies_the_upstream_read_budget_when_omitted() {
    let input = InspectBinaryHardeningInput::parse(Some(&json!({"path": "/artifacts/demo.bin"})))
        .expect("a path-only input should be admitted");
    assert_eq!(
        input,
        InspectBinaryHardeningInput::new("/artifacts/demo.bin"),
        "omitted budgets should equal the defaults used by `new`"
    );
}

#[test]
fn input_serializes_path_before_the_read_budget() {
    let input = InspectBinaryHardeningInput::new("/artifacts/demo.bin");
    assert_eq!(
        serde_json::to_string(&input).expect("a hardening input should serialize"),
        r#"{"path":"/artifacts/demo.bin","max_file_bytes":67108864}"#,
        "members should serialize in upstream shape order with the 64 MiB default"
    );
}

#[test]
fn property_names_match_upstream_identifiers() {
    let names: Vec<Value> = [
        BinaryHardeningProperty::Pie,
        BinaryHardeningProperty::CetIbtShstk,
        BinaryHardeningProperty::AarchBtiPac,
        BinaryHardeningProperty::HighEntropyVa,
        BinaryHardeningProperty::Arm64e,
        BinaryHardeningProperty::HardenedRuntime,
    ]
    .into_iter()
    .map(property_name)
    .collect();
    assert_eq!(
        names,
        [
            json!("pie"),
            json!("cet_ibt_shstk"),
            json!("aarch64_bti_pac"),
            json!("high_entropy_va"),
            json!("arm64e"),
            json!("hardened_runtime"),
        ],
        "property identifiers should match the upstream spelling"
    );
}

#[test]
fn image_bits_serialize_as_numbers() {
    assert_eq!(
        serde_json::to_value(ImageBits::Bits64).expect("image bits should serialize"),
        json!(64),
        "64-bit images should serialize as the number 64"
    );
}

#[test]
fn image_bits_refuse_unsupported_widths() {
    assert!(
        serde_json::from_value::<ImageBits>(json!(16)).is_err(),
        "a 16-bit width should not deserialize"
    );
}

#[test]
fn image_bits_refuse_string_widths() {
    assert!(
        serde_json::from_value::<ImageBits>(json!("64")).is_err(),
        "a string width should not deserialize"
    );
}

#[test]
fn macho_properties_are_listed_in_upstream_order() {
    assert_eq!(
        MACHO_HARDENING_PROPERTIES.map(property_name),
        [
            json!("pie"),
            json!("allow_stack_execution"),
            json!("no_heap_execution"),
            json!("restrict_segment"),
            json!("code_signature_present"),
            json!("encrypted"),
            json!("arm64e"),
            json!("stack_protector"),
            json!("hardened_runtime"),
        ],
        "Mach-O properties should follow the upstream order and spelling"
    );
}

#[test]
fn macho_format_serializes_with_a_hyphen() {
    assert_eq!(
        serde_json::to_value(BinaryHardeningFormat::MachO).expect("a format should serialize"),
        json!("mach-o"),
        "the Mach-O format should serialize as `mach-o`"
    );
}

#[test]
fn parsed_image_status_serializes_in_lowercase() {
    assert_eq!(
        serde_json::to_value(BinaryHardeningImageStatus::Parsed)
            .expect("an image status should serialize"),
        json!("parsed"),
        "the parsed status should serialize as `parsed`"
    );
}
