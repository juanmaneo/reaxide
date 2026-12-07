//! Contract tests for the `inspect_kernel_module` input and result vocabulary.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::error::{InputIssue, InputIssueReason};
use rea_domain::native::kernel_module::{
    InspectKernelModuleInput, KernelModuleNextProbe, KernelModuleVersionEntryBytes,
    KernelModuleVersionLayout, KernelSymbolCrc, MODULE_SIGNATURE_MAGIC,
};
use serde_json::json;

#[test]
fn input_rejects_unknown_members() {
    assert_eq!(
        InspectKernelModuleInput::parse(Some(
            &json!({"path": "/artifacts/demo.ko", "extra": true})
        )),
        Err(vec![InputIssue::new(
            ["extra"],
            InputIssueReason::UnknownArgument
        )]),
        "an unknown member should be reported as an unknown argument"
    );
}

#[test]
fn input_applies_the_upstream_budgets_when_omitted() {
    let input = InspectKernelModuleInput::parse(Some(&json!({"path": "/artifacts/demo.ko"})))
        .expect("a path-only input should be admitted");
    assert_eq!(
        input,
        InspectKernelModuleInput::new("/artifacts/demo.ko"),
        "omitted budgets should equal the defaults used by `new`"
    );
}

#[test]
fn input_serializes_members_in_shape_order() {
    let input = InspectKernelModuleInput::new("/artifacts/demo.ko");
    assert_eq!(
        serde_json::to_string(&input).expect("a kernel module input should serialize"),
        r#"{"path":"/artifacts/demo.ko","max_file_bytes":67108864,"max_entries":8192}"#,
        "members should serialize in upstream shape order with default budgets"
    );
}

#[test]
fn elf32_symbol_crcs_serialize_as_eight_digits() {
    assert_eq!(
        serde_json::to_string(&KernelSymbolCrc::Elf32(0x1234))
            .expect("an ELF32 CRC should serialize"),
        r#""00001234""#,
        "an ELF32 CRC should be zero-padded to 8 digits"
    );
}

#[test]
fn elf64_symbol_crcs_serialize_as_sixteen_digits() {
    assert_eq!(
        serde_json::to_string(&KernelSymbolCrc::Elf64(0x11))
            .expect("an ELF64 CRC should serialize"),
        r#""0000000000000011""#,
        "an ELF64 CRC should be zero-padded to 16 digits"
    );
}

#[test]
fn eight_digit_crc_text_deserializes_as_elf32() {
    assert_eq!(
        serde_json::from_str::<KernelSymbolCrc>(r#""90abcdef""#)
            .expect("8 lowercase digits should deserialize as a CRC"),
        KernelSymbolCrc::Elf32(0x90ab_cdef),
        "an 8-digit CRC should keep the ELF32 class"
    );
}

#[test]
fn crc_text_with_an_unsupported_width_is_rejected() {
    assert!(
        serde_json::from_str::<KernelSymbolCrc>(r#""1234""#).is_err(),
        "a 4-digit CRC should not deserialize"
    );
}

#[test]
fn uppercase_crc_text_is_rejected() {
    assert!(
        serde_json::from_str::<KernelSymbolCrc>(r#""90ABCDEF""#).is_err(),
        "an uppercase CRC should not deserialize"
    );
}

#[test]
fn overlong_crc_text_is_rejected() {
    assert!(
        serde_json::from_str::<KernelSymbolCrc>(r#""0000000000000000a""#).is_err(),
        "a 17-digit CRC should not deserialize"
    );
}

#[test]
fn next_probe_refuses_other_operations() {
    assert!(
        serde_json::from_value::<KernelModuleNextProbe>(
            json!({"operation": "extract_artifact", "rationale": "x"})
        )
        .is_err(),
        "a next probe with another operation should not deserialize"
    );
}

#[test]
fn version_entry_bytes_refuse_other_values() {
    assert!(
        serde_json::from_value::<KernelModuleVersionEntryBytes>(json!(63)).is_err(),
        "a version entry size of 63 should not deserialize"
    );
}

#[test]
fn version_layouts_serialize_with_their_upstream_names() {
    assert_eq!(
        serde_json::to_value(KernelModuleVersionLayout::Elf32UnsignedLongName60)
            .expect("a version layout should serialize"),
        json!("elf32_unsigned_long_name60"),
        "the ELF32 layout should serialize with its upstream name"
    );
}

#[test]
fn module_signature_magic_is_twenty_eight_bytes() {
    assert_eq!(
        MODULE_SIGNATURE_MAGIC.len(),
        28,
        "the signature trailer magic should be 28 bytes including its newline"
    );
}
