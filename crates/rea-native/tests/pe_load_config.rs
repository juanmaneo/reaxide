//! Hand-built PE32/PE32+ parity fixtures for TLS and load-config parsing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_load_config::InspectPeLoadConfigInput;
use rea_native::pe::{PeLoadConfigFailure, parse_pe_load_config};
use rea_test_fixtures::pe_load_config as fixture;
use serde_json::{Value, json};

/// Parse one fixture with the same stable artifact identity used by parity tests.
fn parse_with(
    bytes: &[u8],
    max_callbacks: u64,
) -> Result<rea_domain::native::pe_load_config::PeLoadConfig, PeLoadConfigFailure> {
    let input = InspectPeLoadConfigInput {
        path: "/sample.exe".to_owned(),
        max_file_bytes: 1_000_000,
        max_callbacks,
    };
    parse_pe_load_config(
        bytes,
        InspectedArtifact {
            path: input.path.clone(),
            sha256: Sha256Digest::of(bytes),
            bytes: u32::try_from(bytes.len()).expect("fixture length fits u32"),
        },
        &input,
        &CancellationSignal::new(),
    )
}

#[test]
fn decodes_tls_callbacks_and_guard_flag_claims_for_both_widths() {
    for bits in [32, 64] {
        let report = parse_with(&fixture::image(bits), 64).unwrap();
        assert_eq!(report.bits, bits);
        assert_eq!(report.tls.as_ref().unwrap().callbacks.len(), 3);
        assert_eq!(report.tls.as_ref().unwrap().callbacks[0].rva, Some(0x2000));
        assert_eq!(
            report.tls.as_ref().unwrap().callbacks[0].file_offset,
            Some(0x800)
        );
        assert_eq!(report.tls.as_ref().unwrap().callbacks[2].file_offset, None);
        assert_eq!(
            report
                .load_config
                .as_ref()
                .unwrap()
                .guard_flags
                .as_ref()
                .unwrap()
                .raw,
            0x500
        );
        assert_eq!(
            report.load_config.as_ref().unwrap().inferences[0].evidence_kind,
            "inferred"
        );
        assert_eq!(
            report.load_config.as_ref().unwrap().se_handler_count,
            if bits == 32 { Some(2) } else { None }
        );
    }
}

#[test]
fn accepts_absent_directories_and_empty_callback_array() {
    let mut bytes = fixture::image(64);
    let opt = 152;
    let dirs = opt + 112;
    bytes[dirs + 9 * 8..dirs + 9 * 8 + 8].fill(0);
    bytes[dirs + 10 * 8..dirs + 10 * 8 + 8].fill(0);
    let absent = parse_with(&bytes, 64).unwrap();
    assert!(absent.tls.is_none());
    assert!(absent.load_config.is_none());

    let mut empty = fixture::image(64);
    empty[0x400 + 24..0x400 + 32].copy_from_slice(&(0x1_8000_1200u64).to_le_bytes());
    empty[0x600..0x620].fill(0);
    let result = parse_with(&empty, 64).unwrap();
    assert!(result.tls.unwrap().callbacks.is_empty());
}

#[test]
fn callback_budget_is_all_or_nothing_and_cancellation_is_checked() {
    let bytes = fixture::image(64);
    assert_eq!(parse_with(&bytes, 3).unwrap().examined_callbacks, 3);
    assert!(matches!(
        parse_with(&bytes, 2),
        Err(PeLoadConfigFailure::Limit { .. })
    ));
    let input = InspectPeLoadConfigInput::new("/sample.exe");
    let cancelled = CancellationSignal::new();
    cancelled.cancel();
    let artifact = InspectedArtifact {
        path: input.path.clone(),
        sha256: Sha256Digest::of(b"fixture artifact"),
        bytes: u32::try_from(bytes.len()).expect("fixture artifact size fits u32"),
    };
    assert_eq!(
        parse_pe_load_config(&bytes, artifact, &input, &cancelled),
        Err(PeLoadConfigFailure::Cancelled)
    );
}

#[test]
fn malformed_directories_and_tls_ranges_fail_closed() {
    for (offset, value) in [(0x400 + 8, 0u32), (0x400 + 4, 0u32)] {
        let mut bytes = fixture::image(64);
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert!(parse_with(&bytes, 64).is_err());
    }
    let mut inverted = fixture::image(64);
    inverted[0x400..0x408].copy_from_slice(&(0x1_8000_12a0u64).to_le_bytes());
    inverted[0x408..0x410].copy_from_slice(&(0x1_8000_1280u64).to_le_bytes());
    assert!(parse_with(&inverted, 64).is_err());
    let mut truncated = fixture::image(64);
    let dirs = 152 + 112;
    truncated[dirs + 9 * 8 + 4..dirs + 9 * 8 + 8].copy_from_slice(&8u32.to_le_bytes());
    assert!(parse_with(&truncated, 64).is_err());
}

#[test]
fn respects_load_config_size_and_accepts_legacy_small_directory() {
    let mut bytes = fixture::image(32);
    let config = 0x440;
    bytes[config..config + 4].copy_from_slice(&64u32.to_le_bytes());
    assert!(
        parse_with(&bytes, 64)
            .unwrap()
            .load_config
            .unwrap()
            .guard_flags
            .is_none()
    );

    let mut legacy = fixture::image(32);
    let dirs = 152 + 96;
    legacy[dirs + 10 * 8 + 4..dirs + 10 * 8 + 8].copy_from_slice(&64u32.to_le_bytes());
    let report = parse_with(&legacy, 64).unwrap();
    assert_eq!(report.load_config.unwrap().directory.size, 64);
}

#[test]
fn preserves_wide_pointer_precision_and_unknown_guard_bits() {
    let mut bytes = fixture::image(64);
    bytes[0x440 + 280..0x440 + 288].copy_from_slice(&0xfedc_ba98_7654_3210u64.to_le_bytes());
    bytes[0x440 + 144..0x440 + 148].copy_from_slice(&0xf020_0100u32.to_le_bytes());
    let config = parse_with(&bytes, 64).unwrap().load_config.unwrap();
    assert_eq!(
        config.guard_xfg_check_function_pointer.unwrap().va,
        "0xfedcba9876543210"
    );
    assert_eq!(config.guard_flags.unwrap().unrecognized, 0x200000);
}

#[test]
fn decodes_alignment_and_zero_dynamic_relocation_pointer_values() {
    let mut bytes = fixture::image(32);
    bytes[0x400 + 20..0x400 + 24].copy_from_slice(&(4u32 << 20).to_le_bytes());
    bytes[0x440 + 120..0x440 + 124].fill(0);
    let report = parse_with(&bytes, 64).unwrap();
    assert_eq!(report.tls.unwrap().alignment, Some(8));
    assert_eq!(
        report
            .load_config
            .unwrap()
            .dynamic_value_reloc_table
            .as_deref(),
        Some("0x0")
    );
}

#[test]
fn rejects_numeric_load_config_fields_above_javascript_safe_integer_range() {
    let mut bytes = fixture::image(64);
    let count = 0x440 + 136;
    let value = rea_domain::json::MAX_SAFE_INTEGER + 1;
    bytes[count..count + 8].copy_from_slice(&value.to_le_bytes());

    assert!(matches!(
        parse_with(&bytes, 64),
        Err(PeLoadConfigFailure::Malformed(message))
            if message == "Load configuration guard_cf_function_count exceeds the safe integer range"
    ));
}

/// PE/COFF specification offsets, independent from the parser's field table.
const SPEC_FIELDS_32: &[(&str, usize, usize)] = &[
    ("security_cookie", 60, 4),
    ("se_handler_table", 64, 4),
    ("se_handler_count", 68, 4),
    ("guard_cf_check_function_pointer", 72, 4),
    ("guard_cf_dispatch_function_pointer", 76, 4),
    ("guard_cf_function_table", 80, 4),
    ("guard_cf_function_count", 84, 4),
    ("guard_flags", 88, 4),
    ("guard_address_taken_iat_entry_table", 104, 4),
    ("guard_address_taken_iat_entry_count", 108, 4),
    ("guard_long_jump_target_table", 112, 4),
    ("guard_long_jump_target_count", 116, 4),
    ("dynamic_value_reloc_table", 120, 4),
    ("chpe_metadata_pointer", 124, 4),
    ("dynamic_value_reloc_table_offset", 136, 4),
    ("dynamic_value_reloc_table_section", 140, 2),
    ("guard_eh_continuation_table", 164, 4),
    ("guard_eh_continuation_count", 168, 4),
    ("guard_xfg_check_function_pointer", 172, 4),
];
const SPEC_FIELDS_64: &[(&str, usize, usize)] = &[
    ("security_cookie", 88, 8),
    ("se_handler_table", 96, 8),
    ("se_handler_count", 104, 8),
    ("guard_cf_check_function_pointer", 112, 8),
    ("guard_cf_dispatch_function_pointer", 120, 8),
    ("guard_cf_function_table", 128, 8),
    ("guard_cf_function_count", 136, 8),
    ("guard_flags", 144, 4),
    ("guard_address_taken_iat_entry_table", 160, 8),
    ("guard_address_taken_iat_entry_count", 168, 8),
    ("guard_long_jump_target_table", 176, 8),
    ("guard_long_jump_target_count", 184, 8),
    ("dynamic_value_reloc_table", 192, 8),
    ("chpe_metadata_pointer", 200, 8),
    ("dynamic_value_reloc_table_offset", 224, 4),
    ("dynamic_value_reloc_table_section", 228, 2),
    ("guard_eh_continuation_table", 264, 8),
    ("guard_eh_continuation_count", 272, 8),
    ("guard_xfg_check_function_pointer", 280, 8),
];

fn field_sentinel(name: &str, index: usize, width: usize) -> u64 {
    let index_u64 = u64::try_from(index).expect("fixture field index fits u64");
    if name == "guard_flags" {
        0
    } else if width == 8 {
        0x0102_0304_0500 + index_u64
    } else if width == 4 {
        0x0102_0300 + index_u64
    } else {
        0x1200 + index_u64
    }
}

fn write_field(bytes: &mut [u8], offset: usize, width: usize, value: u64) {
    let encoded = value.to_le_bytes();
    bytes[offset..offset + width].copy_from_slice(&encoded[..width]);
}

fn expected_field(name: &str, value: u64) -> Value {
    if name == "guard_flags" {
        json!({
            "raw": value,
            "flags": [],
            "unrecognized": 0,
            "cf_function_table_stride": 4
        })
    } else if name.ends_with("_count")
        || name == "dynamic_value_reloc_table_offset"
        || name == "dynamic_value_reloc_table_section"
    {
        json!(value)
    } else if name == "dynamic_value_reloc_table" || name == "chpe_metadata_pointer" {
        json!(format!("0x{value:x}"))
    } else {
        json!({
            "va": format!("0x{value:x}"),
            "rva": null,
            "file_offset": null,
            "section": null
        })
    }
}

#[test]
fn exposes_spec_fields_exactly_when_the_declared_size_covers_them() {
    for (bits, fields, known_size) in [(32, SPEC_FIELDS_32, 192), (64, SPEC_FIELDS_64, 320)] {
        for &(name, offset, width) in fields {
            let end = offset + width;
            for size in [end - 1, end] {
                let mut bytes = fixture::image(bits);
                bytes[0x440..0x440 + known_size].fill(0);
                write_field(
                    &mut bytes,
                    0x440,
                    4,
                    u64::try_from(size).expect("fixture declared size fits u64"),
                );
                for (field_index, &(field_name, field_offset, field_width)) in
                    fields.iter().enumerate()
                {
                    let value = field_sentinel(field_name, field_index, field_width);
                    write_field(&mut bytes, 0x440 + field_offset, field_width, value);
                }

                let report = parse_with(&bytes, 64).unwrap();
                let config = serde_json::to_value(report.load_config.unwrap()).unwrap();
                for (field_index, &(field_name, field_offset, field_width)) in
                    fields.iter().enumerate()
                {
                    let covered = field_offset + field_width <= size
                        && !(bits == 64 && field_name.starts_with("se_handler"));
                    let actual = &config[field_name];
                    assert_eq!(
                        actual.is_null(),
                        !covered,
                        "PE{bits} {field_name} at Size {size} (checking {name})"
                    );
                    if covered {
                        assert_eq!(
                            actual,
                            &expected_field(
                                field_name,
                                field_sentinel(field_name, field_index, field_width),
                            ),
                            "PE{bits} {field_name} at Size {size} (checking {name})"
                        );
                    }
                }
            }
        }
    }
}
