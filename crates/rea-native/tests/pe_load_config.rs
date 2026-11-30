//! Hand-built PE32/PE32+ parity fixtures for TLS and load-config parsing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "pe_load_config/fixture.rs"]
mod fixture;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_load_config::InspectPeLoadConfigInput;
use rea_native::pe::{PeLoadConfigFailure, parse_pe_load_config};

fn parse_with(
    bytes: &[u8],
    callbacks: u64,
) -> Result<rea_domain::native::pe_load_config::PeLoadConfig, PeLoadConfigFailure> {
    fixture::parse(bytes, callbacks)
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
        bytes: bytes.len() as u32,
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
