//! Public-provider error classification and malformed-container boundaries.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisErrorKind, InputIssueReason};
use rea_domain::native::electron_fuses::{ELECTRON_FUSE_SENTINEL, InspectElectronFusesInput};
use rea_native::ElectronFuseProvider;

fn inspect(bytes: &[u8]) -> Result<(), rea_domain::error::AnalysisError> {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("artifact");
    fs::write(&path, bytes).unwrap();
    ElectronFuseProvider
        .inspect(
            &InspectElectronFusesInput::new(path.to_string_lossy()),
            &CancellationSignal::new(),
        )
        .map(|_| ())
}

fn elf_header() -> Vec<u8> {
    let mut bytes = vec![0; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes
}

#[test]
fn unknown_container_and_big_endian_macho_are_unsupported_targets() {
    let unknown = inspect(b"plain text").unwrap_err();
    assert!(matches!(
        unknown.kind(),
        AnalysisErrorKind::UnsupportedTarget(_)
    ));

    let mut big_endian = vec![0; 32];
    big_endian[..4].copy_from_slice(&[0xfe, 0xed, 0xfa, 0xcf]);
    let unsupported_error = inspect(&big_endian).unwrap_err();
    assert!(matches!(
        unsupported_error.kind(),
        AnalysisErrorKind::UnsupportedTarget(_)
    ));
}

#[test]
fn truncated_thin_macho_and_invalid_universal_slice_headers_are_malformed() {
    let mut truncated = vec![0; 12];
    truncated[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    let truncated_error = inspect(&truncated).unwrap_err();
    assert!(
        matches!(truncated_error.kind(), AnalysisErrorKind::Input(input)
        if input.issues.iter().any(|issue| issue.reason == InputIssueReason::InvalidFormat))
    );

    let mut universal = vec![0; 64];
    universal[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    universal[4..8].copy_from_slice(&1_u32.to_be_bytes());
    universal[8..12].copy_from_slice(&0x0100_0007_u32.to_be_bytes());
    universal[12..16].copy_from_slice(&3_u32.to_be_bytes());
    universal[16..20].copy_from_slice(&32_u32.to_be_bytes());
    universal[20..24].copy_from_slice(&32_u32.to_be_bytes());
    universal[24..28].copy_from_slice(&2_u32.to_be_bytes());
    let universal_error = inspect(&universal).unwrap_err();
    assert!(
        matches!(universal_error.kind(), AnalysisErrorKind::Input(input)
        if input.issues.iter().any(|issue| issue.reason == InputIssueReason::InvalidFormat))
    );
}

#[test]
fn sentinel_limit_is_a_resource_refusal_and_cancellation_is_preserved() {
    let mut image = elf_header();
    for _ in 0..=32 {
        image.extend_from_slice(ELECTRON_FUSE_SENTINEL);
        image.extend_from_slice(&[1, 0]);
    }
    let limit_error = inspect(&image).unwrap_err();
    assert!(matches!(
        limit_error.kind(),
        AnalysisErrorKind::ResourceConstraint(_)
    ));

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("artifact");
    fs::write(&path, elf_header()).unwrap();
    let signal = CancellationSignal::new();
    signal.cancel();
    let cancellation_error = ElectronFuseProvider
        .inspect(
            &InspectElectronFusesInput::new(path.to_string_lossy()),
            &signal,
        )
        .unwrap_err();
    assert!(matches!(
        cancellation_error.kind(),
        AnalysisErrorKind::Cancelled(_)
    ));
}
