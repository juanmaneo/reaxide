//! Public-API tests for PE hardening decoding over synthetic PE32 and PE32+ images.

#![allow(clippy::expect_used, clippy::panic)]

use rea_domain::cancellation::CancellationSignal;
use rea_domain::evidence::BinaryArchitecture;
use rea_domain::native::binary_hardening::{
    BinaryHardeningFormat, BinaryHardeningImage, BinaryHardeningProperty, BinaryHardeningRow,
    BinaryHardeningState, ImageBits, PE_HARDENING_PROPERTIES,
};
use rea_domain::native::elf::{ElfByteOrder, ElfFileRange};
use rea_native::pe::{PeHardeningFailure, parse_pe_hardening};
use rea_test_fixtures::pe_hardening::pe_hardening_fixture;

/// File offset of the optional header in every fixture image.
const OPTIONAL_HEADER: usize = 152;
/// Offset of the data directories inside a PE32 optional header.
const PE32_DIRECTORIES: usize = 96;
/// Offset of the data directories inside a PE32+ optional header.
const PE32_PLUS_DIRECTORIES: usize = 112;
/// Data directory index of the load configuration table.
const LOAD_CONFIG_DIRECTORY: usize = 10;
/// File offset of the first section header of a PE32+ fixture.
const PE32_PLUS_SECTION_HEADER: usize = OPTIONAL_HEADER + PE32_PLUS_DIRECTORIES + 16 * 8;
/// DllCharacteristics with dynamic base, high-entropy VA and NX compatibility set.
const ASLR_CHARACTERISTICS: u16 = 0x4160;
/// File offset of the section data holding the load configuration table.
const LOAD_CONFIG_FILE_OFFSET: u32 = 0x200;
/// Offset of `GuardFlags` inside a PE32+ load configuration table.
const PE32_PLUS_GUARD_FLAGS: u32 = 144;
/// `IMAGE_GUARD_CF_INSTRUMENTED`.
const GUARD_CF_INSTRUMENTED: u32 = 0x100;

fn parse(bytes: &[u8]) -> BinaryHardeningImage {
    parse_pe_hardening(bytes, &CancellationSignal::new()).expect("the synthetic PE image parses")
}

fn row_for(image: &BinaryHardeningImage, property: BinaryHardeningProperty) -> &BinaryHardeningRow {
    image
        .rows
        .iter()
        .find(|row| row.property == property)
        .expect("the report holds a row for every PE hardening property")
}

fn pe64_with_flags() -> Vec<u8> {
    pe_hardening_fixture(64, ASLR_CHARACTERISTICS, Some(0x500))
}

fn load_config_directory_entry(directories: usize) -> usize {
    OPTIONAL_HEADER + directories + LOAD_CONFIG_DIRECTORY * 8
}

#[test]
fn pe64_identifies_format_bits_architecture_and_byte_order() {
    let image = parse(&pe64_with_flags());

    assert_eq!(
        (
            image.format,
            image.bits,
            image.architecture,
            image.byte_order
        ),
        (
            BinaryHardeningFormat::Pe,
            Some(ImageBits::Bits64),
            Some(BinaryArchitecture::X86_64),
            Some(ElfByteOrder::Little),
        ),
        "a PE32+ x86-64 image should be reported as a 64-bit little-endian PE"
    );
}

#[test]
fn pe_rows_follow_the_declared_property_order() {
    let image = parse(&pe64_with_flags());

    assert_eq!(
        image
            .rows
            .iter()
            .map(|row| row.property)
            .collect::<Vec<_>>(),
        PE_HARDENING_PROPERTIES,
        "rows should list every PE hardening property in the contract order"
    );
}

#[test]
fn pe64_dll_characteristics_bits_enable_the_header_rows() {
    let image = parse(&pe64_with_flags());

    assert_eq!(
        (
            row_for(&image, BinaryHardeningProperty::DynamicBase).state,
            row_for(&image, BinaryHardeningProperty::HighEntropyVa).state,
        ),
        (BinaryHardeningState::Enabled, BinaryHardeningState::Enabled),
        "set DllCharacteristics bits should enable the dynamic-base and high-entropy rows"
    );
}

#[test]
fn pe64_guard_flags_enable_cfg_and_locate_the_flags_field() {
    let image = parse(&pe64_with_flags());
    let cfg = row_for(&image, BinaryHardeningProperty::CfgInstrumented);

    assert_eq!(
        (cfg.state, cfg.location),
        (
            BinaryHardeningState::Enabled,
            Some(ElfFileRange {
                offset: LOAD_CONFIG_FILE_OFFSET + PE32_PLUS_GUARD_FLAGS,
                bytes: 4,
            })
        ),
        "the CFG row should be enabled and point at the four GuardFlags bytes"
    );
}

#[test]
fn pe_without_a_certificate_directory_reports_authenticode_disabled() {
    let image = parse(&pe64_with_flags());

    assert_eq!(
        row_for(&image, BinaryHardeningProperty::AuthenticodePresent).state,
        BinaryHardeningState::Disabled,
        "an image with no certificate directory should have no Authenticode signature"
    );
}

#[test]
fn pe32_high_entropy_va_is_not_applicable() {
    let image = parse(&pe_hardening_fixture(32, 0, None));

    assert_eq!(
        (image.bits, image.architecture),
        (Some(ImageBits::Bits32), Some(BinaryArchitecture::X86)),
        "a PE32 i386 image should be reported as 32-bit x86"
    );
    assert_eq!(
        row_for(&image, BinaryHardeningProperty::HighEntropyVa).state,
        BinaryHardeningState::NotApplicable,
        "high-entropy VA has no meaning for a 32-bit image"
    );
}

#[test]
fn missing_load_config_directory_leaves_cfg_unknown() {
    let mut bytes = pe_hardening_fixture(32, 0, None);
    let entry = load_config_directory_entry(PE32_DIRECTORIES);
    bytes[entry..entry + 8].fill(0);

    let image = parse(&bytes);
    let cfg = row_for(&image, BinaryHardeningProperty::CfgInstrumented);

    assert_eq!(
        (cfg.state, cfg.basis.as_str()),
        (
            BinaryHardeningState::Unknown,
            "No load configuration directory is present."
        ),
        "without a load configuration directory the CFG row should be unknown and say why"
    );
}

#[test]
fn invalid_load_config_keeps_the_independent_header_rows() {
    let mut bytes = pe_hardening_fixture(64, ASLR_CHARACTERISTICS, Some(GUARD_CF_INSTRUMENTED));
    let entry = load_config_directory_entry(PE32_PLUS_DIRECTORIES);
    bytes[entry..entry + 4].fill(0);

    let image = parse(&bytes);

    assert_eq!(
        row_for(&image, BinaryHardeningProperty::DynamicBase).state,
        BinaryHardeningState::Enabled,
        "a broken load configuration directory should not change header-derived rows"
    );
}

#[test]
fn invalid_load_config_makes_cfg_unknown_with_an_explanatory_note() {
    let mut bytes = pe_hardening_fixture(64, ASLR_CHARACTERISTICS, Some(GUARD_CF_INSTRUMENTED));
    let entry = load_config_directory_entry(PE32_PLUS_DIRECTORIES);
    bytes[entry..entry + 4].fill(0);

    let image = parse(&bytes);
    let cfg = row_for(&image, BinaryHardeningProperty::CfgInstrumented);

    assert_eq!(
        (cfg.state, cfg.note.as_deref()),
        (
            BinaryHardeningState::Unknown,
            Some(
                "IMAGE_GUARD_CF_INSTRUMENTED is a linker claim, and it is unknown here: PE data directory 10 declares a zero RVA or size while the other field is nonzero"
            )
        ),
        "a zero RVA with a nonzero size should make the CFG row unknown and explain the directory"
    );
}

#[test]
fn section_raw_range_beyond_the_file_is_malformed() {
    let mut bytes = pe64_with_flags();
    let raw_offset = PE32_PLUS_SECTION_HEADER + 20;
    bytes[raw_offset..raw_offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());

    assert!(
        matches!(
            parse_pe_hardening(&bytes, &CancellationSignal::new()),
            Err(PeHardeningFailure::Malformed(_))
        ),
        "a section whose raw data lies outside the file should be refused as malformed"
    );
}

#[test]
fn a_cancelled_signal_stops_hardening_inspection() {
    let signal = CancellationSignal::new();
    signal.cancel();

    assert_eq!(
        parse_pe_hardening(&pe64_with_flags(), &signal),
        Err(PeHardeningFailure::Cancelled),
        "a pre-cancelled signal should surface as a cancellation failure"
    );
}
