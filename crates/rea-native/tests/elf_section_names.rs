//! Public-API tests for ELF compressed section-name table decoding.

#![allow(clippy::expect_used, clippy::panic)]

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::native_exports::{NativeExports, NativeExportsCoverageStatus};
use rea_native::elf::{ElfExportsFailure, parse_elf_exports};

const SHF_COMPRESSED: u64 = 0x800;

fn artifact(bytes: &[u8]) -> InspectedArtifact {
    InspectedArtifact {
        path: "/fixture/section-names.elf".to_owned(),
        sha256: Sha256Digest::of(bytes),
        bytes: u32::try_from(bytes.len()).expect("synthetic ELF size fits artifact byte count"),
    }
}

fn compressed_names_image(compression_type: u32, decoded_size: u64, payload: &[u8]) -> Vec<u8> {
    let mut chdr = Vec::with_capacity(24 + payload.len());
    chdr.extend_from_slice(&compression_type.to_le_bytes());
    chdr.extend_from_slice(&0u32.to_le_bytes());
    chdr.extend_from_slice(&decoded_size.to_le_bytes());
    chdr.extend_from_slice(&1u64.to_le_bytes());
    chdr.extend_from_slice(payload);

    let sections_offset = 64 + chdr.len();
    let mut bytes = vec![0; sections_offset + 2 * 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(
        &u64::try_from(sections_offset)
            .expect("synthetic section table offset fits u64")
            .to_le_bytes(),
    );
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&2u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    bytes[64..64 + chdr.len()].copy_from_slice(&chdr);

    let section = sections_offset + 64;
    bytes[section..section + 4].copy_from_slice(&1u32.to_le_bytes());
    bytes[section + 4..section + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[section + 8..section + 16].copy_from_slice(&SHF_COMPRESSED.to_le_bytes());
    bytes[section + 24..section + 32].copy_from_slice(&64u64.to_le_bytes());
    bytes[section + 32..section + 40].copy_from_slice(
        &u64::try_from(chdr.len())
            .expect("synthetic compressed section size fits u64")
            .to_le_bytes(),
    );
    bytes[section + 48..section + 56].copy_from_slice(&1u64.to_le_bytes());
    bytes
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(data)
        .expect("zlib fixture input is writable");
    encoder.finish().expect("zlib fixture stream finishes")
}

#[test]
fn decodes_zlib_section_names_and_checks_the_adler32_trailer() {
    let names = b"\0.shstrtab\0";
    let compressed = zlib(names);
    let valid = compressed_names_image(
        1,
        u64::try_from(names.len()).expect("name size fits u64"),
        &compressed,
    );
    let report = parse_elf_exports(&valid, artifact(&valid), &CancellationSignal::new())
        .expect("a zlib-compressed section-name table with a valid Adler-32 trailer parses");
    let NativeExports::Elf { coverage, .. } = report else {
        panic!("ELF fixture must produce an ELF export report");
    };
    assert_eq!(
        coverage.status,
        NativeExportsCoverageStatus::Complete,
        "valid names keep directory coverage complete",
    );

    let mut bad_checksum = compressed;
    let trailer_start = bad_checksum
        .len()
        .checked_sub(1)
        .expect("zlib stream contains a trailer");
    bad_checksum[trailer_start] ^= 1;
    let invalid = compressed_names_image(
        1,
        u64::try_from(names.len()).expect("name size fits u64"),
        &bad_checksum,
    );
    let failure = parse_elf_exports(&invalid, artifact(&invalid), &CancellationSignal::new())
        .expect_err("a corrupt Adler-32 trailer is malformed compressed input");
    assert!(
        matches!(&failure, ElfExportsFailure::Malformed(message) if message.contains("incorrect data check")),
        "checksum mismatch should retain the decompressor cause, got {failure:?}"
    );
}

#[test]
fn refuses_zstandard_frames_with_windows_above_the_decoder_allowance() {
    let oversized_window_frame = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x90, 0x01, 0x00, 0x00];
    let bytes = compressed_names_image(2, 1, &oversized_window_frame);
    let failure = parse_elf_exports(&bytes, artifact(&bytes), &CancellationSignal::new())
        .expect_err("a Zstandard frame requiring a 2^28-byte window is rejected");
    assert!(
        matches!(&failure, ElfExportsFailure::Malformed(message) if message.to_ascii_lowercase().contains("memory")),
        "oversized Zstandard window should report a memory-related cause, got {failure:?}"
    );
}
