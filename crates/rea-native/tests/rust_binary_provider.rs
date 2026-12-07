//! Public-API integration tests for bounded Rust binary metadata inspection.
#![allow(clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::rust_binary::{InspectRustBinaryInput, RustBinaryFormat};
use rea_native::RustBinaryProvider;
use tempfile::TempDir;

const ELF_SIZE: usize = 4096;
const ELF_SHT_PROGBITS: u32 = 1;
const ELF_SHT_NOBITS: u32 = 8;
const ELF_SHF_WRITE: u64 = 1;
const ELF_SHF_ALLOC: u64 = 2;
const ELF_SHF_EXECINSTR: u64 = 4;
const RUSTC_PATH: &[u8] = b"/rustc/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/library/core";
const DEPENDENCY_OFFSET: usize = 2048;
const RUSTC_OFFSET: usize = 2560;

fn inspect(
    bytes: &[u8],
    directory: &TempDir,
) -> Result<rea_domain::rust_binary::RustBinary, rea_domain::error::AnalysisError> {
    let path = directory.path().join("subject");
    fs::write(&path, bytes).expect("write synthetic native image");
    let input = InspectRustBinaryInput {
        path: path
            .to_str()
            .expect("temporary artifact path is UTF-8")
            .to_owned(),
        architecture: None,
    };
    RustBinaryProvider.inspect(&input, &CancellationSignal::new())
}

fn compressed(json: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(json).expect("compress fixture JSON");
    encoder.finish().expect("finish fixture compression")
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn elf_fixture(
    dependency: Option<&[u8]>,
    rustc_type: u32,
    rustc_flags: u64,
    rustc_name: u32,
    names_available: bool,
) -> Vec<u8> {
    let mut bytes = vec![0_u8; ELF_SIZE];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut bytes, 16, 2);
    put16(&mut bytes, 18, 62);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 32, 128);
    put64(&mut bytes, 40, 256);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 54, 56);
    put16(&mut bytes, 56, 1);
    put16(&mut bytes, 58, 64);
    put16(&mut bytes, 60, 4);
    put16(&mut bytes, 62, if names_available { 1 } else { 0 });

    put32(&mut bytes, 128, 1);
    put32(&mut bytes, 132, 6);
    put64(&mut bytes, 144, 0x400000);
    put64(
        &mut bytes,
        160,
        u64::try_from(ELF_SIZE).expect("ELF size fits u64"),
    );
    put64(
        &mut bytes,
        168,
        u64::try_from(ELF_SIZE).expect("ELF size fits u64"),
    );
    put64(&mut bytes, 176, 0x1000);

    let names = b"\0.shstrtab\0.dep-v0\0.rodata\0";
    put32(&mut bytes, 320, 1);
    put32(&mut bytes, 324, 3);
    put64(&mut bytes, 344, 768);
    put64(
        &mut bytes,
        352,
        u64::try_from(names.len()).expect("string table fits u64"),
    );
    bytes[768..768 + names.len()].copy_from_slice(names);

    let dependency_header = 384;
    if let Some(payload) = dependency {
        put32(&mut bytes, dependency_header, 11);
        put32(&mut bytes, dependency_header + 4, ELF_SHT_PROGBITS);
        put64(&mut bytes, dependency_header + 8, ELF_SHF_ALLOC);
        put64(
            &mut bytes,
            dependency_header + 24,
            u64::try_from(DEPENDENCY_OFFSET).expect("fixture offset fits u64"),
        );
        put64(
            &mut bytes,
            dependency_header + 32,
            u64::try_from(payload.len()).expect("payload size fits u64"),
        );
        bytes[DEPENDENCY_OFFSET..DEPENDENCY_OFFSET + payload.len()].copy_from_slice(payload);
    }

    let rustc_header = 448;
    put32(&mut bytes, rustc_header, rustc_name);
    put32(&mut bytes, rustc_header + 4, rustc_type);
    put64(&mut bytes, rustc_header + 8, rustc_flags);
    put64(
        &mut bytes,
        rustc_header + 24,
        u64::try_from(RUSTC_OFFSET).expect("fixture offset fits u64"),
    );
    put64(
        &mut bytes,
        rustc_header + 32,
        u64::try_from(RUSTC_PATH.len()).expect("path size fits u64"),
    );
    bytes[RUSTC_OFFSET..RUSTC_OFFSET + RUSTC_PATH.len()].copy_from_slice(RUSTC_PATH);
    bytes
}

fn macho_fixture(cpu: u32, section_size: u64) -> Vec<u8> {
    let mut bytes = vec![0_u8; 2048];
    put32(&mut bytes, 0, 0xfeed_facf);
    put32(&mut bytes, 4, cpu);
    put32(&mut bytes, 16, 1);
    put32(&mut bytes, 20, 152);

    let command = 32;
    put32(&mut bytes, command, 0x19);
    put32(&mut bytes, command + 4, 152);
    bytes[command + 8..command + 14].copy_from_slice(b"__TEXT");
    put64(&mut bytes, command + 24, 0x100000000);
    put64(&mut bytes, command + 32, 0x1000);
    put64(&mut bytes, command + 40, 512);
    put64(&mut bytes, command + 48, 1024);
    put32(&mut bytes, command + 56, 5);
    put32(&mut bytes, command + 60, 5);
    put32(&mut bytes, command + 64, 1);

    let section = command + 72;
    bytes[section..section + 9].copy_from_slice(b"__cstring");
    bytes[section + 16..section + 22].copy_from_slice(b"__TEXT");
    put64(&mut bytes, section + 32, 0x100000000);
    put64(&mut bytes, section + 40, section_size);
    put32(&mut bytes, section + 48, 512);
    bytes
}

fn pe_fixture(payload: &[u8], virtual_size: u32, raw_size: u32) -> Vec<u8> {
    const RAW_OFFSET: usize = 512;
    let raw_size_usize = usize::try_from(raw_size).expect("fixture raw size fits usize");
    let mut bytes = vec![0_u8; RAW_OFFSET + raw_size_usize];
    bytes[..2].copy_from_slice(b"MZ");
    put32(&mut bytes, 60, 128);
    bytes[128..132].copy_from_slice(b"PE\0\0");
    put16(&mut bytes, 132, 0x8664);
    put16(&mut bytes, 134, 1);
    put16(&mut bytes, 148, 112);
    put16(&mut bytes, 152, 0x20b);
    put64(&mut bytes, 176, 0x140000000);
    put32(&mut bytes, 184, 0x1000);
    put32(&mut bytes, 188, 512);
    put32(&mut bytes, 212, 512);

    let section = 264;
    bytes[section..section + 7].copy_from_slice(b".dep-v0");
    put32(&mut bytes, section + 8, virtual_size);
    put32(&mut bytes, section + 12, 0x1000);
    put32(&mut bytes, section + 16, raw_size);
    put32(
        &mut bytes,
        section + 20,
        u32::try_from(RAW_OFFSET).expect("fixture offset fits u32"),
    );
    put32(&mut bytes, section + 36, 0x40000040);
    bytes[RAW_OFFSET..RAW_OFFSET + payload.len()].copy_from_slice(payload);
    bytes
}

#[test]
fn provider_decodes_defaulted_packages_and_dependency_graph() {
    let json = br#"{"format":8,"packages":[{"name":"app","version":"1","source":"registry","root":true,"dependencies":[1]},{"name":"lib","version":"2","source":"git","kind":"build","features":["a"]}]}"#;
    let payload = compressed(json);
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let report = inspect(
        &elf_fixture(Some(&payload), ELF_SHT_PROGBITS, ELF_SHF_ALLOC, 19, true),
        &directory,
    )
    .expect("public provider should parse valid cargo-auditable metadata");
    let metadata = report
        .auditable_metadata
        .as_ref()
        .expect("valid dependency section should be reported");

    assert_eq!(
        metadata.format_version,
        Some(8),
        "embedded format version should be retained"
    );
    assert_eq!(
        metadata.root_package_index,
        Some(0),
        "the unique root package index should be reported"
    );
    assert_eq!(
        metadata.packages[0].kind, None,
        "omitted package kind should remain unknown"
    );
    assert_eq!(
        metadata.packages[0].features, None,
        "omitted package features should remain unknown"
    );
    assert!(
        metadata.packages[1].dependencies.is_empty(),
        "omitted dependencies should default to an empty list"
    );
    assert_eq!(
        metadata.dependency_edges.len(),
        1,
        "the dependency graph should contain one edge"
    );
    assert_eq!(
        metadata.dependency_edges[0].from_index, 0,
        "the edge should originate at the root package"
    );
    assert_eq!(
        metadata.dependency_edges[0].to_index, 1,
        "the edge should target the second package"
    );
}

#[test]
fn provider_finds_rustc_hashes_in_named_unnamed_and_name_unavailable_elf_sections() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    for (name, section_name, names_available) in [
        ("named", 19, true),
        ("unnamed", 0, true),
        ("name-table-unavailable", 19, false),
    ] {
        let report = inspect(
            &elf_fixture(
                None,
                ELF_SHT_PROGBITS,
                ELF_SHF_ALLOC,
                section_name,
                names_available,
            ),
            &directory,
        )
        .expect("public provider should inspect the ELF section");
        let hash = report
            .rustc_commit
            .as_ref()
            .and_then(|commit| commit.hashes.first())
            .expect("read-only section should expose the embedded rustc path");
        assert_eq!(
            hash.file_offset, RUSTC_OFFSET,
            "{name} read-only section should retain the absolute path offset"
        );
        assert_eq!(
            hash.hash,
            "a".repeat(40),
            "{name} read-only section should expose the rustc commit hash"
        );
    }
}

#[test]
fn provider_omits_rustc_hashes_outside_eligible_elf_read_only_sections() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    for (section_type, flags) in [
        (ELF_SHT_PROGBITS, ELF_SHF_ALLOC | ELF_SHF_WRITE),
        (ELF_SHT_PROGBITS, ELF_SHF_ALLOC | ELF_SHF_EXECINSTR),
        (ELF_SHT_PROGBITS, 0),
        (ELF_SHT_NOBITS, ELF_SHF_ALLOC),
    ] {
        let report = inspect(&elf_fixture(None, section_type, flags, 0, true), &directory)
            .expect("valid ELF with an ineligible section should still be inspected");
        assert!(
            report.rustc_commit.is_none(),
            "writable, executable, unallocated, and non-file-backed sections must not contribute rustc hashes"
        );
    }

    let mut unavailable = elf_fixture(None, ELF_SHT_PROGBITS, ELF_SHF_ALLOC, 0, true);
    let out_of_file = u64::try_from(ELF_SIZE).expect("ELF size fits u64");
    put64(&mut unavailable, 448 + 32, out_of_file);
    let report = inspect(&unavailable, &directory)
        .expect("an unavailable ELF section range should not prevent image inspection");
    assert!(
        report.rustc_commit.is_none(),
        "an out-of-file section range must not contribute rustc hashes"
    );
}

#[test]
fn provider_scans_only_file_backed_macho_section_bytes_and_reports_architecture() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let mut image = macho_fixture(
        0x0200_000c,
        u64::try_from(RUSTC_PATH.len()).expect("path size fits u64"),
    );
    image[512..512 + RUSTC_PATH.len()].copy_from_slice(RUSTC_PATH);
    let arm64_32_report =
        inspect(&image, &directory).expect("public provider should inspect thin Mach-O");
    assert_eq!(
        arm64_32_report.format,
        RustBinaryFormat::Macho,
        "the native image format should be Mach-O"
    );
    assert_eq!(
        arm64_32_report.architecture, "arm64_32",
        "the Mach-O CPU type should map to arm64_32"
    );
    let hash = arm64_32_report
        .rustc_commit
        .as_ref()
        .and_then(|commit| commit.hashes.first())
        .expect("read-only Mach-O section should expose rustc path evidence");
    assert_eq!(
        hash.file_offset, 512,
        "Mach-O hash offsets should refer to the original image"
    );

    let mut decoy = macho_fixture(7, 16);
    decoy[612..612 + RUSTC_PATH.len()].copy_from_slice(RUSTC_PATH);
    let decoy_report =
        inspect(&decoy, &directory).expect("public provider should inspect the decoy image");
    assert_eq!(
        decoy_report.architecture, "386",
        "the Mach-O CPU type should map to 386"
    );
    assert!(
        decoy_report.rustc_commit.is_none(),
        "bytes outside the read-only section must not be searched"
    );

    let x86_64 = macho_fixture(0x0100_0007, 0);
    let x86_64_report =
        inspect(&x86_64, &directory).expect("public provider should inspect an x86_64 Mach-O");
    assert_eq!(
        x86_64_report.architecture, "amd64",
        "the Mach-O x86_64 CPU type should map to amd64"
    );
}

#[test]
fn provider_applies_pe_file_alignment_padding_rules_to_dependency_sections() {
    let payload = compressed(br#"{"packages":[]}"#);
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let nonzero_virtual_size = pe_fixture(
        &payload,
        u32::try_from(payload.len()).expect("compressed payload fits u32"),
        512,
    );
    let report = inspect(&nonzero_virtual_size, &directory)
        .expect("public provider should inspect a PE dependency section");
    let metadata = report
        .auditable_metadata
        .expect("PE dependency metadata should be present");
    assert_eq!(
        metadata.section_bytes,
        payload.len(),
        "nonzero VirtualSize should bound stored section bytes"
    );
    assert_eq!(
        metadata.compressed_bytes,
        payload.len(),
        "only the compressed stream should be counted"
    );

    let zero_virtual_size = pe_fixture(&payload, 0, 512);
    let zero_virtual_size_report = inspect(&zero_virtual_size, &directory)
        .expect("zero VirtualSize should use the PE raw section size");
    let zero_virtual_size_metadata = zero_virtual_size_report
        .auditable_metadata
        .expect("zero-size PE dependency metadata should be present");
    assert_eq!(
        zero_virtual_size_metadata.section_bytes, 512,
        "zero VirtualSize should retain the raw aligned section size"
    );
    assert_eq!(
        zero_virtual_size_metadata.compressed_bytes,
        payload.len(),
        "zero padding should not extend the consumed zlib stream"
    );

    let mut junk = zero_virtual_size;
    junk[512 + payload.len()] = 1;
    assert!(
        inspect(&junk, &directory).is_err(),
        "nonzero bytes after the accepted zlib stream must be rejected"
    );
}

#[test]
fn provider_accepts_json_integer_values_written_with_decimal_or_exponent_notation() {
    let payload = compressed(
        br#"{"format":8.0,"packages":[{"name":"a","version":"1","source":"s","dependencies":[1.0,1e0]},{"name":"b","version":"1","source":"s"}]}"#,
    );
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let report = inspect(
        &elf_fixture(Some(&payload), ELF_SHT_PROGBITS, ELF_SHF_ALLOC, 19, true),
        &directory,
    )
    .expect("integral decimal and exponent JSON numbers should be accepted");
    let metadata = report
        .auditable_metadata
        .expect("valid dependency metadata should be present");
    assert_eq!(
        metadata.format_version,
        Some(8),
        "integral decimal format versions should normalize to integers"
    );
    assert_eq!(
        metadata.packages[0].dependencies,
        [1, 1],
        "integral decimal and exponent dependency indices should be retained"
    );
}

#[test]
fn provider_rejects_fractional_negative_unsafe_and_out_of_range_json_integers() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    for payload in [
        br#"{"packages":[{"name":"a","version":"1","source":"s","dependencies":[1.5]},{"name":"b","version":"1","source":"s"}]}"#.as_slice(),
        br#"{"packages":[{"name":"a","version":"1","source":"s","dependencies":[-1]}]}"#.as_slice(),
        br#"{"packages":[{"name":"a","version":"1","source":"s","dependencies":[9007199254740992]}]}"#.as_slice(),
        br#"{"format":4294967296.0,"packages":[]}"#.as_slice(),
    ] {
        let compressed_payload = compressed(payload);
        let bytes = elf_fixture(
            Some(&compressed_payload),
            ELF_SHT_PROGBITS,
            ELF_SHF_ALLOC,
            19,
            true,
        );
        assert!(inspect(&bytes, &directory).is_err(), "invalid JSON integer values must be rejected through the provider API");
    }
}

#[test]
fn provider_rejects_duplicate_fields_trailing_zlib_bytes_and_unknown_package_fields() {
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    let duplicate_documents = [
        br#"{"packages":[],"packages":[]}"#.as_slice(),
        br#"{"packages":[{"name":"x","name":"y","version":"1","source":"s"}]}"#.as_slice(),
    ];
    for document in duplicate_documents {
        let payload = compressed(document);
        assert!(
            inspect(
                &elf_fixture(Some(&payload), ELF_SHT_PROGBITS, ELF_SHF_ALLOC, 19, true),
                &directory,
            )
            .is_err(),
            "duplicate JSON object fields must be rejected",
        );
    }

    let mut trailing = compressed(br#"{"packages":[]}"#);
    trailing.push(1);
    assert!(
        inspect(
            &elf_fixture(Some(&trailing), ELF_SHT_PROGBITS, ELF_SHF_ALLOC, 19, true),
            &directory,
        )
        .is_err(),
        "trailing bytes after the zlib stream must be rejected",
    );

    let unknown =
        compressed(br#"{"packages":[{"name":"x","version":"1","source":"s","extra":true}]}"#);
    assert!(
        inspect(
            &elf_fixture(Some(&unknown), ELF_SHT_PROGBITS, ELF_SHF_ALLOC, 19, true),
            &directory,
        )
        .is_err(),
        "unknown package fields must be rejected",
    );
}

#[test]
fn provider_enforces_json_depth_and_reports_dependency_cycles() {
    let deep = format!(
        "{{\"packages\":[],\"x\":{}}}",
        "[".repeat(32) + "0" + &"]".repeat(32)
    );
    let deep_payload = compressed(deep.as_bytes());
    let directory = tempfile::tempdir().expect("create temporary artifact directory");
    assert!(
        inspect(
            &elf_fixture(
                Some(&deep_payload),
                ELF_SHT_PROGBITS,
                ELF_SHF_ALLOC,
                19,
                true
            ),
            &directory,
        )
        .is_err(),
        "JSON nesting beyond the supported depth must be rejected",
    );

    let cyclic =
        compressed(br#"{"packages":[{"name":"a","version":"1","source":"s","dependencies":[0]}]}"#);
    let report = inspect(
        &elf_fixture(Some(&cyclic), ELF_SHT_PROGBITS, ELF_SHF_ALLOC, 19, true),
        &directory,
    )
    .expect("valid cyclic dependency metadata should be retained");
    let metadata = report
        .auditable_metadata
        .expect("cyclic dependency metadata should be present");
    assert_eq!(
        metadata.cyclic_dependency_indices,
        [0],
        "self-dependent package indices should be reported as cyclic"
    );
}
