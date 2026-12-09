//! Typed limit boundaries of ELF native export inspection, through the provider.

#![allow(clippy::expect_used, clippy::panic)]

use std::fs;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, AnalysisErrorKind, ResourceConstraintError, ResourceKind};
use rea_domain::native::native_exports::{
    InspectNativeExportsInput, MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES, MAX_NATIVE_EXPORT_ROWS,
};
use rea_native::NativeExportsProvider;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

const SYMBOL_BYTES: usize = 24;
const SECTION_BYTES: usize = 64;
const SHT_STRTAB: u32 = 3;
const SHT_DYNSYM: u32 = 11;

fn push_section(image: &mut Vec<u8>, kind: u32, offset: usize, size: usize, link: u32, entry: u64) {
    image.extend_from_slice(&0u32.to_le_bytes());
    image.extend_from_slice(&kind.to_le_bytes());
    image.extend_from_slice(&0u64.to_le_bytes());
    image.extend_from_slice(&0u64.to_le_bytes());
    image.extend_from_slice(
        &u64::try_from(offset)
            .expect("fixture section offset fits ELF64")
            .to_le_bytes(),
    );
    image.extend_from_slice(
        &u64::try_from(size)
            .expect("fixture section size fits ELF64")
            .to_le_bytes(),
    );
    image.extend_from_slice(&link.to_le_bytes());
    image.extend_from_slice(&0u32.to_le_bytes());
    image.extend_from_slice(&0u64.to_le_bytes());
    image.extend_from_slice(&entry.to_le_bytes());
}

/// ELF64 little-endian image holding one dynsym and one linked string table.
fn elf_with_dynsym(dynsym: &[u8], strings: &[u8]) -> Vec<u8> {
    let strings_at = 64 + dynsym.len();
    let sections_at = strings_at + strings.len();
    let mut image = vec![0; 64];
    image[..4].copy_from_slice(b"\x7fELF");
    image[4] = 2;
    image[5] = 1;
    image[6] = 1;
    image[16..18].copy_from_slice(&3u16.to_le_bytes());
    image[18..20].copy_from_slice(&62u16.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[40..48].copy_from_slice(
        &u64::try_from(sections_at)
            .expect("fixture section table offset fits ELF64")
            .to_le_bytes(),
    );
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image[54..56].copy_from_slice(&56u16.to_le_bytes());
    image[58..62].copy_from_slice(&[
        u8::try_from(SECTION_BYTES).expect("fixture section size fits ELF header"),
        0,
        3,
        0,
    ]);
    image.extend_from_slice(dynsym);
    image.extend_from_slice(strings);
    push_section(&mut image, 0, 0, 0, 0, 0);
    push_section(
        &mut image,
        SHT_DYNSYM,
        64,
        dynsym.len(),
        2,
        u64::try_from(SYMBOL_BYTES).expect("symbol entry size fits ELF64"),
    );
    push_section(&mut image, SHT_STRTAB, strings_at, strings.len(), 0, 0);
    image
}

fn refusal(image: &[u8]) -> (String, AnalysisError) {
    let directory = TempDir::new().expect("temporary directory");
    let fixture_path = directory.path().join("limit.so");
    fs::write(&fixture_path, image).expect("fixture write succeeds");
    let selected_path = fixture_path.to_string_lossy().into_owned();
    let error = NativeExportsProvider
        .inspect(
            &InspectNativeExportsInput::new(&selected_path),
            &CancellationSignal::new(),
        )
        .expect_err("the limit must be refused");
    (selected_path, error)
}

fn constraint(analysis_error: &AnalysisError) -> &ResourceConstraintError {
    match analysis_error.kind() {
        AnalysisErrorKind::ResourceConstraint(constraint) => constraint,
        other => panic!("expected a resource constraint, received {other:?}"),
    }
}

fn structure_limits(maximum: usize) -> Option<Map<String, Value>> {
    Some(Map::from_iter([
        ("boundary".into(), json!("structure")),
        ("maximum".into(), json!(maximum)),
    ]))
}

#[test]
fn elf_row_limit_reports_the_structure_boundary_and_maximum() {
    let dynsym = vec![0; (MAX_NATIVE_EXPORT_ROWS + 1) * SYMBOL_BYTES];
    let (path, error) = refusal(&elf_with_dynsym(&dynsym, b"\0"));
    let refused = constraint(&error);
    assert_eq!(
        refused.resource,
        ResourceKind::Capacity,
        "rows are capacity"
    );
    assert_eq!(
        refused.reported_limits,
        structure_limits(MAX_NATIVE_EXPORT_ROWS),
        "the row maximum must be reported"
    );
    assert!(
        refused
            .reason
            .starts_with(&format!("Selected artifact {path}: ")),
        "the refusal keeps the selected artifact prefix"
    );
}

#[test]
fn elf_retained_text_limit_reports_the_structure_boundary_and_maximum() {
    const NAME_BYTES: usize = 4096;
    let mut strings = vec![0];
    strings.extend(std::iter::repeat_n(b'a', NAME_BYTES));
    strings.push(0);
    let symbols = MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES / NAME_BYTES + 1;
    let mut dynsym = vec![0; SYMBOL_BYTES];
    for _ in 0..symbols {
        let mut symbol = [0u8; SYMBOL_BYTES];
        symbol[..4].copy_from_slice(&1u32.to_le_bytes());
        symbol[4] = 0x12;
        symbol[6..8].copy_from_slice(&1u16.to_le_bytes());
        dynsym.extend_from_slice(&symbol);
    }
    let (_, error) = refusal(&elf_with_dynsym(&dynsym, &strings));
    let refused = constraint(&error);
    assert_eq!(refused.resource, ResourceKind::Capacity, "text is capacity");
    assert_eq!(
        refused.reported_limits,
        structure_limits(MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES),
        "the retained-text maximum must be reported"
    );
}

#[test]
fn elf_directory_limit_reports_the_structure_boundary_and_maximum() {
    const DIRECTORY_BYTES: usize = 16 * 1024 * 1024;
    let strings = vec![0; DIRECTORY_BYTES + 1];
    let mut image = elf_with_dynsym(&[0; SYMBOL_BYTES], &strings);
    image[62..64].copy_from_slice(&2u16.to_le_bytes());
    let (_, error) = refusal(&image);
    let refused = constraint(&error);
    assert_eq!(
        refused.resource,
        ResourceKind::Capacity,
        "directory work is capacity"
    );
    assert_eq!(
        refused.reported_limits,
        structure_limits(DIRECTORY_BYTES),
        "the directory maximum must be reported"
    );
}
