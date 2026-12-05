//! `rea inspect-electron-fuses` through the compiled binary.
//!
//! Fixture format follows `upstream:tests/fixtures/electron/fuseImage.ts`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::process::Command;

use serde_json::Value;

#[test]
fn resolves_a_relative_cli_selection_to_an_absolute_caller_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("electron");
    let image = elf_image_with_sentinel(96);
    fs::write(&path, image).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_rea"))
        .args(["inspect-electron-fuses", "electron", "--json"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "inspection should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let evidence: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        evidence["normalized_result"]["artifact"]["selected_path"],
        path.to_str().unwrap()
    );
}

fn elf_image_with_sentinel(offset: usize) -> Vec<u8> {
    let mut image = vec![0_u8; offset];
    image[..4].copy_from_slice(b"\x7fELF");
    image[4] = 2;
    image[5] = 1;
    image[6] = 1;
    image[18..20].copy_from_slice(&62_u16.to_le_bytes());
    image.extend_from_slice(b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
    image.extend_from_slice(&[1, 2, b'1', b'0']);
    image
}

#[test]
fn finds_a_sentinel_across_the_search_window_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("electron");
    let offset = 256 * 1024 - 8;
    let mut image = vec![0; offset];
    image[..4].copy_from_slice(b"\x7fELF");
    image[4] = 2;
    image[5] = 1;
    image[6] = 1;
    image[18..20].copy_from_slice(&62_u16.to_le_bytes());
    image.extend_from_slice(b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
    image.extend_from_slice(&[1, 2, b'1', b'0']);
    fs::write(&path, image).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_rea"))
        .args(["inspect-electron-fuses", path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "inspection should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let evidence: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        evidence["normalized_result"]["slices"][0]["sentinels"][0]["sentinel_offset"], offset,
        "the sentinel spanning the window must be reported at its file offset"
    );
}
