//! `rea inspect-native-exports` through the compiled binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn rea(arguments: &[&str], working_directory: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rea"));
    command.args(arguments);
    if let Some(directory_path) = working_directory {
        command.current_dir(directory_path);
    }
    command.output().unwrap()
}

fn json(output: &Output, code: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn empty_elf64() -> Vec<u8> {
    let mut bytes = vec![0; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes
}

fn empty_pe32() -> [u8; 0x200] {
    let mut bytes = [0; 0x200];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
    bytes[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes());
    bytes[0xd4..0xd8].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[0xf4..0xf8].copy_from_slice(&16u32.to_le_bytes());
    bytes
}

#[test]
fn reports_pe_exports_through_the_public_cli() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample.dll");
    fs::write(&path, empty_pe32()).unwrap();

    let output = rea(
        &["inspect-native-exports", path.to_str().unwrap(), "--json"],
        None,
    );
    let evidence = json(&output, 0);

    assert_eq!(evidence["operation"], "inspect_native_exports");
    assert_eq!(evidence["normalized_result"]["format"], "pe");
}

#[test]
fn reports_elf_exports_and_binds_the_caller_path() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("lib.so"), empty_elf64()).unwrap();

    let output = rea(
        &[
            "inspect-native-exports",
            "lib.so",
            "--max-file-bytes",
            "4096",
        ],
        Some(dir.path()),
    );
    let evidence = json(&output, 0);

    assert_eq!(evidence["normalized_result"]["format"], "elf");
    assert_eq!(evidence["caller_input_path"], "lib.so");
}

#[test]
fn rejects_a_budget_below_the_minimum() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lib.so");
    fs::write(&path, empty_elf64()).unwrap();

    let output = rea(
        &[
            "inspect-native-exports",
            path.to_str().unwrap(),
            "--max-file-bytes",
            "63",
        ],
        None,
    );
    let error = json(&output, 1);

    assert_eq!(error["details"]["operation"], "inspect_native_exports");
    assert_eq!(
        error["code"], "invalid_request",
        "budget must be rejected during admission"
    );
}

#[test]
fn fails_for_a_missing_file() {
    let dir = tempfile::tempdir().unwrap();
    let output = rea(&["inspect-native-exports", "missing.so"], Some(dir.path()));
    let error = json(&output, 1);

    assert_eq!(error["details"]["operation"], "inspect_native_exports");
}
