//! `rea inspect-pe-certificates` through the compiled binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};

/// File offset at which the image's certificate table is placed.
const TABLE_OFFSET: usize = 0x300;
/// `SECURITY_DIRECTORY` index in the optional header's data directories.
const SECURITY_DIRECTORY_INDEX: usize = 4;

struct Run {
    output: Output,
}

impl Run {
    fn code(&self) -> Option<i32> {
        self.output.status.code()
    }

    fn stdout(&self) -> &str {
        std::str::from_utf8(&self.output.stdout).unwrap()
    }

    fn stderr(&self) -> &str {
        std::str::from_utf8(&self.output.stderr).unwrap()
    }

    fn json(&self) -> Value {
        serde_json::from_str(self.stdout()).unwrap_or_else(|error| {
            panic!(
                "stdout is not JSON ({error}): {}\nstderr: {}",
                self.stdout(),
                self.stderr()
            )
        })
    }

    fn succeeds(&self) -> Value {
        assert_eq!(self.code(), Some(0), "stderr: {}", self.stderr());
        self.json()
    }

    fn fails(&self) -> Value {
        assert_eq!(self.code(), Some(1), "stderr: {}", self.stderr());
        self.json()
    }
}

fn rea(arguments: &[&str]) -> Run {
    Run {
        output: Command::new(env!("CARGO_BIN_EXE_rea"))
            .args(arguments)
            .output()
            .unwrap(),
    }
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
}

/// A minimal PE32 or PE32+ image whose security directory covers `table`.
/// An empty `table` leaves the directory zeroed, which means no table.
fn pe_image(plus: bool, table: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x400 + table.len()];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");

    let coff = 0x84;
    let (machine, optional_size, magic): (u16, u16, u16) = if plus {
        (0x8664, 240, 0x20b)
    } else {
        (0x14c, 224, 0x10b)
    };
    bytes[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    bytes[coff + 16..coff + 18].copy_from_slice(&optional_size.to_le_bytes());

    let optional = coff + 20;
    bytes[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    let (count_at, directories_at) = if plus { (108, 112) } else { (92, 96) };
    bytes[optional + count_at..optional + count_at + 4].copy_from_slice(&16u32.to_le_bytes());

    if !table.is_empty() {
        let directory = optional + directories_at + SECURITY_DIRECTORY_INDEX * 8;
        let address = u32::try_from(TABLE_OFFSET).expect("table offset fits in u32");
        let size = u32::try_from(table.len()).expect("test table fits in u32");
        bytes[directory..directory + 4].copy_from_slice(&address.to_le_bytes());
        bytes[directory + 4..directory + 8].copy_from_slice(&size.to_le_bytes());
    }
    bytes[TABLE_OFFSET..TABLE_OFFSET + table.len()].copy_from_slice(table);
    bytes
}

/// One `WIN_CERTIFICATE` entry of type X.509 with an opaque payload.
fn x509_entry(payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(8 + payload.len()).expect("test entry fits in u32");
    let mut entry = length.to_le_bytes().to_vec();
    entry.extend_from_slice(&0x0200u16.to_le_bytes());
    entry.extend_from_slice(&0x0001u16.to_le_bytes());
    entry.extend_from_slice(payload);
    while !entry.len().is_multiple_of(8) {
        entry.push(0);
    }
    entry
}

fn two_entry_table() -> Vec<u8> {
    let mut table = x509_entry(&[0xaa; 8]);
    table.extend(x509_entry(&[0xbb; 8]));
    table
}

#[test]
fn reports_unsigned_image_and_default_budgets() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("unsigned.exe");
    write(&path, &pe_image(false, &[]));
    let selected = path.to_str().unwrap();

    let evidence = rea(&["inspect-pe-certificates", selected, "--json"]).succeeds();

    assert_eq!(evidence["operation"], "inspect_pe_certificates");
    assert_eq!(
        evidence["parameters"],
        json!({
            "path": selected,
            "max_file_bytes": 67_108_864,
            "max_entries": 8,
        })
    );
    let report = &evidence["normalized_result"];
    assert_eq!(report["artifact"]["path"], selected);
    assert!(
        report["table"].is_null(),
        "an image without a security directory should report no table, received {}",
        report["table"]
    );
    assert_eq!(
        report["entries"],
        json!([]),
        "an image without a security directory should report no entries"
    );
    assert_eq!(report["coverage"]["status"], "complete");
}

#[test]
fn reports_each_certificate_entry_with_table_location() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signed.exe");
    write(&path, &pe_image(true, &two_entry_table()));
    let selected = path.to_str().unwrap();

    let evidence = rea(&["inspect-pe-certificates", selected, "--json"]).succeeds();

    let report = &evidence["normalized_result"];
    assert_eq!(
        report["table"]["location"]["offset"],
        u64::try_from(TABLE_OFFSET).unwrap()
    );
    assert_eq!(report["coverage"]["examined_entries"], 2);
    let entries = report["entries"]
        .as_array()
        .expect("entries should be an array");
    assert_eq!(
        entries.len(),
        2,
        "both certificate entries should be listed"
    );
    assert_eq!(entries[0]["index"], 0);
    assert_eq!(entries[0]["certificate_type_name"], "x509");
    assert_eq!(entries[1]["index"], 1);
}

#[test]
fn passes_explicit_budget_flags_through_to_the_service() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bounded.exe");
    write(&path, &pe_image(false, &two_entry_table()));
    let selected = path.to_str().unwrap();

    let evidence = rea(&[
        "inspect-pe-certificates",
        selected,
        "--max-file-bytes",
        "4096",
        "--max-entries",
        "32",
        "--json",
    ])
    .succeeds();

    assert_eq!(evidence["operation"], "inspect_pe_certificates");
    assert_eq!(
        evidence["parameters"],
        json!({
            "path": selected,
            "max_file_bytes": 4096,
            "max_entries": 32,
        })
    );
    assert_eq!(
        evidence["normalized_result"]["entries"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
}

#[test]
fn projects_malformed_input_and_budget_failures() {
    let directory = tempfile::tempdir().unwrap();
    let malformed_path = directory.path().join("malformed.exe");
    write(&malformed_path, b"not a PE image");
    let malformed = rea(&[
        "inspect-pe-certificates",
        malformed_path.to_str().unwrap(),
        "--json",
    ])
    .fails();
    assert_eq!(malformed["code"], "invalid_request");
    assert_eq!(malformed["category"], "invalid_input");
    assert_eq!(malformed["details"]["operation"], "inspect_pe_certificates");
    assert_eq!(malformed["details"]["issues"][0]["path"], json!(["path"]));
    assert_eq!(
        malformed["details"]["issues"][0]["reason"],
        "invalid_format"
    );

    let valid_path = directory.path().join("signed.exe");
    write(&valid_path, &pe_image(false, &two_entry_table()));
    let selected = valid_path.to_str().unwrap();

    let file_limit = rea(&[
        "inspect-pe-certificates",
        selected,
        "--max-file-bytes",
        "64",
    ])
    .fails();
    assert_eq!(file_limit["code"], "resource_constraint");
    assert_eq!(file_limit["category"], "resource_constraint");
    assert_eq!(
        file_limit["details"]["operation"],
        "inspect_pe_certificates"
    );
    assert_eq!(file_limit["details"]["resource"], "file-size");
    assert_eq!(
        file_limit["details"]["reported_limits"]["max_file_bytes"],
        64
    );

    let entry_limit = rea(&["inspect-pe-certificates", selected, "--max-entries", "1"]).fails();
    assert_eq!(entry_limit["code"], "resource_constraint");
    assert_eq!(
        entry_limit["details"]["operation"],
        "inspect_pe_certificates"
    );
    assert_eq!(entry_limit["details"]["resource"], "capacity");
    assert_eq!(entry_limit["details"]["reported_limits"]["max_entries"], 1);

    let malformed_budget =
        rea(&["inspect-pe-certificates", selected, "--max-entries", "many"]).fails();
    assert_eq!(malformed_budget["code"], "invalid_request");
    assert_eq!(
        malformed_budget["details"]["operation"],
        "inspect_pe_certificates"
    );
    assert_eq!(
        malformed_budget["details"]["issues"][0]["path"],
        json!(["max_entries"])
    );
    assert_eq!(
        malformed_budget["details"]["issues"][0]["reason"],
        "invalid_type"
    );
}
