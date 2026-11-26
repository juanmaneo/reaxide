//! `rea inspect-byte-entropy` through the compiled binary.
//!
//! Ported from upstream's `inspectByteEntropy` command. Fixtures are generated
//! in each test's temporary directory.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};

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

/// Every byte value appears equally often, so any 256-byte run is uniform.
fn patterned(length: usize) -> Vec<u8> {
    (0..length).map(|index| (index % 256) as u8).collect()
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn reports_an_unaligned_window_through_the_public_cli() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "sample", &patterned(768));
    let selected = path.to_str().unwrap();

    let evidence = rea(&[
        "inspect-byte-entropy",
        selected,
        "--block-size",
        "256",
        "--offset",
        "3",
        "--length",
        "513",
        "--json",
    ])
    .succeeds();

    assert_eq!(evidence["operation"], "inspect_byte_entropy");
    assert_eq!(evidence["caller_input_path"], selected);
    assert_eq!(evidence["subject"]["local_path"], selected);
    let result = &evidence["normalized_result"];
    assert_eq!(result["file_entropy"], 8.0);
    assert_eq!(result["window"], json!({"offset": 3, "length": 513}));
    let blocks: Vec<(u64, u64)> = result["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|block| {
            (
                block["offset"].as_u64().unwrap(),
                block["length"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(blocks, [(3, 256), (259, 256), (515, 1)]);
}

#[test]
fn defaults_to_a_4096_byte_block_and_a_window_through_eof() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "sample", &patterned(5000));

    let evidence = rea(&["inspect-byte-entropy", path.to_str().unwrap(), "--json"]).succeeds();

    let result = &evidence["normalized_result"];
    assert_eq!(result["block_size"], 4096);
    assert_eq!(result["window"], json!({"offset": 0, "length": 5000}));
    assert_eq!(result["blocks"].as_array().unwrap().len(), 2);
}

#[test]
fn accepts_only_decimal_tokens_for_numeric_options() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "sample", &patterned(768));
    let selected = path.to_str().unwrap();

    for (flag, value, member) in [
        ("--block-size", "256.0", "block_size"),
        ("--block-size", "1e2", "block_size"),
        ("--block-size", "0x100", "block_size"),
        ("--offset", "1e2", "offset"),
        ("--length", "", "length"),
    ] {
        let refused = rea(&["inspect-byte-entropy", selected, flag, value, "--json"]).fails();
        assert_eq!(refused["code"], "invalid_request", "{flag} {value:?}");
        assert_eq!(
            refused["details"]["issues"][0]["path"],
            json!([member]),
            "{flag} {value:?}"
        );
        assert_eq!(
            refused["details"]["issues"][0]["reason"], "invalid_type",
            "{flag} {value:?}"
        );
    }

    let negative = rea(&["inspect-byte-entropy", selected, "--offset=-1", "--json"]).fails();
    assert_eq!(negative["details"]["issues"][0]["path"], json!(["offset"]));
    assert_eq!(negative["details"]["issues"][0]["reason"], "invalid_type");
}

#[test]
fn refuses_a_non_power_of_two_block_size_a_window_beyond_eof_and_an_empty_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "sample", &patterned(768));
    let selected = path.to_str().unwrap();

    let block = rea(&[
        "inspect-byte-entropy",
        selected,
        "--block-size",
        "300",
        "--json",
    ])
    .fails();
    assert_eq!(block["details"]["issues"][0]["path"], json!(["block_size"]));
    assert_eq!(block["details"]["issues"][0]["reason"], "invalid_value");

    let beyond = rea(&[
        "inspect-byte-entropy",
        selected,
        "--offset",
        "769",
        "--json",
    ])
    .fails();
    assert_eq!(beyond["details"]["issues"][0]["path"], json!(["offset"]));

    let empty = rea(&["inspect-byte-entropy", "", "--json"]).fails();
    assert_eq!(empty["code"], "invalid_request");
    assert_eq!(empty["details"]["issues"][0]["path"], json!(["path"]));
}
