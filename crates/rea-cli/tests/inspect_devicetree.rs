//! `rea inspect-devicetree` through the compiled binary.

// Tests assert by panicking.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use rea_domain::evidence::Evidence;
use rea_test_fixtures::devicetree::{devicetree_fixture, sample_tree};
use serde_json::{Value, json};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

struct Run {
    output: Output,
}

impl Run {
    fn code(&self) -> Option<i32> {
        self.output.status.code()
    }

    fn stdout(&self) -> &str {
        std::str::from_utf8(&self.output.stdout).expect("CLI stdout should be UTF-8")
    }

    fn stderr(&self) -> &str {
        std::str::from_utf8(&self.output.stderr).expect("CLI stderr should be UTF-8")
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
            .expect("the rea binary should run"),
    }
}

fn write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::write(path, bytes)
}

#[test]
fn reports_a_v17_tree_with_default_budgets_and_verifiable_evidence() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("board.dtb");
    let bytes = devicetree_fixture(&sample_tree(), 17)?;
    write(&path, &bytes)?;
    let selected = path.to_str().expect("temporary path should be UTF-8");

    let evidence = rea(&["inspect-devicetree", selected, "--json"]).succeeds();
    assert_eq!(evidence["operation"], "inspect_devicetree");
    assert_eq!(
        evidence["parameters"],
        json!({
            "path": selected,
            "max_file_bytes": 4_194_304,
            "max_nodes": 8_192,
            "max_properties": 32_768,
            "max_depth": 64,
        })
    );
    assert_eq!(evidence["provider"]["id"], "rea-devicetree");
    assert_eq!(evidence["subject"]["format"], "file");
    assert_eq!(evidence["normalized_result"]["header"]["version"], 17);
    assert_eq!(
        evidence["normalized_result"]["summary"]["model"],
        "Test board"
    );
    assert_eq!(
        evidence["normalized_result"]["coverage"]["examined_nodes"],
        5
    );
    let parsed: Evidence = serde_json::from_value(evidence)?;
    parsed.verify()?;
    Ok(())
}

#[test]
fn passes_explicit_budget_flags_and_projects_malformed_and_limit_failures() -> TestResult<()> {
    let directory = tempfile::tempdir()?;
    let valid_path = directory.path().join("board.dtb");
    let bytes = devicetree_fixture(&sample_tree(), 17)?;
    write(&valid_path, &bytes)?;
    let valid_selected = valid_path.to_str().expect("temporary path should be UTF-8");
    let bounded = rea(&[
        "inspect-devicetree",
        valid_selected,
        "--max-file-bytes",
        "4096",
        "--max-nodes",
        "8",
        "--max-properties",
        "16",
        "--max-depth",
        "4",
        "--json",
    ])
    .succeeds();
    assert_eq!(bounded["parameters"]["max_file_bytes"], 4096);
    assert_eq!(bounded["parameters"]["max_nodes"], 8);
    assert_eq!(bounded["parameters"]["max_properties"], 16);
    assert_eq!(bounded["parameters"]["max_depth"], 4);

    let node_limit = rea(&[
        "inspect-devicetree",
        valid_selected,
        "--max-nodes",
        "1",
        "--json",
    ])
    .fails();
    assert_eq!(node_limit["code"], "resource_constraint");
    assert_eq!(node_limit["details"]["operation"], "inspect_devicetree");
    assert_eq!(
        node_limit["details"]["reported_limits"]["limit"],
        "max_nodes"
    );

    let malformed_path = directory.path().join("malformed.dtb");
    write(&malformed_path, &[0; 40])?;
    let malformed_selected = malformed_path
        .to_str()
        .expect("temporary path should be UTF-8");
    let malformed = rea(&["inspect-devicetree", malformed_selected, "--json"]).fails();
    assert_eq!(malformed["code"], "unsupported_target");
    assert_eq!(malformed["details"]["operation"], "inspect_devicetree");
    Ok(())
}
