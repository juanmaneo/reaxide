//! `rea inspect-pe-load-config` through the compiled binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
#[path = "../../rea-native/tests/pe_load_config/fixture.rs"]
mod fixture;

use std::fs;
use std::process::Command;

use serde_json::Value;

#[test]
fn reports_tls_and_load_config_through_the_public_cli() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("sample.exe");
    fs::write(&path, fixture::image(64)).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_rea"))
        .args([
            "inspect-pe-load-config",
            path.to_str().unwrap(),
            "--max-callbacks",
            "64",
            "--json",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let evidence: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(evidence["operation"], "inspect_pe_load_config");
    assert_eq!(evidence["normalized_result"]["examined_callbacks"], 3);
    assert_eq!(evidence["normalized_result"]["format"], "pe32-plus");
}
