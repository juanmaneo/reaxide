//! `rea inspect-pe-resources` through the compiled binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code, clippy::too_many_arguments)]
#[path = "../../rea-native/tests/pe_resources/fixture.rs"]
mod fixture;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use rea_domain::evidence::Evidence;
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

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
}

fn assert_keys(value: &Value, expected: &[&str]) {
    let mut actual = value
        .as_object()
        .unwrap_or_else(|| panic!("expected an object, received {value}"))
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let mut expected = expected.to_vec();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

fn assert_range(value: &Value) {
    assert_keys(value, &["offset", "bytes"]);
}

fn assert_identity(value: &Value) {
    match value["kind"].as_str() {
        Some("id") => assert_keys(value, &["kind", "id"]),
        Some("name") => {
            assert_keys(value, &["kind", "name", "utf16le_hex", "location"]);
            assert_range(&value["location"]);
        }
        kind => panic!("unexpected PE resource identity kind: {kind:?}"),
    }
}

#[test]
fn reports_the_complete_resource_inventory_and_default_budgets() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("resources.exe");
    let fixture = fixture::pe_resource_fixture(true, None);
    write(&path, &fixture.bytes);
    let selected = path.to_str().unwrap();

    let evidence = rea(&["inspect-pe-resources", selected, "--json"]).succeeds();

    assert_eq!(evidence["operation"], "inspect_pe_resources");
    assert_eq!(
        evidence["parameters"],
        json!({
            "path": selected,
            "max_file_bytes": 67_108_864,
            "max_entries": 16_384,
        })
    );
    let report = &evidence["normalized_result"];
    assert_keys(
        report,
        &[
            "artifact",
            "format",
            "machine",
            "directory",
            "directories",
            "resources",
            "icon_groups",
            "coverage",
            "limitations",
        ],
    );
    assert_keys(&report["artifact"], &["path", "sha256", "bytes"]);
    assert_eq!(report["artifact"]["path"], selected);
    assert_eq!(report["artifact"]["bytes"], fixture.bytes.len());
    let artifact_hash = report["artifact"]["sha256"].as_str().unwrap();
    assert_eq!(artifact_hash.len(), 64);
    assert!(artifact_hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(report["format"], "pe32-plus");
    assert_eq!(report["machine"], 0x8664);

    let directory_location = &report["directory"];
    assert_keys(
        directory_location,
        &["rva", "location", "data_directory_location"],
    );
    assert_eq!(directory_location["rva"], 0x2000);
    assert_range(&directory_location["location"]);
    assert_range(&directory_location["data_directory_location"]);
    assert_eq!(directory_location["data_directory_location"]["bytes"], 8);

    let directories = report["directories"].as_array().unwrap();
    assert_eq!(directories.len(), 8);
    for resource_directory in directories {
        assert_keys(
            resource_directory,
            &[
                "path",
                "entry_locations",
                "location",
                "characteristics",
                "timestamp",
                "major_version",
                "minor_version",
                "named_entries",
                "id_entries",
            ],
        );
        assert_range(&resource_directory["location"]);
        let path = resource_directory["path"].as_array().unwrap();
        let entries = resource_directory["entry_locations"].as_array().unwrap();
        assert_eq!(path.len(), entries.len());
        for identity in path {
            assert_identity(identity);
        }
        for entry in entries {
            assert_range(entry);
        }
    }

    let resources = report["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 5);
    assert_eq!(
        report["coverage"],
        json!({
            "status": "complete",
            "examined_entries": 12,
            "resources": 5,
        })
    );
    assert_keys(
        &report["coverage"],
        &["status", "examined_entries", "resources"],
    );
    for (index, resource) in resources.iter().enumerate() {
        assert_keys(
            resource,
            &[
                "index",
                "type",
                "name",
                "language",
                "entry_locations",
                "data_entry_location",
                "code_page",
                "reserved",
                "payload",
            ],
        );
        assert_eq!(resource["index"], index);
        assert_identity(&resource["type"]);
        assert_identity(&resource["name"]);
        assert_identity(&resource["language"]);
        assert_eq!(resource["entry_locations"].as_array().unwrap().len(), 3);
        for entry in resource["entry_locations"].as_array().unwrap() {
            assert_range(entry);
        }
        assert_range(&resource["data_entry_location"]);
        assert_eq!(resource["data_entry_location"]["bytes"], 16);
        assert_eq!(resource["code_page"], 65001);
        assert_eq!(resource["reserved"], 0);
        assert_keys(&resource["payload"], &["rva", "location", "sha256"]);
        assert_range(&resource["payload"]["location"]);
        let payload_hash = resource["payload"]["sha256"].as_str().unwrap();
        assert_eq!(payload_hash.len(), 64);
        assert!(payload_hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
    assert_eq!(resources[0]["type"], json!({"kind": "id", "id": 3}));
    assert_eq!(resources[0]["name"], json!({"kind": "id", "id": 1}));
    assert_eq!(resources[0]["language"], json!({"kind": "id", "id": 1033}));
    assert_eq!(resources[0]["payload"]["location"]["bytes"], 4);
    assert_eq!(resources[1]["language"]["id"], 1041);
    assert_eq!(resources[2]["type"]["id"], 10);
    assert_eq!(resources[2]["name"]["name"], "7");
    assert_eq!(resources[2]["name"]["utf16le_hex"], "3700");
    assert_eq!(resources[2]["language"]["id"], 1033);
    assert_eq!(resources[3]["name"], json!({"kind": "id", "id": 7}));
    assert_eq!(resources[3]["language"]["id"], 1041);
    assert_eq!(resources[4]["type"]["id"], 14);
    assert_eq!(resources[4]["payload"]["location"]["bytes"], 34);

    let icon_groups = report["icon_groups"].as_array().unwrap();
    assert_eq!(icon_groups.len(), 1);
    let icon_group = &icon_groups[0];
    assert_keys(icon_group, &["resource_index", "images"]);
    assert_eq!(icon_group["resource_index"], 4);
    let images = icon_group["images"].as_array().unwrap();
    assert_eq!(images.len(), 2);
    for image in images {
        assert_keys(
            image,
            &[
                "location",
                "width",
                "height",
                "color_count",
                "reserved",
                "planes",
                "bit_count",
                "declared_bytes",
                "resource_id",
                "candidate_resource_indices",
                "same_language_resource_index",
                "size_matches",
            ],
        );
        assert_range(&image["location"]);
    }
    assert_eq!(images[0]["resource_id"], 1);
    assert_eq!(images[0]["candidate_resource_indices"], json!([0, 1]));
    assert_eq!(images[0]["same_language_resource_index"], 0);
    assert_eq!(images[0]["size_matches"], true);
    assert_eq!(images[1]["resource_id"], 99);
    assert_eq!(images[1]["candidate_resource_indices"], json!([]));
    assert_eq!(images[1]["same_language_resource_index"], Value::Null);
    assert_eq!(images[1]["size_matches"], Value::Null);

    let parsed: Evidence = serde_json::from_value(evidence).unwrap();
    parsed.verify().unwrap();
}

#[test]
fn passes_explicit_budget_flags_through_to_the_service() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bounded.exe");
    let fixture = fixture::pe_resource_fixture(false, None);
    write(&path, &fixture.bytes);
    let selected = path.to_str().unwrap();

    let evidence = rea(&[
        "inspect-pe-resources",
        selected,
        "--max-file-bytes",
        "4096",
        "--max-entries",
        "32",
        "--json",
    ])
    .succeeds();

    assert_eq!(evidence["operation"], "inspect_pe_resources");
    assert_eq!(
        evidence["parameters"],
        json!({
            "path": selected,
            "max_file_bytes": 4096,
            "max_entries": 32,
        })
    );
    assert_eq!(evidence["normalized_result"]["coverage"]["resources"], 5);
}

#[test]
fn projects_malformed_input_and_resource_budget_failures() {
    let directory = tempfile::tempdir().unwrap();
    let malformed_path = directory.path().join("malformed.exe");
    write(&malformed_path, b"not a PE image");
    let malformed = rea(&[
        "inspect-pe-resources",
        malformed_path.to_str().unwrap(),
        "--json",
    ])
    .fails();
    assert_eq!(malformed["code"], "invalid_request");
    assert_eq!(malformed["category"], "invalid_input");
    assert_eq!(malformed["details"]["operation"], "inspect_pe_resources");
    assert_eq!(malformed["details"]["issues"][0]["path"], json!(["path"]));
    assert_eq!(
        malformed["details"]["issues"][0]["reason"],
        "invalid_format"
    );

    let valid_path = directory.path().join("resource.exe");
    let fixture = fixture::pe_resource_fixture(false, None);
    write(&valid_path, &fixture.bytes);
    let selected = valid_path.to_str().unwrap();

    let file_limit = rea(&["inspect-pe-resources", selected, "--max-file-bytes", "64"]).fails();
    assert_eq!(file_limit["code"], "resource_constraint");
    assert_eq!(file_limit["category"], "resource_constraint");
    assert_eq!(file_limit["details"]["operation"], "inspect_pe_resources");
    assert_eq!(file_limit["details"]["resource"], "file-size");
    assert_eq!(
        file_limit["details"]["reported_limits"]["max_file_bytes"],
        64
    );

    let entry_limit = rea(&["inspect-pe-resources", selected, "--max-entries", "1"]).fails();
    assert_eq!(entry_limit["code"], "resource_constraint");
    assert_eq!(entry_limit["details"]["operation"], "inspect_pe_resources");
    assert_eq!(entry_limit["details"]["resource"], "capacity");
    assert_eq!(entry_limit["details"]["reported_limits"]["max_entries"], 1);

    let malformed_budget =
        rea(&["inspect-pe-resources", selected, "--max-entries", "many"]).fails();
    assert_eq!(malformed_budget["code"], "invalid_request");
    assert_eq!(
        malformed_budget["details"]["operation"],
        "inspect_pe_resources"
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
