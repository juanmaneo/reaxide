//! `rea inspect-erlang-beam` through the compiled binary.
//!
//! Ported from the CLI cases in `upstream:tests/acceptance/erlangBeamCli.test.ts`.
//! The MCP cases are not ported: `inspect_erlang_beam` is not exposed over MCP
//! yet. Fixtures are shared with the parser tests in `rea-native`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(dead_code)]

#[path = "../../rea-native/tests/erlang_beam/fixture.rs"]
mod fixture;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fixture::{
    OTP29_FIXTURE, append_chunks, be32, chunks_fixture, erlang_beam_fixture, legacy_atoms_fixture,
};
use rea_domain::digest::Sha256Digest;
use rea_domain::evidence::Evidence;
use serde_json::{Value, json};

fn rea(arguments: &[&str], cwd: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rea"));
    command.args(arguments);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command.output().unwrap()
}

fn document(output: &Output, code: i32) -> Value {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "stderr: {stderr}");
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("stdout is not JSON ({error}); stderr: {stderr}"))
}

/// Parse and verify the Evidence document, as upstream's output schema does.
fn evidence(output: &Output) -> Value {
    let document = document(output, 0);
    let parsed: Evidence = serde_json::from_value(document.clone()).unwrap();
    parsed.verify().unwrap();
    document
}

/// The normalized BEAM report of a successful inspection.
fn report(output: &Output) -> Value {
    evidence(output)["normalized_result"].clone()
}

fn inspect(path: &Path) -> Output {
    rea(
        &["inspect-erlang-beam", path.to_str().unwrap(), "--json"],
        None,
    )
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

fn sha(bytes: &[u8]) -> Value {
    serde_json::to_value(Sha256Digest::of(bytes)).unwrap()
}

/// The `fields` of every row in `rows`, in order.
fn project(rows: &Value, fields: &[&str]) -> Value {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|row| {
            fields
                .iter()
                .map(|field| row[*field].clone())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>()
        .into()
}

fn chunks_named<'a>(report: &'a Value, name: &str) -> Vec<&'a Value> {
    report["chunks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|chunk| chunk["name"] == name)
        .collect()
}

/// A 28-byte form with one atom `m` and one padding byte set to `padding`.
fn one_atom_beam(padding: u8) -> Vec<u8> {
    let mut bytes = b"FOR1".to_vec();
    bytes.extend_from_slice(&be32(20));
    bytes.extend_from_slice(b"BEAM");
    bytes.extend_from_slice(b"AtU8");
    bytes.extend_from_slice(&be32(6));
    bytes.extend_from_slice(&be32(1));
    bytes.push(1);
    bytes.push(b'm');
    bytes.push(padding);
    bytes.push(u8::from(padding != 0));
    bytes
}

/// The OTP 29 fixture with its first atom length rewritten from the two-byte
/// compact form `0x08 0x10` to the three-byte form `0x18 0x00 0x10`.
fn extended_first_atom_length() -> Vec<u8> {
    let control = OTP29_FIXTURE;
    let chunk_offset = control.windows(4).position(|name| name == b"AtU8").unwrap();
    let payload_offset = chunk_offset + 8;
    let payload_size = usize::try_from(u32::from_be_bytes(
        control[chunk_offset + 4..payload_offset]
            .try_into()
            .unwrap(),
    ))
    .unwrap();
    let payload_end = payload_offset + payload_size;
    assert_eq!(
        &control[payload_offset + 4..payload_offset + 6],
        [0x08, 0x10]
    );

    let mut payload = control[payload_offset..payload_offset + 4].to_vec();
    payload.extend_from_slice(&[0x18, 0x00, 0x10]);
    payload.extend_from_slice(&control[payload_offset + 6..payload_end]);

    let mut extended = control[..chunk_offset].to_vec();
    extended.extend_from_slice(&control[chunk_offset..chunk_offset + 4]);
    extended.extend_from_slice(&be32(payload.len()));
    extended.extend_from_slice(&payload);
    extended.resize(extended.len() + (4 - payload.len() % 4) % 4, 0);
    let suffix = payload_end + (4 - payload_size % 4) % 4;
    extended.extend_from_slice(&control[suffix..]);
    let size = be32(extended.len() - 8);
    extended[4..8].copy_from_slice(&size);
    extended
}

#[test]
fn reports_beam_tables_and_code_through_the_public_cli() {
    let root = tempfile::tempdir().unwrap();
    let path = write(root.path(), "app.beam", &erlang_beam_fixture("cli_mod"));

    let document = evidence(&inspect(&path));

    assert_eq!(document["confidence"], "observed");
    assert_eq!(document["subject"]["format"], "file");
    assert_eq!(document["subject"]["local_path"], path.to_str().unwrap());
    let report = &document["normalized_result"];
    assert_eq!(report["module"], "cli_mod");
    assert_eq!(report["atom_encoding"], "utf8");
    assert_eq!(
        project(&report["atoms"], &["name"]),
        json!([
            ["cli_mod"],
            ["module_info"],
            ["start"],
            ["erlang"],
            ["get_module_info"]
        ])
    );
    assert_eq!(
        report["exports"],
        json!([
            { "function_index": 3, "function": "start", "arity": 0, "label": 2 },
            { "function_index": 2, "function": "module_info", "arity": 0, "label": 1 },
            { "function_index": 2, "function": "module_info", "arity": 1, "label": 3 },
        ])
    );
    assert_eq!(
        report["imports"],
        json!([{
            "module_index": 4,
            "module": "erlang",
            "function_index": 5,
            "function": "get_module_info",
            "arity": 1,
        }])
    );
    assert_eq!(
        report["lambdas"],
        json!([{
            "function_index": 3,
            "function": "start",
            "arity": 1,
            "label": 4,
            "index": 0,
            "free_vars": 0,
            "old_unique": 42,
        }])
    );
    assert_eq!(report["code"]["instruction_set"], 0);
    assert_eq!(report["code"]["opcode_max"], 169);
    assert_eq!(report["code"]["labels"], 4);
    assert_eq!(report["code"]["functions"], 2);
    assert_eq!(report["code"]["extra_header_bytes"], 0);
    assert_eq!(report["code"]["instructions"]["bytes"], 4);
    assert_eq!(
        project(&report["chunks"], &["name"]),
        json!([["AtU8"], ["Code"], ["ExpT"], ["ImpT"], ["FunT"]])
    );
}

#[test]
fn inspects_empty_optional_chunks_without_losing_source_evidence() {
    let root = tempfile::tempdir().unwrap();
    let lambda_bytes = append_chunks(OTP29_FIXTURE, &chunks_fixture(&[("FunT", Vec::new())]));
    let legacy_bytes = legacy_atoms_fixture(Some(&[]));
    let cases = [
        (
            "lambda.beam",
            lambda_bytes,
            "FunT",
            "utf8",
            "rea_beam_fixture",
            "hello",
        ),
        ("legacy.beam", legacy_bytes, "AtU8", "latin1", "demo", "ÿ"),
    ];

    for (name, bytes, empty_chunk, encoding, module, exported) in cases {
        let path = write(root.path(), name, &bytes);
        let report = report(&inspect(&path));

        assert_eq!(report["module"], module, "{name}");
        assert_eq!(report["atom_encoding"], encoding, "{name}");
        assert_eq!(report["artifact"]["bytes"], bytes.len(), "{name}");
        assert_eq!(report["artifact"]["sha256"], sha(&bytes), "{name}");
        assert_eq!(report["coverage"]["status"], "complete", "{name}");
        assert_eq!(report["lambdas"], Value::Null, "{name}");
        assert!(
            report["exports"]
                .as_array()
                .unwrap()
                .iter()
                .any(|export| export["function"] == exported),
            "{name}"
        );
        let empty = chunks_named(&report, empty_chunk);
        assert_eq!(empty.len(), 1, "{name}");
        assert_eq!(empty[0]["payload"]["bytes"], 0, "{name}");
        assert_eq!(empty[0]["payload"]["sha256"], sha(&[]), "{name}");
    }
}

#[test]
fn decodes_the_last_atom_table_while_retaining_every_chunk_occurrence() {
    let root = tempfile::tempdir().unwrap();
    let decoy = one_atom_beam(0);
    let bytes = append_chunks(&decoy, OTP29_FIXTURE);
    let path = write(root.path(), "repeated.beam", &bytes);

    let report = report(&inspect(&path));

    assert_eq!(report["module"], "rea_beam_fixture");
    assert_eq!(
        report["exports"]
            .as_array()
            .unwrap()
            .iter()
            .find(|export| export["function"] == "hello")
            .unwrap(),
        &json!({ "function_index": 2, "function": "hello", "arity": 1, "label": 2 })
    );
    let atom_chunks = chunks_named(&report, "AtU8");
    assert_eq!(atom_chunks.len(), 2);
    assert_eq!(atom_chunks[0]["payload"]["sha256"], sha(&decoy[20..26]));
    let original_size = usize::try_from(u32::from_be_bytes(
        OTP29_FIXTURE[16..20].try_into().unwrap(),
    ))
    .unwrap();
    assert_eq!(
        atom_chunks[1]["payload"]["sha256"],
        sha(&OTP29_FIXTURE[20..20 + original_size])
    );
    assert_eq!(atom_chunks[0]["payload"]["location"]["offset"], 20);
    assert_eq!(
        atom_chunks[1]["payload"]["location"]["offset"],
        20 + decoy.len() - 12
    );
    assert_eq!(report["coverage"]["status"], "complete");
}

#[test]
fn inspects_an_otp_29_beam_with_an_extended_compact_atom_length() {
    let root = tempfile::tempdir().unwrap();
    let extended_bytes = extended_first_atom_length();
    let control = report(&inspect(&write(root.path(), "control.beam", OTP29_FIXTURE)));
    let extended = report(&inspect(&write(
        root.path(),
        "extended.beam",
        &extended_bytes,
    )));

    assert_eq!(control["module"], "rea_beam_fixture");
    assert_eq!(
        project(&control["atoms"], &["name"]),
        json!([
            ["rea_beam_fixture"],
            ["hello"],
            ["lists"],
            ["reverse"],
            ["module_info"],
            ["erlang"],
            ["get_module_info"]
        ])
    );
    assert_eq!(
        control["exports"],
        json!([
            { "function_index": 5, "function": "module_info", "arity": 1, "label": 6 },
            { "function_index": 5, "function": "module_info", "arity": 0, "label": 4 },
            { "function_index": 2, "function": "hello", "arity": 1, "label": 2 },
        ])
    );
    assert_eq!(
        project(&control["imports"], &["module", "function", "arity"]),
        json!([
            ["lists", "reverse", 1],
            ["erlang", "get_module_info", 1],
            ["erlang", "get_module_info", 2],
        ])
    );
    assert_eq!(control["code"]["instruction_set"], 0);
    assert_eq!(control["code"]["opcode_max"], 181);
    assert_eq!(control["code"]["labels"], 7);
    assert_eq!(control["code"]["functions"], 3);
    assert_eq!(control["code"]["extra_header_bytes"], 0);
    assert_eq!(control["code"]["instructions"]["bytes"], 49);

    assert_eq!(extended["module"], "rea_beam_fixture");
    assert_eq!(extended["atoms"], control["atoms"]);
    assert_eq!(extended["exports"], control["exports"]);
    assert_eq!(extended["imports"], control["imports"]);
    assert_eq!(extended["artifact"]["bytes"], control["artifact"]["bytes"]);
    assert_ne!(
        extended["artifact"]["sha256"],
        control["artifact"]["sha256"]
    );

    let control_size = usize::try_from(u32::from_be_bytes(
        OTP29_FIXTURE[16..20].try_into().unwrap(),
    ))
    .unwrap();
    assert_eq!(
        control["chunks"][0]["payload"]["sha256"],
        sha(&OTP29_FIXTURE[20..20 + control_size])
    );
    let extended_size = usize::try_from(u32::from_be_bytes(
        extended_bytes[16..20].try_into().unwrap(),
    ))
    .unwrap();
    assert_eq!(
        extended["chunks"][0]["payload"]["sha256"],
        sha(&extended_bytes[20..20 + extended_size])
    );
}

#[test]
fn inspects_beam_chunks_with_nonzero_alignment_padding_and_preserves_payload_identity() {
    let root = tempfile::tempdir().unwrap();
    let clean_bytes = one_atom_beam(0);
    let padded_bytes = one_atom_beam(0x7f);
    let clean = report(&inspect(&write(
        root.path(),
        "padding-zero.beam",
        &clean_bytes,
    )));
    let padded = report(&inspect(&write(
        root.path(),
        "padding-nonzero.beam",
        &padded_bytes,
    )));

    assert_eq!(padded["module"], "m");
    assert_eq!(padded["chunks"], clean["chunks"]);
    assert_eq!(padded["artifact"]["bytes"], clean["artifact"]["bytes"]);
    assert_ne!(padded["artifact"]["sha256"], clean["artifact"]["sha256"]);
}

#[test]
fn inspects_the_declared_beam_form_while_retaining_trailing_bytes_in_artifact_identity() {
    let root = tempfile::tempdir().unwrap();
    let mut trailing_bytes = OTP29_FIXTURE.to_vec();
    trailing_bytes.extend_from_slice(b"note");
    let control = report(&inspect(&write(root.path(), "control.beam", OTP29_FIXTURE)));
    let trailing = report(&inspect(&write(
        root.path(),
        "trailing.beam",
        &trailing_bytes,
    )));

    assert_eq!(trailing["form"], control["form"]);
    assert_eq!(trailing["chunks"], control["chunks"]);
    assert_eq!(trailing["exports"], control["exports"]);
    assert_eq!(trailing["form"]["location"]["bytes"], OTP29_FIXTURE.len());
    assert_eq!(trailing["artifact"]["bytes"], OTP29_FIXTURE.len() + 4);
    assert_ne!(
        trailing["artifact"]["sha256"],
        control["artifact"]["sha256"]
    );
}

#[test]
fn rejects_a_beam_chunk_whose_required_alignment_bytes_are_truncated() {
    let root = tempfile::tempdir().unwrap();
    let mut bytes = one_atom_beam(0x7f);
    bytes.truncate(27);
    bytes[4..8].copy_from_slice(&be32(19));
    let path = write(root.path(), "padding-truncated.beam", &bytes);

    let output = inspect(&path);
    let failure = document(&output, 1);

    assert_eq!(failure["code"], "invalid_request");
    assert_eq!(failure["details"]["operation"], "inspect_erlang_beam");
}

#[test]
fn resolves_a_relative_beam_path_against_the_working_directory() {
    let root = tempfile::tempdir().unwrap();
    write(
        root.path(),
        "app.beam",
        &erlang_beam_fixture("beam_fixture"),
    );

    let output = rea(
        &["inspect-erlang-beam", "app.beam", "--json"],
        Some(root.path()),
    );
    let document = evidence(&output);

    assert_eq!(
        document["subject"]["local_path"],
        root.path().join("app.beam").to_str().unwrap()
    );
}

#[test]
fn rejects_an_empty_beam_path_before_reading() {
    let root = tempfile::tempdir().unwrap();

    let output = rea(&["inspect-erlang-beam", "", "--json"], Some(root.path()));

    assert_ne!(output.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("sha256"));
}

#[test]
fn reports_a_truncated_beam_as_invalid_input() {
    let root = tempfile::tempdir().unwrap();
    let path = write(root.path(), "broken.beam", b"FOR1");

    let failure = document(&inspect(&path), 1);

    assert_eq!(failure["code"], "invalid_request");
    assert_eq!(failure["details"]["operation"], "inspect_erlang_beam");
}
