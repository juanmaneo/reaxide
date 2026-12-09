//! Byte-entropy profiling through the `rea-native` provider.
//!
//! Fixtures are generated in each test's temporary directory; no binary is
//! checked in.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::CallerLifetime;
use rea_domain::native::byte_entropy::InspectByteEntropyInput;
use rea_native::byte_entropy::{ByteEntropyProvider, MAX_BYTE_ENTROPY_BLOCKS};
use serde_json::{Value, json};

fn input(
    path: &Path,
    block_size: u64,
    offset: u64,
    length: Option<u64>,
) -> InspectByteEntropyInput {
    let mut raw = json!({
        "path": path.to_str().unwrap(),
        "block_size": block_size,
        "offset": offset,
    });
    if let Some(window_length) = length {
        raw["length"] = json!(window_length);
    }
    InspectByteEntropyInput::parse(Some(&raw)).unwrap()
}

/// Every byte value appears equally often, so any 256-byte run is uniform.
fn patterned(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from(index % 256).expect("byte pattern value fits u8"))
        .collect()
}

fn write(dir: &Path, contents: &[u8]) -> PathBuf {
    let path = dir.join("sample");
    fs::write(&path, contents).unwrap();
    path
}

fn refusal(error: rea_domain::error::AnalysisError) -> Value {
    error.project(CallerLifetime::Invocation).to_value()
}

#[test]
fn blocks_tile_an_unaligned_window_from_its_start() {
    let dir = tempfile::tempdir().unwrap();
    let contents = patterned(768);
    let path = write(dir.path(), &contents);

    let report = ByteEntropyProvider
        .inspect(&input(&path, 256, 3, Some(513)), &CancellationSignal::new())
        .unwrap();

    assert_eq!(report.artifact.bytes, 768);
    assert_eq!(report.artifact.sha256, Sha256Digest::of(&contents));
    assert_eq!(report.window.offset, 3);
    assert_eq!(report.window.length, 513);
    assert_eq!(report.file_entropy, 8.0);
    let blocks: Vec<(u64, u64, f64)> = report
        .blocks
        .iter()
        .map(|block| (block.offset, block.length, block.entropy))
        .collect();
    assert_eq!(blocks, [(3, 256, 8.0), (259, 256, 8.0), (515, 1, 0.0)]);
}

#[test]
fn omitted_length_extends_the_window_through_eof() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), &patterned(600));

    let report = ByteEntropyProvider
        .inspect(&input(&path, 256, 100, None), &CancellationSignal::new())
        .unwrap();

    assert_eq!(report.window.offset, 100);
    assert_eq!(report.window.length, 500);
    let covered: u64 = report.blocks.iter().map(|block| block.length).sum();
    assert_eq!(covered, 500);
}

#[test]
fn refuses_a_window_that_starts_or_ends_beyond_eof_and_names_the_selector() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), &patterned(768));
    let signal = CancellationSignal::new();

    let beyond_start = refusal(
        ByteEntropyProvider
            .inspect(&input(&path, 256, 769, None), &signal)
            .unwrap_err(),
    );
    assert_eq!(beyond_start["code"], "invalid_request");
    assert_eq!(
        beyond_start["details"]["issues"][0]["path"],
        json!(["offset"])
    );

    let beyond_end = refusal(
        ByteEntropyProvider
            .inspect(&input(&path, 256, 700, Some(100)), &signal)
            .unwrap_err(),
    );
    assert_eq!(beyond_end["code"], "invalid_request");
    assert_eq!(
        beyond_end["details"]["issues"][0]["path"],
        json!(["length"])
    );
}

#[test]
fn empty_file_and_empty_window_report_zero_entropy_without_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), &[]);

    let report = ByteEntropyProvider
        .inspect(&input(&path, 256, 0, None), &CancellationSignal::new())
        .unwrap();

    assert_eq!(report.artifact.bytes, 0);
    assert_eq!(report.file_entropy, 0.0);
    assert!(report.blocks.is_empty());
    assert!(report.runs.is_empty());
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.contains("reports a size of 0")),
        "zero-size files must carry the generated-file limitation"
    );
}

#[test]
fn refuses_a_window_needing_more_blocks_than_one_report_may_carry_before_reading() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sparse");
    // A sparse file of the boundary size: the refusal is decided from the
    // admitted size, so none of these bytes need to be read.
    let length = MAX_BYTE_ENTROPY_BLOCKS * 256 + 1;
    File::create(&path).unwrap().set_len(length).unwrap();

    let refused = refusal(
        ByteEntropyProvider
            .inspect(&input(&path, 256, 0, None), &CancellationSignal::new())
            .unwrap_err(),
    );

    assert_eq!(refused["code"], "resource_constraint");
    let limits = &refused["details"]["reported_limits"];
    assert_eq!(limits["max_blocks"], MAX_BYTE_ENTROPY_BLOCKS);
    assert_eq!(limits["requested_blocks"], MAX_BYTE_ENTROPY_BLOCKS + 1);
    assert_eq!(limits["block_size"], 256);
    assert_eq!(limits["window_length"], length);
}

#[test]
fn a_cancelled_signal_stops_before_the_file_is_admitted() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), &patterned(256));
    let signal = CancellationSignal::new();
    signal.cancel();

    let cancelled = refusal(
        ByteEntropyProvider
            .inspect(&input(&path, 256, 0, None), &signal)
            .unwrap_err(),
    );

    assert_eq!(cancelled["code"], "cancelled");
}
