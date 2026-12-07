//! Contract tests for the `inspect_byte_entropy` input, entropy measure, and run merging.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::error::{InputIssue, InputIssueReason};
use rea_domain::native::byte_entropy::{
    DEFAULT_BYTE_ENTROPY_BLOCK_SIZE, EntropyBlock, EntropyClassification, EntropyRun,
    EntropyThresholds, HIGH_ENTROPY_THRESHOLD, InspectByteEntropyInput, LOW_ENTROPY_THRESHOLD,
    entropy_from_counts, merge_runs,
};
use serde_json::{Number, Value, json};

fn parse(raw: Value) -> Result<InspectByteEntropyInput, Vec<InputIssue>> {
    InspectByteEntropyInput::parse(Some(&raw))
}

fn block(offset: u64, entropy: f64) -> EntropyBlock {
    EntropyBlock {
        offset,
        length: 256,
        entropy,
    }
}

fn default_thresholds() -> EntropyThresholds {
    EntropyThresholds {
        high: HIGH_ENTROPY_THRESHOLD,
        low: LOW_ENTROPY_THRESHOLD,
    }
}

fn run(offset: u64, length: u64, classification: EntropyClassification) -> EntropyRun {
    EntropyRun {
        offset,
        length,
        classification,
    }
}

#[test]
fn entropy_of_uniform_counts_is_eight_bits_per_byte() {
    assert_eq!(
        entropy_from_counts(&[1; 256], 256),
        8.0,
        "every byte value seen once should measure 8 bits per byte"
    );
}

#[test]
fn entropy_of_a_constant_block_is_zero() {
    assert_eq!(
        entropy_from_counts(&[256, 0, 0], 256),
        0.0,
        "a single repeated byte value should measure 0 bits per byte"
    );
}

#[test]
fn entropy_of_empty_input_is_zero() {
    assert_eq!(
        entropy_from_counts(&[0; 256], 0),
        0.0,
        "empty input should measure 0 bits per byte"
    );
}

#[test]
fn adjacent_high_entropy_blocks_merge_into_one_run() {
    assert_eq!(
        merge_runs(&[block(0, 7.5), block(256, 7.9)], default_thresholds()),
        vec![run(0, 512, EntropyClassification::High)],
        "adjacent high blocks should merge into a single run"
    );
}

#[test]
fn adjacent_low_entropy_blocks_merge_into_one_run() {
    assert_eq!(
        merge_runs(&[block(768, 0.5), block(1024, 0.9)], default_thresholds()),
        vec![run(768, 512, EntropyClassification::Low)],
        "adjacent low blocks should merge into a single run"
    );
}

#[test]
fn blocks_between_the_thresholds_are_not_part_of_any_run() {
    assert_eq!(
        merge_runs(&[block(0, 3.0)], default_thresholds()),
        Vec::<EntropyRun>::new(),
        "a block between the thresholds should not start a run"
    );
}

#[test]
fn an_unclassified_block_separates_runs_of_the_same_class() {
    assert_eq!(
        merge_runs(
            &[block(0, 7.5), block(256, 3.0), block(512, 7.5)],
            default_thresholds()
        ),
        vec![
            run(0, 256, EntropyClassification::High),
            run(512, 256, EntropyClassification::High),
        ],
        "a block between the thresholds should keep its neighbours in separate runs"
    );
}

#[test]
fn blocks_with_a_gap_between_them_do_not_merge() {
    assert_eq!(
        merge_runs(&[block(0, 7.5), block(2048, 7.5)], default_thresholds()),
        vec![
            run(0, 256, EntropyClassification::High),
            run(2048, 256, EntropyClassification::High),
        ],
        "non-contiguous blocks of one class should stay separate runs"
    );
}

#[test]
fn adjacent_blocks_of_different_classes_do_not_merge() {
    assert_eq!(
        merge_runs(&[block(0, 7.5), block(256, 0.5)], default_thresholds()),
        vec![
            run(0, 256, EntropyClassification::High),
            run(256, 256, EntropyClassification::Low),
        ],
        "adjacent high and low blocks should stay separate runs"
    );
}

#[test]
fn input_defaults_to_the_default_block_size() {
    let input = parse(json!({"path": "/tmp/image"})).expect("a path-only input should be valid");
    assert_eq!(
        input.block_size, DEFAULT_BYTE_ENTROPY_BLOCK_SIZE,
        "an omitted block size should take the default"
    );
}

#[test]
fn input_defaults_to_the_whole_file_from_offset_zero() {
    let input = parse(json!({"path": "/tmp/image"})).expect("a path-only input should be valid");
    assert_eq!(
        (input.offset, input.length),
        (0, None),
        "an omitted window should start at offset 0 and extend through EOF"
    );
}

#[test]
fn input_serializes_without_an_absent_length() {
    let input = parse(json!({"path": "/tmp/image"})).expect("a path-only input should be valid");
    assert_eq!(
        serde_json::to_string(&input).expect("an entropy input should serialize"),
        r#"{"path":"/tmp/image","block_size":4096,"offset":0}"#,
        "members should serialize in shape order and omit an absent length"
    );
}

#[test]
fn input_rejects_a_block_size_that_is_not_a_power_of_two() {
    assert_eq!(
        parse(json!({"path": "/tmp/image", "block_size": 300})),
        Err(vec![
            InputIssue::new(["block_size"], InputIssueReason::InvalidValue)
                .with_message("Block size must be a power of two."),
        ]),
        "a block size of 300 should be an invalid value with the power-of-two message"
    );
}

#[test]
fn input_reports_range_and_unknown_member_issues_in_shape_order() {
    assert_eq!(
        parse(json!({"zeta": 1, "offset": -1, "block_size": 128, "path": "/a"})),
        Err(vec![
            InputIssue::new(["block_size"], InputIssueReason::OutOfRange)
                .with_range(Some(Number::from(256_u64)), None),
            InputIssue::new(["offset"], InputIssueReason::OutOfRange)
                .with_range(Some(Number::from(0_u64)), None),
            InputIssue::new(["zeta"], InputIssueReason::UnknownArgument),
        ]),
        "range issues should follow shape order and be followed by unknown members"
    );
}
