//! Byte-entropy report contract and `inspect_byte_entropy` input.
//!
//! Struct fields are declared in the upstream zod shape order so serialized
//! JSON members match upstream output member order.
//!
//! Upstream reference: `upstream:src/domain/native/byteEntropy.ts`.

use serde::Serialize;
use serde_json::Value;

use crate::digest::Sha256Digest;
use crate::error::{InputIssue, InputIssueReason};
use crate::input::InputObject;
use crate::json::MAX_SAFE_INTEGER;

/// Smallest accepted `block_size`, in bytes.
pub const MIN_BYTE_ENTROPY_BLOCK_SIZE: u64 = 256;
/// Largest accepted `block_size`, in bytes.
pub const MAX_BYTE_ENTROPY_BLOCK_SIZE: u64 = 65_536;
/// Default `block_size`, in bytes.
pub const DEFAULT_BYTE_ENTROPY_BLOCK_SIZE: u64 = 4_096;
/// Blocks at or above this entropy, in bits per byte, are classified high.
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
/// Blocks at or below this entropy, in bits per byte, are classified low.
pub const LOW_ENTROPY_THRESHOLD: f64 = 1.0;

const BLOCK_SIZE_POWER_OF_TWO_MESSAGE: &str = "Block size must be a power of two.";

/// Caller input for `inspect_byte_entropy`.
///
/// [`InspectByteEntropyInput::parse`] is the only admission from raw caller
/// arguments; it applies the upstream defaults, ranges, and strictness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectByteEntropyInput {
    /// Absolute filesystem path to the file.
    pub path: String,
    /// Bytes per block within the selected window.
    pub block_size: u64,
    /// First byte of the selected window.
    pub offset: u64,
    /// Bytes in the selected window; `None` extends the window through EOF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
}

impl InspectByteEntropyInput {
    /// Admit raw caller arguments (`inspectByteEntropyInputSchema`); `None`
    /// means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let block_size = object.integer(
            "block_size",
            MIN_BYTE_ENTROPY_BLOCK_SIZE,
            MAX_BYTE_ENTROPY_BLOCK_SIZE,
            DEFAULT_BYTE_ENTROPY_BLOCK_SIZE,
        );
        if block_size.is_some_and(|size| !size.is_power_of_two()) {
            object.push_issue(
                InputIssue::new(["block_size"], InputIssueReason::InvalidValue)
                    .with_message(BLOCK_SIZE_POWER_OF_TWO_MESSAGE),
            );
        }
        let offset = object.integer("offset", 0, MAX_SAFE_INTEGER, 0);
        let length = object.optional_integer("length", 0, MAX_SAFE_INTEGER);
        object.finish()?;
        match (path, block_size, offset, length) {
            (Some(path), Some(block_size), Some(offset), Some(length)) => Ok(Self {
                path,
                block_size,
                offset,
                length,
            }),
            // `finish` reports an issue for every member that produced `None`.
            _ => Err(Vec::new()),
        }
    }
}

/// The file identity the report was read from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ByteEntropyArtifact {
    /// The absolute path that was read.
    pub path: String,
    /// The file size observed at admission.
    pub bytes: u64,
    /// SHA-256 of the whole file.
    pub sha256: Sha256Digest,
}

/// A byte range of the admitted file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ByteRange {
    /// First byte of the range.
    pub offset: u64,
    /// Bytes in the range.
    pub length: u64,
}

/// The thresholds that classify block entropy.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct EntropyThresholds {
    /// Entropy at or above which a block is high.
    pub high: f64,
    /// Entropy at or below which a block is low.
    pub low: f64,
}

/// One block of the selected window.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct EntropyBlock {
    /// First byte of the block.
    pub offset: u64,
    /// Bytes in the block; the window's final block may be shorter.
    pub length: u64,
    /// Shannon entropy of the block, rounded to four decimal places.
    pub entropy: f64,
}

/// Which side of the thresholds a run lies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EntropyClassification {
    /// Entropy at or above the high threshold.
    High,
    /// Entropy at or below the low threshold.
    Low,
}

/// Adjacent blocks of one classification, merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EntropyRun {
    /// First byte of the run.
    pub offset: u64,
    /// Bytes in the run.
    pub length: u64,
    /// The shared classification of the merged blocks.
    pub classification: EntropyClassification,
}

/// The `inspect_byte_entropy` result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ByteEntropy {
    /// The file identity and size.
    pub artifact: ByteEntropyArtifact,
    /// The block size used for the window.
    pub block_size: u64,
    /// The selected window, with `length` resolved through EOF when omitted.
    pub window: ByteRange,
    /// File-wide Shannon entropy, rounded to four decimal places.
    pub file_entropy: f64,
    /// The thresholds that classified the blocks.
    pub thresholds: EntropyThresholds,
    /// Blocks covering the selected window, in file order.
    pub blocks: Vec<EntropyBlock>,
    /// Adjacent classified blocks, merged, in file order.
    pub runs: Vec<EntropyRun>,
    /// Limits of this measure, as caller-facing text.
    pub limitations: Vec<String>,
}

/// Shannon entropy in bits per byte of `counts`, which total `length` bytes,
/// rounded once to four decimal places. Empty input has entropy 0.
pub fn entropy_from_counts(counts: &[u64], length: u64) -> f64 {
    if length == 0 {
        return 0.0;
    }
    let total = length as f64;
    let mut entropy = 0.0_f64;
    for &count in counts {
        if count > 0 {
            let probability = count as f64 / total;
            entropy -= probability * probability.log2();
        }
    }
    (entropy * 10_000.0).round() / 10_000.0
}

/// Classify each block by its reported entropy and merge only adjacent
/// blocks of the same classification.
pub fn merge_runs(blocks: &[EntropyBlock], thresholds: EntropyThresholds) -> Vec<EntropyRun> {
    let mut runs: Vec<EntropyRun> = Vec::new();
    for block in blocks {
        let classification = if block.entropy >= thresholds.high {
            EntropyClassification::High
        } else if block.entropy <= thresholds.low {
            EntropyClassification::Low
        } else {
            continue;
        };
        if block.length == 0 {
            continue;
        }
        match runs.last_mut() {
            Some(previous)
                if previous.classification == classification
                    && previous.offset + previous.length == block.offset =>
            {
                previous.length += block.length;
            }
            _ => runs.push(EntropyRun {
                offset: block.offset,
                length: block.length,
                classification,
            }),
        }
    }
    runs
}

#[cfg(test)]
mod tests {
    use serde_json::{Number, json};

    use super::*;

    fn parse(raw: Value) -> Result<InspectByteEntropyInput, Vec<InputIssue>> {
        InspectByteEntropyInput::parse(Some(&raw))
    }

    #[test]
    fn entropy_matches_the_uniform_and_constant_extremes() {
        assert_eq!(entropy_from_counts(&[1; 256], 256), 8.0);
        assert_eq!(entropy_from_counts(&[256, 0, 0], 256), 0.0);
        assert_eq!(entropy_from_counts(&[0; 256], 0), 0.0);
    }

    #[test]
    fn runs_merge_only_adjacent_blocks_of_one_class() {
        let block = |offset, entropy| EntropyBlock {
            offset,
            length: 256,
            entropy,
        };
        let blocks = [
            block(0, 7.5),
            block(256, 7.9),
            block(512, 3.0),
            block(768, 0.5),
            block(1024, 0.9),
            block(2048, 7.5),
        ];
        let thresholds = EntropyThresholds {
            high: HIGH_ENTROPY_THRESHOLD,
            low: LOW_ENTROPY_THRESHOLD,
        };
        assert_eq!(
            merge_runs(&blocks, thresholds),
            vec![
                EntropyRun {
                    offset: 0,
                    length: 512,
                    classification: EntropyClassification::High,
                },
                EntropyRun {
                    offset: 768,
                    length: 512,
                    classification: EntropyClassification::Low,
                },
                EntropyRun {
                    offset: 2048,
                    length: 256,
                    classification: EntropyClassification::High,
                },
            ]
        );
    }

    #[test]
    fn input_defaults_to_the_whole_file_from_offset_zero() {
        let input = parse(json!({"path": "/tmp/image"})).expect("valid input");
        assert_eq!(input.block_size, DEFAULT_BYTE_ENTROPY_BLOCK_SIZE);
        assert_eq!(input.offset, 0);
        assert_eq!(input.length, None);
        assert_eq!(
            serde_json::to_string(&input).expect("serializable input"),
            r#"{"path":"/tmp/image","block_size":4096,"offset":0}"#
        );
    }

    #[test]
    fn input_rejects_a_block_size_that_is_not_a_power_of_two() {
        assert_eq!(
            parse(json!({"path": "/tmp/image", "block_size": 300})),
            Err(vec![
                InputIssue::new(["block_size"], InputIssueReason::InvalidValue)
                    .with_message(BLOCK_SIZE_POWER_OF_TWO_MESSAGE),
            ])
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
            ])
        );
    }
}
