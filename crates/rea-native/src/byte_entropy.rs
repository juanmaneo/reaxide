//! The `inspect_byte_entropy` provider: one streamed stable read that counts
//! file-wide bytes and block bytes inside the selected window.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/ByteEntropyService.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{
    AnalysisError, InputIssue, InputIssueReason, ResourceConstraintError,
    ResourceConstraintRecovery, ResourceKind,
};
use rea_domain::json::MAX_SAFE_INTEGER;
use rea_domain::native::byte_entropy::{
    ByteEntropy, ByteEntropyArtifact, ByteRange, EntropyBlock, EntropyThresholds,
    HIGH_ENTROPY_THRESHOLD, InspectByteEntropyInput, LOW_ENTROPY_THRESHOLD, entropy_from_counts,
    merge_runs,
};
use rea_domain::providers::{BYTE_ENTROPY_PROVIDER, ProviderIdentity};
use rea_filesystem::{StreamEvent, StreamFailure, stream_stable_artifact};
use serde_json::{Map, Value};

use crate::artifact_read::{ReadSubject, read_failure};

const OPERATION: &str = "inspect_byte_entropy";

/// Most blocks one report may carry. The window's block count is checked
/// before any byte is read.
pub const MAX_BYTE_ENTROPY_BLOCKS: u64 = 32_768;

const LIMITATIONS: [&str; 3] = [
    "Entropy does not prove encryption; compressed and encrypted bytes cannot be distinguished by this measure.",
    "Entropy is rounded to four decimal places; thresholds classify those reported values. Small blocks can underestimate entropy.",
    "The file-wide hash and entropy cover the entire file; blocks and runs cover only the selected window. Empty input has entropy 0 by convention.",
];

/// Generated files such as Linux /proc entries report size 0 but still hold bytes.
const ZERO_SIZE_LIMITATION: &str = "The file reports a size of 0, so no bytes were read. Generated files such as Linux /proc entries can report 0 while holding content; this result does not show that the file is empty.";

/// Portable, execution-free byte-entropy profiling over one admitted file.
///
/// The work is synchronous; asynchronous callers run it as blocking work.
#[derive(Debug, Clone, Copy, Default)]
pub struct ByteEntropyProvider;

impl ByteEntropyProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = BYTE_ENTROPY_PROVIDER;

    /// Stream `input.path` once and profile its file-wide and window entropy.
    pub fn inspect(
        &self,
        input: &InspectByteEntropyInput,
        signal: &CancellationSignal,
    ) -> Result<ByteEntropy, AnalysisError> {
        let subject = ReadSubject {
            operation: OPERATION,
            noun: "Selected file",
            path: &input.path,
        };
        let mut scan_state: Option<Scan> = None;
        let sha256 = stream_stable_artifact(Path::new(&input.path), signal, |event| match event {
            StreamEvent::Admitted(size) => {
                scan_state = Some(Scan::admit(input, size)?);
                Ok(())
            }
            StreamEvent::Bytes(chunk) => match scan_state.as_mut() {
                Some(current_scan) => {
                    current_scan.feed(chunk);
                    Ok(())
                }
                None => Err(AnalysisError::output(
                    OPERATION,
                    "Byte entropy bytes arrived before the file was admitted.",
                )),
            },
        })
        .map_err(|stream_failure| match stream_failure {
            StreamFailure::Read(read_error) => read_failure(read_error, &subject, |message| {
                AnalysisError::output(OPERATION, message)
            }),
            StreamFailure::Visit(error) => error,
        })?;
        let Some(final_scan) = scan_state else {
            return Err(AnalysisError::output(
                OPERATION,
                "Byte entropy stream ended before the file was admitted.",
            ));
        };
        Ok(final_scan.finish(input, sha256))
    }
}

/// Counts accumulated over one admitted file, in file order.
struct Scan {
    size: u64,
    offset: u64,
    end: u64,
    length: u64,
    block_size: u64,
    position: u64,
    file_counts: [u64; 256],
    block_counts: [u64; 256],
    block_fill: u64,
    block_start: u64,
    blocks: Vec<EntropyBlock>,
}

impl Scan {
    /// Resolve and bound the selected window from the admitted size.
    fn admit(input: &InspectByteEntropyInput, size: u64) -> Result<Self, AnalysisError> {
        if size > MAX_SAFE_INTEGER {
            return Err(input_error(
                "path",
                "File size exceeds exact numeric offset representation.",
            ));
        }
        if input.offset > size {
            return Err(input_error(
                "offset",
                "Selected byte window starts beyond the end of the file.",
            ));
        }
        let remaining = size - input.offset;
        let length = input.length.unwrap_or(remaining);
        if length > remaining {
            return Err(input_error(
                "length",
                "Selected byte window extends beyond the end of the file.",
            ));
        }
        let requested_blocks = length.div_ceil(input.block_size);
        if requested_blocks > MAX_BYTE_ENTROPY_BLOCKS {
            return Err(block_limit_failure(input, length, requested_blocks));
        }
        Ok(Self {
            size,
            offset: input.offset,
            end: input.offset + length,
            length,
            block_size: input.block_size,
            position: 0,
            file_counts: [0; 256],
            block_counts: [0; 256],
            block_fill: 0,
            block_start: input.offset,
            blocks: Vec::new(),
        })
    }

    /// Count the next admitted bytes, emitting each window block as it fills.
    fn feed(&mut self, chunk: &[u8]) {
        for &byte in chunk {
            let position = self.position;
            self.position += 1;
            self.file_counts[usize::from(byte)] += 1;
            if position < self.offset || position >= self.end {
                continue;
            }
            if self.block_fill == 0 {
                self.block_start = position;
            }
            self.block_counts[usize::from(byte)] += 1;
            self.block_fill += 1;
            if self.block_fill == self.block_size || position + 1 == self.end {
                self.blocks.push(EntropyBlock {
                    offset: self.block_start,
                    length: self.block_fill,
                    entropy: entropy_from_counts(&self.block_counts, self.block_fill),
                });
                self.block_counts = [0; 256];
                self.block_fill = 0;
            }
        }
    }

    fn finish(self, input: &InspectByteEntropyInput, sha256: Sha256Digest) -> ByteEntropy {
        let thresholds = EntropyThresholds {
            high: HIGH_ENTROPY_THRESHOLD,
            low: LOW_ENTROPY_THRESHOLD,
        };
        let runs = merge_runs(&self.blocks, thresholds);
        let mut limitations: Vec<String> =
            LIMITATIONS.iter().map(|text| (*text).to_owned()).collect();
        if self.size == 0 {
            limitations.push(ZERO_SIZE_LIMITATION.to_owned());
        }
        ByteEntropy {
            artifact: ByteEntropyArtifact {
                path: input.path.clone(),
                bytes: self.size,
                sha256,
            },
            block_size: input.block_size,
            window: ByteRange {
                offset: self.offset,
                length: self.length,
            },
            file_entropy: entropy_from_counts(&self.file_counts, self.size),
            thresholds,
            blocks: self.blocks,
            runs,
            limitations,
        }
    }
}

fn input_error(field: &'static str, message: &str) -> AnalysisError {
    AnalysisError::input(
        OPERATION,
        [InputIssue::new([field], InputIssueReason::InvalidValue).with_message(message)],
    )
}

/// The window would need more blocks than one report may carry. The fix is
/// the caller's window or block size, so the refusal names both.
fn block_limit_failure(
    input: &InspectByteEntropyInput,
    window_length: u64,
    requested_blocks: u64,
) -> AnalysisError {
    let mut limits = Map::new();
    limits.insert("max_blocks".into(), Value::from(MAX_BYTE_ENTROPY_BLOCKS));
    limits.insert("requested_blocks".into(), Value::from(requested_blocks));
    limits.insert("block_size".into(), Value::from(input.block_size));
    limits.insert("window_length".into(), Value::from(window_length));
    let message = format!(
        "Selected window would produce {requested_blocks} blocks; the limit is {MAX_BYTE_ENTROPY_BLOCKS}. Choose a shorter window or a larger block size."
    );
    let remediation = format!(
        "Reduce the selected window length or increase block_size so the selected window contains at most {MAX_BYTE_ENTROPY_BLOCKS} blocks."
    );
    ResourceConstraintError::new(OPERATION, ResourceKind::Capacity, message, Some(limits))
        .with_recovery(ResourceConstraintRecovery::non_retryable(remediation))
        .into()
}
