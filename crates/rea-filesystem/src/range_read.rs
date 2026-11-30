//! Borrowed positional reads of a selected byte range.
//!
//! Upstream reference: `upstream:src/filesystem/readFileHandleRange.ts`.

use std::collections::TryReserveError;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// Why a borrowed positional range read failed.
#[derive(Debug, thiserror::Error)]
pub enum RangeReadError<E> {
    /// The position and length cannot describe a range representable by this host.
    #[error("Invalid file read range")]
    InvalidRange,
    /// The requested buffer could not be allocated.
    #[error("Could not allocate the requested file read range: {0}")]
    Allocation(#[source] TryReserveError),
    /// A positional read failed.
    #[error("Positional file read failed: {0}")]
    Io(#[source] io::Error),
    /// The caller's activity checkpoint refused to continue.
    #[error("File read checkpoint failed")]
    Checkpoint(E),
}

/// Read a positional window from a borrowed file handle until its end or EOF.
///
/// Short reads are completed until the requested range is filled. The returned
/// vector is shorter only when EOF is reached. The handle remains open and is
/// never repositioned. `assert_active` is called before allocation, before each
/// read, and after each successful non-EOF read with the cumulative bytes read.
/// A physical read error takes precedence over cancellation that arrives while
/// that read is in flight; EOF is returned before a late cancellation check.
///
/// This helper does not establish file identity or stability. The caller owns
/// those guarantees and the lifetime of the descriptor.
pub fn read_file_handle_range<E>(
    handle: &File,
    position: u64,
    length: usize,
    mut assert_active: impl FnMut(usize) -> Result<(), E>,
) -> Result<Vec<u8>, RangeReadError<E>> {
    read_range_with(
        position,
        length,
        |buffer, offset| handle.read_at(buffer, offset),
        &mut assert_active,
    )
}

fn read_range_with<E>(
    position: u64,
    length: usize,
    mut read_at: impl FnMut(&mut [u8], u64) -> io::Result<usize>,
    mut assert_active: impl FnMut(usize) -> Result<(), E>,
) -> Result<Vec<u8>, RangeReadError<E>> {
    let length_u64 = u64::try_from(length).map_err(|_| RangeReadError::InvalidRange)?;
    position
        .checked_add(length_u64)
        .ok_or(RangeReadError::InvalidRange)?;
    assert_active(0).map_err(RangeReadError::Checkpoint)?;

    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(RangeReadError::Allocation)?;
    bytes.resize(length, 0);

    let mut filled = 0;
    while filled < length {
        assert_active(filled).map_err(RangeReadError::Checkpoint)?;
        let offset = position
            .checked_add(u64::try_from(filled).map_err(|_| RangeReadError::InvalidRange)?)
            .ok_or(RangeReadError::InvalidRange)?;
        let count = match read_at(&mut bytes[filled..], offset) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(RangeReadError::Io(error)),
        };
        if count == 0 {
            break;
        }
        if count > length - filled {
            return Err(RangeReadError::InvalidRange);
        }
        filled += count;
        assert_active(filled).map_err(RangeReadError::Checkpoint)?;
    }

    bytes.truncate(filled);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::io;

    use super::{RangeReadError, read_range_with};

    #[test]
    fn fills_short_reads_and_reports_cumulative_checkpoints() {
        let contents = b"0123456789";
        let mut checkpoints = Vec::new();
        let mut read_offsets = Vec::new();
        let bytes = read_range_with(
            3,
            5,
            |buffer, offset| {
                read_offsets.push(offset);
                let start = usize::try_from(offset).unwrap();
                let count = buffer.len().min(2).min(contents.len() - start);
                buffer[..count].copy_from_slice(&contents[start..start + count]);
                Ok(count)
            },
            |acquired| {
                checkpoints.push(acquired);
                Ok::<(), ()>(())
            },
        )
        .unwrap();

        assert_eq!(bytes, b"34567");
        assert_eq!(read_offsets, [3, 5, 7]);
        assert_eq!(checkpoints, [0, 0, 2, 2, 4, 4, 5]);
    }

    #[test]
    fn eof_returns_acquired_bytes_and_is_not_followed_by_a_checkpoint() {
        let mut checkpoints = Vec::new();
        let bytes = read_range_with(
            9,
            4,
            |_, _| Ok(0),
            |acquired| {
                checkpoints.push(acquired);
                Ok::<(), ()>(())
            },
        )
        .unwrap();
        assert!(bytes.is_empty());
        assert_eq!(checkpoints, [0, 0]);
    }

    #[test]
    fn validates_range_before_cancellation_or_io() {
        let mut called = false;
        let error = read_range_with(
            u64::MAX,
            1,
            |_, _| {
                called = true;
                Ok(0)
            },
            |_| Err("cancelled"),
        )
        .unwrap_err();
        assert!(matches!(error, RangeReadError::InvalidRange));
        assert!(!called);
    }

    #[test]
    fn empty_ranges_still_check_cancellation_without_reading() {
        let mut called = false;
        let error = read_range_with(
            5,
            0,
            |_, _| {
                called = true;
                Ok(0)
            },
            |_| Err("cancelled"),
        )
        .unwrap_err();
        assert!(matches!(error, RangeReadError::Checkpoint("cancelled")));
        assert!(!called);
    }

    #[test]
    fn cancellation_after_a_successful_read_reports_acquired_bytes() {
        let mut checkpoints = Vec::new();
        let error = read_range_with(
            0,
            4,
            |buffer, _| {
                buffer[..2].copy_from_slice(b"ab");
                Ok(2)
            },
            |acquired| {
                checkpoints.push(acquired);
                if acquired == 2 {
                    Err("cancelled")
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert!(matches!(error, RangeReadError::Checkpoint("cancelled")));
        assert_eq!(checkpoints, [0, 0, 2]);
    }

    #[test]
    fn physical_read_failure_remains_primary_over_in_flight_cancellation() {
        let mut checkpoints = Vec::new();
        let error = read_range_with(
            0,
            4,
            |_, _| Err(io::Error::other("physical read failure")),
            |acquired| {
                checkpoints.push(acquired);
                Ok::<(), ()>(())
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            RangeReadError::Io(ref source) if source.to_string() == "physical read failure"
        ));
        assert_eq!(checkpoints, [0, 0]);
    }

    #[test]
    fn interrupted_reads_retry_without_losing_the_range() {
        let mut attempts = 0;
        let bytes = read_range_with(
            0,
            2,
            |buffer, _| {
                attempts += 1;
                if attempts == 1 {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                buffer.copy_from_slice(b"ok");
                Ok(2)
            },
            |_| Ok::<(), ()>(()),
        )
        .unwrap();
        assert_eq!(bytes, b"ok");
        assert_eq!(attempts, 2);
    }

    #[test]
    fn zero_length_and_overflowing_offsets_are_handled_without_panics() {
        let bytes = read_range_with(0, 0, |_, _| Ok(0), |_| Ok::<(), ()>(())).unwrap();
        assert!(bytes.is_empty());
        let error = read_range_with(u64::MAX, 1, |_, _| Ok(0), |_| Ok::<(), ()>(())).unwrap_err();
        assert!(matches!(error, RangeReadError::InvalidRange));
    }

    #[test]
    fn unrepresentable_buffer_allocation_is_a_typed_error() {
        let error = read_range_with(0, usize::MAX, |_, _| Ok(0), |_| Ok::<(), ()>(())).unwrap_err();
        assert!(matches!(error, RangeReadError::Allocation(_)));
    }
}
