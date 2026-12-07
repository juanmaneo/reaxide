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
