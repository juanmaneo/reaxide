//! Activity checkpoints, error precedence, and allocation failure of borrowed
//! positional range reads, observed through the public filesystem API.
// Tests assert by panicking.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::File;
use std::io::{ErrorKind, Write};

use rea_filesystem::{RangeReadError, read_file_handle_range};

const CONTENTS: &[u8] = b"0123456789";

/// An anonymous file holding `CONTENTS`.
fn contents_file() -> File {
    let mut file = tempfile::tempfile().expect("an anonymous temporary file should be created");
    file.write_all(CONTENTS)
        .expect("the contents should be written to the temporary file");
    file
}

#[test]
fn a_read_that_reaches_end_of_file_reports_cumulative_checkpoints_without_one_after_eof() {
    let file = contents_file();
    let mut checkpoints = Vec::new();

    let bytes = read_file_handle_range(&file, 8, 5, |acquired| {
        checkpoints.push(acquired);
        Ok::<(), ()>(())
    })
    .expect("a range that crosses end of file should return the bytes before it");

    assert_eq!(
        bytes, b"89",
        "only the bytes before end of file are returned"
    );
    assert_eq!(
        checkpoints,
        [0, 0, 2, 2],
        "checkpoints should precede allocation and each read, and follow each non-EOF read"
    );
}

#[test]
fn a_range_wholly_past_end_of_file_is_empty_with_no_checkpoint_after_the_read() {
    let file = contents_file();
    let mut checkpoints = Vec::new();

    let bytes = read_file_handle_range(&file, 12, 4, |acquired| {
        checkpoints.push(acquired);
        Ok::<(), ()>(())
    })
    .expect("a range past end of file should be empty, not an error");

    assert!(bytes.is_empty(), "no bytes exist past end of file");
    assert_eq!(
        checkpoints,
        [0, 0],
        "only the pre-allocation and pre-read checkpoints should run"
    );
}

#[test]
fn a_short_read_is_completed_when_the_file_grows_before_the_next_read() {
    let mut file =
        tempfile::NamedTempFile::new().expect("a named temporary file should be created");
    file.write_all(b"abc")
        .expect("the initial contents should be written");
    let reader = file
        .reopen()
        .expect("the temporary file should be reopenable for reading");
    let mut writer = std::fs::OpenOptions::new()
        .append(true)
        .open(file.path())
        .expect("a second handle should be openable for appending");
    let mut appended = false;
    let mut checkpoints = Vec::new();

    let bytes = read_file_handle_range(&reader, 0, 6, |acquired| {
        checkpoints.push(acquired);
        if acquired == 3 && !appended {
            writer
                .write_all(b"def")
                .expect("the remaining bytes should be appended after the short read");
            appended = true;
        }
        Ok::<(), ()>(())
    })
    .expect("a short read should continue from the next positional offset");

    assert_eq!(
        bytes, b"abcdef",
        "the completed range should include both reads"
    );
    assert_eq!(
        checkpoints,
        [0, 0, 3, 3, 6],
        "the short read should report progress before the next read"
    );
}

#[test]
fn a_fully_satisfied_range_reports_the_final_count_once() {
    let file = contents_file();
    let mut checkpoints = Vec::new();

    let bytes = read_file_handle_range(&file, 3, 5, |acquired| {
        checkpoints.push(acquired);
        Ok::<(), ()>(())
    })
    .expect("a range inside the file should be read");

    assert_eq!(bytes, b"34567", "the selected window should be returned");
    assert_eq!(
        checkpoints,
        [0, 0, 5],
        "a filled range should end with one checkpoint at the full length"
    );
}

#[test]
fn an_unrepresentable_range_is_refused_before_cancellation_is_consulted() {
    let file = contents_file();
    let mut checkpoints = Vec::new();

    let error = read_file_handle_range(&file, u64::MAX, 1, |acquired| {
        checkpoints.push(acquired);
        Err("cancelled")
    })
    .expect_err("an offset past u64::MAX should be refused");

    assert!(
        matches!(error, RangeReadError::InvalidRange),
        "the range error should win over the cancelling checkpoint"
    );
    assert!(
        checkpoints.is_empty(),
        "the checkpoint should not run for an invalid range"
    );
}

#[test]
fn cancellation_after_a_successful_read_is_reported_with_the_acquired_count() {
    let file = contents_file();
    let mut checkpoints = Vec::new();

    let error = read_file_handle_range(&file, 0, 4, |acquired| {
        checkpoints.push(acquired);
        if acquired == 4 {
            Err("cancelled")
        } else {
            Ok(())
        }
    })
    .expect_err("cancellation after the read should fail the range read");

    assert!(
        matches!(error, RangeReadError::Checkpoint("cancelled")),
        "the caller's checkpoint error should be returned unchanged"
    );
    assert_eq!(
        checkpoints,
        [0, 0, 4],
        "the cancelling checkpoint should be the one after the read"
    );
}

#[test]
fn a_physical_read_failure_is_an_io_error_with_no_checkpoint_after_it() {
    let directory = tempfile::tempdir().expect("a temporary directory should be created");
    // A directory opens read-only but refuses positional reads with EISDIR.
    let handle = File::open(directory.path()).expect("a directory should open read-only");
    let mut checkpoints = Vec::new();

    let error = read_file_handle_range(&handle, 0, 4, |acquired| {
        checkpoints.push(acquired);
        Ok::<(), ()>(())
    })
    .expect_err("reading a directory handle should fail");

    assert!(
        matches!(&error, RangeReadError::Io(source) if source.kind() == ErrorKind::IsADirectory),
        "the physical read failure should be returned as an I/O error, got {error:?}"
    );
    assert_eq!(
        checkpoints,
        [0, 0],
        "no checkpoint should run after the failed read"
    );
}

#[test]
fn an_unallocatable_buffer_is_a_typed_allocation_error() {
    let file = contents_file();

    let error = read_file_handle_range(&file, 0, usize::MAX, |_| Ok::<(), ()>(()))
        .expect_err("a buffer of usize::MAX bytes cannot be allocated");

    assert!(
        matches!(error, RangeReadError::Allocation(_)),
        "the allocation failure should be a typed error, got {error:?}"
    );
}
