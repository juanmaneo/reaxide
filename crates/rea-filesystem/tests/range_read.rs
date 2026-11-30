//! Borrowed positional range reads through the public filesystem API.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, File};
use std::io::{Seek, SeekFrom};

use rea_filesystem::{RangeReadError, read_file_handle_range};

#[test]
fn reads_a_positional_window_through_short_file_reads_without_moving_the_handle() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bytes");
    fs::write(&path, b"0123456789").unwrap();
    let mut handle = File::open(path).unwrap();
    handle.seek(SeekFrom::Start(1)).unwrap();

    let bytes = read_file_handle_range(&handle, 3, 5, |_| Ok::<(), ()>(())).unwrap();

    assert_eq!(bytes, b"34567");
    assert_eq!(handle.stream_position().unwrap(), 1);
    assert_eq!(handle.metadata().unwrap().len(), 10);
}

#[test]
fn eof_returns_a_short_range_and_the_borrowed_handle_remains_open() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bytes");
    fs::write(&path, b"0123456789").unwrap();
    let handle = File::open(path).unwrap();

    assert_eq!(
        read_file_handle_range(&handle, 8, 5, |_| Ok::<(), ()>(())).unwrap(),
        b"89"
    );
    assert!(
        read_file_handle_range(&handle, 12, 2, |_| Ok::<(), ()>(()))
            .unwrap()
            .is_empty()
    );
    assert_eq!(handle.metadata().unwrap().len(), 10);
}

#[test]
fn checks_activity_for_empty_ranges_and_rejects_offset_overflow() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("empty");
    fs::write(&path, b"").unwrap();
    let handle = File::open(path).unwrap();
    let mut checks = 0;

    assert!(
        read_file_handle_range(&handle, 0, 0, |_| {
            checks += 1;
            Ok::<(), ()>(())
        })
        .unwrap()
        .is_empty()
    );
    assert_eq!(checks, 1);

    let error = read_file_handle_range(&handle, u64::MAX, 1, |_| Ok::<(), ()>(())).unwrap_err();
    assert!(matches!(error, RangeReadError::InvalidRange));
}

#[test]
fn preserves_the_callers_checkpoint_error() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("empty");
    fs::write(&path, b"").unwrap();
    let handle = File::open(path).unwrap();

    let error = read_file_handle_range(&handle, 0, 0, |_| Err("cancelled")).unwrap_err();
    assert!(matches!(error, RangeReadError::Checkpoint("cancelled")));
}
