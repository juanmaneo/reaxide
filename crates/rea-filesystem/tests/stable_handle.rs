//! Shared-descriptor stable range inspection contract.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use rea_domain::cancellation::CancellationSignal;
use rea_filesystem::{StableHandleError, read_file_handle_range, with_stable_artifact_handle};

#[test]
fn exposes_bounded_ranges_on_the_identity_checked_descriptor() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("artifact");
    fs::write(&path, b"stable-range-content").unwrap();

    let read =
        with_stable_artifact_handle(&path, 1024, &CancellationSignal::new(), |handle, size| {
            let bytes = read_file_handle_range(handle, 7, 5, |_| Ok::<(), ()>(()))
                .map_err(|error| error.to_string())?;
            Ok::<_, String>((size, bytes))
        })
        .unwrap();

    assert_eq!(read.0, 20);
    assert_eq!(read.1, b"range");
}

#[test]
fn distinguishes_reader_errors_from_stable_read_errors() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("artifact");
    fs::write(&path, b"content").unwrap();
    let error = with_stable_artifact_handle(&path, 1024, &CancellationSignal::new(), |_, _| {
        Err::<(), _>("reader refused")
    })
    .unwrap_err();
    assert!(matches!(
        error,
        StableHandleError::Inspect("reader refused")
    ));
}
