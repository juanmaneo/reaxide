//! Stable artifact reads through the public filesystem boundary.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{ArtifactLimitBoundary, ArtifactOperationReason};
use rea_filesystem::{
    ErrnoCode, StableReadError, StreamEvent, StreamFailure, is_no_follow_symlink,
    read_stable_artifact, stream_stable_artifact,
};

fn read(
    path: &Path,
    maximum_bytes: u64,
) -> Result<rea_filesystem::StableArtifact, StableReadError> {
    read_stable_artifact(path, maximum_bytes, &CancellationSignal::new())
}

#[test]
fn reads_exact_bytes_and_digest_without_modifying_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let contents: Vec<u8> = (0..200_000_u32)
        .map(|index| u8::try_from(index % 251).expect("remainder modulo 251 fits in u8"))
        .collect();
    fs::write(&path, &contents).unwrap();
    let before = fs::metadata(&path).unwrap();
    let maximum_bytes = u64::try_from(contents.len()).expect("test fixture length fits in u64");

    let snapshot = read(&path, maximum_bytes).unwrap();

    assert_eq!(snapshot.bytes, contents);
    assert_eq!(snapshot.sha256, Sha256Digest::of(&contents));
    let after = fs::metadata(&path).unwrap();
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    assert_eq!(fs::read(&path).unwrap(), contents);
}

#[test]
fn recognises_the_host_errno_for_a_no_follow_open_of_a_symlink() {
    use std::os::unix::fs::OpenOptionsExt;

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    fs::write(&target, b"x").unwrap();
    let link = dir.path().join("link");
    symlink(&target, &link).unwrap();

    let error = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&link)
        .unwrap_err();

    assert!(
        is_no_follow_symlink(&error),
        "unrecognised errno: {error:?}"
    );
    assert!(!is_no_follow_symlink(&std::io::Error::from_raw_os_error(
        libc::ENOENT
    )));
}

#[test]
fn reads_an_empty_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty");
    fs::write(&path, b"").unwrap();
    let snapshot = read(&path, 64).unwrap();
    assert!(snapshot.bytes.is_empty());
    assert_eq!(snapshot.sha256, Sha256Digest::of(b""));
}

#[test]
fn streams_the_same_bytes_and_digest_as_a_buffered_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let contents: Vec<u8> = (0..200_000_u32)
        .map(|index| u8::try_from(index % 251).expect("remainder modulo 251 fits in u8"))
        .collect();
    fs::write(&path, &contents).unwrap();
    let maximum_bytes = u64::try_from(contents.len()).expect("test fixture length fits in u64");

    let mut streamed = Vec::new();
    let mut admitted = None;
    let digest = stream_stable_artifact(&path, &CancellationSignal::new(), |event| {
        match event {
            StreamEvent::Admitted(size) => admitted = Some(size),
            StreamEvent::Bytes(chunk) => streamed.extend_from_slice(chunk),
        }
        Ok::<(), std::convert::Infallible>(())
    })
    .unwrap();

    assert_eq!(admitted, Some(maximum_bytes));
    assert_eq!(streamed, contents);
    assert_eq!(digest, read(&path, maximum_bytes).unwrap().sha256);
}

#[test]
fn streaming_a_zero_size_file_visits_no_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty");
    fs::write(&path, b"").unwrap();

    let mut visited_bytes = 0_usize;
    let mut admitted = None;
    let digest = stream_stable_artifact(&path, &CancellationSignal::new(), |event| {
        match event {
            StreamEvent::Admitted(size) => admitted = Some(size),
            StreamEvent::Bytes(chunk) => visited_bytes += chunk.len(),
        }
        Ok::<(), std::convert::Infallible>(())
    })
    .unwrap();

    assert_eq!(admitted, Some(0));
    assert_eq!(visited_bytes, 0);
    assert_eq!(digest, Sha256Digest::of(b""));
}

#[test]
fn streaming_surfaces_a_visitor_refusal_without_reading_further() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    fs::write(&path, vec![7_u8; 200_000]).unwrap();

    let mut chunks = 0_usize;
    let failure = stream_stable_artifact(&path, &CancellationSignal::new(), |event| {
        if matches!(event, StreamEvent::Bytes(_)) {
            chunks += 1;
            return Err("stop");
        }
        Ok(())
    })
    .unwrap_err();

    assert!(matches!(failure, StreamFailure::Visit("stop")));
    assert_eq!(chunks, 1);
}

#[test]
fn streaming_refuses_a_file_that_changed_size_after_admission() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    fs::write(&path, vec![1_u8; 1_000]).unwrap();

    let mut first = true;
    let failure = stream_stable_artifact(&path, &CancellationSignal::new(), |event| {
        if matches!(event, StreamEvent::Bytes(_)) && first {
            first = false;
            fs::write(&path, vec![2_u8; 500]).unwrap();
        }
        Ok::<(), std::convert::Infallible>(())
    })
    .unwrap_err();

    assert!(matches!(
        failure,
        StreamFailure::Read(StableReadError::Changed { .. })
    ));
}

#[test]
fn refuses_a_file_above_the_byte_budget_before_reading() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large");
    fs::write(&path, [0_u8; 65]).unwrap();
    let error = read(&path, 64).unwrap_err();
    assert!(matches!(
        error,
        StableReadError::ExceedsLimit {
            maximum_bytes: 64,
            ..
        }
    ));
    assert_eq!(error.reason(), ArtifactOperationReason::Limit);
    assert_eq!(
        error.limit_boundary(),
        Some(ArtifactLimitBoundary::FileSize)
    );
    assert_eq!(
        error.to_string(),
        format!("Selected artifact exceeds 64 bytes: {}", path.display())
    );
}

#[test]
fn rejects_a_symlink_and_offers_its_regular_target() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    let link = dir.path().join("link");
    fs::write(&target, b"\x7fELF").unwrap();
    symlink(&target, &link).unwrap();

    let error = read(&link, 64).unwrap_err();
    assert_eq!(error.reason(), ArtifactOperationReason::Path);
    assert_eq!(
        error.to_string(),
        format!(
            "Expected a regular file without a symlink: {}",
            link.display()
        )
    );
    let StableReadError::NotRegularFile { resolved_path, .. } = error else {
        panic!("expected a path failure");
    };
    assert_eq!(resolved_path, Some(fs::canonicalize(&target).unwrap()));
}

#[test]
fn rejects_a_dangling_symlink_without_a_retry_hint() {
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("link");
    symlink(dir.path().join("missing"), &link).unwrap();
    let error = read(&link, 64).unwrap_err();
    assert!(matches!(
        error,
        StableReadError::NotRegularFile {
            resolved_path: None,
            ..
        }
    ));
}

#[test]
fn rejects_a_directory_and_a_fifo() {
    let dir = tempfile::tempdir().unwrap();
    let error = read(dir.path(), 64).unwrap_err();
    assert!(matches!(
        error,
        StableReadError::NotRegularFile {
            resolved_path: None,
            ..
        }
    ));

    let fifo = dir.path().join("fifo");
    match Command::new("mkfifo").arg(&fifo).status() {
        Ok(status) if status.success() => {
            let fifo_error = read(&fifo, 64).unwrap_err();
            assert!(matches!(fifo_error, StableReadError::NotRegularFile { .. }));
        }
        Ok(status) => panic!("mkfifo failed with {status}"),
        Err(mkfifo_error) if mkfifo_error.kind() == std::io::ErrorKind::NotFound => {}
        Err(mkfifo_error) => panic!("failed to execute mkfifo: {mkfifo_error}"),
    }
}

#[test]
fn reports_a_missing_path_as_a_classified_host_error() {
    let dir = tempfile::tempdir().unwrap();
    let error = read(&dir.path().join("missing"), 64).unwrap_err();
    assert_eq!(error.reason(), ArtifactOperationReason::Io);
    assert_eq!(error.errno(), Some(ErrnoCode::Enoent));
}

#[test]
fn reports_permission_denial_as_a_classified_host_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("locked");
    fs::write(&path, b"secret").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    match fs::read(&path) {
        Ok(_) => {
            // Privileged hosts bypass file modes.
            return;
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
        Err(error) => panic!("expected permission denial when reading the fixture: {error}"),
    }
    let error = read(&path, 64).unwrap_err();
    assert_eq!(error.errno(), Some(ErrnoCode::Eacces));
}

#[test]
fn honours_cancellation_before_any_filesystem_access() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    fs::write(&path, b"bytes").unwrap();
    let signal = CancellationSignal::new();
    signal.cancel();
    let error = read_stable_artifact(&path, 64, &signal).unwrap_err();
    assert!(matches!(error, StableReadError::Cancelled));
    assert_eq!(error.reason(), ArtifactOperationReason::Cancelled);
}
