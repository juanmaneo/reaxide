//! Lifecycle integration regressions for `rea-process`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;
use std::thread;
use std::time::Duration;

use rea_domain::cancellation::CancellationSignal;
use rea_process::{CleanupOutcome, OwnedChild, WaitOutcome};

#[test]
fn observes_a_successful_direct_child_exit() {
    let mut command = Command::new("true");
    let child = OwnedChild::spawn(&mut command).expect("spawn the successful true child");
    let outcome = child
        .wait(
            &CancellationSignal::new(),
            Duration::from_millis(2),
            Duration::from_secs(1),
        )
        .expect("wait for the true child to exit");

    let WaitOutcome::Exited(status) = outcome else {
        panic!("expected the direct child to exit without cancellation");
    };
    assert!(status.success());
}

#[test]
fn cancellation_kills_and_reaps_the_direct_child() {
    let mut command = Command::new("sleep");
    command.arg("30");
    let child = OwnedChild::spawn(&mut command).expect("spawn the long-running sleep child");
    let cancellation = CancellationSignal::new();
    cancellation.cancel();

    let outcome = child
        .wait(
            &cancellation,
            Duration::from_millis(2),
            Duration::from_secs(1),
        )
        .expect("wait for the cancelled child to be cleaned up");
    let WaitOutcome::Cancelled {
        cleanup: CleanupOutcome::Killed(status),
    } = outcome
    else {
        panic!("expected cancellation cleanup to kill the direct child");
    };
    assert!(!status.success());
}

#[test]
fn active_child_is_reaped_before_the_cancellation_result_returns() {
    let mut command = Command::new("sleep");
    command.arg("30");
    let child = OwnedChild::spawn(&mut command).expect("spawn sleep");
    let cancellation = CancellationSignal::new();
    let cancel_from_thread = cancellation.clone();
    let cancel_task = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        cancel_from_thread.cancel();
    });

    let outcome = child
        .wait(
            &cancellation,
            Duration::from_millis(1),
            Duration::from_secs(1),
        )
        .expect("wait result");
    cancel_task.join().expect("cancellation thread");

    match outcome {
        WaitOutcome::Cancelled {
            cleanup: CleanupOutcome::Killed(status),
        } => {
            assert!(!status.success());
            assert_eq!(status.code(), None, "sleep should be killed by a signal");
        }
        other => panic!("unexpected result for active child: {other:?}"),
    }
}
