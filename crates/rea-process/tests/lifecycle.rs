//! Lifecycle integration regressions for `rea-process`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;
use std::thread;
use std::time::Duration;

use rea_domain::cancellation::CancellationSignal;
use rea_process::{CleanupOutcome, OwnedChild, WaitOutcome};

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
