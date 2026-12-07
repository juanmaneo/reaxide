//! Bounded command regressions for `rea-process`.

#![cfg(unix)]
// Test assertions use `expect` and `panic` by design; they are the failure messages.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use rea_domain::cancellation::CancellationSignal;
use rea_process::{BoundedCommandFailureReason, run_bounded_command};

const GENEROUS_BUDGET: usize = 1024;
const BOUNDED_RUNTIME: Duration = Duration::from_secs(20);

#[test]
fn drains_successful_output_within_the_retention_budget() {
    let mut command = Command::new("sh");
    command.args(["-c", "printf out; printf err >&2"]);

    let output = run_bounded_command(
        &mut command,
        &CancellationSignal::new(),
        Duration::from_secs(10),
        GENEROUS_BUDGET,
    )
    .expect("a small successful command should complete");

    assert_eq!(output.stdout, b"out", "stdout should be retained");
    assert_eq!(output.stderr, b"err", "stderr should be retained");
    assert_eq!(output.stdout_bytes, 3, "stdout bytes should be counted");
    assert_eq!(output.stderr_bytes, 3, "stderr bytes should be counted");
    assert!(!output.exceeded_limit, "output should fit the budget");
    assert!(
        output.status.is_some_and(|status| status.success()),
        "the child should exit successfully"
    );
    assert!(
        output.cleanup_complete,
        "the child should be reaped and both readers joined"
    );
}

#[test]
fn rejects_output_overflow_without_retaining_more_than_the_budget() {
    let budget = 100;
    let mut command = Command::new("sh");
    command.args(["-c", "head -c 4096 /dev/zero"]);

    let failure = run_bounded_command(
        &mut command,
        &CancellationSignal::new(),
        Duration::from_secs(10),
        budget,
    )
    .expect_err("output beyond the budget should fail");

    assert!(
        matches!(failure.reason, BoundedCommandFailureReason::OutputLimit),
        "overflow should be reported as OutputLimit, got {:?}",
        failure.reason
    );
    assert!(
        failure.output.stdout.len() <= budget,
        "retained stdout must not exceed the budget, got {} bytes",
        failure.output.stdout.len()
    );
    assert!(
        failure.output.stdout_bytes > budget as u64,
        "discarded bytes should still be counted"
    );
    assert!(failure.output.exceeded_limit, "overflow should be flagged");
    assert!(
        failure.output.cleanup_complete,
        "the child should be reaped before the failure returns"
    );
    assert!(failure.owner.is_none(), "no child owner should remain");
}

#[test]
fn timeout_kills_the_process_group_and_closes_inherited_pipes() {
    let mut command = Command::new("sh");
    command.args(["-c", "sleep 30 & sleep 30"]);

    let started = Instant::now();
    let failure = run_bounded_command(
        &mut command,
        &CancellationSignal::new(),
        Duration::from_millis(200),
        GENEROUS_BUDGET,
    )
    .expect_err("a command past its deadline should fail");

    assert!(
        started.elapsed() < BOUNDED_RUNTIME,
        "the background sleep should be killed with its group, took {:?}",
        started.elapsed()
    );
    assert!(
        matches!(failure.reason, BoundedCommandFailureReason::Timeout),
        "deadline should be reported as Timeout, got {:?}",
        failure.reason
    );
    assert!(
        failure.output.cleanup_complete,
        "the group should be killed and both pipes drained"
    );
    assert!(failure.owner.is_none(), "no child owner should remain");
}

#[test]
fn cancellation_kills_and_reaps_the_process_group() {
    let mut command = Command::new("sh");
    command.args(["-c", "sleep 30 & sleep 30"]);
    let cancellation = CancellationSignal::new();
    let cancel_from_thread = cancellation.clone();
    let cancel_task = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        cancel_from_thread.cancel();
    });

    let started = Instant::now();
    let failure = run_bounded_command(
        &mut command,
        &cancellation,
        Duration::from_secs(30),
        GENEROUS_BUDGET,
    )
    .expect_err("a cancelled command should fail");
    cancel_task.join().expect("cancellation thread");

    assert!(
        started.elapsed() < BOUNDED_RUNTIME,
        "cancellation should kill the group promptly, took {:?}",
        started.elapsed()
    );
    assert!(
        matches!(failure.reason, BoundedCommandFailureReason::Cancelled),
        "cancellation should be reported as Cancelled, got {:?}",
        failure.reason
    );
    assert!(
        failure.output.cleanup_complete,
        "the child should be reaped and both pipes drained"
    );
    assert!(failure.owner.is_none(), "no child owner should remain");
}
