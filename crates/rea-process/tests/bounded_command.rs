//! Bounded command regressions for `rea-process`.

#![cfg(unix)]
// Test assertions use `expect` and `panic` by design; they are the failure messages.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{self, Write};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rea_domain::cancellation::CancellationSignal;
use rea_process::{
    BoundedCommandFailureReason, run_bounded_command, run_bounded_command_with_stdout,
};

const GENEROUS_BUDGET: usize = 1024;
const BOUNDED_RUNTIME: Duration = Duration::from_secs(20);

#[derive(Clone)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl Write for SharedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.0.lock() {
            Ok(mut captured) => {
                captured.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            Err(_) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "test output sink was poisoned",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "test output sink refused bytes",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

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
fn streams_stdout_to_a_sink_and_retains_only_bounded_stderr() {
    let retained = Arc::new(Mutex::new(Vec::new()));
    let sink = SharedWriter(Arc::clone(&retained));
    let mut command = Command::new("sh");
    command.args(["-c", "printf out; printf err >&2"]);

    let output = run_bounded_command_with_stdout(
        &mut command,
        &CancellationSignal::new(),
        Duration::from_secs(10),
        GENEROUS_BUDGET,
        GENEROUS_BUDGET,
        sink,
    )
    .expect("a small successful streamed command should complete");

    assert!(
        output.stdout.is_empty(),
        "streamed stdout should not be retained twice"
    );
    assert_eq!(
        output.stderr, b"err",
        "stderr should remain available as diagnostics"
    );
    assert_eq!(
        output.stdout_bytes, 3,
        "streamed stdout bytes should be counted"
    );
    assert_eq!(
        *retained
            .lock()
            .expect("test output mutex should remain available"),
        b"out",
        "the sink should receive the complete stdout stream",
    );
    assert!(
        output.cleanup_complete,
        "the child and readers should be joined"
    );
}

#[test]
fn streamed_stdout_overflow_is_bounded_and_terminates_the_child() {
    let budget = 100;
    let retained = Arc::new(Mutex::new(Vec::new()));
    let sink = SharedWriter(Arc::clone(&retained));
    let mut command = Command::new("sh");
    command.args(["-c", "head -c 4096 /dev/zero"]);

    let failure = run_bounded_command_with_stdout(
        &mut command,
        &CancellationSignal::new(),
        Duration::from_secs(10),
        budget,
        GENEROUS_BUDGET,
        sink,
    )
    .expect_err("streamed stdout beyond its cap should fail");

    assert!(
        matches!(failure.reason, BoundedCommandFailureReason::OutputLimit),
        "overflow should be reported as OutputLimit, got {:?}",
        failure.reason
    );
    assert!(
        retained
            .lock()
            .expect("test output mutex should remain available")
            .len()
            <= budget,
        "the sink must not receive bytes beyond its configured budget"
    );
    assert!(failure.output.stdout_bytes > budget as u64);
    assert!(failure.output.exceeded_limit);
    assert!(failure.output.cleanup_complete);
}

#[test]
fn streamed_stdout_sink_failures_are_reported_as_read_failures() {
    let mut command = Command::new("sh");
    command.args(["-c", "printf out"]);

    let failure = run_bounded_command_with_stdout(
        &mut command,
        &CancellationSignal::new(),
        Duration::from_secs(10),
        GENEROUS_BUDGET,
        GENEROUS_BUDGET,
        FailingWriter,
    )
    .expect_err("a failed stdout sink must not be swallowed");

    assert!(
        matches!(failure.reason, BoundedCommandFailureReason::Read(_)),
        "sink errors should retain their typed read-failure boundary"
    );
    assert!(failure.output.cleanup_complete);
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
fn timeout_kills_a_descendant_after_the_group_leader_exits() {
    let mut command = Command::new("sh");
    command.args(["-c", "sleep 30 & exit 0"]);

    let started = Instant::now();
    let failure = run_bounded_command(
        &mut command,
        &CancellationSignal::new(),
        Duration::from_millis(200),
        GENEROUS_BUDGET,
    )
    .expect_err("a descendant holding output pipes should keep the command supervised");

    assert!(
        started.elapsed() < BOUNDED_RUNTIME,
        "the descendant should be killed before the test bound, took {:?}",
        started.elapsed()
    );
    assert!(
        matches!(failure.reason, BoundedCommandFailureReason::Timeout),
        "the output pipes should remain open until the deadline, got {:?}",
        failure.reason
    );
    assert!(
        failure.output.cleanup_complete,
        "the leader and its in-group descendant should be reaped"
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
