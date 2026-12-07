//! Shared process ownership and lifecycle primitives.
//!
//! This crate owns direct children through [`OwnedChild`] and provides a
//! bounded, process-group-aware command runner for local providers. It does not
//! yet implement the broader process-ownership protocol from upstream
//! `src/process/`.

use std::fmt;
use std::io;
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

use rea_domain::cancellation::CancellationSignal;

mod supervised;

pub use supervised::{
    BoundedCommandFailure, BoundedCommandFailureReason, BoundedCommandOutput, run_bounded_command,
};

/// An owned direct child process.
///
/// Keep this value until the child has exited or explicit cleanup has
/// completed. `Child` is retained on cleanup failure so the caller can retry;
/// dropping this value alone does not terminate the process.
#[derive(Debug)]
pub struct OwnedChild {
    child: Child,
    process_group: bool,
}

impl OwnedChild {
    /// Spawn a direct child using the caller's selected command and options.
    ///
    /// The command is not run through a shell. This owner covers the direct
    /// child only; it does not prove ownership of descendants.
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        command.spawn().map(|child| Self {
            child,
            process_group: false,
        })
    }

    /// Spawn a child as the leader of a new process group on Unix.
    ///
    /// On other hosts this falls back to direct-child ownership. Provider
    /// adapters that require descendant cleanup must refuse unsupported hosts.
    pub fn spawn_process_group(command: &mut Command) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
            command.spawn().map(|child| Self {
                child,
                process_group: true,
            })
        }
        #[cfg(not(unix))]
        {
            Self::spawn(command)
        }
    }

    /// Observe direct-child termination without relinquishing the owner.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// Take the child's piped stdout, if it was requested before spawn.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    /// Take the child's piped stderr, if it was requested before spawn.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    /// Send SIGKILL to the owned Unix process group.
    ///
    /// The group was created by [`Self::spawn_process_group`], and its ID is
    /// the child PID retained by this owner. This does not prove that a child
    /// which deliberately leaves its process group is still owned.
    pub fn kill_process_group(&mut self) -> io::Result<()> {
        if !self.process_group {
            return self.child.kill();
        }
        #[cfg(unix)]
        {
            use rustix::process::{Pid, Signal, kill_process_group};

            let raw_pid = i32::try_from(self.child.id()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "child ID exceeds pid_t")
            })?;
            let pid = Pid::from_raw(raw_pid).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "child ID must be positive")
            })?;
            kill_process_group(pid, Signal::KILL).map_err(io::Error::from)
        }
        #[cfg(not(unix))]
        {
            self.child.kill()
        }
    }

    /// The operating-system process identifier while the child is owned.
    ///
    /// This identifier is diagnostic only and is not an ownership proof.
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Wait for exit while polling caller cancellation.
    ///
    /// Cancellation kills the direct child and returns its cleanup outcome. If observing the child fails, the error retains the owner.
    pub fn wait(
        mut self,
        cancellation: &CancellationSignal,
        poll_interval: Duration,
        cleanup_timeout: Duration,
    ) -> Result<WaitOutcome, WaitFailure> {
        let poll_interval = nonzero_poll(poll_interval);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Ok(WaitOutcome::Exited(status)),
                Ok(None) => {}
                Err(source) => {
                    return Err(WaitFailure {
                        owner: Box::new(self),
                        source,
                    });
                }
            }

            if cancellation.is_cancelled() {
                return Ok(WaitOutcome::Cancelled {
                    cleanup: self.kill_and_wait_with_poll(cleanup_timeout, poll_interval),
                });
            }

            thread::sleep(poll_interval);
        }
    }

    /// Kill the direct child and wait up to `wait_timeout` for it to exit.
    ///
    /// A failure retains this owner in [`CleanupFailure`], allowing explicit
    /// cleanup retry. This method does not signal a process group or
    /// descendants.
    pub fn kill_and_wait(self, wait_timeout: Duration) -> CleanupOutcome {
        self.kill_and_wait_with_poll(wait_timeout, Duration::from_millis(10))
    }

    fn kill_and_wait_with_poll(
        mut self,
        wait_timeout: Duration,
        poll_interval: Duration,
    ) -> CleanupOutcome {
        match self.child.try_wait() {
            Ok(Some(status)) => return CleanupOutcome::AlreadyExited(status),
            Ok(None) => {}
            Err(source) => {
                return CleanupOutcome::Incomplete(Box::new(CleanupFailure {
                    owner: Box::new(self),
                    source,
                }));
            }
        }

        if let Err(kill_error) = self.kill_process_group() {
            match self.child.try_wait() {
                Ok(Some(status)) => return CleanupOutcome::AlreadyExited(status),
                Ok(None) => {
                    return CleanupOutcome::Incomplete(Box::new(CleanupFailure {
                        owner: Box::new(self),
                        source: kill_error,
                    }));
                }
                Err(source) => {
                    return CleanupOutcome::Incomplete(Box::new(CleanupFailure {
                        owner: Box::new(self),
                        source,
                    }));
                }
            }
        }

        let started = Instant::now();
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return CleanupOutcome::Killed(status),
                Ok(None) => {}
                Err(source) => {
                    return CleanupOutcome::Incomplete(Box::new(CleanupFailure {
                        owner: Box::new(self),
                        source,
                    }));
                }
            }

            let remaining = wait_timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return CleanupOutcome::Incomplete(Box::new(CleanupFailure {
                    owner: Box::new(self),
                    source: io::Error::new(
                        io::ErrorKind::TimedOut,
                        "direct child did not exit before the cleanup deadline",
                    ),
                }));
            }
            thread::sleep(poll_interval.min(remaining));
        }
    }
}

fn nonzero_poll(interval: Duration) -> Duration {
    interval.max(Duration::from_millis(1))
}

/// Result of an explicit direct-child termination attempt.
#[derive(Debug)]
pub enum CleanupOutcome {
    /// The child had already exited when cleanup began.
    AlreadyExited(ExitStatus),
    /// The child exited after a kill request.
    Killed(ExitStatus),
    /// Cleanup did not complete; the error retains the child owner for retry.
    Incomplete(Box<CleanupFailure>),
}

/// An incomplete cleanup with the owner required for a retry.
#[derive(Debug)]
pub struct CleanupFailure {
    owner: Box<OwnedChild>,
    source: io::Error,
}

impl CleanupFailure {
    /// The diagnostic process identifier; it is not an ownership proof.
    pub fn process_id(&self) -> u32 {
        self.owner.id()
    }

    /// Retry direct-child cleanup while retaining ownership on failure.
    pub fn retry(self, wait_timeout: Duration) -> CleanupOutcome {
        self.owner.kill_and_wait(wait_timeout)
    }
}

impl fmt::Display for CleanupFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "could not clean up child {}: {}",
            self.owner.id(),
            self.source
        )
    }
}

impl std::error::Error for CleanupFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Outcome of waiting on an owned child.
#[derive(Debug)]
pub enum WaitOutcome {
    /// The child exited without caller cancellation being observed first.
    Exited(ExitStatus),
    /// Caller cancellation was observed and direct-child cleanup was attempted.
    Cancelled {
        /// Cleanup status; an incomplete result retains the owner for retry.
        cleanup: CleanupOutcome,
    },
}

/// Failure to observe child status, retaining the child owner for recovery.
#[derive(Debug)]
pub struct WaitFailure {
    owner: Box<OwnedChild>,
    source: io::Error,
}

impl WaitFailure {
    /// The diagnostic process identifier; it is not an ownership proof.
    pub fn process_id(&self) -> u32 {
        self.owner.id()
    }

    /// Recover the still-owned child after a wait failure.
    pub fn into_owner(self) -> OwnedChild {
        *self.owner
    }
}

impl fmt::Display for WaitFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "could not observe child {}: {}",
            self.owner.id(),
            self.source
        )
    }
}

impl std::error::Error for WaitFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::process::Command;
    use std::time::Duration;

    use rea_domain::cancellation::CancellationSignal;

    use crate::{CleanupFailure, CleanupOutcome, OwnedChild, WaitOutcome};

    #[test]
    fn observes_a_successful_direct_child_exit() {
        let mut command = Command::new("true");
        let child = OwnedChild::spawn(&mut command).expect("spawn true");
        let outcome = child
            .wait(
                &CancellationSignal::new(),
                Duration::from_millis(2),
                Duration::from_secs(1),
            )
            .expect("wait for true");

        let WaitOutcome::Exited(status) = outcome else {
            panic!("expected normal exit");
        };
        assert!(status.success());
    }

    #[test]
    fn cleanup_failure_retains_the_owner_for_an_explicit_retry() {
        let mut command = Command::new("sleep");
        command.arg("30");
        let child = OwnedChild::spawn(&mut command).expect("spawn sleep");
        let failure = CleanupFailure {
            owner: Box::new(child),
            source: std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "test cleanup attempt did not finish",
            ),
        };

        let outcome = failure.retry(Duration::from_secs(1));
        let CleanupOutcome::Killed(status) = outcome else {
            panic!("expected the retained child to be killed on retry");
        };
        assert!(!status.success());
    }

    #[test]
    fn cancellation_kills_and_reaps_the_direct_child() {
        let mut command = Command::new("sleep");
        command.arg("30");
        let child = OwnedChild::spawn(&mut command).expect("spawn sleep");
        let signal = CancellationSignal::new();
        signal.cancel();

        let outcome = child
            .wait(&signal, Duration::from_millis(2), Duration::from_secs(1))
            .expect("wait after cancellation");
        let WaitOutcome::Cancelled {
            cleanup: CleanupOutcome::Killed(status),
        } = outcome
        else {
            panic!("expected cancellation cleanup to kill the child");
        };
        assert!(!status.success());
    }
}
