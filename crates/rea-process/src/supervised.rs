//! Bounded command execution with caller cancellation and Unix process-group cleanup.
//!
//! Kuna is a caller-supplied local executable. Its output and runtime are
//! untrusted; this runner drains both streams while retaining only a fixed
//! output budget and kills descendants in the command's process group.

use std::io::{self, Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rea_domain::cancellation::CancellationSignal;

use crate::OwnedChild;

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const READ_BUFFER_BYTES: usize = 8192;

/// Captured output from a completed provider invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedCommandOutput {
    /// Retained stdout bytes, never larger than the configured capture budget.
    /// Empty when stdout was streamed to a caller-owned sink.
    pub stdout: Vec<u8>,
    /// Retained stderr bytes, never larger than the configured total limit.
    pub stderr: Vec<u8>,
    /// Total bytes observed on stdout, including discarded bytes.
    pub stdout_bytes: u64,
    /// Total bytes observed on stderr, including discarded bytes.
    pub stderr_bytes: u64,
    /// Whether output exceeded the configured retained-byte budget.
    pub exceeded_limit: bool,
    /// Exit status when the direct child was observed to exit.
    pub status: Option<ExitStatus>,
    /// Whether the direct child was reaped and both output readers were joined.
    pub cleanup_complete: bool,
}

/// Why a supervised command did not produce an ordinary successful completion.
#[derive(Debug)]
pub enum BoundedCommandFailureReason {
    /// The executable could not be started.
    Spawn(io::Error),
    /// Caller cancellation was observed.
    Cancelled,
    /// The wall-clock deadline elapsed.
    Timeout,
    /// Output exceeded the configured bound.
    OutputLimit,
    /// Child status could not be observed.
    Wait(io::Error),
    /// Reading a child stream failed.
    Read(io::Error),
}

/// Failure plus bounded diagnostics and any still-owned direct child.
#[derive(Debug)]
pub struct BoundedCommandFailure {
    /// Primary process failure.
    pub reason: BoundedCommandFailureReason,
    /// Bounded output and cleanup status observed before returning.
    pub output: BoundedCommandOutput,
    /// First cleanup error observed while killing, reaping, or joining. It may be set even when cleanup later completed; the primary reason is unchanged.
    pub cleanup_error: Option<io::Error>,
    /// Retained owner when reaping the direct child could not be confirmed.
    pub owner: Option<OwnedChild>,
}

impl std::fmt::Display for BoundedCommandFailureReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(error) => write!(f, "could not start provider command: {error}"),
            Self::Cancelled => f.write_str("provider command was cancelled"),
            Self::Timeout => f.write_str("provider command exceeded its deadline"),
            Self::OutputLimit => f.write_str("provider command exceeded its output limit"),
            Self::Wait(error) => write!(f, "could not observe provider process: {error}"),
            Self::Read(error) => write!(f, "could not read provider output: {error}"),
        }
    }
}

#[derive(Default)]
struct SharedCapture {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_bytes: u64,
    stderr_bytes: u64,
    retained_bytes: usize,
    exceeded_limit: bool,
}

impl SharedCapture {
    fn record(&mut self, stdout: bool, bytes: &[u8], maximum_bytes: usize) -> io::Result<()> {
        let observed = u64::try_from(bytes.len()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("provider output chunk length is not representable: {error}"),
            )
        })?;
        let total = if stdout {
            &mut self.stdout_bytes
        } else {
            &mut self.stderr_bytes
        };
        // The public counters are u64; saturate rather than wrap on extreme streams.
        *total = total.saturating_add(observed);

        let remaining = maximum_bytes.saturating_sub(self.retained_bytes);
        let retained = remaining.min(bytes.len());
        if stdout {
            self.stdout.extend_from_slice(&bytes[..retained]);
        } else {
            self.stderr.extend_from_slice(&bytes[..retained]);
        }
        self.retained_bytes = self.retained_bytes.saturating_add(retained);
        self.exceeded_limit |= retained < bytes.len();
        Ok(())
    }

    fn record_streamed_stdout(&mut self, bytes: &[u8], maximum_bytes: usize) -> io::Result<usize> {
        let observed = u64::try_from(bytes.len()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("provider output chunk length is not representable: {error}"),
            )
        })?;
        let maximum = u64::try_from(maximum_bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("provider output limit is not representable: {error}"),
            )
        })?;
        let previous = self.stdout_bytes;
        self.stdout_bytes = previous.saturating_add(observed);
        let remaining = maximum.saturating_sub(previous);
        // A platform-sized chunk cannot exceed usize::MAX; cap a wider u64 remainder accordingly.
        let retained = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        self.exceeded_limit |= retained < bytes.len();
        Ok(retained)
    }

    fn output(&self, status: Option<ExitStatus>, cleanup_complete: bool) -> BoundedCommandOutput {
        BoundedCommandOutput {
            stdout: self.stdout.clone(),
            stderr: self.stderr.clone(),
            stdout_bytes: self.stdout_bytes,
            stderr_bytes: self.stderr_bytes,
            exceeded_limit: self.exceeded_limit,
            status,
            cleanup_complete,
        }
    }
}

struct ReaderThreads {
    stdout: JoinHandle<io::Result<()>>,
    stderr: JoinHandle<io::Result<()>>,
}

impl ReaderThreads {
    fn are_finished(&self) -> bool {
        self.stdout.is_finished() && self.stderr.is_finished()
    }
}

/// Retention and delivery policy for one supervised child command.
enum CaptureStrategy {
    Buffered {
        maximum_output_bytes: usize,
    },
    StreamedStdout {
        maximum_stdout_bytes: usize,
        maximum_stderr_bytes: usize,
        stdout_sink: Box<dyn Write + Send>,
    },
}

/// Run a child without a shell, draining stdout/stderr and retaining at most
/// `maximum_output_bytes` in total. On Unix, the child is its own process-group
/// leader so timeout, cancellation, and overflow clean up descendants too.
///
/// The deadline bounds execution only. Cleanup after a failure SIGKILLs the
/// process group, then waits for the direct child to be reaped and for both
/// output readers to finish. A reader stays open while any descendant that
/// escaped the process group still holds its pipe, so that wait can outlast
/// the deadline. Reader threads are never detached to avoid the wait.
///
/// # Errors
/// Returns the failure when the command cannot be started, is cancelled, times
/// out, exceeds the output budget, or cannot be observed or read. The failure
/// carries the bounded output and any child owner that cleanup could not reap.
pub fn run_bounded_command(
    command: &mut Command,
    cancellation: &CancellationSignal,
    timeout: Duration,
    maximum_output_bytes: usize,
) -> Result<BoundedCommandOutput, Box<BoundedCommandFailure>> {
    run_bounded_command_with_strategy(
        command,
        cancellation,
        timeout,
        CaptureStrategy::Buffered {
            maximum_output_bytes,
        },
    )
}

/// Run a child while streaming stdout into `stdout_sink` and retaining bounded
/// stderr diagnostics. At most `maximum_stdout_bytes` are written to the sink.
///
/// # Errors
/// Returns the failure when the command cannot be started, is cancelled, times
/// out, exceeds either budget, or cannot be observed, read, or written. The
/// failure carries bounded stderr and any child owner cleanup could not reap.
pub fn run_bounded_command_with_stdout<W: Write + Send + 'static>(
    command: &mut Command,
    cancellation: &CancellationSignal,
    timeout: Duration,
    maximum_stdout_bytes: usize,
    maximum_stderr_bytes: usize,
    stdout_sink: W,
) -> Result<BoundedCommandOutput, Box<BoundedCommandFailure>> {
    run_bounded_command_with_strategy(
        command,
        cancellation,
        timeout,
        CaptureStrategy::StreamedStdout {
            maximum_stdout_bytes,
            maximum_stderr_bytes,
            stdout_sink: Box::new(stdout_sink),
        },
    )
}

fn run_bounded_command_with_strategy(
    command: &mut Command,
    cancellation: &CancellationSignal,
    timeout: Duration,
    strategy: CaptureStrategy,
) -> Result<BoundedCommandOutput, Box<BoundedCommandFailure>> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = OwnedChild::spawn_process_group(command).map_err(|error| {
        Box::new(BoundedCommandFailure {
            reason: BoundedCommandFailureReason::Spawn(error),
            output: SharedCapture::default().output(None, true),
            cleanup_error: None,
            owner: None,
        })
    })?;

    let stdout = match child.take_stdout() {
        Some(stream) => stream,
        None => {
            return Err(Box::new(finish_failure(
                child,
                BoundedCommandFailureReason::Read(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stdout pipe was not created",
                )),
                None,
                Arc::new(Mutex::new(SharedCapture::default())),
                None,
            )));
        }
    };
    let stderr = match child.take_stderr() {
        Some(stream) => stream,
        None => {
            return Err(Box::new(finish_failure(
                child,
                BoundedCommandFailureReason::Read(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stderr pipe was not created",
                )),
                None,
                Arc::new(Mutex::new(SharedCapture::default())),
                None,
            )));
        }
    };

    let capture = Arc::new(Mutex::new(SharedCapture::default()));
    let readers = match strategy {
        CaptureStrategy::Buffered {
            maximum_output_bytes,
        } => {
            let stdout_capture = Arc::clone(&capture);
            let stdout_reader = spawn_reader(stdout, move |bytes| {
                let mut shared = stdout_capture.lock().map_err(|_| capture_poisoned())?;
                shared.record(true, bytes, maximum_output_bytes)
            });
            let stderr_capture = Arc::clone(&capture);
            let stderr_reader = spawn_reader(stderr, move |bytes| {
                let mut shared = stderr_capture.lock().map_err(|_| capture_poisoned())?;
                shared.record(false, bytes, maximum_output_bytes)
            });
            ReaderThreads {
                stdout: stdout_reader,
                stderr: stderr_reader,
            }
        }
        CaptureStrategy::StreamedStdout {
            maximum_stdout_bytes,
            maximum_stderr_bytes,
            stdout_sink,
        } => {
            let stdout_reader = spawn_streamed_stdout_reader(
                stdout,
                Arc::clone(&capture),
                maximum_stdout_bytes,
                stdout_sink,
            );
            let stderr_capture = Arc::clone(&capture);
            let stderr_reader = spawn_reader(stderr, move |bytes| {
                let mut shared = stderr_capture.lock().map_err(|_| capture_poisoned())?;
                shared.record(false, bytes, maximum_stderr_bytes)
            });
            ReaderThreads {
                stdout: stdout_reader,
                stderr: stderr_reader,
            }
        }
    };

    let started = Instant::now();
    let mut status = None;
    let mut failure_reason = None;
    loop {
        if cancellation.is_cancelled() {
            failure_reason = Some(BoundedCommandFailureReason::Cancelled);
            break;
        }
        match capture.lock() {
            Ok(shared) if shared.exceeded_limit => {
                failure_reason = Some(BoundedCommandFailureReason::OutputLimit);
                break;
            }
            Ok(_) => {}
            Err(_) => {
                failure_reason = Some(BoundedCommandFailureReason::Read(capture_poisoned()));
                break;
            }
        }
        let readers_finished = readers.are_finished();
        if readers_finished {
            // Keep the process-group leader unreaped until cleanup no longer needs its group ID.
            match child.try_wait() {
                Ok(Some(exit)) => status = Some(exit),
                Ok(None) => {}
                Err(error) => {
                    failure_reason = Some(BoundedCommandFailureReason::Wait(error));
                    break;
                }
            }
        }

        if status.is_some() && readers_finished {
            break;
        }
        if started.elapsed() >= timeout {
            failure_reason = Some(BoundedCommandFailureReason::Timeout);
            break;
        }
        thread::sleep(POLL_INTERVAL.min(timeout.saturating_sub(started.elapsed())));
    }

    if let Some(failure) = failure_reason {
        return Err(Box::new(finish_failure(
            child,
            failure,
            status,
            capture,
            Some(readers),
        )));
    }

    // Join before snapshotting: a reader may have recorded overflow after the loop's last limit check.
    let reader_error = join_readers(readers).err();
    let (snapshot, capture_error) = snapshot_capture(&capture, status, true);
    if let Some(error) = combine_errors(reader_error, capture_error) {
        return Err(Box::new(BoundedCommandFailure {
            reason: BoundedCommandFailureReason::Read(error),
            output: snapshot,
            cleanup_error: None,
            owner: None,
        }));
    }
    if snapshot.exceeded_limit {
        return Err(Box::new(BoundedCommandFailure {
            reason: BoundedCommandFailureReason::OutputLimit,
            output: snapshot,
            cleanup_error: None,
            owner: None,
        }));
    }
    Ok(snapshot)
}

fn spawn_reader<R, Consume>(mut reader: R, mut consume: Consume) -> JoinHandle<io::Result<()>>
where
    R: Read + Send + 'static,
    Consume: FnMut(&[u8]) -> io::Result<()> + Send + 'static,
{
    thread::spawn(move || {
        let mut buffer = [0_u8; READ_BUFFER_BYTES];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(count) => consume(&buffer[..count])?,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    })
}

fn spawn_streamed_stdout_reader<R: Read + Send + 'static>(
    mut reader: R,
    capture: Arc<Mutex<SharedCapture>>,
    maximum_stdout_bytes: usize,
    mut sink: Box<dyn Write + Send>,
) -> JoinHandle<io::Result<()>> {
    thread::spawn(move || {
        let mut buffer = [0_u8; READ_BUFFER_BYTES];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => return sink.flush(),
                Ok(count) => {
                    let retained = {
                        let mut shared = capture.lock().map_err(|_| capture_poisoned())?;
                        shared.record_streamed_stdout(&buffer[..count], maximum_stdout_bytes)?
                    };
                    sink.write_all(&buffer[..retained])?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    })
}

fn finish_failure(
    mut child: OwnedChild,
    reason: BoundedCommandFailureReason,
    mut status: Option<ExitStatus>,
    capture: Arc<Mutex<SharedCapture>>,
    readers: Option<ReaderThreads>,
) -> BoundedCommandFailure {
    // SIGKILL cannot be caught, so a failed group kill is retried rather than
    // leaving a live child whose ownership this function would have to drop.
    let mut cleanup_error = None;
    loop {
        match child.kill_process_group() {
            Ok(()) => break,
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => {
                cleanup_error.get_or_insert(error);
                thread::sleep(POLL_INTERVAL);
            }
        }
    }

    if status.is_none() {
        loop {
            match child.try_wait() {
                Ok(Some(exit)) => {
                    status = Some(exit);
                    break;
                }
                Ok(None) => thread::sleep(POLL_INTERVAL),
                Err(error) => {
                    cleanup_error = combine_errors(cleanup_error, Some(error));
                    break;
                }
            }
        }
    }
    let reaped = status.is_some();
    let owner = if reaped { None } else { Some(child) };

    if let Some(error) = readers.and_then(|reader_threads| join_readers(reader_threads).err()) {
        cleanup_error = combine_errors(cleanup_error, Some(error));
    }
    let (output, capture_error) = snapshot_capture(&capture, status, reaped);
    BoundedCommandFailure {
        reason,
        output,
        cleanup_error: combine_errors(cleanup_error, capture_error),
        owner,
    }
}

fn join_readers(readers: ReaderThreads) -> io::Result<()> {
    let stdout = join_reader(readers.stdout, "stdout");
    let stderr = join_reader(readers.stderr, "stderr");
    match (stdout, stderr) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(stdout_error), Err(stderr_error)) => Err(io::Error::new(
            stdout_error.kind(),
            format!("stdout reader failed: {stdout_error}; stderr reader failed: {stderr_error}"),
        )),
    }
}

fn join_reader(reader: JoinHandle<io::Result<()>>, stream: &'static str) -> io::Result<()> {
    reader
        .join()
        .unwrap_or_else(|_| Err(io::Error::other(ReaderPanicked(stream))))
}

#[derive(Debug)]
struct ReaderPanicked(&'static str);

impl std::fmt::Display for ReaderPanicked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} reader thread panicked", self.0)
    }
}

impl std::error::Error for ReaderPanicked {}

fn snapshot_capture(
    capture: &Mutex<SharedCapture>,
    status: Option<ExitStatus>,
    cleanup_complete: bool,
) -> (BoundedCommandOutput, Option<io::Error>) {
    match capture.lock() {
        Ok(shared) => (shared.output(status, cleanup_complete), None),
        Err(poisoned) => (
            poisoned.into_inner().output(status, false),
            Some(capture_poisoned()),
        ),
    }
}

fn capture_poisoned() -> io::Error {
    io::Error::other("provider output capture lock was poisoned")
}

fn combine_errors(
    primary_error: Option<io::Error>,
    additional_error: Option<io::Error>,
) -> Option<io::Error> {
    match (primary_error, additional_error) {
        (None, None) => None,
        (Some(error), None) | (None, Some(error)) => Some(error),
        (Some(primary), Some(additional)) => Some(io::Error::new(
            primary.kind(),
            format!("{primary}; additional cleanup failure: {additional}"),
        )),
    }
}
