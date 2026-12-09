//! Translating SIGINT and SIGTERM into cancellation and conventional exit codes.
//!
//! Upstream reference: `withCommandCancellation` in
//! `upstream:src/cli/commandCancellation.ts`.

use rea_domain::cancellation::CancellationSignal;

/// Exit code after SIGINT.
pub const SIGINT_EXIT_CODE: u8 = 130;
/// Exit code after SIGTERM.
pub const SIGTERM_EXIT_CODE: u8 = 143;

/// Interrupt handlers for one command, removed on drop.
#[derive(Debug)]
pub struct Interrupts {
    signal: CancellationSignal,
    #[cfg(unix)]
    watch: unix::Watch,
}

impl Interrupts {
    /// Cancel `signal()` when the process is interrupted or terminated.
    ///
    /// Install every supported interrupt handler before beginning the command.
    /// A registration failure is returned after any earlier registrations are rolled back.
    pub fn install() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            let watch = unix::Watch::install()?;
            Ok(Self {
                signal: watch.signal(),
                watch,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                signal: CancellationSignal::new(),
            })
        }
    }

    /// The cancellation every interrupt sets.
    pub fn signal(&self) -> &CancellationSignal {
        &self.signal
    }

    /// The conventional exit code of the interrupt received, if any.
    pub fn exit_code(&self) -> Option<u8> {
        #[cfg(unix)]
        {
            self.watch.exit_code()
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use rea_domain::cancellation::CancellationSignal;
    use signal_hook::SigId;
    use signal_hook::consts::{SIGINT, SIGTERM};
    use signal_hook::flag;

    use super::{SIGINT_EXIT_CODE, SIGTERM_EXIT_CODE};

    #[derive(Debug)]
    pub struct Watch {
        cancelled: Arc<AtomicBool>,
        interrupted: Arc<AtomicBool>,
        terminated: Arc<AtomicBool>,
        registrations: Vec<SigId>,
    }

    impl Watch {
        pub fn install() -> std::io::Result<Self> {
            let cancelled = Arc::new(AtomicBool::new(false));
            let interrupted = Arc::new(AtomicBool::new(false));
            let terminated = Arc::new(AtomicBool::new(false));
            let mut registrations = Vec::with_capacity(4);
            for (signal_number, target) in [
                (SIGINT, &cancelled),
                (SIGINT, &interrupted),
                (SIGTERM, &cancelled),
                (SIGTERM, &terminated),
            ] {
                match flag::register(signal_number, Arc::clone(target)) {
                    Ok(registration) => registrations.push(registration),
                    Err(registration_error) => {
                        let mut rollback_failures = Vec::new();
                        for registration in registrations.drain(..) {
                            let registration_id = format!("{registration:?}");
                            if !signal_hook::low_level::unregister(registration) {
                                rollback_failures.push(registration_id);
                            }
                        }
                        if rollback_failures.is_empty() {
                            return Err(registration_error);
                        }
                        return Err(std::io::Error::new(
                            registration_error.kind(),
                            format!(
                                "{registration_error}; failed to roll back signal handler(s): {}",
                                rollback_failures.join(", ")
                            ),
                        ));
                    }
                }
            }
            Ok(Self {
                cancelled,
                interrupted,
                terminated,
                registrations,
            })
        }

        pub fn signal(&self) -> CancellationSignal {
            CancellationSignal::from_flag(Arc::clone(&self.cancelled))
        }

        pub fn exit_code(&self) -> Option<u8> {
            if self.interrupted.load(Ordering::Acquire) {
                Some(SIGINT_EXIT_CODE)
            } else if self.terminated.load(Ordering::Acquire) {
                Some(SIGTERM_EXIT_CODE)
            } else {
                None
            }
        }
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            for registration in self.registrations.drain(..) {
                signal_hook::low_level::unregister(registration);
            }
        }
    }
}
