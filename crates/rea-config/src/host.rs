//! Host facts behind configuration defaults: the caller's home directory and
//! the Hopper launcher probed when `HOPPER_LAUNCHER_PATH` is unset.
//!
//! Mirrors upstream `src/config/homeDirectory.ts`, `application/HopperLauncherDiscovery.ts`,
//! `application/LinuxHopper.ts`, and `application/MacHopperPaths.ts`. Probing of
//! renamed `Hopper*.app` bundles is not ported.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const MAC_HOPPER_SYSTEM_LAUNCHER: &str =
    "/Applications/Hopper Disassembler.app/Contents/MacOS/hopper";
const REA_MANAGED_LINUX_HOPPER_LAUNCHER: &str = "/opt/hopper/bin/Hopper";

/// The caller's home directory: `HOME`, then `USERPROFILE`, then the host
/// account. Empty when no home is known; an unrepresentable host path is returned
/// as the error value.
pub(crate) fn home_directory(values: &HashMap<String, String>) -> Result<String, OsString> {
    if let Some(selected_home) = ["HOME", "USERPROFILE"]
        .into_iter()
        .find_map(|key| values.get(key).filter(|value| !value.is_empty()).cloned())
    {
        return Ok(selected_home);
    }
    home_directory_path(std::env::home_dir())
}

fn home_directory_path(home: Option<PathBuf>) -> Result<String, OsString> {
    match home {
        Some(path) => path.into_os_string().into_string(),
        None => Ok(String::new()),
    }
}

/// The first launcher candidate for `platform` that `is_executable` accepts,
/// else the platform fallback. `platform` is `std::env::consts::OS`.
///
/// # Errors
/// Returns metadata-probe failures other than a missing candidate.
pub(crate) fn default_hopper_launcher_path(
    platform: &str,
    home: &str,
    mut is_executable: impl FnMut(&Path) -> std::io::Result<bool>,
) -> std::io::Result<String> {
    let (candidates, fallback) = match platform {
        "linux" => (linux_candidates(home), REA_MANAGED_LINUX_HOPPER_LAUNCHER),
        "macos" => (macos_candidates(home), MAC_HOPPER_SYSTEM_LAUNCHER),
        _ => (Vec::new(), MAC_HOPPER_SYSTEM_LAUNCHER),
    };
    for candidate in candidates {
        if is_executable(Path::new(&candidate))? {
            return Ok(candidate);
        }
    }
    Ok(fallback.to_owned())
}

fn linux_candidates(home: &str) -> Vec<String> {
    let mut candidates = vec![REA_MANAGED_LINUX_HOPPER_LAUNCHER.to_owned()];
    candidates.extend(user_candidate(home, ".local/share/rea/hopper/bin/Hopper"));
    candidates.extend(["/opt/hopper-v4/bin/hopper", "/usr/bin/hopper"].map(str::to_owned));
    candidates
}

fn macos_candidates(home: &str) -> Vec<String> {
    let mut candidates = vec![MAC_HOPPER_SYSTEM_LAUNCHER.to_owned()];
    candidates.extend(user_candidate(
        home,
        "Applications/Hopper Disassembler.app/Contents/MacOS/hopper",
    ));
    candidates
}

/// A home-relative candidate, or none when no home is known: a relative probe
/// would resolve against the working directory.
fn user_candidate(home: &str, relative: &str) -> Option<String> {
    (!home.is_empty()).then(|| {
        if home.ends_with('/') {
            format!("{home}{relative}")
        } else {
            format!("{home}/{relative}")
        }
    })
}

/// Whether `path` is a regular file with an execute bit set, following
/// symlinks. This approximates `access(X_OK)`, which also checks whether the
/// current user may execute the file; that check needs `libc`, which this
/// crate does not use.
#[cfg(unix)]
pub(crate) fn is_executable_file(path: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;

    match std::fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_file() && metadata.permissions().mode() & 0o111 != 0),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Launcher discovery targets Linux and macOS; other hosts never probe.
#[cfg(not(unix))]
pub(crate) fn is_executable_file(_path: &Path) -> std::io::Result<bool> {
    Ok(false)
}
