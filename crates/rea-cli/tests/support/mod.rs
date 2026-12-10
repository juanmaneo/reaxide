//! Shared fixtures for integration tests that execute generated scripts.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Create an executable script that this process never held open for writing.
///
/// Linux refuses `exec` with ETXTBSY while any process holds a writable
/// descriptor to the file. A forking test thread inherits another thread's
/// open write descriptor until its own `exec`, so writing the script in this
/// process races with concurrent spawns. A `cp` child writes the final file
/// and exits, so no writable descriptor to it ever exists in this process.
///
/// # Errors
/// Returns an error if staging, copying or `chmod` fails; `cp` stderr is retained.
pub fn executable(
    directory: &Path,
    name: &str,
    script: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let staged = directory.join(format!("{name}.staged"));
    let path = directory.join(name);
    fs::write(&staged, script)?;
    let copy = Command::new("cp").arg(&staged).arg(&path).output()?;
    if !copy.status.success() {
        return Err(format!(
            "cp {} {} failed with {}: {}",
            staged.display(),
            path.display(),
            copy.status,
            String::from_utf8_lossy(&copy.stderr)
        )
        .into());
    }
    let mut permissions = fs::metadata(&path)?.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&path, permissions)?;
    Ok(path)
}
