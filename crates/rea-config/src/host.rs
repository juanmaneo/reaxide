//! Host facts behind configuration defaults: the caller's home directory and
//! the Hopper launcher probed when `HOPPER_LAUNCHER_PATH` is unset.
//!
//! Mirrors upstream `src/config/homeDirectory.ts`, `application/HopperLauncherDiscovery.ts`,
//! `application/LinuxHopper.ts`, and `application/MacHopperPaths.ts`. Probing of
//! renamed `Hopper*.app` bundles is not ported.

use std::collections::HashMap;
use std::path::Path;

const MAC_HOPPER_SYSTEM_LAUNCHER: &str =
    "/Applications/Hopper Disassembler.app/Contents/MacOS/hopper";
const REA_MANAGED_LINUX_HOPPER_LAUNCHER: &str = "/opt/hopper/bin/Hopper";

/// The caller's home directory: `HOME`, then `USERPROFILE`, then the host
/// account. Empty when no home is known.
pub(crate) fn home_directory(values: &HashMap<String, String>) -> String {
    ["HOME", "USERPROFILE"]
        .into_iter()
        .find_map(|key| values.get(key).filter(|value| !value.is_empty()).cloned())
        .or_else(|| std::env::home_dir()?.into_os_string().into_string().ok())
        .unwrap_or_default()
}

/// The first launcher candidate for `platform` that `is_executable` accepts,
/// else the platform fallback. `platform` is `std::env::consts::OS`.
pub(crate) fn default_hopper_launcher_path(
    platform: &str,
    home: &str,
    mut is_executable: impl FnMut(&Path) -> bool,
) -> String {
    let (candidates, fallback) = match platform {
        "linux" => (linux_candidates(home), REA_MANAGED_LINUX_HOPPER_LAUNCHER),
        "macos" => (macos_candidates(home), MAC_HOPPER_SYSTEM_LAUNCHER),
        _ => (Vec::new(), MAC_HOPPER_SYSTEM_LAUNCHER),
    };
    candidates
        .into_iter()
        .find(|candidate| is_executable(Path::new(candidate)))
        .unwrap_or_else(|| fallback.to_owned())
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
pub(crate) fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

/// Launcher discovery targets Linux and macOS; other hosts never probe.
#[cfg(not(unix))]
pub(crate) fn is_executable_file(_path: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run the probe with `executable` as the only executable paths, returning
    /// the chosen launcher and every path probed in order.
    fn probe(platform: &str, home: &str, executable: &[&str]) -> (String, Vec<String>) {
        let mut probed = Vec::new();
        let launcher = default_hopper_launcher_path(platform, home, |path| {
            probed.push(path.display().to_string());
            executable.iter().any(|known| Path::new(known) == path)
        });
        (launcher, probed)
    }

    #[test]
    fn linux_stops_probing_at_the_first_executable_candidate() {
        let (launcher, probed) = probe(
            "linux",
            "/home/rea",
            &[
                "/home/rea/.local/share/rea/hopper/bin/Hopper",
                "/usr/bin/hopper",
            ],
        );

        assert_eq!(launcher, "/home/rea/.local/share/rea/hopper/bin/Hopper");
        assert_eq!(
            probed,
            [
                "/opt/hopper/bin/Hopper",
                "/home/rea/.local/share/rea/hopper/bin/Hopper",
            ]
        );
    }

    #[test]
    fn linux_probes_system_launchers_after_user_candidate() {
        let (launcher, probed) = probe("linux", "/home/rea", &["/usr/bin/hopper"]);

        assert_eq!(launcher, "/usr/bin/hopper");
        assert_eq!(
            probed,
            [
                "/opt/hopper/bin/Hopper",
                "/home/rea/.local/share/rea/hopper/bin/Hopper",
                "/opt/hopper-v4/bin/hopper",
                "/usr/bin/hopper",
            ]
        );
    }

    #[test]
    fn linux_falls_back_to_the_managed_launcher_when_none_is_executable() {
        let (launcher, probed) = probe("linux", "/home/rea", &[]);

        assert_eq!(launcher, "/opt/hopper/bin/Hopper");
        assert_eq!(probed.len(), 4);
    }

    #[test]
    fn linux_user_candidate_does_not_double_a_trailing_separator() {
        let (_, probed) = probe("linux", "/home/rea/", &[]);

        assert!(probed.contains(&"/home/rea/.local/share/rea/hopper/bin/Hopper".to_owned()));
    }

    #[test]
    fn linux_skips_the_user_candidate_when_no_home_is_known() {
        let (launcher, probed) = probe("linux", "", &[]);

        assert_eq!(launcher, "/opt/hopper/bin/Hopper");
        assert_eq!(
            probed,
            [
                "/opt/hopper/bin/Hopper",
                "/opt/hopper-v4/bin/hopper",
                "/usr/bin/hopper",
            ]
        );
    }

    #[test]
    fn macos_probes_system_then_user_application() {
        let (launcher, probed) = probe(
            "macos",
            "/Users/rea",
            &["/Users/rea/Applications/Hopper Disassembler.app/Contents/MacOS/hopper"],
        );

        assert_eq!(
            launcher,
            "/Users/rea/Applications/Hopper Disassembler.app/Contents/MacOS/hopper"
        );
        assert_eq!(
            probed,
            [
                MAC_HOPPER_SYSTEM_LAUNCHER,
                "/Users/rea/Applications/Hopper Disassembler.app/Contents/MacOS/hopper",
            ]
        );
    }

    #[test]
    fn other_platforms_probe_nothing_and_fall_back_to_the_macos_launcher() {
        let (launcher, probed) = probe("freebsd", "/home/rea", &[]);

        assert_eq!(launcher, MAC_HOPPER_SYSTEM_LAUNCHER);
        assert!(probed.is_empty());
    }

    #[test]
    fn home_prefers_home_then_userprofile() {
        let profile_only = HashMap::from([("USERPROFILE".to_owned(), "/profile".to_owned())]);
        let both = HashMap::from([
            ("HOME".to_owned(), "/home/rea".to_owned()),
            ("USERPROFILE".to_owned(), "/profile".to_owned()),
        ]);
        let empty_home = HashMap::from([
            ("HOME".to_owned(), String::new()),
            ("USERPROFILE".to_owned(), "/profile".to_owned()),
        ]);

        assert_eq!(home_directory(&profile_only), "/profile");
        assert_eq!(home_directory(&both), "/home/rea");
        assert_eq!(home_directory(&empty_home), "/profile");
    }

    #[cfg(unix)]
    #[test]
    fn executable_probe_accepts_a_running_binary_and_refuses_non_files() {
        let running = std::env::current_exe().expect("the test binary has a path");

        assert!(is_executable_file(&running));
        assert!(!is_executable_file(Path::new("/")));
        assert!(!is_executable_file(Path::new("/nonexistent/rea-hopper")));
    }
}
