//! The Hopper launcher `parse_config` chooses when `HOPPER_LAUNCHER_PATH` is
//! unset, observed through real files under a temporary home directory.
//!
//! Discovery probes fixed system locations, so expected paths account for any
//! executable Hopper already installed there.
// Tests assert by panicking.
#![cfg(any(target_os = "linux", target_os = "macos"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use rea_config::parse_config;

/// The launcher locations discovery probes on one platform.
struct Layout {
    /// Probed before the user location; it is also the fallback.
    first_system: &'static str,
    /// The user location, relative to the home directory.
    user_relative: &'static str,
    /// Probed after the user location.
    later_system: &'static [&'static str],
}

const LINUX: Layout = Layout {
    first_system: "/opt/hopper/bin/Hopper",
    user_relative: ".local/share/rea/hopper/bin/Hopper",
    later_system: &["/opt/hopper-v4/bin/hopper", "/usr/bin/hopper"],
};

const MACOS: Layout = Layout {
    first_system: "/Applications/Hopper Disassembler.app/Contents/MacOS/hopper",
    user_relative: "Applications/Hopper Disassembler.app/Contents/MacOS/hopper",
    later_system: &[],
};

const LAYOUT: Layout = if cfg!(target_os = "macos") {
    MACOS
} else {
    LINUX
};

fn first_executable_system_launcher() -> Option<&'static str> {
    std::iter::once(LAYOUT.first_system)
        .chain(LAYOUT.later_system.iter().copied())
        .find(|path| {
            fs::metadata(path).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        })
}

fn expected_home_launcher(home_launcher: &Path) -> String {
    first_executable_system_launcher()
        .map_or_else(|| text_of(home_launcher).to_owned(), str::to_owned)
}

fn expected_fallback_launcher() -> String {
    first_executable_system_launcher()
        .unwrap_or(LAYOUT.first_system)
        .to_owned()
}

fn text_of(path: &Path) -> &str {
    path.to_str().expect("a temporary path should be UTF-8")
}

/// The user launcher location under `home`, with its directories created.
fn candidate_in(home: &Path) -> PathBuf {
    let candidate = home.join(LAYOUT.user_relative);
    let parent = candidate
        .parent()
        .expect("the user launcher location should have a parent directory");
    fs::create_dir_all(parent).expect("the launcher's directories should be created");
    candidate
}

fn write_launcher(path: &Path, mode: u32) {
    fs::write(path, b"#!/bin/sh\n").expect("the launcher file should be written");
    fs::set_permissions(path, Permissions::from_mode(mode))
        .expect("the launcher's permissions should be set");
}

/// The launcher `parse_config` selects for `pairs`, which never set
/// `HOPPER_LAUNCHER_PATH`.
fn chosen_launcher(pairs: &[(&str, &str)]) -> String {
    let values: HashMap<String, String> = pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    parse_config(&values)
        .expect("the configuration should be admitted")
        .hopper_launcher_path
}

fn temporary_home() -> tempfile::TempDir {
    tempfile::tempdir().expect("a temporary home directory should be created")
}

#[test]
fn an_executable_launcher_under_home_is_chosen() {
    let home = temporary_home();
    let launcher = candidate_in(home.path());
    write_launcher(&launcher, 0o755);

    assert_eq!(
        chosen_launcher(&[("HOME", text_of(home.path()))]),
        expected_home_launcher(&launcher),
        "the executable launcher under HOME should be chosen unless a system launcher precedes it"
    );
}

#[test]
fn a_home_with_a_trailing_separator_does_not_double_it() {
    let home = temporary_home();
    let launcher = candidate_in(home.path());
    write_launcher(&launcher, 0o755);
    let home_with_separator = format!("{}/", text_of(home.path()));

    assert_eq!(
        chosen_launcher(&[("HOME", &home_with_separator)]),
        expected_home_launcher(&launcher),
        "the launcher path should have one separator after HOME unless a system launcher precedes it"
    );
}

#[test]
fn userprofile_is_used_when_home_is_absent() {
    let profile = temporary_home();
    let launcher = candidate_in(profile.path());
    write_launcher(&launcher, 0o755);

    assert_eq!(
        chosen_launcher(&[("USERPROFILE", text_of(profile.path()))]),
        expected_home_launcher(&launcher),
        "the launcher under USERPROFILE should be chosen when HOME is absent unless a system launcher precedes it"
    );
}

#[test]
fn userprofile_is_used_when_home_is_empty() {
    let profile = temporary_home();
    let launcher = candidate_in(profile.path());
    write_launcher(&launcher, 0o755);

    assert_eq!(
        chosen_launcher(&[("HOME", ""), ("USERPROFILE", text_of(profile.path()))]),
        expected_home_launcher(&launcher),
        "the launcher under USERPROFILE should be chosen when HOME is empty unless a system launcher precedes it"
    );
}

#[test]
fn home_is_preferred_over_userprofile() {
    let home = temporary_home();
    let home_launcher = candidate_in(home.path());
    write_launcher(&home_launcher, 0o755);
    let profile = temporary_home();
    let profile_launcher = candidate_in(profile.path());
    write_launcher(&profile_launcher, 0o755);

    assert_eq!(
        chosen_launcher(&[
            ("HOME", text_of(home.path())),
            ("USERPROFILE", text_of(profile.path())),
        ]),
        expected_home_launcher(&home_launcher),
        "the launcher under HOME should win over USERPROFILE unless a system launcher precedes it"
    );
}

#[test]
fn a_symlink_to_an_executable_file_is_chosen() {
    let home = temporary_home();
    let target = home.path().join("real-launcher");
    write_launcher(&target, 0o755);
    let launcher = candidate_in(home.path());
    symlink(&target, &launcher).expect("the launcher symlink should be created");

    assert_eq!(
        chosen_launcher(&[("HOME", text_of(home.path()))]),
        expected_home_launcher(&launcher),
        "a symlink to an executable file should count unless a system launcher precedes it"
    );
}

#[test]
fn a_launcher_without_an_execute_bit_is_not_chosen() {
    let home = temporary_home();
    let launcher = candidate_in(home.path());
    write_launcher(&launcher, 0o644);

    assert_eq!(
        chosen_launcher(&[("HOME", text_of(home.path()))]),
        expected_fallback_launcher(),
        "a non-executable file should fall back to the first executable system launcher"
    );
}

#[test]
fn a_directory_at_the_launcher_location_is_not_chosen() {
    let home = temporary_home();
    let launcher = candidate_in(home.path());
    fs::create_dir(&launcher).expect("a directory should be created at the launcher location");

    assert_eq!(
        chosen_launcher(&[("HOME", text_of(home.path()))]),
        expected_fallback_launcher(),
        "a directory should fall back to the first executable system launcher"
    );
}

#[test]
fn a_missing_launcher_falls_back_to_the_managed_launcher() {
    let home = temporary_home();

    assert_eq!(
        chosen_launcher(&[("HOME", text_of(home.path()))]),
        expected_fallback_launcher(),
        "with no user launcher, the first executable system launcher or managed fallback should be returned"
    );
}
