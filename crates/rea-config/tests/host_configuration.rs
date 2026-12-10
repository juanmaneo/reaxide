//! Host-dependent configuration errors through the public `parse_config` API.

#![cfg(unix)]
// Assertions expose the public configuration contract; the non-UTF-8 host path is supplied to a child process with `Command::env`.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::process::Command;

use rea_config::parse_config;

const NON_UNICODE_HOME_CHILD: &str = "REA_CONFIG_NON_UNICODE_HOME_CHILD";

#[test]
fn reports_a_non_unicode_host_home_through_the_public_config_api() {
    if std::env::var_os(NON_UNICODE_HOME_CHILD).is_some() {
        let error = parse_config(&HashMap::new())
            .expect_err("a non-UTF-8 host home should be refused with setting context");
        assert_eq!(
            error.message, "Invalid REA environment configuration",
            "the host-home failure should use the configuration error contract"
        );
        assert_eq!(
            error.settings.len(),
            1,
            "the host-home failure should identify the refused setting"
        );
        assert_eq!(
            error.settings[0].setting, "HOME",
            "a non-UTF-8 host home should identify HOME"
        );
        assert!(
            error.settings[0]
                .constraint
                .contains("not representable as UTF-8"),
            "the host-home constraint should explain the UTF-8 requirement"
        );
        return;
    }

    let test_binary = std::env::current_exe()
        .expect("the current integration-test executable should be available");
    let child = Command::new(test_binary)
        .arg("--exact")
        .arg("reports_a_non_unicode_host_home_through_the_public_config_api")
        .arg("--nocapture")
        .env_clear()
        .env(NON_UNICODE_HOME_CHILD, "1")
        .env("HOME", OsString::from_vec(vec![b'/', 0xff]))
        .output()
        .expect("the host-home test subprocess should start");

    assert!(
        child.status.success(),
        "the child should observe the typed public configuration error; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
}
