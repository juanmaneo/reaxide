//! The cargo commands each `xtask` task runs. `CARGO` points at a recording
//! stand-in, so the tasks run for real without starting any cargo work.
// Tests assert by panicking.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::{Mutex, PoisonError};

/// Appends one `<RUSTDOCFLAGS><TAB><arguments>` line per invocation.
const RECORDING_CARGO: &str = r#"#!/bin/sh
printf '%s\t%s\n' "$RUSTDOCFLAGS" "$*" >> "$XTASK_TEST_CARGO_LOG"
"#;

/// Writing an executable and then running it while another thread forks can
/// fail with ETXTBSY, because the child inherits the still-open write
/// descriptor until it execs. Every run therefore holds this lock from writing
/// the stand-in until `xtask` exits.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

struct Invocation {
    rustdocflags: String,
    arguments: String,
}

struct Run {
    stderr: String,
    invocations: Vec<Invocation>,
}

impl Run {
    fn commands(&self) -> Vec<&str> {
        self.invocations
            .iter()
            .map(|invocation| invocation.arguments.as_str())
            .collect()
    }

    fn rustdocflags(&self) -> Vec<&str> {
        self.invocations
            .iter()
            .map(|invocation| invocation.rustdocflags.as_str())
            .collect()
    }
}

/// Run `xtask` with `arguments` and a `RUSTDOCFLAGS` of `inherited_rustdocflags`
/// (unset when `None`), requiring it to succeed.
fn run_xtask(arguments: &[&str], inherited_rustdocflags: Option<&str>) -> Run {
    let directory = tempfile::tempdir().expect("a temporary directory should be created");
    let cargo = directory.path().join("cargo");
    let log = directory.path().join("invocations.log");

    // A poisoned lock only means another test panicked, which that test reports.
    let spawn_guard = SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    fs::write(&cargo, RECORDING_CARGO).expect("the recording cargo should be written");
    fs::set_permissions(&cargo, Permissions::from_mode(0o755))
        .expect("the recording cargo should become executable");
    fs::write(&log, "").expect("the invocation log should be created");

    let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
    command
        .args(arguments)
        .env("CARGO", &cargo)
        .env("XTASK_TEST_CARGO_LOG", &log)
        .env_remove("RUSTDOCFLAGS");
    if let Some(flags) = inherited_rustdocflags {
        command.env("RUSTDOCFLAGS", flags);
    }
    let output = command.output().expect("the xtask executable should start");
    drop(spawn_guard);

    let stderr = String::from_utf8(output.stderr).expect("stderr should be UTF-8");
    assert!(
        output.status.success(),
        "xtask {arguments:?} should succeed; stderr: {stderr}"
    );
    let recorded = fs::read_to_string(&log).expect("the invocation log should be readable");
    let invocations = recorded
        .lines()
        .map(|line| {
            let (rustdocflags, command_arguments) = line
                .split_once('\t')
                .expect("each recorded line should hold flags and arguments");
            Invocation {
                rustdocflags: rustdocflags.to_owned(),
                arguments: command_arguments.to_owned(),
            }
        })
        .collect();
    Run {
        stderr,
        invocations,
    }
}

fn commands_of(arguments: &[&str]) -> Vec<String> {
    run_xtask(arguments, None)
        .commands()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn check_type_checks_every_workspace_target() {
    assert_eq!(
        commands_of(&["check"]),
        ["check --workspace --all-targets"],
        "check should run one workspace-wide cargo check over all targets"
    );
}

#[test]
fn fmt_formats_the_workspace() {
    assert_eq!(
        commands_of(&["fmt"]),
        ["fmt --all"],
        "fmt should format every workspace package"
    );
}

#[test]
fn fmt_forwards_the_check_flag() {
    assert_eq!(
        commands_of(&["fmt", "--check"]),
        ["fmt --all --check"],
        "fmt --check should only verify formatting"
    );
}

#[test]
fn test_runs_the_workspace_tests() {
    assert_eq!(
        commands_of(&["test"]),
        ["test --workspace"],
        "test should run the whole workspace's tests"
    );
}

#[test]
fn coverage_checks_for_llvm_cov_before_running_it() {
    assert_eq!(
        commands_of(&["coverage"]),
        ["llvm-cov --version", "llvm-cov --workspace"],
        "coverage should probe cargo-llvm-cov, then run it over the workspace"
    );
}

#[test]
fn doc_builds_workspace_documentation_without_dependencies() {
    assert_eq!(
        commands_of(&["doc"]),
        ["doc --workspace --no-deps"],
        "doc should document only workspace packages"
    );
}

#[test]
fn clippy_denies_warnings_over_the_whole_workspace() {
    assert_eq!(
        commands_of(&["clippy"]),
        ["clippy --workspace --all-targets -- -D warnings"],
        "clippy should lint every workspace target, denying warnings"
    );
}

#[test]
fn clippy_forwards_arguments_after_the_separator_to_the_linter_after_the_deny() {
    assert_eq!(
        commands_of(&["clippy", "-p", "xtask", "--", "-W", "clippy::pedantic"]),
        ["clippy --all-targets -p xtask -- -D warnings -W clippy::pedantic"],
        "arguments before `--` should go to cargo and those after it to the linter, after `-D warnings`"
    );
}

#[test]
fn task_arguments_are_forwarded_to_cargo() {
    assert_eq!(
        commands_of(&["test", "-p", "xtask", "--", "--nocapture"]),
        ["test -p xtask -- --nocapture"],
        "arguments after the task name should reach cargo unchanged"
    );
}

#[test]
fn a_separate_package_flag_replaces_the_workspace_scope() {
    assert_eq!(
        commands_of(&["test", "-p", "rea-domain"]),
        ["test -p rea-domain"],
        "`-p NAME` should replace `--workspace`"
    );
}

#[test]
fn an_attached_package_flag_replaces_the_workspace_scope() {
    assert_eq!(
        commands_of(&["test", "-prea-domain"]),
        ["test -prea-domain"],
        "`-pNAME` should replace `--workspace`"
    );
}

#[test]
fn a_long_package_flag_replaces_the_workspace_scope() {
    assert_eq!(
        commands_of(&["test", "--package=rea-domain"]),
        ["test --package=rea-domain"],
        "`--package=NAME` should replace `--workspace`"
    );
}

#[test]
fn a_package_flag_after_the_separator_does_not_replace_the_workspace_scope() {
    assert_eq!(
        commands_of(&["test", "digest", "--", "-p"]),
        ["test --workspace digest -- -p"],
        "`-p` after `--` belongs to the test harness, not to cargo"
    );
}

#[test]
fn a_package_flag_replaces_the_workspace_scope_for_check_too() {
    assert_eq!(
        commands_of(&["check", "-p", "xtask"]),
        ["check --all-targets -p xtask"],
        "`-p NAME` should replace `--workspace` for check as well"
    );
}

#[test]
fn ci_runs_the_read_only_gates_in_order() {
    assert_eq!(
        commands_of(&["ci"]),
        [
            "fmt --all --check",
            "clippy --workspace --all-targets -- -D warnings",
            "test --workspace",
            "doc --workspace --no-deps",
        ],
        "ci should check formatting, lint, test, then document"
    );
}

#[test]
fn ci_denies_rustdoc_warnings_only_for_its_doc_step() {
    let run = run_xtask(&["ci"], None);

    assert_eq!(
        run.rustdocflags(),
        ["", "", "", "-D warnings"],
        "only the last ci step, the documentation build, should set RUSTDOCFLAGS"
    );
}

#[test]
fn doc_denies_rustdoc_warnings() {
    let run = run_xtask(&["doc"], None);

    assert_eq!(
        run.rustdocflags(),
        ["-D warnings"],
        "doc should run cargo with RUSTDOCFLAGS denying warnings"
    );
}

#[test]
fn doc_appends_to_rustdoc_flags_the_caller_already_set() {
    let run = run_xtask(&["doc"], Some("--cfg docsrs"));

    assert_eq!(
        run.rustdocflags(),
        ["--cfg docsrs -D warnings"],
        "the caller's RUSTDOCFLAGS should be kept and followed by `-D warnings`"
    );
}

#[test]
fn tasks_other_than_doc_leave_rustdoc_flags_alone() {
    let run = run_xtask(&["test"], None);

    assert_eq!(run.rustdocflags(), [""], "test should not set RUSTDOCFLAGS");
}

#[test]
fn each_cargo_command_is_echoed_on_stderr_before_it_runs() {
    let run = run_xtask(&["test", "-p", "xtask"], None);

    assert!(
        run.stderr
            .lines()
            .any(|line| line == "$ cargo test -p xtask"),
        "stderr should echo the command line; stderr: {}",
        run.stderr
    );
}
