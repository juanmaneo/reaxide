//! Making caller-selected paths absolute without changing which file they name.
// Tests assert by panicking.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;

use rea_filesystem::{RelativeWorkingDirectory, absolute_caller_path};

const WORKING_DIRECTORY: &str = "/work/dir";

fn resolve(path: &str) -> String {
    absolute_caller_path(path, || Some(WORKING_DIRECTORY.to_owned()))
        .expect("the path should resolve against the absolute working directory")
}

#[test]
fn removes_interior_dot_segments_and_repeated_separators() {
    assert_eq!(
        resolve("/a//b/./c"),
        "/a/b/c",
        "repeated separators and interior `.` segments should be removed"
    );
}

#[test]
fn the_root_stays_the_root() {
    assert_eq!(resolve("/"), "/", "`/` should stay `/`");
    assert_eq!(resolve("/./"), "/", "`/./` should collapse to `/`");
}

#[test]
fn keeps_an_interior_parent_segment_for_the_filesystem_to_resolve() {
    assert_eq!(
        resolve("/link/../file"),
        "/link/../file",
        "`..` after a possible symlink should not be resolved lexically"
    );
}

#[test]
fn keeps_a_leading_parent_segment_of_a_relative_path_after_the_working_directory() {
    assert_eq!(
        resolve("../up"),
        "/work/dir/../up",
        "`..` should be kept and joined to the working directory"
    );
}

#[test]
fn a_trailing_separator_keeps_its_directory_requirement() {
    assert_eq!(resolve("/a/b/"), "/a/b/", "one trailing `/` should be kept");
}

#[test]
fn a_trailing_dot_segment_keeps_its_directory_requirement_as_a_separator() {
    assert_eq!(
        resolve("/a/b/."),
        "/a/b/",
        "a trailing `/.` should become one trailing `/`"
    );
}

#[test]
fn repeated_trailing_separators_collapse_to_one() {
    assert_eq!(
        resolve("/a/b//"),
        "/a/b/",
        "repeated trailing separators should collapse to one"
    );
}

#[test]
fn a_trailing_separator_after_a_dot_segment_collapses_to_one() {
    assert_eq!(
        resolve("/a/b/./"),
        "/a/b/",
        "`/./` at the end should collapse to one trailing `/`"
    );
}

#[test]
fn resolves_a_bare_relative_name_against_the_working_directory() {
    assert_eq!(
        resolve("unsigned"),
        "/work/dir/unsigned",
        "a bare name should be joined to the working directory"
    );
}

#[test]
fn resolves_a_dotted_relative_path_against_the_working_directory() {
    assert_eq!(
        resolve("./x/./y"),
        "/work/dir/x/y",
        "`.` segments should be removed from a relative path"
    );
}

#[test]
fn a_relative_path_keeps_its_trailing_directory_requirement() {
    assert_eq!(
        resolve("x/"),
        "/work/dir/x/",
        "a relative path ending in `/` should keep one trailing `/`"
    );
}

#[test]
fn a_working_directory_with_a_trailing_separator_is_not_doubled() {
    assert_eq!(
        absolute_caller_path("x", || Some("/work/dir/".to_owned()))
            .expect("the path should resolve against the absolute working directory"),
        "/work/dir/x",
        "a trailing `/` on the working directory should not be doubled"
    );
}

#[test]
fn an_absolute_path_never_consults_the_working_directory() {
    let consulted = Cell::new(false);

    let resolved = absolute_caller_path("/a", || {
        consulted.set(true);
        None
    });

    assert_eq!(
        resolved,
        Ok("/a".to_owned()),
        "an absolute path should resolve without a working directory"
    );
    assert!(
        !consulted.get(),
        "the working directory should not be consulted for an absolute path"
    );
}

#[test]
fn refuses_a_relative_path_when_no_working_directory_is_known() {
    assert_eq!(
        absolute_caller_path("x", || None),
        Err(RelativeWorkingDirectory),
        "a relative path without a working directory should be refused"
    );
}

#[test]
fn refuses_a_relative_path_when_the_working_directory_is_relative() {
    assert_eq!(
        absolute_caller_path("x", || Some("relative".to_owned())),
        Err(RelativeWorkingDirectory),
        "a relative working directory should be refused"
    );
}
