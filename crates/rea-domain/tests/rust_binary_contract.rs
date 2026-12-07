//! Contract tests for `inspect_rust_binary` input admission and dependency cycles.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::rust_binary::{InspectRustBinaryInput, RustPackage, cyclic_dependency_indices};
use serde_json::json;

fn package_depending_on(dependencies: Vec<usize>) -> RustPackage {
    RustPackage {
        name: "p".to_owned(),
        version: "1".to_owned(),
        source: "local".to_owned(),
        kind: None,
        dependencies,
        features: None,
        root: false,
    }
}

#[test]
fn absent_architecture_defaults_to_none() {
    let input = InspectRustBinaryInput::parse(Some(&json!({"path": "/tmp/x"})))
        .expect("a path-only input should be admitted");
    assert_eq!(
        input.architecture, None,
        "an absent architecture should stay unselected"
    );
}

#[test]
fn unknown_member_is_rejected() {
    assert!(
        InspectRustBinaryInput::parse(Some(&json!({"path": "/tmp/x", "extra": true}))).is_err(),
        "an unknown input member should be rejected"
    );
}

#[test]
fn unknown_architecture_is_rejected() {
    assert!(
        InspectRustBinaryInput::parse(Some(&json!({"path": "/tmp/x", "architecture": "mips"})))
            .is_err(),
        "an architecture outside the universal Mach-O choices should be rejected"
    );
}

#[test]
fn cycle_members_are_reported_without_their_dependents() {
    let packages = [
        package_depending_on(vec![1]),
        package_depending_on(vec![0]),
        package_depending_on(vec![1]),
    ];
    assert_eq!(
        cyclic_dependency_indices(&packages),
        vec![0, 1],
        "both members of the two-package cycle should be reported but not the package that merely depends on it"
    );
}

#[test]
fn self_edge_is_a_cycle() {
    assert_eq!(
        cyclic_dependency_indices(&[package_depending_on(vec![0])]),
        vec![0],
        "a package depending on itself should be reported as cyclic"
    );
}

#[test]
fn package_without_dependencies_is_not_cyclic() {
    assert_eq!(
        cyclic_dependency_indices(&[package_depending_on(vec![])]),
        Vec::<usize>::new(),
        "a package without dependencies should not be reported as cyclic"
    );
}
