//! Public Electron fuse wire decoding and runtime implications.

use rea_domain::native::electron_fuses::{
    ElectronFuseArtifact, ElectronFuseReport, FuseFormat, FuseSlice, FuseState, FuseWire,
    ImplicationOutcome, ImplicationSubject, InspectElectronFusesInput, fuse_state, implications,
    validate_report,
};

#[test]
fn retains_unknown_version_and_truncated_bytes() {
    let wire = FuseWire::decode(42, &[2, 3, b'r', 255]);
    assert!(!wire.complete, "one declared byte is missing");
    assert_eq!(wire.fuses[0].name, None, "unknown versions have no names");
    assert_eq!(
        wire.fuses[0].state,
        FuseState::Removed,
        "retain removed state"
    );
    assert_eq!(wire.fuses[1].raw_byte, 255, "retain an unknown raw byte");
}

#[test]
fn decodes_version_one_names() {
    let wire = FuseWire::decode(0, &[1, 1, b'1']);
    assert!(wire.complete, "all declared bytes are present");
    assert_eq!(
        wire.fuses[0].name,
        Some("RunAsNode".to_owned()),
        "index zero is RunAsNode"
    );
}

#[test]
fn slice_ending_after_sentinel_reports_no_version() {
    let wire = FuseWire::decode(7, &[]);
    assert_eq!(wire.wire_version, None, "no version byte is present");
    assert_eq!(wire.declared_length, None, "no declared length is present");
    assert!(!wire.complete, "an empty wire is incomplete");
}

#[test]
fn slice_ending_after_version_reports_no_declared_length() {
    let wire = FuseWire::decode(7, &[1]);
    assert_eq!(wire.wire_version, Some(1), "the version byte is retained");
    assert_eq!(wire.declared_length, None, "the declared length is absent");
    assert!(wire.fuses.is_empty(), "no fuse bytes are present");
}

#[test]
fn fuse_bytes_decode_to_three_states_and_unknown() {
    assert_eq!(fuse_state(b'0'), FuseState::Disabled, "0x30 is disabled");
    assert_eq!(fuse_state(b'1'), FuseState::Enabled, "0x31 is enabled");
    assert_eq!(fuse_state(b'r'), FuseState::Removed, "0x72 is removed");
    assert_eq!(
        fuse_state(b'x'),
        FuseState::Unknown,
        "other bytes are unknown"
    );
}

#[test]
fn enabled_run_as_node_and_inspect_arguments_are_honored() {
    let wire = FuseWire::decode(100, &[1, 4, b'1', b'0', b'0', b'1']);
    let derived = implications(2, &wire, true);
    assert!(derived.iter().any(|item| {
        item.subject == ImplicationSubject::ElectronRunAsNode
            && item.outcome == ImplicationOutcome::Honored
            && item.fuse_index == 0
            && item.slice_index == 2
            && item.sentinel_offset == 100
    }));
    assert!(derived.iter().any(|item| {
        item.subject == ImplicationSubject::NodeCliInspectArguments
            && item.outcome == ImplicationOutcome::Honored
    }));
}

#[test]
fn disabled_and_removed_fuses_are_not_honored() {
    let wire = FuseWire::decode(0, &[1, 4, b'0', b'r', b'0', b'0']);
    let derived = implications(0, &wire, true);
    assert_eq!(
        derived.len(),
        2,
        "fuses 3 and 5 are not present in the wire"
    );
    let run_as_node = derived
        .iter()
        .find(|item| item.subject == ImplicationSubject::ElectronRunAsNode)
        .map(|item| item.outcome);
    assert_eq!(run_as_node, Some(ImplicationOutcome::NotHonored));
}

#[test]
fn asar_integrity_is_unknown_when_not_compiled_for_the_container() {
    let wire = FuseWire::decode(0, &[1, 6, b'0', b'0', b'0', b'0', b'1', b'0']);
    let derived = implications(0, &wire, false);
    let integrity = derived
        .iter()
        .find(|item| item.subject == ImplicationSubject::EmbeddedAsarIntegrityValidation)
        .map(|item| item.outcome);
    assert_eq!(
        integrity,
        Some(ImplicationOutcome::Unknown),
        "an observed enabled byte does not establish enforcement outside Mach-O and PE"
    );
}

#[test]
fn unknown_fuse_byte_yields_unknown_outcome() {
    let wire = FuseWire::decode(0, &[1, 1, b'?']);
    let derived = implications(0, &wire, true);
    assert_eq!(derived[0].outcome, ImplicationOutcome::Unknown);
}

#[test]
fn versions_other_than_one_derive_no_implications() {
    let wire = FuseWire::decode(0, &[2, 1, b'1']);
    assert!(
        implications(0, &wire, true).is_empty(),
        "version 2 has no pinned table"
    );
}

#[test]
fn implication_serializes_as_a_derivation() -> Result<(), serde_json::Error> {
    let wire = FuseWire::decode(42, &[1, 1, b'1']);
    let result = serde_json::to_value(implications(0, &wire, true))?;
    assert_eq!(
        result[0],
        serde_json::json!({
            "relationship": "derivation", "slice_index": 0, "sentinel_offset": 42,
            "subject": "electron_run_as_node", "fuse_index": 0, "outcome": "honored"
        }),
        "Evidence must identify the outcome as derived rather than observed"
    );
    Ok(())
}

#[test]
fn missing_sentinel_does_not_imply_disabled_fuses() {
    use rea_domain::native::electron_fuses::{FuseFormat, FuseSlice, describe_findings};
    let slice = FuseSlice::new(0, 0, 4096, None, None, Vec::new());
    let (derived, limitations) = describe_findings(&[slice], FuseFormat::Elf);
    assert!(derived.is_empty(), "no sentinel means no derived outcomes");
    assert!(
        limitations
            .iter()
            .any(|note| note.contains("unknown, not disabled")),
        "missing sentinels must be explicitly qualified"
    );
}

#[test]
fn strict_input_preserves_the_selected_path_and_rejects_unknown_members() {
    let invalid_input = serde_json::json!({"path": "/tmp/electron", "extra": true});
    assert!(InspectElectronFusesInput::parse(Some(&invalid_input)).is_err());
    let valid_input = serde_json::json!({"path": "/tmp/electron"});
    let input = InspectElectronFusesInput::parse(Some(&valid_input)).unwrap();
    assert_eq!(input.path, "/tmp/electron");
}

#[test]
fn report_validation_rejects_a_slice_outside_the_artifact() {
    let report = ElectronFuseReport {
        artifact: ElectronFuseArtifact {
            selected_path: "/tmp/electron".to_owned(),
            resolved_path: "/tmp/electron".to_owned(),
            sha256: rea_domain::digest::Sha256Digest::of(b"image"),
            bytes: 8,
            format: FuseFormat::Elf,
        },
        slices: vec![FuseSlice::new(0, 7, 2, None, None, Vec::new())],
        runtime_implications: Vec::new(),
        limitations: Vec::new(),
    };
    assert!(validate_report(&report).is_err());
}
