//! Contract tests for Evidence admission, identity, verification, and wire shape.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::digest::Sha256Digest;
use rea_domain::evidence::{
    BinaryArchitecture, Evidence, EvidenceError, EvidenceObservation, EvidenceProvider,
    EvidenceSubjectTarget, SUBJECT_UNAVAILABLE_LIMITATION, SubjectFormat,
};
use serde_json::{Map, Value, json};

fn provider() -> EvidenceProvider {
    EvidenceProvider {
        id: "rea-test".to_owned(),
        name: "REA test".to_owned(),
        version: None,
    }
}

fn target(path: &str) -> EvidenceSubjectTarget {
    EvidenceSubjectTarget {
        path: path.to_owned(),
        sha256: Sha256Digest::of(b"artifact"),
        format: SubjectFormat::Elf,
        architecture: Some(BinaryArchitecture::X86_64),
    }
}

fn observation() -> EvidenceObservation {
    let mut parameters = Map::new();
    parameters.insert("path".to_owned(), json!("/a/program"));
    EvidenceObservation::new("inspect_fixture", parameters, json!({"answer": 42}))
}

fn program_evidence() -> Evidence {
    Evidence::create(Some(&target("/a/program")), &provider(), observation())
        .expect("evidence for a valid target should be created")
}

fn member_names(value: &Value) -> Vec<&str> {
    value
        .as_object()
        .expect("the value should be a JSON object")
        .keys()
        .map(String::as_str)
        .collect()
}

#[test]
fn identity_excludes_display_paths() {
    let first = program_evidence();
    let second = Evidence::create(Some(&target("/b/renamed")), &provider(), observation())
        .expect("evidence for a renamed target should be created");
    assert_eq!(
        first.evidence_id, second.evidence_id,
        "evidence identity should not depend on the selected path"
    );
}

#[test]
fn subject_name_is_the_final_path_component() {
    let evidence = Evidence::create(Some(&target("/b/renamed")), &provider(), observation())
        .expect("evidence for a renamed target should be created");
    assert_eq!(
        evidence
            .subject
            .as_ref()
            .expect("a target should produce a subject")
            .name,
        "renamed",
        "the subject name should be the final path component"
    );
}

#[test]
fn binding_caller_input_path_keeps_identity() {
    let evidence = program_evidence();
    let bound = evidence
        .clone()
        .with_caller_input_path("program")
        .expect("a path without NUL should bind");
    assert_eq!(
        bound.evidence_id, evidence.evidence_id,
        "binding the caller input path should not change evidence identity"
    );
}

#[test]
fn record_with_bound_caller_input_path_verifies() {
    let bound = program_evidence()
        .with_caller_input_path("program")
        .expect("a path without NUL should bind");
    bound
        .verify()
        .expect("a record with a bound caller input path should still verify");
}

#[test]
fn caller_input_path_with_nul_is_rejected() {
    assert_eq!(
        program_evidence()
            .with_caller_input_path("pro\0gram")
            .map(|evidence| evidence.evidence_id),
        Err(EvidenceError::NulInPath),
        "a caller input path containing NUL should be rejected"
    );
}

#[test]
fn tampered_content_fails_verification() {
    let mut evidence = program_evidence();
    evidence.normalized_result = json!({"answer": 43});
    assert_eq!(
        evidence.verify(),
        Err(EvidenceError::IdentityMismatch),
        "a record whose content changed should fail identity verification"
    );
}

#[test]
fn missing_subject_records_a_limitation() {
    let evidence = Evidence::create(None, &provider(), observation())
        .expect("evidence without a target should be created");
    assert_eq!(
        evidence.limitations,
        [SUBJECT_UNAVAILABLE_LIMITATION],
        "an observation without a target should record that the subject is unavailable"
    );
}

#[test]
fn serialized_member_order_matches_upstream() {
    let evidence = program_evidence()
        .with_caller_input_path("program")
        .expect("a path without NUL should bind");
    let value = serde_json::to_value(&evidence).expect("evidence should serialize");
    assert_eq!(
        member_names(&value),
        [
            "evidence_id",
            "subject",
            "provider",
            "analysis_profile",
            "predicate_type",
            "operation",
            "parameters",
            "raw_result",
            "normalized_result",
            "confidence",
            "authority",
            "environment",
            "limitations",
            "relationship_coverage",
            "locations",
            "evidence_links",
            "caller_input_path",
        ],
        "evidence members should serialize in upstream order"
    );
}

#[test]
fn serialized_subject_member_order_matches_upstream() {
    let value = serde_json::to_value(program_evidence()).expect("evidence should serialize");
    assert_eq!(
        member_names(&value["subject"]),
        ["name", "digest", "local_path", "format", "architecture"],
        "subject members should serialize in upstream order"
    );
}

#[test]
fn deserialized_record_verifies() {
    let value = serde_json::to_value(program_evidence()).expect("evidence should serialize");
    let parsed: Evidence =
        serde_json::from_value(value).expect("serialized evidence should deserialize");
    parsed
        .verify()
        .expect("a record deserialized from its own serialization should verify");
}

#[test]
fn macho_cpu_types_map_to_modeled_architecture_families() {
    let cases: [(u32, BinaryArchitecture); 5] = [
        (7, BinaryArchitecture::X86),
        (0x0100_0007, BinaryArchitecture::X86_64),
        (12, BinaryArchitecture::Arm),
        (0x0100_000c, BinaryArchitecture::Arm64),
        (0x0200_000c, BinaryArchitecture::Arm64_32),
    ];
    for (cpu_type, expected) in cases {
        assert_eq!(
            BinaryArchitecture::from_macho_cpu_type(cpu_type),
            Some(expected),
            "Mach-O cputype {cpu_type:#x} should map to {expected:?}"
        );
    }
}

#[test]
fn unmodeled_macho_cpu_type_has_no_architecture() {
    assert_eq!(
        BinaryArchitecture::from_macho_cpu_type(0x1234),
        None,
        "an unmodeled Mach-O cputype should not map to an architecture"
    );
}

#[test]
fn raw_binary_admits_raw_only_architectures() {
    assert!(
        SubjectFormat::RawBinary.admits(Some(BinaryArchitecture::M68k)),
        "a raw binary should admit m68k"
    );
}

#[test]
fn elf_refuses_raw_only_architectures() {
    assert!(
        !SubjectFormat::Elf.admits(Some(BinaryArchitecture::M68k)),
        "an ELF subject should not admit the raw-only m68k architecture"
    );
}

#[test]
fn gamecube_dol_requires_an_architecture() {
    assert!(
        !SubjectFormat::GamecubeDol.admits(None),
        "a GameCube DOL should not admit an unknown architecture"
    );
}

#[test]
fn gamecube_dol_admits_powerpc() {
    assert!(
        SubjectFormat::GamecubeDol.admits(Some(BinaryArchitecture::PowerPc)),
        "a GameCube DOL should admit PowerPC"
    );
}
