//! `parse_erlang_beam` behavior ported from
//! `upstream:src/erlang/BeamParser.test.ts`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::digest::Sha256Digest;
use rea_domain::erlang::beam::{
    BeamAtomEncoding, BeamExport, BeamForm, BeamImport, BeamLambda, ErlangBeam,
    InspectErlangBeamInput, MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS,
};
use rea_domain::native::elf::{ElfFileRange, InspectedArtifact};
use rea_native::erlang::{ErlangBeamFailure, parse_erlang_beam};
use rea_test_fixtures::erlang_beam::{
    OTP29_FIXTURE, append_chunks, chunks_fixture, declared_rows_fixture, erlang_beam_fixture,
    legacy_atoms_fixture, many_atoms_fixture,
};

const PATH: &str = "/artifacts/app.beam";

fn input() -> InspectErlangBeamInput {
    let input = InspectErlangBeamInput::new(PATH);
    let raw = serde_json::to_value(&input).unwrap();
    assert_eq!(InspectErlangBeamInput::parse(Some(&raw)), Ok(input.clone()));
    input
}

fn try_parse_with(
    bytes: &[u8],
    input: &InspectErlangBeamInput,
) -> Result<ErlangBeam, ErlangBeamFailure> {
    let artifact = InspectedArtifact {
        path: PATH.into(),
        sha256: Sha256Digest::of(bytes),
        bytes: u32::try_from(bytes.len()).unwrap(),
    };
    let report = parse_erlang_beam(bytes, artifact, input)?;
    // The contract round-trip stands in for upstream's `erlangBeamSchema.parse`.
    let value = serde_json::to_value(&report).unwrap();
    let reparsed: ErlangBeam = serde_json::from_value(value).unwrap();
    assert_eq!(reparsed, report);
    Ok(report)
}

fn try_parse(bytes: &[u8]) -> Result<ErlangBeam, ErlangBeamFailure> {
    try_parse_with(bytes, &input())
}

fn parse(bytes: &[u8]) -> ErlangBeam {
    try_parse(bytes).unwrap_or_else(|failure| panic!("parse failed: {failure:?}"))
}

fn failure(bytes: &[u8]) -> ErlangBeamFailure {
    match try_parse(bytes) {
        Err(failure) => failure,
        Ok(_) => panic!("expected the parse to fail"),
    }
}

fn malformed_message(bytes: &[u8]) -> String {
    match failure(bytes) {
        ErlangBeamFailure::Malformed { message } => message,
        other => panic!("expected a malformed failure: {other:?}"),
    }
}

fn atom_names(report: &ErlangBeam) -> Vec<&str> {
    report
        .atoms
        .as_ref()
        .unwrap()
        .iter()
        .map(|atom| atom.name.as_str())
        .collect()
}

/// Rewrites the fields that the decoy fixture changes: each named chunk's
/// payload offset, set to 9. Mirrors upstream's decoy patch.
fn patch_decoy(bytes: &mut [u8]) {
    let changes = [("Code", 16), ("ExpT", 8), ("ImpT", 12), ("FunT", 8)];
    let mut at = 12;
    while at < bytes.len() {
        let name = &bytes[at..at + 4];
        let size = usize::try_from(u32::from_be_bytes(
            bytes[at + 4..at + 8].try_into().unwrap(),
        ))
        .unwrap();
        if let Some((_, field)) = changes.iter().find(|(chunk, _)| chunk.as_bytes() == name) {
            let start = at + 8 + field;
            bytes[start..start + 4].copy_from_slice(&9_u32.to_be_bytes());
        }
        at += 8 + size + (4 - size % 4) % 4;
    }
}

#[test]
fn decodes_the_hand_authored_fixture() {
    let bytes = erlang_beam_fixture("beam_fixture");
    let report = parse(&bytes);

    assert_eq!(report.module.as_deref(), Some("beam_fixture"));
    assert_eq!(report.atom_encoding, Some(BeamAtomEncoding::Utf8));
    assert_eq!(
        atom_names(&report),
        [
            "beam_fixture",
            "module_info",
            "start",
            "erlang",
            "get_module_info"
        ]
    );
    assert_eq!(report.form.size, u32::try_from(bytes.len() - 8).unwrap(),);
    assert_eq!(
        report.exports,
        Some(vec![
            BeamExport {
                function_index: 3,
                function: Some("start".into()),
                arity: 0,
                label: 2,
            },
            BeamExport {
                function_index: 2,
                function: Some("module_info".into()),
                arity: 0,
                label: 1,
            },
            BeamExport {
                function_index: 2,
                function: Some("module_info".into()),
                arity: 1,
                label: 3,
            },
        ])
    );
    assert_eq!(
        report.imports,
        Some(vec![BeamImport {
            module_index: 4,
            module: Some("erlang".into()),
            function_index: 5,
            function: Some("get_module_info".into()),
            arity: 1,
        }])
    );
    assert_eq!(
        report.lambdas,
        Some(vec![BeamLambda {
            function_index: 3,
            function: Some("start".into()),
            arity: 1,
            label: 4,
            index: 0,
            free_vars: 0,
            old_unique: 42,
        }])
    );
    let code = report.code.unwrap();
    assert_eq!(code.instruction_set, 0);
    assert_eq!(code.opcode_max, 169);
    assert_eq!(code.labels, 4);
    assert_eq!(code.functions, 2);
    assert_eq!(code.extra_header_bytes, 0);
    assert_eq!(code.instructions.bytes, 4);
    assert_eq!(report.coverage.examined_chunks, 5);
    assert_eq!(report.coverage.atoms, 5);
}

#[test]
fn decodes_the_otp29_compiler_output() {
    let report = parse(OTP29_FIXTURE);

    assert_eq!(report.module.as_deref(), Some("rea_beam_fixture"));
    assert_eq!(report.atom_encoding, Some(BeamAtomEncoding::Utf8));
    assert!(
        report
            .exports
            .unwrap()
            .iter()
            .any(|export| export.function.as_deref() == Some("hello"))
    );
}

#[test]
fn selects_the_last_occurrence_of_each_repeated_chunk_name() {
    let original = erlang_beam_fixture("selected");
    let mut decoy = erlang_beam_fixture("decoy");
    patch_decoy(&mut decoy);
    let repeated = append_chunks(&decoy, &original);

    let report = parse(&repeated);
    let control = parse(&original);

    assert_eq!(report.atoms, control.atoms);
    assert_eq!(report.exports, control.exports);
    assert_eq!(report.imports, control.imports);
    assert_eq!(report.lambdas, control.lambdas);
    let mut code = control.code.clone().unwrap();
    code.instructions.offset += u32::try_from(decoy.len() - 12).unwrap();
    assert_eq!(report.code, Some(code));
    assert_eq!(report.chunks.len(), control.chunks.len() * 2);
}

#[test]
fn rejects_a_malformed_selected_atom_table_instead_of_using_an_earlier_one() {
    let bytes = append_chunks(
        &erlang_beam_fixture("beam_fixture"),
        &chunks_fixture(&[("AtU8", vec![0])]),
    );

    assert_eq!(malformed_message(&bytes), "BEAM atom table is truncated.");
}

#[test]
fn falls_back_from_an_empty_atu8_to_legacy_atom_while_nonempty_alternates_keep_precedence() {
    let control = parse(&legacy_atoms_fixture(None));
    let empty = parse(&legacy_atoms_fixture(Some(&[])));

    assert_eq!(empty.atoms, control.atoms);
    assert_eq!(empty.atom_encoding, Some(BeamAtomEncoding::Latin1));
    assert_eq!(empty.module.as_deref(), Some("demo"));
    assert_eq!(
        empty.exports.as_ref().unwrap()[0].function.as_deref(),
        Some("ÿ")
    );
    let names: Vec<&str> = empty
        .chunks
        .iter()
        .map(|chunk| chunk.name.as_str())
        .collect();
    assert_eq!(names, ["Atom", "AtU8", "ExpT"]);
    assert_eq!(empty.chunks[1].payload.bytes, 0);

    let alternate = parse(&legacy_atoms_fixture(Some(&[
        0, 0, 0, 2, 4, b'd', b'e', b'm', b'o', 3, b'n', b'e', b'w',
    ])));
    assert_eq!(alternate.atom_encoding, Some(BeamAtomEncoding::Utf8));
    assert_eq!(
        alternate.exports.as_ref().unwrap()[0].function.as_deref(),
        Some("new")
    );

    let zero_count = parse(&legacy_atoms_fixture(Some(&[0, 0, 0, 0])));
    assert_eq!(zero_count.atom_encoding, Some(BeamAtomEncoding::Utf8));
    assert_eq!(zero_count.atoms, Some(Vec::new()));
    assert_eq!(zero_count.exports.as_ref().unwrap()[0].function, None);
}

#[test]
fn rejects_a_malformed_nonempty_atu8_without_falling_back() {
    for payload in [vec![0], vec![0, 0, 0, 1]] {
        let bytes = legacy_atoms_fixture(Some(&payload));
        assert!(
            malformed_message(&bytes).contains("truncated"),
            "payload {payload:?}"
        );
    }
}

#[test]
fn does_not_turn_an_empty_standalone_atom_table_into_decoded_facts() {
    for name in ["AtU8", "Atom"] {
        let bytes = chunks_fixture(&[(name, Vec::new())]);
        assert_eq!(
            malformed_message(&bytes),
            "BEAM atom table is truncated.",
            "chunk {name}"
        );
    }
}

#[test]
fn uses_the_last_atu8_occurrence_even_when_it_is_empty() {
    let control = legacy_atoms_fixture(Some(&[0, 0, 0, 0]));
    let empty = chunks_fixture(&[("AtU8", Vec::new())]);
    let report = parse(&append_chunks(&control, &empty));

    assert_eq!(report.atom_encoding, Some(BeamAtomEncoding::Latin1));
    assert_eq!(
        report.exports.as_ref().unwrap()[0].function.as_deref(),
        Some("ÿ")
    );
    let sizes: Vec<u32> = report
        .chunks
        .iter()
        .filter(|chunk| chunk.name == "AtU8")
        .map(|chunk| chunk.payload.bytes)
        .collect();
    assert_eq!(sizes, [4, 0]);
}

#[test]
fn distinguishes_an_empty_optional_funt_from_a_zero_row_count() {
    let original = OTP29_FIXTURE.to_vec();
    let control = parse(&original);
    assert_eq!(control.lambdas, None);

    for (payload, expected) in [(Vec::new(), None), (vec![0, 0, 0, 0], Some(Vec::new()))] {
        let bytes = append_chunks(&original, &chunks_fixture(&[("FunT", payload.clone())]));
        let report = parse(&bytes);

        assert_eq!(report.lambdas, expected, "payload {payload:?}");
        assert_eq!(report.atoms, control.atoms);
        assert_eq!(report.exports, control.exports);
        assert_eq!(report.imports, control.imports);
        assert_eq!(report.code, control.code);
        assert_eq!(
            report.chunks.last().map(|chunk| chunk.payload.bytes),
            Some(u32::try_from(payload.len()).unwrap())
        );
    }
}

#[test]
fn does_not_reuse_an_earlier_funt_when_its_last_occurrence_is_empty() {
    let bytes = append_chunks(
        &erlang_beam_fixture("beam_fixture"),
        &chunks_fixture(&[("FunT", Vec::new())]),
    );
    let report = parse(&bytes);

    assert_eq!(report.lambdas, None);
    let sizes: Vec<u32> = report
        .chunks
        .iter()
        .filter(|chunk| chunk.name == "FunT")
        .map(|chunk| chunk.payload.bytes)
        .collect();
    assert_eq!(sizes, [28, 0]);
}

#[test]
fn rejects_truncated_nonempty_funt_payloads() {
    for payload in [vec![0], vec![0, 0, 0, 1]] {
        let bytes = chunks_fixture(&[("FunT", payload.clone())]);
        assert!(
            malformed_message(&bytes).contains("lambda table is truncated"),
            "payload {payload:?}"
        );
    }
}

#[test]
fn accepts_extended_compact_atom_lengths_and_rejects_truncated_or_overflowing_values() {
    let name = b"0123456789abcdef";
    let compact_atom = |length: &[u8], atom_name: &[u8]| {
        let mut payload = vec![0xff, 0xff, 0xff, 0xff];
        payload.extend_from_slice(length);
        payload.extend_from_slice(atom_name);
        chunks_fixture(&[("AtU8", payload)])
    };

    let extended = parse(&compact_atom(&[0x18, 0x00, 0x10], name));
    assert_eq!(extended.module.as_deref(), Some("0123456789abcdef"));

    assert_eq!(
        malformed_message(&compact_atom(&[0x18, 0x00], name)),
        "BEAM atom table is truncated."
    );
    assert_eq!(
        malformed_message(&compact_atom(&[0x19], name)),
        "BEAM atom length is not a u tag."
    );
    assert_eq!(
        malformed_message(&compact_atom(&[0xd8, 0x80, 0, 0, 0, 0, 0, 0, 0], &[])),
        "BEAM atom length encoding overflows."
    );
    assert_eq!(
        malformed_message(&compact_atom(&[0xf8, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[])),
        "BEAM atom length encoding overflows."
    );
}

#[test]
fn fails_a_truncated_for1_container_without_partial_success() {
    assert!(malformed_message(b"FOR1").contains("leaves the artifact"));
}

#[test]
fn refuses_a_for1_form_that_is_not_beam() {
    let mut bytes = b"FOR1".to_vec();
    bytes.extend_from_slice(&8_u32.to_be_bytes());
    bytes.extend_from_slice(b"WAVE");
    bytes.extend_from_slice(&[0; 4]);

    assert_eq!(malformed_message(&bytes), "Expected a BEAM form type.");
}

#[test]
fn rejects_a_short_remainder_inside_the_beam_form() {
    let mut bytes = b"FOR1".to_vec();
    bytes.extend_from_slice(&8_u32.to_be_bytes());
    bytes.extend_from_slice(b"BEAM");
    bytes.extend_from_slice(&[0; 4]);

    assert_eq!(malformed_message(&bytes), "BEAM chunk header is truncated.");
}

#[test]
fn rejects_chunk_padding_that_extends_past_the_form() {
    let bytes = chunks_fixture(&[("Foo ", vec![0])]);
    let mut short = bytes.clone();
    // Drop the three padding bytes and shrink the form to match.
    short.truncate(short.len() - 3);
    let size = u32::try_from(short.len() - 8).unwrap();
    short[4..8].copy_from_slice(&size.to_be_bytes());

    assert_eq!(
        malformed_message(&short),
        "BEAM chunk padding exceeds the form."
    );
}

#[test]
fn rejects_an_atu8_name_that_is_not_utf8() {
    let bytes = chunks_fixture(&[("AtU8", vec![0, 0, 0, 1, 1, 0xff])]);

    assert_eq!(
        malformed_message(&bytes),
        "BEAM atom name is not valid UTF-8."
    );
}

#[test]
fn keeps_a_latin1_atom_byte_unchanged() {
    let report = parse(&chunks_fixture(&[("Atom", vec![0, 0, 0, 1, 1, 0xff])]));

    assert_eq!(report.atom_encoding, Some(BeamAtomEncoding::Latin1));
    assert_eq!(report.module.as_deref(), Some("ÿ"));
}

#[test]
fn refuses_combined_table_rows_before_allocating_them() {
    let below = MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS / 2;
    let overflow = MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS - below * 2 + 1;
    let bytes = declared_rows_fixture(&[
        ("ExpT", usize::try_from(below).unwrap()),
        ("ImpT", usize::try_from(below).unwrap()),
        ("FunT", usize::try_from(overflow).unwrap()),
    ]);

    assert_eq!(
        failure(&bytes),
        ErlangBeamFailure::RowBudget {
            maximum: MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS,
        }
    );
}

#[test]
fn refuses_a_single_export_count_above_the_row_ceiling() {
    let over = usize::try_from(MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS + 1).unwrap();
    let bytes = declared_rows_fixture(&[("ExpT", over)]);

    assert_eq!(
        failure(&bytes),
        ErlangBeamFailure::RowBudget {
            maximum: MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS,
        }
    );
}

#[test]
fn a_ceiling_sized_export_count_without_rows_is_truncated_not_over_budget() {
    let at_ceiling = usize::try_from(MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS).unwrap();
    let bytes = declared_rows_fixture(&[("ExpT", at_ceiling)]);

    assert_eq!(malformed_message(&bytes), "BEAM export table is truncated.");
}

#[test]
fn refuses_when_the_atom_budget_is_exhausted() {
    let mut input = input();
    input.max_atoms = 1;

    assert_eq!(
        try_parse_with(&many_atoms_fixture(3), &input).unwrap_err(),
        ErlangBeamFailure::AtomBudget { maximum: 1 }
    );
}

#[test]
fn refuses_when_the_chunk_budget_is_exhausted() {
    let mut input = input();
    input.max_chunks = 1;

    assert_eq!(
        try_parse_with(&erlang_beam_fixture("beam_fixture"), &input).unwrap_err(),
        ErlangBeamFailure::ChunkBudget { maximum: 1 }
    );
}

#[test]
fn locates_the_form_and_the_first_chunk_from_file_offset_zero() {
    let bytes = erlang_beam_fixture("beam_fixture");
    let report = parse(&bytes);

    assert_eq!(
        report.form,
        BeamForm {
            location: ElfFileRange {
                offset: 0,
                bytes: u32::try_from(bytes.len()).unwrap(),
            },
            size: u32::try_from(bytes.len() - 8).unwrap(),
        }
    );
    let first = &report.chunks[0];
    assert_eq!(first.index, 0);
    assert_eq!(first.name, "AtU8");
    assert_eq!(first.location.offset, 12);
}
