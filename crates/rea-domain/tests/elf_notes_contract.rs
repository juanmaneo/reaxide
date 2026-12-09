//! Contract tests for the `inspect_elf_notes` input, hex value types, and type names.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::error::{InputIssue, InputIssueReason};
use rea_domain::input::InputObject;
use rea_domain::native::elf::{ElfObjectTypeName, HexBytes};
use rea_domain::native::elf_notes::{
    ElfNoteTypeName, HexWord, InspectElfNotesInput, MAX_INSPECT_ELF_NOTE_ENTRIES,
    MAX_INSPECT_ELF_NOTE_FILE_BYTES,
};
use serde_json::{Number, Value, json};

fn parse(raw: Value) -> Result<InspectElfNotesInput, Vec<InputIssue>> {
    InspectElfNotesInput::parse(Some(&raw))
}

fn range(key: &str, minimum: Option<u64>, maximum: Option<u64>) -> InputIssue {
    InputIssue::new([key], InputIssueReason::OutOfRange)
        .with_range(minimum.map(Number::from), maximum.map(Number::from))
}

#[test]
fn input_defaults_equal_the_upstream_budgets() {
    assert_eq!(
        parse(json!({"path": "/artifacts/app"})).expect("a path-only input should be valid"),
        InspectElfNotesInput::new("/artifacts/app"),
        "omitted budgets should equal the defaults used by `new`"
    );
}

#[test]
fn input_serializes_members_in_shape_order() {
    assert_eq!(
        serde_json::to_string(&InspectElfNotesInput::new("/artifacts/app"))
            .expect("a notes input should serialize"),
        r#"{"path":"/artifacts/app","max_file_bytes":67108864,"max_entries":32}"#,
        "members should serialize in upstream shape order with default budgets"
    );
}

#[test]
fn input_reports_issues_in_shape_order_then_unknown_members() {
    assert_eq!(
        parse(json!({"zeta": 1, "max_entries": 257, "max_file_bytes": 63, "path": "/a"})),
        Err(vec![
            range("max_file_bytes", Some(64), None),
            range("max_entries", None, Some(256)),
            InputIssue::new(["zeta"], InputIssueReason::UnknownArgument),
        ]),
        "member issues should follow shape order and precede unknown members"
    );
}

#[test]
fn input_rejects_a_read_budget_above_the_ceiling() {
    assert_eq!(
        parse(json!({"path": "/a", "max_file_bytes": MAX_INSPECT_ELF_NOTE_FILE_BYTES + 1})),
        Err(vec![range(
            "max_file_bytes",
            None,
            Some(MAX_INSPECT_ELF_NOTE_FILE_BYTES)
        )]),
        "a read budget one above the ceiling should be out of range"
    );
}

#[test]
fn input_rejects_an_entry_budget_of_zero() {
    assert_eq!(
        parse(json!({"path": "/a", "max_entries": 0})),
        Err(vec![range("max_entries", Some(1), None)]),
        "an entry budget of zero should be below the minimum"
    );
}

#[test]
fn input_rejects_a_negative_read_budget() {
    assert_eq!(
        parse(json!({"path": "/a", "max_file_bytes": -5})),
        Err(vec![range("max_file_bytes", Some(64), None)]),
        "a negative read budget should be below the minimum"
    );
}

#[test]
fn input_rejects_a_fractional_entry_budget() {
    assert_eq!(
        parse(json!({"path": "/a", "max_entries": 1.5})),
        Err(vec![
            InputIssue::new(["max_entries"], InputIssueReason::InvalidType).with_expected("int")
        ]),
        "a fractional entry budget should be an invalid integer"
    );
}

#[test]
fn input_rejects_a_string_entry_budget() {
    assert_eq!(
        parse(json!({"path": "/a", "max_entries": "8"})),
        Err(vec![
            InputIssue::new(["max_entries"], InputIssueReason::InvalidType).with_expected("number")
        ]),
        "a string entry budget should be an invalid number"
    );
}

#[test]
fn input_accepts_the_budget_ceilings_including_integral_floats() {
    let accepted = parse(json!({
        "path": "/a",
        "max_file_bytes": MAX_INSPECT_ELF_NOTE_FILE_BYTES,
        "max_entries": 256.0,
    }))
    .expect("budgets at their ceilings should be valid");
    assert_eq!(
        (accepted.max_file_bytes, accepted.max_entries),
        (
            MAX_INSPECT_ELF_NOTE_FILE_BYTES,
            MAX_INSPECT_ELF_NOTE_ENTRIES
        ),
        "an integral float and the exact ceiling should both be admitted"
    );
}

#[test]
fn integral_float_above_u64_is_not_saturated_to_the_maximum() {
    let raw = json!({"count": 18_446_744_073_709_551_616.0});
    let mut object = InputObject::new(Some(&raw)).expect("object input should be admitted");
    assert_eq!(object.optional_integer("count", 0, u64::MAX), None);
    assert_eq!(
        object.finish(),
        Err(vec![range("count", None, Some(u64::MAX))]),
        "a float just beyond the u64 range should be out of range, not saturated"
    );
}

#[test]
fn input_requires_a_path() {
    assert_eq!(
        parse(json!({})),
        Err(vec![
            InputIssue::new(["path"], InputIssueReason::MissingArgument).with_expected("string")
        ]),
        "an omitted path should be a missing argument"
    );
}

#[test]
fn input_rejects_a_non_string_path() {
    assert_eq!(
        parse(json!({"path": 7})),
        Err(vec![
            InputIssue::new(["path"], InputIssueReason::InvalidType).with_expected("string")
        ]),
        "a numeric path should be an invalid string"
    );
}

#[test]
fn input_rejects_an_empty_path() {
    assert_eq!(
        parse(json!({"path": ""})),
        Err(vec![range("path", Some(1), None)]),
        "an empty path should be below the minimum length"
    );
}

#[test]
fn input_rejects_a_path_containing_nul() {
    assert_eq!(
        parse(json!({"path": "/a\0b"})),
        Err(vec![
            InputIssue::new(["path"], InputIssueReason::InvalidFormat)
                .with_expected("regex")
                .with_message("Local filesystem paths cannot contain NUL")
        ]),
        "a path with a NUL should be an invalid format"
    );
}

#[test]
fn input_rejects_a_non_object_argument() {
    assert_eq!(
        parse(json!(["/a"])),
        Err(vec![
            InputIssue::new(Vec::<String>::new(), InputIssueReason::InvalidType)
                .with_expected("object")
        ]),
        "an array argument should be an invalid object"
    );
}

#[test]
fn input_requires_arguments() {
    assert_eq!(
        InspectElfNotesInput::parse(None),
        Err(vec![
            InputIssue::new(Vec::<String>::new(), InputIssueReason::MissingArgument)
                .with_expected("object")
        ]),
        "absent arguments should be a missing object"
    );
}

#[test]
fn hex_bytes_deserialize_lowercase_digit_pairs() {
    let bytes: HexBytes = serde_json::from_str(r#""00ff1a""#)
        .expect("lowercase digit pairs should deserialize as hex bytes");
    assert_eq!(
        bytes,
        HexBytes(vec![0, 0xff, 0x1a]),
        "each digit pair should become one byte"
    );
}

#[test]
fn hex_bytes_serialize_back_to_their_source_text() {
    let text =
        serde_json::to_string(&HexBytes(vec![0, 0xff, 0x1a])).expect("hex bytes should serialize");
    assert_eq!(
        text, r#""00ff1a""#,
        "bytes should serialize as lowercase digit pairs"
    );
}

#[test]
fn empty_hex_text_deserializes_to_no_bytes() {
    assert_eq!(
        serde_json::from_str::<HexBytes>(r#""""#).expect("empty text should be valid hex bytes"),
        HexBytes::default(),
        "empty text should denote no bytes"
    );
}

#[test]
fn hex_bytes_reject_odd_uppercase_and_non_hex_text() {
    for invalid in [r#""0""#, r#""FF""#, r#""zz""#] {
        assert!(
            serde_json::from_str::<HexBytes>(invalid).is_err(),
            "{invalid} should not deserialize as hex bytes"
        );
    }
}

#[test]
fn hex_word_deserializes_prefixed_lowercase_text() {
    let word: HexWord = serde_json::from_str(r#""0x7fff0000""#)
        .expect("0x-prefixed lowercase hex should deserialize as a word");
    assert_eq!(word, HexWord(0x7fff_0000), "the digits should be the value");
}

#[test]
fn hex_word_serializes_without_leading_zeros() {
    assert_eq!(
        serde_json::to_string(&HexWord(0)).expect("a hex word should serialize"),
        r#""0x0""#,
        "zero should serialize as 0x0"
    );
}

#[test]
fn hex_word_rejects_foreign_and_oversized_text() {
    for invalid in [
        r#""0x""#,
        r#""7f""#,
        r#""0xFF""#,
        r#""0x10000000000000000""#,
    ] {
        assert!(
            serde_json::from_str::<HexWord>(invalid).is_err(),
            "{invalid} should not deserialize as a hex word"
        );
    }
}

#[test]
fn gnu_note_types_use_the_gnu_table() {
    assert_eq!(
        ElfNoteTypeName::gnu(3),
        ElfNoteTypeName::GnuBuildId,
        "GNU type 3 should be the build id"
    );
}

#[test]
fn unlisted_gnu_note_types_are_unknown() {
    assert_eq!(
        ElfNoteTypeName::gnu(6),
        ElfNoteTypeName::Unknown,
        "an unlisted GNU type should be unknown"
    );
}

#[test]
fn core_note_types_use_the_core_table() {
    assert_eq!(
        ElfNoteTypeName::core(0x4649_4c45),
        ElfNoteTypeName::CoreFile,
        "CORE type 0x46494c45 should be the file note"
    );
}

#[test]
fn unlisted_core_note_types_are_unknown() {
    assert_eq!(
        ElfNoteTypeName::core(1),
        ElfNoteTypeName::Unknown,
        "an unlisted CORE type should be unknown"
    );
}

#[test]
fn object_type_four_is_core() {
    assert_eq!(
        ElfObjectTypeName::from_e_type(4),
        ElfObjectTypeName::Core,
        "e_type 4 should be a core file"
    );
}

#[test]
fn unlisted_object_types_are_unknown() {
    assert_eq!(
        ElfObjectTypeName::from_e_type(0xfe00),
        ElfObjectTypeName::Unknown,
        "an unlisted e_type should be unknown"
    );
}

#[test]
fn note_type_names_serialize_in_snake_case() {
    assert_eq!(
        serde_json::to_string(&ElfNoteTypeName::GnuGoldVersion)
            .expect("a note type name should serialize"),
        r#""gnu_gold_version""#,
        "the gold version note should serialize in snake case"
    );
}
