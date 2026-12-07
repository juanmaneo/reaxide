//! Contract tests for Go module text parsing and canonical base64 output.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::go::{
    GoBuildSetting, GoModule, GoModuleMetadata, GoModuleReplacement, encode_go_bytes_base64,
    parse_go_module_bytes,
};

const REPLACEMENT_INPUT: &[u8] = b"path\texample.invalid/app\nmod\texample.invalid/app\t(devel)\t\ndep\texample.invalid/lib\tv1.2.3\th1:bytes\n=>\t../local lib\t\t\nbuild\tGOOS=linux\nbuild\tGOOS=custom\nbuild\t__proto__=kept\n";

const ESCAPE_INPUT: &[u8] =
    b"build\t\"key=quoted\"=\"\\a\\v\\xC3\\xA9\\303\\251\\u263a\\U0001F680\"\nbuild\traw=`a\rb`\n";

const MALFORMED_INPUT: &[u8] =
    b"path\tapp\nmod\tapp\t(devel)\nbuild\tbad=\"\\xff\"\nfuture\tdata\nbuild\tGOARCH=amd64";

const DUPLICATE_INPUT: &[u8] = b"path\tfirst\npath\tsecond\nmod\tfirst\tv1\nmod\tsecond\tv2\n";

fn setting(key: &str, value: &str) -> GoBuildSetting {
    GoBuildSetting {
        key: key.to_owned(),
        value: value.to_owned(),
    }
}

fn first_dependency(parsed: &GoModuleMetadata) -> &GoModule {
    parsed
        .dependencies
        .first()
        .expect("the input should declare a dependency")
}

fn replacement_path(parsed: &GoModuleMetadata) -> Option<&str> {
    first_dependency(parsed)
        .replacement
        .as_ref()
        .map(|replacement| replacement.path.as_str())
}

/// A dependency followed by `prefix`, one invalid UTF-8 byte, `tail`, and an
/// orphan-able replacement record.
fn source_with_invalid_record(prefix: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut source = b"dep\tfirst\tv1\n".to_vec();
    source.extend_from_slice(prefix);
    source.push(0xff);
    source.extend_from_slice(tail);
    source.extend_from_slice(b"=>\tlocal\t\t\n");
    source
}

fn invalid_record_bytes(prefix: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut record = prefix.to_vec();
    record.push(0xff);
    record.extend_from_slice(tail);
    record
}

const MODULE_RECORD_PREFIXES: [&[u8]; 3] = [b"mod\t", b"dep\t", b"=>\t"];
const MODULE_RECORD_TAIL: &[u8] = b"\tv2\t\n";
const UNRELATED_RECORD_PREFIXES: [&[u8]; 2] = [b"build\t-tags=", b"future\t"];
const UNRELATED_RECORD_TAIL: &[u8] = b"\n";

#[test]
fn path_record_sets_main_module_path() {
    let parsed = parse_go_module_bytes(REPLACEMENT_INPUT);
    assert_eq!(
        parsed.path.as_deref(),
        Some("example.invalid/app"),
        "the first path record should become the main module path"
    );
}

#[test]
fn main_module_keeps_an_empty_sum() {
    let parsed = parse_go_module_bytes(REPLACEMENT_INPUT);
    assert_eq!(
        parsed.main.as_ref().map(|module| module.sum.as_deref()),
        Some(Some("")),
        "an empty main module sum should be preserved rather than treated as missing"
    );
}

#[test]
fn local_replacement_keeps_path_empty_version_and_empty_sum() {
    let parsed = parse_go_module_bytes(REPLACEMENT_INPUT);
    assert_eq!(
        parsed.dependencies,
        vec![GoModule {
            path: "example.invalid/lib".to_owned(),
            version: "v1.2.3".to_owned(),
            sum: Some("h1:bytes".to_owned()),
            replacement: Some(GoModuleReplacement {
                path: "../local lib".to_owned(),
                version: String::new(),
                sum: Some(String::new()),
            }),
        }],
        "the dependency should carry its local replacement with empty version and sum"
    );
}

#[test]
fn duplicate_settings_stay_in_producer_order() {
    let parsed = parse_go_module_bytes(REPLACEMENT_INPUT);
    assert_eq!(
        parsed.settings,
        vec![
            setting("GOOS", "linux"),
            setting("GOOS", "custom"),
            setting("__proto__", "kept"),
        ],
        "settings should keep producer order, duplicate keys, and prototype-like keys"
    );
}

#[test]
fn fully_interpreted_records_are_complete() {
    let parsed = parse_go_module_bytes(REPLACEMENT_INPUT);
    assert!(
        parsed.complete,
        "metadata should be complete when every record was interpreted"
    );
}

#[test]
fn quoted_setting_decodes_go_escapes() {
    let parsed = parse_go_module_bytes(ESCAPE_INPUT);
    assert_eq!(
        parsed.settings.first(),
        Some(&setting("key=quoted", "\x07\x0béé☺🚀")),
        "simple, hex, octal, and unicode escapes should decode like Go's strconv"
    );
}

#[test]
fn raw_string_setting_drops_carriage_returns() {
    let parsed = parse_go_module_bytes(ESCAPE_INPUT);
    assert_eq!(
        parsed.settings.get(1),
        Some(&setting("raw", "ab")),
        "a raw string should drop carriage returns like Go's strconv"
    );
}

#[test]
fn escaped_and_raw_settings_are_complete() {
    let parsed = parse_go_module_bytes(ESCAPE_INPUT);
    assert!(
        parsed.complete,
        "valid escapes and raw strings should leave the metadata complete"
    );
}

#[test]
fn valid_records_before_malformed_ones_still_populate_main_module() {
    let parsed = parse_go_module_bytes(MALFORMED_INPUT);
    assert_eq!(
        (
            parsed.path.as_deref(),
            parsed.main.as_ref().map(|module| module.sum.as_ref()),
        ),
        (Some("app"), Some(None)),
        "valid path and mod records should be kept even when later records are malformed"
    );
}

#[test]
fn malformed_setting_is_not_interpreted() {
    let parsed = parse_go_module_bytes(MALFORMED_INPUT);
    assert!(
        parsed.settings.is_empty(),
        "a setting with an invalid escape or without a line terminator should not be interpreted"
    );
}

#[test]
fn malformed_and_unterminated_records_are_retained_as_unparsed_lines() {
    let parsed = parse_go_module_bytes(MALFORMED_INPUT);
    assert_eq!(
        parsed.unparsed_lines,
        vec![
            "build\tbad=\"\\xff\"",
            "future\tdata",
            "build\tGOARCH=amd64",
        ],
        "malformed, unknown, and unterminated records should be kept verbatim in order"
    );
}

#[test]
fn unparsed_records_make_metadata_incomplete() {
    let parsed = parse_go_module_bytes(MALFORMED_INPUT);
    assert!(
        !parsed.complete,
        "metadata with unparsed records should not be complete"
    );
}

#[test]
fn duplicate_path_record_does_not_overwrite_the_first() {
    let parsed = parse_go_module_bytes(DUPLICATE_INPUT);
    assert_eq!(
        parsed.path.as_deref(),
        Some("first"),
        "a second path record should not replace the first"
    );
}

#[test]
fn duplicate_mod_record_does_not_overwrite_the_first() {
    let parsed = parse_go_module_bytes(DUPLICATE_INPUT);
    assert_eq!(
        parsed.main.as_ref().map(|module| module.version.as_str()),
        Some("v1"),
        "a second mod record should not replace the first"
    );
}

#[test]
fn duplicate_singleton_records_are_retained_as_unparsed_lines() {
    let parsed = parse_go_module_bytes(DUPLICATE_INPUT);
    assert_eq!(
        parsed.unparsed_lines,
        vec!["path\tsecond", "mod\tsecond\tv2"],
        "duplicate singleton records should be retained verbatim"
    );
}

#[test]
fn duplicate_singleton_records_make_metadata_incomplete() {
    let parsed = parse_go_module_bytes(DUPLICATE_INPUT);
    assert!(
        !parsed.complete,
        "metadata with rejected duplicate records should not be complete"
    );
}

/// Source with an unrelated invalid record and an invalid dependency record.
fn invalid_utf8_source() -> Vec<u8> {
    let mut source = b"dep\tfirst\tv1\nbuild\t-tags=\xff\n=>\tlocal\t\t\n".to_vec();
    source.extend_from_slice(b"dep\t\xff\tv2\t");
    source.push(b'\n');
    source
}

#[test]
fn invalid_utf8_setting_does_not_break_pending_replacement_context() {
    let parsed = parse_go_module_bytes(&invalid_utf8_source());
    assert_eq!(
        replacement_path(&parsed),
        Some("local"),
        "an invalid build record should not stop the following replacement attaching"
    );
}

#[test]
fn invalid_utf8_records_are_retained_as_canonical_base64() {
    let parsed = parse_go_module_bytes(&invalid_utf8_source());
    assert_eq!(
        parsed.unparsed_line_bytes_base64,
        vec!["YnVpbGQJLXRhZ3M9/w==", "ZGVwCf8JdjIJ"],
        "each invalid UTF-8 record should be independently base64-encoded in order"
    );
}

#[test]
fn invalid_utf8_records_are_not_retained_as_text() {
    let parsed = parse_go_module_bytes(&invalid_utf8_source());
    assert_eq!(
        parsed.unparsed_lines,
        Vec::<String>::new(),
        "invalid UTF-8 records should not appear in the text lines"
    );
}

#[test]
fn invalid_utf8_records_make_metadata_incomplete() {
    let parsed = parse_go_module_bytes(&invalid_utf8_source());
    assert!(
        !parsed.complete,
        "metadata with undecodable records should not be complete"
    );
}

#[test]
fn out_of_range_octal_and_invalid_unicode_escapes_are_not_settings() {
    let parsed = parse_go_module_bytes(b"build\tbad=\"\\400\"\nbuild\tinvalid=\"\\U00110000\"\n");
    assert!(
        parsed.settings.is_empty(),
        "an out-of-range octal escape and an invalid unicode escape should not form settings"
    );
}

#[test]
fn out_of_range_octal_and_invalid_unicode_escapes_are_retained_as_unparsed_lines() {
    let parsed = parse_go_module_bytes(b"build\tbad=\"\\400\"\nbuild\tinvalid=\"\\U00110000\"\n");
    assert_eq!(
        parsed.unparsed_lines,
        vec!["build\tbad=\"\\400\"", "build\tinvalid=\"\\U00110000\""],
        "records with invalid escapes should be retained verbatim"
    );
}

#[test]
fn out_of_range_escapes_make_metadata_incomplete() {
    let parsed = parse_go_module_bytes(b"build\tbad=\"\\400\"\nbuild\tinvalid=\"\\U00110000\"\n");
    assert!(
        !parsed.complete,
        "records with invalid escapes should leave the metadata incomplete"
    );
}

#[test]
fn undecodable_module_records_clear_pending_replacement_context() {
    for prefix in MODULE_RECORD_PREFIXES {
        let parsed = parse_go_module_bytes(&source_with_invalid_record(prefix, MODULE_RECORD_TAIL));
        assert_eq!(
            first_dependency(&parsed).replacement,
            None,
            "an undecodable {:?} record should clear the pending replacement context",
            String::from_utf8_lossy(prefix)
        );
    }
}

#[test]
fn replacement_after_undecodable_module_record_is_unparsed() {
    for prefix in MODULE_RECORD_PREFIXES {
        let parsed = parse_go_module_bytes(&source_with_invalid_record(prefix, MODULE_RECORD_TAIL));
        assert_eq!(
            parsed.unparsed_lines,
            vec!["=>\tlocal\t\t"],
            "a replacement after an undecodable {:?} record should be retained as unparsed",
            String::from_utf8_lossy(prefix)
        );
    }
}

#[test]
fn undecodable_module_record_bytes_are_retained_as_base64() {
    for prefix in MODULE_RECORD_PREFIXES {
        let parsed = parse_go_module_bytes(&source_with_invalid_record(prefix, MODULE_RECORD_TAIL));
        assert_eq!(
            parsed.unparsed_line_bytes_base64,
            vec![encode_go_bytes_base64(&invalid_record_bytes(
                prefix, b"\tv2\t"
            ))],
            "an undecodable {:?} record should be retained as exact base64 bytes",
            String::from_utf8_lossy(prefix)
        );
    }
}

#[test]
fn undecodable_module_records_make_metadata_incomplete() {
    for prefix in MODULE_RECORD_PREFIXES {
        let parsed = parse_go_module_bytes(&source_with_invalid_record(prefix, MODULE_RECORD_TAIL));
        assert!(
            !parsed.complete,
            "an undecodable {:?} record should make the metadata incomplete",
            String::from_utf8_lossy(prefix)
        );
    }
}

#[test]
fn unrelated_undecodable_records_preserve_pending_replacement_context() {
    for prefix in UNRELATED_RECORD_PREFIXES {
        let parsed =
            parse_go_module_bytes(&source_with_invalid_record(prefix, UNRELATED_RECORD_TAIL));
        assert_eq!(
            replacement_path(&parsed),
            Some("local"),
            "an undecodable {:?} record should not clear the pending replacement context",
            String::from_utf8_lossy(prefix)
        );
    }
}

#[test]
fn unrelated_undecodable_records_are_retained_only_as_base64() {
    for prefix in UNRELATED_RECORD_PREFIXES {
        let parsed =
            parse_go_module_bytes(&source_with_invalid_record(prefix, UNRELATED_RECORD_TAIL));
        assert_eq!(
            (parsed.unparsed_lines, parsed.unparsed_line_bytes_base64),
            (
                Vec::<String>::new(),
                vec![encode_go_bytes_base64(&invalid_record_bytes(prefix, b""))]
            ),
            "an undecodable {:?} record should be retained only as exact base64 bytes",
            String::from_utf8_lossy(prefix)
        );
    }
}

#[test]
fn unrelated_undecodable_records_make_metadata_incomplete() {
    for prefix in UNRELATED_RECORD_PREFIXES {
        let parsed =
            parse_go_module_bytes(&source_with_invalid_record(prefix, UNRELATED_RECORD_TAIL));
        assert!(
            !parsed.complete,
            "an undecodable {:?} record should make the metadata incomplete",
            String::from_utf8_lossy(prefix)
        );
    }
}

#[test]
fn base64_encoder_matches_canonical_padding() {
    let cases: [(&[u8], &str); 4] = [
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
    ];
    for (bytes, expected) in cases {
        assert_eq!(
            encode_go_bytes_base64(bytes),
            expected,
            "{bytes:?} should encode as canonical padded base64"
        );
    }
}

#[test]
fn output_serializes_with_upstream_field_names_and_nulls() {
    let parsed = parse_go_module_bytes(b"mod\tapp\t(devel)\n");
    assert_eq!(
        serde_json::to_string(&parsed).expect("metadata should serialize"),
        r#"{"path":null,"main":{"path":"app","version":"(devel)","sum":null,"replacement":null},"dependencies":[],"settings":[],"unparsed_lines":[],"unparsed_line_bytes_base64":[],"complete":true}"#,
        "metadata should serialize with upstream field names and explicit nulls"
    );
}
