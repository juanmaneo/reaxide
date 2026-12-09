//! Contract tests for canonical and caller-facing JSON text.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::json::{
    JsonLayout, js_float_text, js_number_text, to_json_string, write_canonical,
};
use serde_json::{Number, Value, json};

fn canonical_text(value: &Value) -> String {
    let mut out = Vec::new();
    write_canonical(value, &mut out).expect("writing canonical JSON into a Vec should succeed");
    String::from_utf8(out).expect("canonical JSON should be valid UTF-8")
}

#[test]
fn float_text_follows_ecmascript_number_to_string() {
    let cases: [(f64, &str); 16] = [
        (1e30, "1e+30"),
        (1e21, "1e+21"),
        (1e20, "100000000000000000000"),
        (123.0, "123"),
        (0.1, "0.1"),
        (-0.0, "0"),
        (1.5e-7, "1.5e-7"),
        (0.000001, "0.000001"),
        (1e-7, "1e-7"),
        (123.456, "123.456"),
        (-2.5, "-2.5"),
        (5e-324, "5e-324"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (2f64.powi(53), "9007199254740992"),
        (0.30000000000000004, "0.30000000000000004"),
        (1234567.0e15, "1.234567e+21"),
    ];
    for (value, expected) in cases {
        assert_eq!(
            js_float_text(value),
            expected,
            "js_float_text({value:e}) should match ECMAScript Number::toString"
        );
    }
}

#[test]
fn integer_beyond_safe_range_renders_as_nearest_double() {
    assert_eq!(
        js_number_text(&Number::from(u64::MAX)),
        "18446744073709552000",
        "u64::MAX should render as the nearest double a JavaScript producer would see"
    );
}

#[test]
fn negative_safe_integer_renders_exactly() {
    assert_eq!(
        js_number_text(&Number::from(-42i64)),
        "-42",
        "a negative safe integer should render without a fraction or exponent"
    );
}

#[test]
fn canonical_members_sort_by_utf16_code_units() {
    // U+E000 sorts after U+10000 in UTF-16 (0xD800 < 0xE000), unlike UTF-8.
    let value = json!({"\u{E000}": 1, "\u{10000}": 2, "b": [true, null], "a": "x"});
    assert_eq!(
        canonical_text(&value),
        "{\"a\":\"x\",\"b\":[true,null],\"\u{10000}\":2,\"\u{E000}\":1}",
        "canonical members should be ordered by UTF-16 code units"
    );
}

#[test]
fn pretty_output_matches_json_stringify_indentation() {
    let value = json!({"b": [1, {"c": []}], "a": {}});
    assert_eq!(
        to_json_string(&value, JsonLayout::Pretty),
        "{\n  \"b\": [\n    1,\n    {\n      \"c\": []\n    }\n  ],\n  \"a\": {}\n}",
        "pretty output should indent by two spaces in insertion order like JSON.stringify"
    );
}

#[test]
fn compact_output_has_no_insignificant_whitespace() {
    let value = json!({"b": [1, {"c": []}], "a": {}});
    assert_eq!(
        to_json_string(&value, JsonLayout::Compact),
        "{\"b\":[1,{\"c\":[]}],\"a\":{}}",
        "compact output should keep insertion order without whitespace"
    );
}

#[test]
fn string_escaping_matches_json_stringify() {
    let value = Value::String("\0\u{0008}\t\n\u{000c}\r\u{001f}\"\\/\u{2028}\u{2029}é".to_owned());
    let expected = "\"\\u0000\\b\\t\\n\\f\\r\\u001f\\\"\\\\/\u{2028}\u{2029}é\"";
    assert_eq!(canonical_text(&value), expected);
    assert_eq!(to_json_string(&value, JsonLayout::Compact), expected);
}
