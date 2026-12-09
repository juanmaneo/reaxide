//! JSON text compatible with upstream REA's JavaScript serialization.
//!
//! Two owners live here:
//!
//! * [`canonical_digest`] hashes canonical JSON (RFC 8785 member ordering by
//!   UTF-16 code units, `JSON.stringify` escaping and ECMAScript number text).
//!   Evidence identifiers commit to these exact bytes, so they must match
//!   upstream's `digestCanonicalValue` byte for byte.
//! * [`write_json`] writes caller-facing output in member insertion order,
//!   compact or indented by two spaces like `JSON.stringify(value, null, 2)`.
//!
//! Upstream reference: `upstream:src/domain/canonicalDigest.ts` and
//! `upstream:src/domain/jsonSerialization.ts`.

use std::cmp::Ordering;
use std::convert::Infallible;
use std::io::{self, Write};

use serde_json::{Map, Number, Value};
use sha2::{Digest as _, Sha256};

use crate::digest::Sha256Digest;

/// Largest integer JavaScript represents exactly (`Number.MAX_SAFE_INTEGER`).
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// SHA-256 of the canonical JSON text of `value`.
pub fn canonical_digest(value: &Value) -> Sha256Digest {
    let mut hasher = HashWriter(Sha256::new());
    match write_canonical_to(value, &mut hasher) {
        Ok(()) => {}
        Err(never) => match never {},
    }
    Sha256Digest::finish(hasher.0)
}

/// Write the canonical JSON text of `value`.
pub fn write_canonical<W: Write>(value: &Value, out: &mut W) -> io::Result<()> {
    let mut sink = IoTextSink(out);
    write_canonical_to(value, &mut sink)
}

fn write_canonical_to<W: TextSink>(value: &Value, out: &mut W) -> Result<(), W::Error> {
    match value {
        Value::Array(items) => {
            out.write_text("[")?;
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.write_text(",")?;
                }
                write_canonical_to(item, out)?;
            }
            out.write_text("]")
        }
        Value::Object(members) => {
            let mut sorted: Vec<(&String, &Value)> = members.iter().collect();
            sorted.sort_by(|(left, _), (right, _)| compare_utf16(left, right));
            out.write_text("{")?;
            for (index, (key, item)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    out.write_text(",")?;
                }
                write_string(key, out)?;
                out.write_text(":")?;
                write_canonical_to(item, out)?;
            }
            out.write_text("}")
        }
        scalar => write_scalar(scalar, out),
    }
}

/// Compare strings by UTF-16 code units, the order JavaScript's default sort uses.
pub fn compare_utf16(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// Output layout for [`write_json`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonLayout {
    /// No insignificant whitespace; used for pipes, files, and agents.
    Compact,
    /// Two-space indentation for a terminal reader.
    Pretty,
}

/// Write `value` in member insertion order with JavaScript number text.
pub fn write_json<W: Write>(value: &Value, layout: JsonLayout, out: &mut W) -> io::Result<()> {
    let mut sink = IoTextSink(out);
    write_json_at(value, layout, 0, &mut sink)
}

/// Render `value` to a string; see [`write_json`].
pub fn to_json_string(value: &Value, layout: JsonLayout) -> String {
    let mut buffer = String::new();
    match write_json_at(value, layout, 0, &mut buffer) {
        Ok(()) => buffer,
        Err(never) => match never {},
    }
}

fn write_json_at<W: TextSink>(
    value: &Value,
    layout: JsonLayout,
    depth: usize,
    out: &mut W,
) -> Result<(), W::Error> {
    match value {
        Value::Array(items) if items.is_empty() => out.write_text("[]"),
        Value::Object(members) if members.is_empty() => out.write_text("{}"),
        Value::Array(items) => {
            out.write_text("[")?;
            for (index, item) in items.iter().enumerate() {
                separator(index, layout, depth + 1, out)?;
                write_json_at(item, layout, depth + 1, out)?;
            }
            close(layout, depth, out)?;
            out.write_text("]")
        }
        Value::Object(members) => write_object(members, layout, depth, out),
        scalar => write_scalar(scalar, out),
    }
}

fn write_object<W: TextSink>(
    members: &Map<String, Value>,
    layout: JsonLayout,
    depth: usize,
    out: &mut W,
) -> Result<(), W::Error> {
    out.write_text("{")?;
    for (index, (key, item)) in members.iter().enumerate() {
        separator(index, layout, depth + 1, out)?;
        write_string(key, out)?;
        out.write_text(match layout {
            JsonLayout::Compact => ":",
            JsonLayout::Pretty => ": ",
        })?;
        write_json_at(item, layout, depth + 1, out)?;
    }
    close(layout, depth, out)?;
    out.write_text("}")
}

fn separator<W: TextSink>(
    index: usize,
    layout: JsonLayout,
    depth: usize,
    out: &mut W,
) -> Result<(), W::Error> {
    if index > 0 {
        out.write_text(",")?;
    }
    if layout == JsonLayout::Pretty {
        out.write_text("\n")?;
        indent(depth, out)?;
    }
    Ok(())
}

fn close<W: TextSink>(layout: JsonLayout, depth: usize, out: &mut W) -> Result<(), W::Error> {
    if layout == JsonLayout::Pretty {
        out.write_text("\n")?;
        indent(depth, out)?;
    }
    Ok(())
}

fn indent<W: TextSink>(depth: usize, out: &mut W) -> Result<(), W::Error> {
    for _ in 0..depth {
        out.write_text("  ")?;
    }
    Ok(())
}

fn write_scalar<W: TextSink>(value: &Value, out: &mut W) -> Result<(), W::Error> {
    match value {
        Value::Null => out.write_text("null"),
        Value::Bool(true) => out.write_text("true"),
        Value::Bool(false) => out.write_text("false"),
        Value::Number(number) => {
            let number_text = js_number_text(number);
            out.write_text(&number_text)
        }
        Value::String(text) => write_string(text, out),
        Value::Array(_) | Value::Object(_) => write_canonical_to(value, out),
    }
}

/// `JSON.stringify` string escaping. C0 controls use the short forms for
/// `\\b\\f\\n\\r\\t` and lowercase `\\u00xx` otherwise; other code points,
/// including U+2028 and U+2029, remain unescaped.
fn write_string<W: TextSink>(text: &str, out: &mut W) -> Result<(), W::Error> {
    out.write_text("\"")?;
    for character in text.chars() {
        match character {
            '\"' => out.write_text("\\\"")?,
            '\\' => out.write_text("\\\\")?,
            '\u{0008}' => out.write_text("\\b")?,
            '\t' => out.write_text("\\t")?,
            '\n' => out.write_text("\\n")?,
            '\u{000c}' => out.write_text("\\f")?,
            '\r' => out.write_text("\\r")?,
            control if control <= '\u{001f}' => {
                let escaped = format!("\\u{:04x}", u32::from(control));
                out.write_text(&escaped)?;
            }
            other_character => {
                let mut encoded = [0; 4];
                out.write_text(other_character.encode_utf8(&mut encoded))?;
            }
        }
    }
    out.write_text("\"")
}

/// ECMAScript `Number::toString` text for a JSON number.
///
/// Integers beyond `Number.MAX_SAFE_INTEGER` are rendered as the nearest
/// double, which is what a JavaScript producer would have observed.
pub fn js_number_text(number: &Number) -> String {
    if let Some(value) = number.as_u64().filter(|value| *value <= MAX_SAFE_INTEGER) {
        return value.to_string();
    }
    if let Some(value) = number
        .as_i64()
        .filter(|value| value.unsigned_abs() <= MAX_SAFE_INTEGER)
    {
        return value.to_string();
    }
    match number.as_f64() {
        Some(value) => js_float_text(value),
        // JavaScript serializes non-finite numbers as `null`.
        None => "null".to_owned(),
    }
}

/// ECMAScript `Number::toString(x)` for a finite double (ECMA-262 §6.1.6.1.20).
pub fn js_float_text(value: f64) -> String {
    if value == 0.0 {
        return "0".to_owned();
    }
    if !value.is_finite() {
        // Non-finite numbers are not JSON; JSON.stringify emits null.
        return "null".to_owned();
    }
    let sign = if value < 0.0 { "-" } else { "" };
    let (digits, n) = match shortest_digits(value.abs()) {
        Ok(parts) => parts,
        // Ryu's text is already a valid shortest number if its exponent format
        // ever changes; preserve it instead of substituting a default exponent.
        Err((ryu_text, _parse_error)) => return format!("{sign}{ryu_text}"),
    };
    let body = if n > 0 && n <= 21 {
        let mut point = 0_usize;
        for _ in 0..n {
            point += 1;
        }
        if digits.len() <= point {
            let mut integer = digits.clone();
            for _ in digits.len()..point {
                integer.push('0');
            }
            integer
        } else {
            let (whole, fraction) = digits.split_at(point);
            format!("{whole}.{fraction}")
        }
    } else if -6 < n && n <= 0 {
        let mut decimal = String::from("0.");
        for _ in 0..n.unsigned_abs() {
            decimal.push('0');
        }
        decimal.push_str(&digits);
        decimal
    } else {
        let e = n - 1;
        let exponent_sign = if e < 0 { '-' } else { '+' };
        let (first, rest) = digits.split_at(1);
        if rest.is_empty() {
            format!("{first}e{exponent_sign}{}", e.unsigned_abs())
        } else {
            format!("{first}.{rest}e{exponent_sign}{}", e.unsigned_abs())
        }
    };
    format!("{sign}{body}")
}

/// Shortest round-trip decimal digits `s` and exponent `n` with
/// `value = 0.s × 10^n` (no leading or trailing zeros in `s`).
fn shortest_digits(value: f64) -> Result<(String, i32), (String, std::num::ParseIntError)> {
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(value).to_owned();
    let (mantissa, exponent) = match text.split_once(['e', 'E']) {
        Some((mantissa, exponent_text)) => {
            let exponent = match exponent_text.parse::<i32>() {
                Ok(exponent) => exponent,
                Err(parse_error) => return Err((text, parse_error)),
            };
            (mantissa, exponent)
        }
        None => (text.as_str(), 0),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some(parts) => parts,
        None => (mantissa, ""),
    };
    let mut digits: String = whole.chars().chain(fraction.chars()).collect();
    let mut point = exponent;
    for _ in whole.bytes() {
        point += 1;
    }
    let leading = digits.len() - digits.trim_start_matches('0').len();
    digits.drain(..leading);
    for _ in 0..leading {
        point -= 1;
    }
    let trimmed = digits.trim_end_matches('0').len();
    digits.truncate(trimmed);
    Ok((digits, point))
}

trait TextSink {
    type Error;

    fn write_text(&mut self, text: &str) -> Result<(), Self::Error>;
}

struct IoTextSink<'a, W>(&'a mut W);

impl<W: Write> TextSink for IoTextSink<'_, W> {
    type Error = io::Error;

    fn write_text(&mut self, text: &str) -> Result<(), Self::Error> {
        self.0.write_all(text.as_bytes())
    }
}

impl TextSink for String {
    type Error = Infallible;

    fn write_text(&mut self, text: &str) -> Result<(), Self::Error> {
        self.push_str(text);
        Ok(())
    }
}

struct HashWriter(Sha256);

impl TextSink for HashWriter {
    type Error = Infallible;

    fn write_text(&mut self, text: &str) -> Result<(), Self::Error> {
        self.0.update(text.as_bytes());
        Ok(())
    }
}
