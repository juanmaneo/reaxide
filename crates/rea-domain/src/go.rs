//! Go build-info module text contracts and byte parser.
//!
//! Upstream reference: `upstream:src/go/GoModuleText.ts` and
//! `upstream:src/domain/go/goBinary.ts`.

use serde::{Deserialize, Serialize};

/// One Go module identity, including an optional local or versioned replacement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoModule {
    /// Module import path, preserved exactly as written.
    pub path: String,
    /// Module version, including development versions.
    pub version: String,
    /// Checksum, or `None` when the producer omitted it.
    pub sum: Option<String>,
    /// Replacement identity, if the producer declared one.
    pub replacement: Option<GoModuleReplacement>,
}

/// Replacement identity attached to a Go module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoModuleReplacement {
    /// Replacement path, including a local filesystem path when applicable.
    pub path: String,
    /// Replacement version, preserved even when empty.
    pub version: String,
    /// Replacement checksum, or `None` when omitted.
    pub sum: Option<String>,
}

/// One ordered Go build setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoBuildSetting {
    /// Setting key.
    pub key: String,
    /// Setting value.
    pub value: String,
}

/// Parsed Go module text and records that could not be interpreted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoModuleMetadata {
    /// Main module path from the first `path` record, if present.
    pub path: Option<String>,
    /// Main module identity from the first valid `mod` record, if present.
    pub main: Option<GoModule>,
    /// Dependencies in producer order, including duplicates.
    pub dependencies: Vec<GoModule>,
    /// Build settings in producer order, including duplicate keys.
    pub settings: Vec<GoBuildSetting>,
    /// Malformed or unrecognized valid-UTF-8 records, in producer order.
    pub unparsed_lines: Vec<String>,
    /// Exact non-UTF-8 record bytes, independently base64-encoded.
    pub unparsed_line_bytes_base64: Vec<String>,
    /// Whether every nonempty input record was interpreted.
    pub complete: bool,
}

/// Encoding used by the compiler to store Go build-info strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GoBuildInfoEncoding {
    /// Strings use inline varint-length-prefixed bytes.
    Inline,
    /// Strings are referenced through Go string descriptors.
    Pointer,
}

/// Exact file span of one embedded string's contents, excluding its length/header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoStringLocation {
    /// Byte offset in the selected image.
    pub offset: usize,
    /// Number of content bytes.
    pub bytes: usize,
}

/// Compiler build metadata and the parsed module body, preserving source bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoBuildInfo {
    /// File offset of the 32-byte build-info header.
    pub header_offset: usize,
    /// Compiler-selected string encoding.
    pub encoding: GoBuildInfoEncoding,
    /// Decoded compiler version, or `None` for invalid UTF-8.
    pub go_version: Option<String>,
    /// Exact compiler-version bytes encoded as canonical base64.
    pub go_version_bytes_base64: String,
    /// Decoded module text, or `None` for invalid UTF-8.
    pub module_text: Option<String>,
    /// Exact framed module bytes encoded as canonical base64.
    pub module_bytes_base64: String,
    /// Compiler-version content range in the selected image.
    pub version_location: GoStringLocation,
    /// Framed module content range in the selected image.
    pub module_location: GoStringLocation,
    /// Parsed module records and retained undecodable records.
    pub module: GoModuleMetadata,
}

#[derive(Clone, Copy)]
enum PreviousModule {
    Main,
    Dependency(usize),
}

/// Decode Go's unframed build-info module text without losing invalid line bytes.
///
/// A final unterminated line is retained as unparsed text, matching Go's record
/// framing contract. Invalid UTF-8 records are retained as canonical base64.
pub fn parse_go_module_bytes(source: &[u8]) -> GoModuleMetadata {
    let mut result = GoModuleMetadata {
        path: None,
        main: None,
        dependencies: Vec::new(),
        settings: Vec::new(),
        unparsed_lines: Vec::new(),
        unparsed_line_bytes_base64: Vec::new(),
        complete: true,
    };
    let mut previous = None;
    let mut start = 0;

    while start < source.len() {
        let (end, terminated) = match source[start..].iter().position(|byte| *byte == b'\n') {
            Some(offset) => (start + offset, true),
            None => (source.len(), false),
        };
        let bytes = &source[start..end];
        match std::str::from_utf8(bytes) {
            Ok("") => {}
            Err(_) => {
                result
                    .unparsed_line_bytes_base64
                    .push(encode_go_bytes_base64(bytes));
                if bytes.starts_with(b"mod\t")
                    || bytes.starts_with(b"dep\t")
                    || bytes.starts_with(b"=>\t")
                {
                    previous = None;
                }
            }
            Ok(line) if !terminated => result.unparsed_lines.push(line.to_owned()),
            Ok(line) => parse_line(line, &mut result, &mut previous),
        }

        if !terminated {
            break;
        }
        start = end + 1;
    }

    result.complete =
        result.unparsed_lines.is_empty() && result.unparsed_line_bytes_base64.is_empty();
    result
}

fn parse_line(line: &str, result: &mut GoModuleMetadata, previous: &mut Option<PreviousModule>) {
    if line.starts_with("path\t") && result.path.is_none() {
        result.path = Some(line[5..].to_owned());
        return;
    }

    if line.starts_with("mod\t") || line.starts_with("dep\t") {
        let is_main = line.starts_with("mod\t");
        let module = parse_module_line(&line[4..]);
        *previous = None;
        if let Some(module) = module {
            if is_main {
                if result.main.is_none() {
                    result.main = Some(module);
                    *previous = Some(PreviousModule::Main);
                    return;
                }
            } else {
                result.dependencies.push(module);
                *previous = Some(PreviousModule::Dependency(result.dependencies.len() - 1));
                return;
            }
        }
    } else if let Some(replacement_text) = line.strip_prefix("=>\t") {
        if replacement_text.split('\t').count() == 3
            && let (Some(module), Some(previous_module)) =
                (parse_module_line(replacement_text), previous.take())
        {
            let replacement = GoModuleReplacement {
                path: module.path,
                version: module.version,
                sum: module.sum,
            };
            match previous_module {
                PreviousModule::Main => {
                    if let Some(main) = result.main.as_mut() {
                        main.replacement = Some(replacement);
                    }
                }
                PreviousModule::Dependency(index) => {
                    if let Some(dependency) = result.dependencies.get_mut(index) {
                        dependency.replacement = Some(replacement);
                    }
                }
            }
            return;
        }
        *previous = None;
    } else if let Some(setting_text) = line.strip_prefix("build\t")
        && let Some(setting) = parse_setting(setting_text)
    {
        result.settings.push(setting);
        return;
    }

    result.unparsed_lines.push(line.to_owned());
}

fn parse_module_line(text: &str) -> Option<GoModule> {
    let mut fields = text.split('\t');
    let path = fields.next()?;
    let version = fields.next()?;
    let sum = fields.next();
    if fields.next().is_some() {
        return None;
    }
    Some(GoModule {
        path: path.to_owned(),
        version: version.to_owned(),
        sum: sum.map(str::to_owned),
        replacement: None,
    })
}

fn parse_setting(input: &str) -> Option<GoBuildSetting> {
    let (key, raw_value) = if input.starts_with('"') || input.starts_with('`') {
        let (key, end) = parse_quoted(input)?;
        if input.as_bytes().get(end) != Some(&b'=') {
            return None;
        }
        (key, &input[end + 1..])
    } else {
        let separator = input.find('=')?;
        if separator == 0 {
            return None;
        }
        let key = &input[..separator];
        if key.chars().any(is_unquoted_special) {
            return None;
        }
        (key.to_owned(), &input[separator + 1..])
    };

    let value = if raw_value.starts_with('"') || raw_value.starts_with('`') {
        let (value, end) = parse_quoted(raw_value)?;
        (end == raw_value.len()).then_some(value)?
    } else {
        if raw_value.chars().any(is_unquoted_special) {
            return None;
        }
        raw_value.to_owned()
    };
    Some(GoBuildSetting { key, value })
}

fn is_unquoted_special(character: char) -> bool {
    matches!(character, '=' | ' ' | '\t' | '\r' | '\n' | '"' | '`')
}

fn parse_quoted(input: &str) -> Option<(String, usize)> {
    if let Some(raw) = input.strip_prefix('`') {
        let end = raw.find('`')?;
        return Some((raw[..end].replace('\r', ""), end + 2));
    }
    if !input.starts_with('"') {
        return None;
    }

    let bytes = input.as_bytes();
    let mut output = Vec::new();
    let mut index = 1;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                return String::from_utf8(output)
                    .ok()
                    .map(|value| (value, index + 1));
            }
            b'\n' => return None,
            b'\\' => {
                let escaped = *bytes.get(index + 1)?;
                let simple = match escaped {
                    b'a' => Some(7),
                    b'b' => Some(8),
                    b'f' => Some(12),
                    b'n' => Some(10),
                    b'r' => Some(13),
                    b't' => Some(9),
                    b'v' => Some(11),
                    b'\\' => Some(b'\\'),
                    b'"' => Some(b'"'),
                    _ => None,
                };
                if let Some(byte) = simple {
                    output.push(byte);
                    index += 2;
                    continue;
                }

                let digit_count = match escaped {
                    b'x' => 2,
                    b'u' => 4,
                    b'U' => 8,
                    _ => 0,
                };
                if digit_count != 0 {
                    let digits = bytes.get(index + 2..index + 2 + digit_count)?;
                    let value = parse_hex(digits)?;
                    if escaped == b'x' {
                        output.push(u8::try_from(value).ok()?);
                    } else {
                        let character = char::from_u32(value)?;
                        let mut encoded = [0; 4];
                        output.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
                    }
                    index += 2 + digit_count;
                    continue;
                }

                let octal = bytes.get(index + 1..index + 4)?;
                if !octal.iter().all(|digit| (b'0'..=b'7').contains(digit)) {
                    return None;
                }
                let value = u16::from(octal[0] - b'0') * 64
                    + u16::from(octal[1] - b'0') * 8
                    + u16::from(octal[2] - b'0');
                output.push(u8::try_from(value).ok()?);
                index += 4;
            }
            _ => {
                let character = input[index..].chars().next()?;
                if character == '\n' {
                    return None;
                }
                let width = character.len_utf8();
                output.extend_from_slice(&bytes[index..index + width]);
                index += width;
            }
        }
    }
    None
}

fn parse_hex(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0_u32, |value, digit| {
        let nibble = match digit {
            b'0'..=b'9' => u32::from(*digit - b'0'),
            b'a'..=b'f' => u32::from(*digit - b'a' + 10),
            b'A'..=b'F' => u32::from(*digit - b'A' + 10),
            _ => return None,
        };
        Some((value << 4) | nibble)
    })
}

/// Encode exact bytes as canonical RFC 4648 base64 without line wrapping.
pub fn encode_go_bytes_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied();
        let third = chunk.get(2).copied();
        encoded.push(char::from(ALPHABET[usize::from(first >> 2)]));
        encoded.push(char::from(
            ALPHABET[usize::from(((first & 0b11) << 4) | second.unwrap_or(0) >> 4)],
        ));
        if let Some(second) = second {
            encoded.push(char::from(
                ALPHABET[usize::from(((second & 0b1111) << 2) | third.unwrap_or(0) >> 6)],
            ));
        } else {
            encoded.push('=');
        }
        if let Some(third) = third {
            encoded.push(char::from(ALPHABET[usize::from(third & 0b11_1111)]));
        } else {
            encoded.push('=');
        }
    }
    encoded
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn preserves_local_replacements_empty_sums_and_ordered_duplicate_settings() {
        let parsed = parse_go_module_bytes(
            b"path\texample.invalid/app\nmod\texample.invalid/app\t(devel)\t\ndep\texample.invalid/lib\tv1.2.3\th1:bytes\n=>\t../local lib\t\t\nbuild\tGOOS=linux\nbuild\tGOOS=custom\nbuild\t__proto__=kept\n",
        );
        assert_eq!(parsed.path.as_deref(), Some("example.invalid/app"));
        assert_eq!(
            parsed.main.as_ref().map(|module| module.sum.as_deref()),
            Some(Some(""))
        );
        assert_eq!(parsed.dependencies.len(), 1);
        assert_eq!(
            parsed.dependencies[0].replacement,
            Some(GoModuleReplacement {
                path: "../local lib".to_owned(),
                version: "".to_owned(),
                sum: Some("".to_owned()),
            })
        );
        assert_eq!(
            parsed.settings,
            vec![
                GoBuildSetting {
                    key: "GOOS".to_owned(),
                    value: "linux".to_owned()
                },
                GoBuildSetting {
                    key: "GOOS".to_owned(),
                    value: "custom".to_owned()
                },
                GoBuildSetting {
                    key: "__proto__".to_owned(),
                    value: "kept".to_owned()
                },
            ]
        );
        assert!(parsed.complete);
    }

    #[test]
    fn decodes_go_simple_byte_octal_and_unicode_escapes_and_raw_strings() {
        let parsed = parse_go_module_bytes(
            b"build\t\"key=quoted\"=\"\\a\\v\\xC3\\xA9\\303\\251\\u263a\\U0001F680\"\nbuild\traw=`a\rb`\n",
        );
        assert_eq!(
            parsed.settings,
            vec![
                GoBuildSetting {
                    key: "key=quoted".to_owned(),
                    value: "\x07\x0béé☺🚀".to_owned()
                },
                GoBuildSetting {
                    key: "raw".to_owned(),
                    value: "ab".to_owned()
                },
            ]
        );
        assert!(parsed.complete);
    }

    #[test]
    fn retains_malformed_and_unterminated_utf8_records() {
        let parsed = parse_go_module_bytes(
            b"path\tapp\nmod\tapp\t(devel)\nbuild\tbad=\"\\xff\"\nfuture\tdata\nbuild\tGOARCH=amd64",
        );
        assert_eq!(parsed.path.as_deref(), Some("app"));
        assert_eq!(
            parsed.main.as_ref().map(|module| module.sum.as_ref()),
            Some(None)
        );
        assert!(parsed.settings.is_empty());
        assert_eq!(
            parsed.unparsed_lines,
            vec![
                "build\tbad=\"\\xff\"",
                "future\tdata",
                "build\tGOARCH=amd64",
            ]
        );
        assert!(!parsed.complete);
    }

    #[test]
    fn rejects_duplicate_singleton_records_without_overwriting_the_first() {
        let parsed =
            parse_go_module_bytes(b"path\tfirst\npath\tsecond\nmod\tfirst\tv1\nmod\tsecond\tv2\n");
        assert_eq!(parsed.path.as_deref(), Some("first"));
        assert_eq!(
            parsed.main.as_ref().map(|module| module.version.as_str()),
            Some("v1")
        );
        assert_eq!(
            parsed.unparsed_lines,
            vec!["path\tsecond", "mod\tsecond\tv2"]
        );
        assert!(!parsed.complete);
    }

    #[test]
    fn invalid_utf8_bytes_are_canonical_base64_and_break_only_relevant_context() {
        let invalid = b"dep\t\xff\tv2\t";
        let mut source = b"dep\tfirst\tv1\nbuild\t-tags=\xff\n=>\tlocal\t\t\n".to_vec();
        source.extend_from_slice(invalid);
        source.push(b'\n');
        let parsed = parse_go_module_bytes(&source);
        assert_eq!(
            parsed.dependencies[0]
                .replacement
                .as_ref()
                .map(|item| item.path.as_str()),
            Some("local")
        );
        assert_eq!(
            parsed.unparsed_line_bytes_base64,
            vec!["YnVpbGQJLXRhZ3M9/w==", "ZGVwCf8JdjIJ"]
        );
        assert_eq!(parsed.unparsed_lines, Vec::<String>::new());
        assert!(!parsed.complete);
    }

    #[test]
    fn rejects_out_of_range_octal_and_invalid_unicode_escapes() {
        let parsed =
            parse_go_module_bytes(b"build\tbad=\"\\400\"\nbuild\tinvalid=\"\\U00110000\"\n");
        assert!(parsed.settings.is_empty());
        assert_eq!(parsed.unparsed_lines.len(), 2);
        assert!(!parsed.complete);
    }

    #[test]
    fn undecodable_module_records_clear_pending_replacement_context() {
        for record in [b"mod\t".as_slice(), b"dep\t", b"=>\t"] {
            let mut source = b"dep\tfirst\tv1\n".to_vec();
            source.extend_from_slice(record);
            source.extend_from_slice(b"\xff\tv2\t\n=>\tlocal\t\t\n");
            let parsed = parse_go_module_bytes(&source);
            assert_eq!(parsed.dependencies[0].replacement, None);
            assert_eq!(parsed.unparsed_lines, vec!["=>\tlocal\t\t"]);
            assert_eq!(parsed.unparsed_line_bytes_base64.len(), 1);
            assert!(!parsed.complete);
        }
    }

    #[test]
    fn unrelated_undecodable_records_preserve_pending_replacement_context() {
        for prefix in [b"build\t-tags=".as_slice(), b"future\t"] {
            let mut source = b"dep\tfirst\tv1\n".to_vec();
            source.extend_from_slice(prefix);
            source.extend_from_slice(b"\xff\n=>\tlocal\t\t\n");
            let parsed = parse_go_module_bytes(&source);
            assert_eq!(
                parsed.dependencies[0]
                    .replacement
                    .as_ref()
                    .map(|replacement| replacement.path.as_str()),
                Some("local")
            );
            assert!(parsed.unparsed_lines.is_empty());
            assert_eq!(parsed.unparsed_line_bytes_base64.len(), 1);
            assert!(!parsed.complete);
        }
    }

    #[test]
    fn base64_encoder_matches_canonical_padding() {
        assert_eq!(encode_go_bytes_base64(b"f"), "Zg==");
        assert_eq!(encode_go_bytes_base64(b"fo"), "Zm8=");
        assert_eq!(encode_go_bytes_base64(b"foo"), "Zm9v");
        assert_eq!(encode_go_bytes_base64(b"foob"), "Zm9vYg==");
    }

    #[test]
    fn output_serializes_with_upstream_field_names_and_nulls() {
        let parsed = parse_go_module_bytes(b"mod\tapp\t(devel)\n");
        assert_eq!(
            serde_json::to_string(&parsed).expect("metadata serializes"),
            r#"{"path":null,"main":{"path":"app","version":"(devel)","sum":null,"replacement":null},"dependencies":[],"settings":[],"unparsed_lines":[],"unparsed_line_bytes_base64":[],"complete":true}"#
        );
    }
}
