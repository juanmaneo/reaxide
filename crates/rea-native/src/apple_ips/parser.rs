//! Bounded JSON-text projection and Apple crash-report interpretation.

use std::collections::BTreeMap;

use rea_domain::native::apple_ips::*;
use rea_domain::native::elf::InspectedArtifact;
use thiserror::Error;

const MAX_DEPTH: usize = 64;
const MAX_UNLISTED: usize = 1024;
const MAX_REASONS: usize = 256;
const LIMITATIONS: [&str; 3] = [
    "Rows reproduce the selected .ips JSON; they do not establish that the process still exists or that a live kernel agrees with the recorded state.",
    "Opened Mach-O and dSYM UUID joins remain unobserved.",
    "Symbol names printed inside the report are recorded claims and are not verified.",
];

/// Resource or format failure while parsing an IPS report.
#[derive(Debug, Error)]
pub enum AppleIpsFailure {
    /// Input text does not satisfy the recognized crash-report format.
    #[error("{0}")]
    Malformed(String),
    /// The report is a different supported DiagnosticReports kind.
    #[error("{0}")]
    Unsupported(String),
    /// A fixed or caller-selected parser allowance was exceeded.
    #[error("{message}")]
    Limit {
        /// Resource boundary that was exceeded.
        boundary: &'static str,
        /// Maximum admitted value for the boundary.
        maximum: u64,
        /// Upstream-compatible failure message.
        message: String,
    },
}

/// Caller-selected resource boundaries reported by the parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppleIpsLimit {
    /// Number of threads.
    Threads,
    /// Number of frames.
    Frames,
    /// Number of images.
    Images,
    /// Number of registers.
    Registers,
    /// Retained integer text.
    IntegerText,
    /// Unlisted object keys.
    UnlistedKeys,
    /// Termination reason rows.
    TerminationReasons,
    /// JSON nesting depth.
    Nesting,
}

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    String(String),
    Number(String, bool),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn kind(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::String(_) => "string",
            Self::Number(_, false) => "integer",
            Self::Number(_, true) => "number",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }
    fn members(&self) -> &[(String, Json)] {
        match self {
            Self::Object(members) => members,
            _ => &[],
        }
    }
    fn unlisted(&self, names: &[&str]) -> Vec<String> {
        self.members()
            .iter()
            .filter(|(key, _)| !names.contains(&key.as_str()))
            .map(|(key, _)| key.clone())
            .collect()
    }

    fn string(&self) -> Option<&str> {
        if let Self::String(text) = self {
            Some(text)
        } else {
            None
        }
    }
    fn integer(&self) -> Option<&str> {
        match self {
            Self::Number(text, false) => Some(text),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    text: &'a str,
    pos: usize,
    depth: usize,
}
impl<'a> JsonParser<'a> {
    fn parse(text: &'a str) -> Result<Json, String> {
        let mut parser = Self {
            text,
            pos: 0,
            depth: 0,
        };
        let value = parser.value()?;
        parser.ws();
        if parser.pos != text.len() {
            return Err("has trailing JSON text after the first complete value".into());
        }
        Ok(value)
    }
    fn ws(&mut self) {
        while self
            .text
            .as_bytes()
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.pos += 1;
        }
    }
    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        match self.text.as_bytes().get(self.pos).copied() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::String),
            Some(b't') => {
                self.literal("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.literal("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.literal("null")?;
                Ok(Json::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(format!(
                "Unexpected {:?} at JSON offset {}",
                self.text[self.pos..].chars().next().unwrap_or('\0'),
                self.pos
            )),
            None => Err("Unexpected end of JSON input".into()),
        }
    }
    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("JSON nesting exceeds 64 levels".into());
        }
        Ok(())
    }
    fn object(&mut self) -> Result<Json, String> {
        self.enter()?;
        self.pos += 1;
        self.ws();
        let mut members = Vec::new();
        if self.take(b'}') {
            self.depth -= 1;
            return Ok(Json::Object(members));
        }
        loop {
            self.ws();
            if self.text.as_bytes().get(self.pos) != Some(&b'"') {
                return Err(format!("Expected a JSON object key at offset {}", self.pos));
            }
            let key = self.string()?;
            self.ws();
            self.expect(b':')?;
            if members.iter().any(|(seen, _)| seen == &key) {
                return Err(format!("Duplicate JSON object key {key:?}"));
            }
            let value = self.value()?;
            members.push((key, value));
            self.ws();
            if self.take(b'}') {
                break;
            }
            self.expect(b',')?;
        }
        self.depth -= 1;
        Ok(Json::Object(members))
    }
    fn array(&mut self) -> Result<Json, String> {
        self.enter()?;
        self.pos += 1;
        self.ws();
        let mut items = Vec::new();
        if self.take(b']') {
            self.depth -= 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value()?);
            self.ws();
            if self.take(b']') {
                break;
            }
            self.expect(b',')?;
        }
        self.depth -= 1;
        Ok(Json::Array(items))
    }
    fn string(&mut self) -> Result<String, String> {
        let start = self.pos;
        self.pos += 1;
        while let Some(byte) = self.text.as_bytes().get(self.pos).copied() {
            match byte {
                b'"' => {
                    self.pos += 1;
                    let raw = &self.text[start..self.pos];
                    let value: String = serde_json::from_str(raw)
                        .map_err(|_| "Invalid JSON string escape".to_owned())?;
                    if value
                        .encode_utf16()
                        .any(|unit| (0xd800..=0xdfff).contains(&unit))
                    {
                        return Err("JSON string contains an unpaired surrogate".into());
                    }
                    return Ok(value);
                }
                b'\\' => {
                    self.pos += 2;
                }
                0..=31 => return Err("Unescaped control character in JSON string".into()),
                _ => self.pos += 1,
            }
        }
        Err("Unterminated JSON string".into())
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        let bytes = self.text.as_bytes();
        if bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => return Err("Invalid JSON number".into()),
        }
        let mut fractional = false;
        if bytes.get(self.pos) == Some(&b'.') {
            fractional = true;
            self.pos += 1;
            let at = self.pos;
            while bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if at == self.pos {
                return Err("Invalid JSON number fraction".into());
            }
        }
        if matches!(bytes.get(self.pos), Some(b'e' | b'E')) {
            fractional = true;
            self.pos += 1;
            if matches!(bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let at = self.pos;
            while bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if at == self.pos {
                return Err("Invalid JSON number exponent".into());
            }
        }
        Ok(Json::Number(self.text[start..self.pos].into(), fractional))
    }
    fn literal(&mut self, text: &str) -> Result<(), String> {
        if self.text[self.pos..].starts_with(text) {
            self.pos += text.len();
            Ok(())
        } else {
            Err(format!("Expected {text} in JSON"))
        }
    }
    fn take(&mut self, byte: u8) -> bool {
        if self.text.as_bytes().get(self.pos) == Some(&byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.take(byte) {
            Ok(())
        } else {
            Err(format!(
                "Expected {:?} at JSON offset {}",
                char::from(byte),
                self.pos
            ))
        }
    }
}

struct Reader {
    limit: u64,
    used: u64,
    mismatches: Vec<AppleIpsTypeMismatch>,
}
impl Reader {
    fn reserve(&mut self, chars: usize, hex: bool) -> Result<(), AppleIpsFailure> {
        let hex_chars = if hex {
            chars.saturating_mul(5).div_ceil(6).saturating_add(2)
        } else {
            0
        };
        let cost =
            u64::try_from(chars.saturating_add(hex_chars).saturating_mul(2)).map_err(|_| {
                AppleIpsFailure::Limit {
                    boundary: "integer_text",
                    maximum: self.limit,
                    message: format!(
                        "IPS integer text reservation exceeds the {}-byte UTF-16 allowance",
                        self.limit
                    ),
                }
            })?;
        if cost > self.limit.saturating_sub(self.used) {
            return Err(AppleIpsFailure::Limit {
                boundary: "integer_text",
                maximum: self.limit,
                message: format!(
                    "IPS integer text reservation exceeds the {}-byte UTF-16 allowance",
                    self.limit
                ),
            });
        }
        self.used += cost;
        Ok(())
    }
    fn integer(
        &mut self,
        value: Option<&Json>,
        path: &str,
    ) -> Result<Option<RecordedInteger>, AppleIpsFailure> {
        match value {
            None | Some(Json::Null) => Ok(None),
            Some(Json::Number(decimal, false)) => Ok(Some(self.recorded(decimal.clone())?)),
            Some(v) => {
                self.mismatch(path, "integer", v.kind());
                Ok(None)
            }
        }
    }
    fn recorded(&mut self, decimal: String) -> Result<RecordedInteger, AppleIpsFailure> {
        let hex = if decimal.starts_with('-') && decimal != "-0" {
            None
        } else {
            Some(format!("0x{}", decimal_to_hex(&decimal)))
        };
        self.reserve(decimal.len(), hex.is_some())?;
        Ok(RecordedInteger { decimal, hex })
    }
    fn text(&mut self, value: Option<&Json>, path: &str) -> Option<String> {
        match value {
            None | Some(Json::Null) => None,
            Some(Json::String(s)) => Some(s.clone()),
            Some(v) => {
                self.mismatch(path, "string", v.kind());
                None
            }
        }
    }
    fn boolean(&mut self, value: Option<&Json>, path: &str) -> Option<bool> {
        match value {
            None | Some(Json::Null) => None,
            Some(Json::Bool(b)) => Some(*b),
            Some(v) => {
                self.mismatch(path, "boolean", v.kind());
                None
            }
        }
    }
    fn mismatch(&mut self, path: &str, expected: &str, observed: &str) {
        self.mismatches.push(AppleIpsTypeMismatch {
            path: path.into(),
            expected: expected.into(),
            observed: observed.into(),
            recorded_value: None,
            recorded_integer: None,
        });
    }
    fn array<'a>(
        &mut self,
        value: Option<&'a Json>,
        path: &str,
        required: bool,
    ) -> Option<&'a [Json]> {
        match value {
            Some(Json::Array(items)) => Some(items),
            None | Some(Json::Null) if !required => None,
            None => {
                self.mismatch(path, "array", "absent");
                None
            }
            Some(Json::Null) => {
                self.mismatch(path, "array", "null");
                None
            }
            Some(v) => {
                self.mismatch(path, "array", v.kind());
                None
            }
        }
    }
    fn object<'a>(&mut self, value: Option<&'a Json>, path: &str) -> Option<&'a Json> {
        match value {
            None | Some(Json::Null) => None,
            Some(v @ Json::Object(_)) => Some(v),
            Some(v) => {
                self.mismatch(path, "object", v.kind());
                None
            }
        }
    }
    fn unlisted(&mut self, value: &Json, names: &[&str]) -> Result<Vec<String>, AppleIpsFailure> {
        let keys = value.unlisted(names);
        if keys.len() > MAX_UNLISTED {
            return Err(AppleIpsFailure::Limit {
                boundary: "unlisted_keys",
                maximum: MAX_UNLISTED as u64,
                message: format!(
                    "Crash report lists more than {MAX_UNLISTED} unlisted keys in one object"
                ),
            });
        }
        Ok(keys)
    }
    fn index(&mut self, value: Option<&Json>, path: &str) -> Result<Option<u32>, AppleIpsFailure> {
        match value {
            None | Some(Json::Null) => Ok(None),
            Some(Json::Number(n, false)) => match n.parse::<u32>() {
                Ok(i) => Ok(Some(i)),
                Err(_) => {
                    self.reserve(n.len(), false)?;
                    self.mismatches.push(AppleIpsTypeMismatch {
                        path: path.into(),
                        expected: "unsigned 32-bit integer".into(),
                        observed: "integer out of range".into(),
                        recorded_value: None,
                        recorded_integer: Some(n.clone()),
                    });
                    Ok(None)
                }
            },
            Some(v) => {
                self.mismatch(path, "unsigned 32-bit integer", v.kind());
                Ok(None)
            }
        }
    }
}

fn decimal_to_hex(decimal: &str) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

    let digits = decimal.trim_start_matches('-');
    if digits.is_empty() {
        return "0".into();
    }
    let mut work: Vec<u16> = digits.bytes().map(|byte| u16::from(byte - b'0')).collect();
    let mut out = Vec::new();
    while work.iter().any(|digit| *digit != 0) {
        let mut carry = 0_u16;
        for digit in &mut work {
            let value = carry * 10 + *digit;
            *digit = value / 16;
            carry = value % 16;
        }
        out.push(char::from(HEX_DIGITS[usize::from(carry)]));
    }
    if out.is_empty() {
        out.push('0');
    }
    out.iter().rev().collect()
}
fn decimal_add(left: &str, right: &str) -> String {
    let a = left.as_bytes();
    let b = right.as_bytes();
    const DECIMAL_DIGITS: &[u8; 10] = b"0123456789";

    let mut i = a.len();
    let mut j = b.len();
    let mut carry = 0_u16;
    let mut out = Vec::new();
    while i > 0 || j > 0 || carry != 0 {
        let av = if i > 0 {
            i -= 1;
            u16::from(a[i] - b'0')
        } else {
            0
        };
        let bv = if j > 0 {
            j -= 1;
            u16::from(b[j] - b'0')
        } else {
            0
        };
        let sum = av + bv + carry;
        out.push(char::from(DECIMAL_DIGITS[usize::from(sum % 10)]));
        carry = sum / 10;
    }
    out.iter().rev().collect()
}
fn source_meaning(source: Option<&str>) -> Option<String> {
    Some(
        match source? {
            "P" => "process",
            "S" => "shared cache",
            "C" => "shared cache library",
            "K" => "kernel",
            "U" => "kernel cache",
            "T" => "kernel text exec",
            "A" => "absolute",
            _ => return None,
        }
        .into(),
    )
}

/// Parse one bounded Apple crash report without executing the target.
pub fn parse_apple_ips(
    bytes: &[u8],
    artifact: InspectedArtifact,
    input: &InspectAppleIpsInput,
) -> Result<AppleIps, AppleIpsFailure> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        AppleIpsFailure::Malformed(
            "IPS crash reports are UTF-8 JSON text; the selected bytes are not valid UTF-8".into(),
        )
    })?;
    if text.contains('\0') {
        return Err(AppleIpsFailure::Malformed(
            "IPS crash reports are UTF-8 JSON text and cannot contain NUL".into(),
        ));
    }
    let split = text.find(['\r', '\n']).ok_or_else(|| {
        AppleIpsFailure::Malformed(
            "IPS crash report must start with a metadata JSON object on the first line".into(),
        )
    })?;
    if split == 0 {
        return Err(AppleIpsFailure::Malformed(
            "IPS crash report must start with a metadata JSON object on the first line".into(),
        ));
    }
    let mut body_start = split + 1;
    if text.as_bytes().get(split) == Some(&b'\r') && text.as_bytes().get(split + 1) == Some(&b'\n')
    {
        body_start += 1;
    }
    let metadata_json = JsonParser::parse(&text[..split])
        .map_err(|e| AppleIpsFailure::Malformed(format!("IPS metadata: {e}")))?;
    let Json::Object(_) = metadata_json else {
        return Err(AppleIpsFailure::Malformed(
            "IPS metadata is not a JSON object".into(),
        ));
    };
    let bug_type = metadata_json
        .get("bug_type")
        .and_then(Json::string)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppleIpsFailure::Malformed("IPS metadata bug_type is missing or not a string".into())
        })?;
    if bug_type != "309" {
        let recorded = serde_json::to_string(bug_type).map_err(|_| {
            AppleIpsFailure::Malformed("IPS bug_type could not be serialized".into())
        })?;
        return Err(AppleIpsFailure::Unsupported(format!(
            "IPS bug_type {recorded} is not a crash report (309); this operation does not decode other DiagnosticReports types"
        )));
    }
    let mut reader = Reader {
        limit: input.max_integer_text_bytes,
        used: 0,
        mismatches: Vec::new(),
    };
    let metadata_unlisted = reader.unlisted(
        &metadata_json,
        &[
            "bug_type",
            "timestamp",
            "os_version",
            "bundleID",
            "incident_id",
            "name",
            "build_version",
            "platform",
        ],
    )?;
    let metadata = AppleIpsMetadata {
        bug_type: bug_type.into(),
        timestamp: reader.text(metadata_json.get("timestamp"), "metadata.timestamp"),
        os_version: reader.text(metadata_json.get("os_version"), "metadata.os_version"),
        bundle_id: reader.text(metadata_json.get("bundleID"), "metadata.bundleID"),
        incident_id: reader.text(metadata_json.get("incident_id"), "metadata.incident_id"),
        name: reader.text(metadata_json.get("name"), "metadata.name"),
        build_version: reader.text(metadata_json.get("build_version"), "metadata.build_version"),
        platform: reader.integer(metadata_json.get("platform"), "metadata.platform")?,
        unlisted_keys: metadata_unlisted,
    };
    let body_text = &text[body_start..];
    if body_text.trim().is_empty() {
        return Err(AppleIpsFailure::Malformed(
            "IPS crash report body is missing after metadata line".into(),
        ));
    }
    let body_json = JsonParser::parse(body_text)
        .map_err(|e| AppleIpsFailure::Malformed(format!("IPS crash body: {e}")))?;
    let Json::Object(_) = body_json else {
        return Err(AppleIpsFailure::Malformed(
            "IPS crash body is not a JSON object".into(),
        ));
    };
    let mut counts = BTreeMap::new();
    let image_rows = match reader.array(body_json.get("usedImages"), "body.usedImages", true) {
        Some(rows) => rows,
        None => &[],
    };
    limit_count(&mut counts, "images", image_rows.len(), input.max_images)?;
    let mut images = Vec::new();
    for (index, row) in image_rows.iter().enumerate() {
        let path = format!("body.usedImages[{index}]");
        if !matches!(row, Json::Object(_)) {
            reader.mismatch(&path, "object", row.kind());
        }
        let source = reader.text(row.get("source"), &format!("{path}.source"));
        let arch = reader.text(row.get("arch"), &format!("{path}.arch"));
        let raw_uuid = reader.text(row.get("uuid"), &format!("{path}.uuid"));
        let (uuid, malformed) = canonical_uuid(raw_uuid.as_deref());
        if malformed {
            reader.mismatches.push(AppleIpsTypeMismatch {
                path: format!("{path}.uuid"),
                expected: "32 hexadecimal UUID digits with optional canonical hyphens".into(),
                observed: "malformed UUID string".into(),
                recorded_value: raw_uuid.clone(),
                recorded_integer: None,
            });
        }
        images.push(AppleIpsImage {
            index: report_index(index, "images")?,
            source_meaning: source_meaning(source.as_deref()),
            source,
            arch: arch.clone(),
            base: reader.integer(row.get("base"), &format!("{path}.base"))?,
            size: reader.integer(row.get("size"), &format!("{path}.size"))?,
            uuid,
            uuid_unknown: malformed
                || raw_uuid.is_none()
                || arch.as_deref().is_none_or(str::is_empty)
                || row.get("uuid").is_none_or(|v| v.string().is_none()),
            name: reader.text(row.get("name"), &format!("{path}.name")),
            path: reader.text(row.get("path"), &format!("{path}.path")),
        });
    }
    let thread_rows = match reader.array(body_json.get("threads"), "body.threads", true) {
        Some(rows) => rows,
        None => &[],
    };
    limit_count(&mut counts, "threads", thread_rows.len(), input.max_threads)?;
    let faulting_thread = reader.index(body_json.get("faultingThread"), "body.faultingThread")?;
    let faulting_resolves =
        faulting_thread.is_some_and(|thread_index| match host_index(thread_index) {
            Ok(row_index) => thread_rows
                .get(row_index)
                .is_some_and(|row| matches!(row, Json::Object(_))),
            Err(_) => false,
        });
    if let Some(i) = faulting_thread.filter(|_| !faulting_resolves) {
        reader.reserve(i.to_string().len(), false)?;
        let out_of_range = match host_index(i) {
            Ok(row_index) => row_index >= thread_rows.len(),
            Err(_) => true,
        };
        reader.mismatches.push(AppleIpsTypeMismatch {
            path: "body.faultingThread".into(),
            expected: "index of a recorded object row".into(),
            observed: if out_of_range {
                "integer reference out of range"
            } else {
                "integer references a non-object row"
            }
            .into(),
            recorded_value: None,
            recorded_integer: Some(i.to_string()),
        });
    }
    let resolved = if faulting_resolves {
        faulting_thread
    } else {
        None
    };
    let mut threads = Vec::new();
    for (ti, row) in thread_rows.iter().enumerate() {
        let thread_index = report_index(ti, "threads")?;
        let path = format!("body.threads[{ti}]");
        if !matches!(row, Json::Object(_)) {
            reader.mismatch(&path, "object", row.kind());
        }
        let frame_rows = match reader.array(row.get("frames"), &format!("{path}.frames"), false) {
            Some(rows) => rows,
            None => &[],
        };
        let frame_start = match counts.get("frames") {
            Some(count) => *count,
            None => 0,
        };
        let frame_total = frame_start.checked_add(frame_rows.len()).ok_or_else(|| {
            count_limit_failure(
                "frames",
                input.max_frames,
                "frame count overflows the host range",
            )
        })?;
        limit_count(&mut counts, "frames", frame_total, input.max_frames)?;
        let mut frames = Vec::new();
        for (fi, frame) in frame_rows.iter().enumerate() {
            let frame_index = report_index(fi, "frames")?;
            let fp = format!("{path}.frames[{fi}]");
            if !matches!(frame, Json::Object(_)) {
                reader.mismatch(&fp, "object", frame.kind());
            }
            let image_index = reader.index(frame.get("imageIndex"), &format!("{fp}.imageIndex"))?;
            if let Some(ii) =
                image_index.filter(|image_reference| match host_index(*image_reference) {
                    Ok(image_row_index) => images.get(image_row_index).is_none(),
                    Err(_) => true,
                })
            {
                reader.reserve(ii.to_string().len(), false)?;
                reader.mismatches.push(AppleIpsTypeMismatch {
                    path: format!("{fp}.imageIndex"),
                    expected: "index of a recorded object row".into(),
                    observed: "integer reference out of range".into(),
                    recorded_value: None,
                    recorded_integer: Some(ii.to_string()),
                });
            }
            let image_offset =
                reader.integer(frame.get("imageOffset"), &format!("{fp}.imageOffset"))?;
            let base = match image_index {
                Some(image_reference) => match host_index(image_reference) {
                    Ok(image_row_index) => images
                        .get(image_row_index)
                        .and_then(|image| image.base.as_ref()),
                    Err(_) => None,
                },
                None => None,
            };
            let runtime_address = match (base, image_offset.as_ref()) {
                (Some(a), Some(b)) => Some(reader.recorded(decimal_add(&a.decimal, &b.decimal))?),
                _ => None,
            };
            let role = if fi > 0 {
                AppleIpsFrameRole::ReturnAddress
            } else if resolved.is_none() {
                AppleIpsFrameRole::Unknown
            } else if resolved == Some(thread_index) {
                AppleIpsFrameRole::FaultingInstruction
            } else {
                AppleIpsFrameRole::CurrentInstruction
            };
            frames.push(AppleIpsFrame {
                thread_index,
                frame_index,
                image_index,
                image_offset,
                runtime_address,
                role,
                inline: reader.boolean(frame.get("inline"), &format!("{fp}.inline")),
                recorded_symbol: reader.text(frame.get("symbol"), &format!("{fp}.symbol")),
                symbol_location: reader
                    .integer(frame.get("symbolLocation"), &format!("{fp}.symbolLocation"))?,
            });
        }
        let state_path = format!("{path}.threadState");
        let thread_state = reader.object(row.get("threadState"), &state_path);
        let mut registers = Vec::new();
        if let Some(state_object) = thread_state {
            if let Some(xs) = reader.array(state_object.get("x"), &format!("{state_path}.x"), false)
            {
                for (i, v) in xs.iter().enumerate() {
                    let next_register_count =
                        next_count(&counts, "registers", input.max_registers)?;
                    limit_count(
                        &mut counts,
                        "registers",
                        next_register_count,
                        input.max_registers,
                    )?;
                    register_value(
                        &mut reader,
                        &mut registers,
                        format!("x{i}"),
                        v,
                        &format!("{state_path}.x[{i}]"),
                    )?;
                }
            }
            for (key, value) in state_object.members() {
                if key == "x" || key == "flavor" {
                    continue;
                }
                if key == "rosetta" {
                    if let Some(rosetta) =
                        reader.object(Some(value), &format!("{state_path}.rosetta"))
                    {
                        for (name, nested) in rosetta.members() {
                            let next_register_count =
                                next_count(&counts, "registers", input.max_registers)?;
                            limit_count(
                                &mut counts,
                                "registers",
                                next_register_count,
                                input.max_registers,
                            )?;
                            register_value(
                                &mut reader,
                                &mut registers,
                                format!("rosetta.{name}"),
                                nested,
                                &format!("{state_path}.rosetta.{name}"),
                            )?;
                        }
                    }
                    continue;
                }
                let next_register_count = next_count(&counts, "registers", input.max_registers)?;
                limit_count(
                    &mut counts,
                    "registers",
                    next_register_count,
                    input.max_registers,
                )?;
                register_value(
                    &mut reader,
                    &mut registers,
                    key.clone(),
                    value,
                    &format!("{state_path}.{key}"),
                )?;
            }
        }
        threads.push(AppleIpsThread {
            index: thread_index,
            id: reader.integer(row.get("id"), &format!("{path}.id"))?,
            triggered: reader.boolean(row.get("triggered"), &format!("{path}.triggered")),
            name: reader.text(row.get("name"), &format!("{path}.name")),
            queue: reader.text(row.get("queue"), &format!("{path}.queue")),
            frames,
            state_flavor: thread_state.and_then(|state_object| {
                reader.text(state_object.get("flavor"), &format!("{state_path}.flavor"))
            }),
            registers,
        });
    }
    let exception = parse_exception(&mut reader, body_json.get("exception"))?;
    let termination = parse_termination(&mut reader, body_json.get("termination"))?;
    let os_version = parse_os_version(&mut reader, body_json.get("osVersion"))?;
    let process = AppleIpsProcess {
        name: reader.text(body_json.get("procName"), "body.procName"),
        path: reader.text(body_json.get("procPath"), "body.procPath"),
        pid: reader.integer(body_json.get("pid"), "body.pid")?,
        parent: reader.text(body_json.get("parentProc"), "body.parentProc"),
        parent_pid: reader.integer(body_json.get("parentPid"), "body.parentPid")?,
        cpu_type: reader.text(body_json.get("cpuType"), "body.cpuType"),
        translated: reader.boolean(body_json.get("translated"), "body.translated"),
        os_version,
    };
    let classification = classify(exception.as_ref(), termination.as_ref());
    let status = if reader.mismatches.is_empty() {
        "complete"
    } else {
        "partial"
    };
    let frame_count = match counts.get("frames").copied() {
        Some(count) => report_count(count, "frames")?,
        None => 0,
    };
    let register_count = match counts.get("registers").copied() {
        Some(count) => report_count(count, "registers")?,
        None => 0,
    };
    let reason = (!reader.mismatches.is_empty()).then(|| format!("{} recorded value(s) did not satisfy the documented type, format or reference and were not interpreted; see type_mismatches", reader.mismatches.len()));
    let unlisted_body_keys = reader.unlisted(
        &body_json,
        &[
            "procName",
            "procPath",
            "pid",
            "parentPid",
            "parentProc",
            "cpuType",
            "translated",
            "faultingThread",
            "osVersion",
            "exception",
            "termination",
            "threads",
            "usedImages",
        ],
    )?;
    let coverage = AppleIpsCoverage {
        status: status.into(),
        reason,
        threads: report_count(threads.len(), "threads")?,
        frames: frame_count,
        images: report_count(images.len(), "images")?,
        registers: register_count,
        type_mismatches: reader.mismatches,
    };
    Ok(AppleIps {
        artifact,
        metadata,
        process,
        exception,
        termination,
        faulting_thread,
        threads,
        images,
        classification,
        coverage,
        unlisted_body_keys,
        limitations: LIMITATIONS.iter().map(|s| (*s).into()).collect(),
    })
}

fn limit_count(
    counts: &mut BTreeMap<&'static str, usize>,
    key: &'static str,
    count: usize,
    maximum: u64,
) -> Result<(), AppleIpsFailure> {
    let report_count = report_count(count, key)?;
    if u64::from(report_count) > maximum {
        return Err(AppleIpsFailure::Limit {
            boundary: key,
            maximum,
            message: format!(
                "Crash report lists more than {maximum} {}, above the selected {maximum}-entry {key} allowance",
                match key {
                    "images" => "usedImages rows",
                    "registers" => "threadState register slots",
                    _ => key,
                }
            ),
        });
    }
    counts.insert(key, count);
    Ok(())
}

fn report_count(count: usize, boundary: &'static str) -> Result<u32, AppleIpsFailure> {
    u32::try_from(count).map_err(|_| {
        count_limit_failure(
            boundary,
            u64::from(u32::MAX),
            "count exceeds the 32-bit report range",
        )
    })
}

fn report_index(index: usize, boundary: &'static str) -> Result<u32, AppleIpsFailure> {
    u32::try_from(index).map_err(|_| {
        count_limit_failure(
            boundary,
            u64::from(u32::MAX),
            "index exceeds the 32-bit report range",
        )
    })
}

fn host_index(index: u32) -> Result<usize, std::num::TryFromIntError> {
    usize::try_from(index)
}

fn next_count(
    counts: &BTreeMap<&'static str, usize>,
    boundary: &'static str,
    maximum: u64,
) -> Result<usize, AppleIpsFailure> {
    match counts.get(boundary) {
        Some(count) => count.checked_add(1).ok_or_else(|| {
            count_limit_failure(boundary, maximum, "count overflows the host range")
        }),
        None => Ok(1),
    }
}

fn count_limit_failure(boundary: &'static str, maximum: u64, detail: &str) -> AppleIpsFailure {
    AppleIpsFailure::Limit {
        boundary,
        maximum,
        message: format!("Crash report {boundary} {detail}"),
    }
}
fn register_value(
    reader: &mut Reader,
    out: &mut Vec<AppleIpsRegister>,
    name: String,
    value: &Json,
    path: &str,
) -> Result<(), AppleIpsFailure> {
    if matches!(value, Json::Null) {
        return Ok(());
    }
    if let Some(integer) = value.integer() {
        out.push(AppleIpsRegister {
            name,
            value: reader.recorded(integer.into())?,
            description: None,
        });
        return Ok(());
    }
    if matches!(value, Json::Object(_)) {
        let Some(int) = reader.integer(value.get("value"), &format!("{path}.value"))? else {
            if value.get("value").is_none() {
                reader.mismatch(&format!("{path}.value"), "integer", "absent");
            }
            return Ok(());
        };
        out.push(AppleIpsRegister {
            name,
            value: int,
            description: reader.text(value.get("description"), &format!("{path}.description")),
        });
        return Ok(());
    }
    reader.mismatch(path, "integer or object with integer value", value.kind());
    Ok(())
}
fn parse_exception(
    reader: &mut Reader,
    value: Option<&Json>,
) -> Result<Option<AppleIpsException>, AppleIpsFailure> {
    let Some(object) = reader.object(value, "body.exception") else {
        return Ok(None);
    };
    let unlisted_keys =
        reader.unlisted(object, &["type", "signal", "subtype", "codes", "message"])?;
    Ok(Some(AppleIpsException {
        r#type: reader.text(object.get("type"), "body.exception.type"),
        signal: reader.text(object.get("signal"), "body.exception.signal"),
        subtype: reader.text(object.get("subtype"), "body.exception.subtype"),
        codes: reader.text(object.get("codes"), "body.exception.codes"),
        message: reader.text(object.get("message"), "body.exception.message"),
        unlisted_keys,
    }))
}
fn parse_termination(
    reader: &mut Reader,
    value: Option<&Json>,
) -> Result<Option<AppleIpsTermination>, AppleIpsFailure> {
    let Some(object) = reader.object(value, "body.termination") else {
        return Ok(None);
    };
    let reasons = match reader.array(object.get("reasons"), "body.termination.reasons", false) {
        None => None,
        Some(rows) => {
            if rows.len() > MAX_REASONS {
                return Err(AppleIpsFailure::Limit {
                    boundary: "termination_reasons",
                    maximum: MAX_REASONS as u64,
                    message: format!(
                        "Crash report lists more than {MAX_REASONS} termination reasons"
                    ),
                });
            }
            let mut output = Vec::new();
            for (i, row) in rows.iter().enumerate() {
                if let Some(s) = reader.text(Some(row), &format!("body.termination.reasons[{i}]")) {
                    output.push(s);
                }
            }
            Some(output)
        }
    };
    let unlisted_keys = reader.unlisted(
        object,
        &[
            "namespace",
            "code",
            "indicator",
            "flags",
            "byPid",
            "byProc",
            "reasons",
        ],
    )?;
    Ok(Some(AppleIpsTermination {
        namespace: reader.text(object.get("namespace"), "body.termination.namespace"),
        code: reader.integer(object.get("code"), "body.termination.code")?,
        indicator: reader.text(object.get("indicator"), "body.termination.indicator"),
        flags: reader.integer(object.get("flags"), "body.termination.flags")?,
        by_pid: reader.integer(object.get("byPid"), "body.termination.byPid")?,
        by_proc: reader.text(object.get("byProc"), "body.termination.byProc"),
        reasons,
        unlisted_keys,
    }))
}
fn parse_os_version(
    reader: &mut Reader,
    value: Option<&Json>,
) -> Result<Option<AppleIpsOsVersion>, AppleIpsFailure> {
    match value {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(text)) => Ok(Some(AppleIpsOsVersion::Text { text: text.clone() })),
        Some(object @ Json::Object(_)) => {
            let unlisted_keys =
                reader.unlisted(object, &["train", "build", "releaseType", "isEmbedded"])?;
            Ok(Some(AppleIpsOsVersion::Structured {
                train: reader.text(object.get("train"), "body.osVersion.train"),
                build: reader.text(object.get("build"), "body.osVersion.build"),
                release_type: reader.text(object.get("releaseType"), "body.osVersion.releaseType"),
                is_embedded: reader.boolean(object.get("isEmbedded"), "body.osVersion.isEmbedded"),
                unlisted_keys,
            }))
        }
        Some(v) => {
            reader.mismatch("body.osVersion", "string or object", v.kind());
            Ok(None)
        }
    }
}
fn canonical_uuid(raw_uuid: Option<&str>) -> (Option<String>, bool) {
    let Some(raw) = raw_uuid else {
        return (None, false);
    };
    let hex: String = raw.chars().filter(|c| *c != '-').collect();
    if !(hex.len() == 32
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && (raw.len() == 32
            || raw.len() == 36
                && raw.as_bytes().get(8) == Some(&b'-')
                && raw.as_bytes().get(13) == Some(&b'-')
                && raw.as_bytes().get(18) == Some(&b'-')
                && raw.as_bytes().get(23) == Some(&b'-')))
    {
        return (None, true);
    }
    let upper = hex.to_ascii_uppercase();
    if upper == "00000000000000000000000000000000" {
        return (None, false);
    }
    (
        Some(format!(
            "{}-{}-{}-{}-{}",
            &upper[..8],
            &upper[8..12],
            &upper[12..16],
            &upper[16..20],
            &upper[20..]
        )),
        false,
    )
}
fn classify(
    exception: Option<&AppleIpsException>,
    termination: Option<&AppleIpsTermination>,
) -> AppleIpsClassification {
    let mut matches = Vec::new();
    if let Some(code) = termination.and_then(|t| t.code.as_ref()) {
        for (hex, rule) in [
            ("0x8badf00d", "watchdog"),
            ("0xdead10cc", "dead10cc"),
            ("0xc00010ff", "thermal"),
        ] {
            if code.hex.as_deref() == Some(hex) {
                matches.push(AppleIpsClassificationMatch {
                    rule: rule.into(),
                    fields: vec![
                        field("termination.code", &code.decimal),
                        field("termination.code_hex", hex),
                    ],
                });
            }
        }
    }
    if let Some(subtype) = exception.and_then(|e| e.subtype.as_deref()) {
        let mut fields = Vec::new();
        if let Some(t) = exception
            .and_then(|e| e.r#type.as_deref())
            .filter(|s| !s.is_empty())
        {
            fields.push(field("exception.type", t));
        }
        fields.push(field("exception.subtype", subtype));
        if exception.and_then(|e| e.r#type.as_deref()) == Some("EXC_GUARD") {
            for (marker, rule) in [
                ("GUARD_TYPE_FD", "guarded_file_descriptor"),
                ("GUARD_TYPE_MACH_PORT", "guarded_mach_port"),
            ] {
                if subtype.contains(marker) {
                    matches.push(AppleIpsClassificationMatch {
                        rule: rule.into(),
                        fields: fields.clone(),
                    });
                }
            }
        }
        if subtype.ends_with("(possible pointer authentication failure)") {
            matches.push(AppleIpsClassificationMatch {
                rule: "possible_pointer_authentication_failure".into(),
                fields,
            });
        }
    }
    if let Some(t) = termination.filter(|t| t.namespace.as_deref() == Some("DYLD")) {
        let reason = t
            .reasons
            .as_ref()
            .and_then(|rows| rows.iter().find(|r| r.contains("Library not loaded")));
        if t.indicator.as_deref() == Some("Library missing") || reason.is_some() {
            let mut fields = vec![field("termination.namespace", "DYLD")];
            if let Some(i) = t.indicator.as_deref().filter(|s| !s.is_empty()) {
                fields.push(field("termination.indicator", i));
            }
            if let Some(r) = reason {
                fields.push(field("termination.reasons", r));
            }
            matches.push(AppleIpsClassificationMatch {
                rule: "dyld_missing_library".into(),
                fields,
            });
        }
    }
    if matches.is_empty() {
        AppleIpsClassification::Unclassified { matches }
    } else {
        AppleIpsClassification::Classified { matches }
    }
}

fn field(name: &str, value: &str) -> AppleIpsClassificationField {
    AppleIpsClassificationField {
        name: name.into(),
        value: value.into(),
    }
}
