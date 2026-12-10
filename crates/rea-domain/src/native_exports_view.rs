//! Summary and matching-row pages over retained native-export Evidence.
//!
//! Upstream: `src/domain/analysisView/{nativeExportsView,analysisViewCoverage,selectViewRows}.ts`.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::error::{AnalysisError, InputIssue, InputIssueReason, IssuePathSegment};
use crate::evidence::{ANALYSIS_EVIDENCE_PREDICATE, BinaryArchitecture, Evidence, SubjectFormat};
use crate::json::MAX_SAFE_INTEGER;
use crate::native::native_exports::{
    MAX_NATIVE_EXPORT_ROWS, NativeExports, decode_elf_export_name,
};

const OPERATION: &str = "inspect_native_exports";
const VIEW_OPERATION: &str = "inspect_analysis_view";
const PE_FIELDS: &[&str] = &["name", "ordinal", "address", "forwarder"];
const ELF_FIELDS: &[&str] = &[
    "name",
    "name_bytes_base64",
    "name_utf8_decodable",
    "value",
    "size",
    "type",
    "binding",
    "visibility",
    "version",
];
const ENCODING_UNKNOWN: &str = "Some ELF names lack retained encoding facts and cannot be matched by UTF-8 identity; select their source indices. A no-match page does not establish their absence.";
const COVERAGE_UNKNOWN: &str =
    "Export-table coverage is incomplete; no-match pages do not prove absence.";

/// An admitted summary or native-export page selector, independent of its parent.
#[derive(Debug, Clone, PartialEq)]
pub struct NativeExportsView {
    selector: Selector,
}

#[derive(Debug, Clone, PartialEq)]
enum Selector {
    Summary,
    Exports {
        page: Page,
        names: Option<Vec<String>>,
        indices: Option<Vec<u64>>,
        fields: Option<Vec<String>>,
    },
    Issues {
        page: Page,
        indices: Option<Vec<u64>>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Page {
    pub(crate) offset: u64,
    pub(crate) limit: u64,
}

fn all_fields() -> Vec<&'static str> {
    let mut fields = PE_FIELDS.to_vec();
    for field in ELF_FIELDS {
        if !fields.contains(field) {
            fields.push(field);
        }
    }
    fields
}

impl NativeExportsView {
    /// Admit a strict selector, applying offset 0 and limit 64 to pages.
    ///
    /// # Errors
    /// Returns a typed input error rooted at `view` for an invalid selector.
    pub fn parse(raw: &Value) -> Result<Self, AnalysisError> {
        let object = raw.as_object().ok_or_else(|| {
            view_issue(
                &[],
                InputIssueReason::InvalidType,
                "Expected a view object.",
            )
        })?;
        let kind = object.get("kind").and_then(Value::as_str);
        let selector = match kind {
            Some("summary") => {
                check_keys(object, &["kind"])?;
                Selector::Summary
            }
            Some("native-exports") => {
                let collection = object.get("collection").and_then(Value::as_str);
                let exports = match collection {
                    Some("exports") => true,
                    Some("issues") => false,
                    _ => {
                        return Err(view_issue(
                            &["collection"],
                            InputIssueReason::InvalidValue,
                            "Expected exports or issues.",
                        ));
                    }
                };
                check_keys(
                    object,
                    if exports {
                        &[
                            "kind",
                            "collection",
                            "offset",
                            "limit",
                            "names",
                            "indices",
                            "fields",
                        ]
                    } else {
                        &["kind", "collection", "offset", "limit", "indices"]
                    },
                )?;
                let page = Page {
                    offset: page_integer(object.get("offset"), "offset", 0, 0)?,
                    limit: page_integer(object.get("limit"), "limit", 1, 64)?,
                };
                let indices = optional_array(object, "indices", |value, index| {
                    safe_integer(value, 0).ok_or_else(|| {
                        array_issue("indices", index, "Expected a nonnegative safe integer.")
                    })
                })?;
                if exports {
                    let names = optional_array(object, "names", |value, index| {
                        value.as_str().map(str::to_owned).ok_or_else(|| {
                            array_issue("names", index, "Expected an exact name string.")
                        })
                    })?;
                    let known = all_fields();
                    let fields = optional_array(object, "fields", |value, index| {
                        value
                            .as_str()
                            .filter(|name| known.contains(name))
                            .map(str::to_owned)
                            .ok_or_else(|| array_issue("fields", index, "Unknown export field."))
                    })?;
                    Selector::Exports {
                        page,
                        names,
                        indices,
                        fields,
                    }
                } else {
                    Selector::Issues { page, indices }
                }
            }
            _ => {
                return Err(view_issue(
                    &["kind"],
                    InputIssueReason::InvalidValue,
                    "Native export Evidence supports summary and native-exports views.",
                ));
            }
        };
        Ok(Self { selector })
    }

    /// The strict selector JSON Schema advertised to MCP callers.
    pub fn schema() -> Value {
        let integer = json!({"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INTEGER});
        let indices = json!({"type": "array", "items": integer});
        let page_properties = |collection: &str| {
            json!({
                "kind": {"type": "string", "const": "native-exports"},
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INTEGER, "default": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_SAFE_INTEGER, "default": 64},
                "collection": {"type": "string", "const": collection},
                "indices": indices,
            })
        };
        let mut exports = page_properties("exports");
        exports["names"] = json!({
            "type": "array", "items": {"type": "string"},
            "description": "Exact PE names, or UTF-8 ELF source names. ELF display fallbacks and names with unknown encoding are not identities; use indices for those rows. Omitted includes all names; [] matches none."
        });
        exports["fields"] =
            json!({"type": "array", "items": {"type": "string", "enum": all_fields()}});
        json!({"anyOf": [
            {"type": "object", "properties": {"kind": {"type": "string", "const": "summary"}},
             "required": ["kind"], "additionalProperties": false},
            {"type": "object", "properties": exports,
             "required": ["kind", "collection"], "additionalProperties": false},
            {"type": "object", "properties": page_properties("issues"),
             "required": ["kind", "collection"], "additionalProperties": false}
        ]})
    }

    /// Normalized selector for application Evidence parameters; arrays retain caller order.
    pub fn normalized(&self) -> Value {
        match &self.selector {
            Selector::Summary => json!({"kind": "summary"}),
            Selector::Exports {
                page,
                names,
                indices,
                fields,
            } => {
                let mut output = normalized_page(page, "exports", indices);
                if let Some(selected_names) = names {
                    output["names"] = json!(selected_names);
                }
                if let Some(selected_fields) = fields {
                    output["fields"] = json!(selected_fields);
                }
                output
            }
            Selector::Issues { page, indices } => normalized_page(page, "issues", indices),
        }
    }
}

/// Projected JSON and the limitations to inherit on the view's Evidence envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct NativeExportsViewProjection {
    /// Summary or page result, without an application-owned view digest.
    pub result: Value,
    /// Bounded, unique, sorted parent/report limitations, also included in `result`.
    pub limitations: Vec<String>,
}

/// Project retained facts without reopening or interpreting the source artifact.
///
/// # Errors
/// Returns a typed input error when Evidence verification, operation, predicate,
/// report validation, subject identity, or format-specific field selection fails.
pub fn project_native_exports_view(
    parent: &Evidence,
    view: &NativeExportsView,
) -> Result<NativeExportsViewProjection, AnalysisError> {
    parent
        .verify()
        .map_err(|error| source_cause("evidence_id", error))?;
    if parent.operation != OPERATION {
        return Err(source_issue("operation"));
    }
    if parent.predicate_type != ANALYSIS_EVIDENCE_PREDICATE {
        return Err(source_issue("predicate_type"));
    }
    let report = read_report(&parent.normalized_result)?;
    verify_subject(parent, &report)?;
    let exports = report["exports"]
        .as_array()
        .ok_or_else(|| source_issue("normalized_result"))?;
    let issues = report["issues"]
        .as_array()
        .ok_or_else(|| source_issue("normalized_result"))?;
    let report_limitations = report["limitations"]
        .as_array()
        .ok_or_else(|| source_issue("normalized_result"))?;
    let limitations = bounded_messages(
        parent
            .limitations
            .iter()
            .map(String::as_str)
            .chain(report_limitations.iter().filter_map(Value::as_str)),
        &parent.evidence_id.to_string(),
    );
    let mut unknowns = Vec::new();
    if report["coverage"]["status"] != "complete" {
        unknowns.push(
            report["coverage"]["reason"]
                .as_str()
                .unwrap_or(COVERAGE_UNKNOWN)
                .to_owned(),
        );
    }
    let mut summary = report.clone();
    let summary_members = summary
        .as_object_mut()
        .ok_or_else(|| source_issue("normalized_result"))?;
    summary_members.remove("exports");
    summary_members.remove("issues");
    summary_members.remove("limitations");
    summary_members.insert("export_count".to_owned(), json!(exports.len()));
    summary_members.insert("issue_count".to_owned(), json!(issues.len()));
    summary_members.insert(
        "limitation_count".to_owned(),
        json!(report_limitations.len()),
    );
    let mut result = json!({
        "parent_evidence_id": parent.evidence_id.to_string(),
        "parent_operation": OPERATION,
        "parent_digest": parent.evidence_id.digest().to_string(),
        "artifact": {"path": report["artifact"]["path"], "sha256": report["artifact"]["sha256"]},
        "limitations": limitations,
        "unknowns": [],
        "view": view.normalized(),
    });
    match &view.selector {
        Selector::Summary => {
            result["kind"] = json!("summary");
            result["summary"] = summary;
            result["coverage"] = json!({
                "status": "complete-within-view", "examined": exports.len(), "total": exports.len(),
                "next_offset": null, "exhausted": true,
            });
        }
        Selector::Issues { page, indices } => {
            let (items, total) = select_rows(issues, page, indices.as_deref(), |_| true, None);
            result["kind"] = json!("native-exports");
            result["exports"] = summary;
            result["coverage"] = page_coverage(page, items.len(), total);
            result["items"] = json!(items);
        }
        Selector::Exports {
            page,
            names,
            indices,
            fields,
        } => {
            let elf = report["format"] == "elf";
            let allowed = if elf { ELF_FIELDS } else { PE_FIELDS };
            let mut columns: BTreeSet<&str> = match fields {
                Some(selected) => selected.iter().map(String::as_str).collect(),
                None => allowed.iter().copied().collect(),
            };
            if columns.iter().any(|field| !allowed.contains(field)) {
                return Err(view_issue(
                    &[],
                    InputIssueReason::InvalidValue,
                    &format!(
                        "Selected export fields do not belong to {}; available fields: {}.",
                        if elf { "elf" } else { "pe" },
                        allowed.join(", ")
                    ),
                ));
            }
            let name_set = names
                .as_ref()
                .map(|values| values.iter().map(String::as_str).collect::<BTreeSet<_>>());
            if elf
                && name_set.as_ref().is_some_and(|values| !values.is_empty())
                && exports.iter().any(|row| {
                    row["name_utf8_decodable"].is_null()
                        || (row["name_utf8_decodable"] == true
                            && row["name_bytes_base64"].is_null()
                            && row["name"].as_str().is_some_and(|text| !text.is_ascii()))
                })
            {
                unknowns.push(ENCODING_UNKNOWN.to_owned());
            }
            if elf && columns.contains("name") {
                columns.insert("name_bytes_base64");
                columns.insert("name_utf8_decodable");
            }
            let matches = |row: &Value| {
                name_set.as_ref().is_none_or(|values| {
                    row["name"].as_str().is_some_and(|text| {
                        values.contains(text)
                            && (!elf
                                || (row["name_utf8_decodable"] == true
                                    && (!row["name_bytes_base64"].is_null() || text.is_ascii())))
                    })
                })
            };
            let (items, total) =
                select_rows(exports, page, indices.as_deref(), matches, Some(&columns));
            result["kind"] = json!("native-exports");
            result["exports"] = summary;
            result["coverage"] = page_coverage(page, items.len(), total);
            result["items"] = json!(items);
        }
    }
    result["unknowns"] = json!(unknowns);
    Ok(NativeExportsViewProjection {
        result,
        limitations,
    })
}

fn normalized_page(page: &Page, collection: &str, indices: &Option<Vec<u64>>) -> Value {
    let mut output = json!({"kind": "native-exports", "offset": page.offset, "limit": page.limit,
        "collection": collection});
    if let Some(selected_indices) = indices {
        output["indices"] = json!(selected_indices);
    }
    output
}

pub(crate) fn check_keys(
    object: &Map<String, Value>,
    allowed: &[&str],
) -> Result<(), AnalysisError> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(view_issue(
                &[key],
                InputIssueReason::UnknownArgument,
                "Unknown view member.",
            ));
        }
    }
    Ok(())
}

pub(crate) fn safe_integer(value: &Value, minimum: u64) -> Option<u64> {
    let number = value.as_number()?;
    let integer = number.as_u64().or_else(|| {
        number
            .as_f64()
            .filter(|float| {
                float.is_finite()
                    && float.fract() == 0.0
                    && *float >= 0.0
                    && *float <= MAX_SAFE_INTEGER as f64
            })
            .map(|float| float as u64)
    })?;
    (minimum..=MAX_SAFE_INTEGER)
        .contains(&integer)
        .then_some(integer)
}

pub(crate) fn page_integer(
    value: Option<&Value>,
    key: &str,
    minimum: u64,
    default: u64,
) -> Result<u64, AnalysisError> {
    match value {
        None => Ok(default),
        Some(supplied) => safe_integer(supplied, minimum).ok_or_else(|| {
            view_issue(
                &[key],
                InputIssueReason::OutOfRange,
                "Expected a safe integer within the page range.",
            )
        }),
    }
}

pub(crate) fn optional_array<T>(
    object: &Map<String, Value>,
    key: &str,
    parse: impl Fn(&Value, usize) -> Result<T, AnalysisError>,
) -> Result<Option<Vec<T>>, AnalysisError> {
    let Some(value) = object.get(key) else {
        return Ok(None);
    };
    let array = value
        .as_array()
        .ok_or_else(|| view_issue(&[key], InputIssueReason::InvalidType, "Expected an array."))?;
    array
        .iter()
        .enumerate()
        .map(|(index, item)| parse(item, index))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

pub(crate) fn select_rows(
    rows: &[Value],
    page: &Page,
    indices: Option<&[u64]>,
    matches: impl Fn(&Value) -> bool,
    columns: Option<&BTreeSet<&str>>,
) -> (Vec<Value>, u64) {
    let index_set = indices.map(|values| values.iter().copied().collect::<BTreeSet<_>>());
    let mut selected = Vec::new();
    let mut total = 0_u64;
    for (source_index, row) in (0_u64..).zip(rows) {
        if !index_set
            .as_ref()
            .is_none_or(|values| values.contains(&source_index))
            || !matches(row)
        {
            continue;
        }
        if total >= page.offset && (selected.len() as u64) < page.limit {
            let mut item = Map::new();
            if let Some(members) = row.as_object() {
                for (key, value) in members {
                    if columns.is_none_or(|fields| fields.contains(key.as_str())) {
                        item.insert(key.clone(), value.clone());
                    }
                }
            }
            item.insert("source_index".to_owned(), json!(source_index));
            selected.push(Value::Object(item));
        }
        total += 1;
    }
    (selected, total)
}

pub(crate) fn page_coverage(page: &Page, examined: usize, total: u64) -> Value {
    let count = examined as u64;
    let exhausted = page.offset >= total || count >= total.saturating_sub(page.offset);
    let next_offset = if exhausted {
        None
    } else {
        Some(page.offset + count)
    };
    json!({"status": if examined == 0 { "empty" } else { "page" }, "examined": examined,
        "total": total, "next_offset": next_offset, "exhausted": exhausted})
}

// JavaScript represents integral JSON numbers without distinguishing floats.
pub(crate) fn normalize_integer_numbers(value: &mut Value) {
    match value {
        Value::Number(number) if number.is_f64() => {
            if let Some(integer) = safe_integer(value, 0) {
                *value = json!(integer);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(normalize_integer_numbers),
        Value::Object(members) => members.values_mut().for_each(normalize_integer_numbers),
        _ => {}
    }
}

fn read_report(raw: &Value) -> Result<Value, AnalysisError> {
    let mut normalized = raw.clone();
    normalize_integer_numbers(&mut normalized);
    let elf = normalized["format"] == "elf";
    if elf {
        let rows = normalized["exports"]
            .as_array_mut()
            .ok_or_else(|| source_issue("normalized_result"))?;
        for row in rows {
            let members = row
                .as_object_mut()
                .ok_or_else(|| source_issue("normalized_result"))?;
            members.entry("name_bytes_base64").or_insert(Value::Null);
            members.entry("name_utf8_decodable").or_insert(Value::Null);
            members.entry("visibility").or_insert(json!("unknown"));
            if let Some(Value::Object(version)) = members.get_mut("version") {
                version.entry("name_bytes_base64").or_insert(Value::Null);
                version.entry("name_utf8_decodable").or_insert(Value::Null);
            }
        }
    }
    validate_required_members(&normalized)?;
    // The owning serde type cannot represent historical unknown encoding.
    // Substitute only in the validation copy; projection retains the source facts.
    let mut serde_input = normalized.clone();
    if elf && let Some(rows) = serde_input["exports"].as_array_mut() {
        for row in rows {
            if row["name_utf8_decodable"].is_null() {
                row["name_utf8_decodable"] = json!(false);
            }
            // The owning serde unit marker also cannot read the upstream string.
            // Keep that marker intact in normalized; validate its spelling below.
            if row["version"] == "unknown" {
                row["version"] = Value::Null;
            }
        }
    }
    let typed: NativeExports = serde_json::from_value(serde_input)
        .map_err(|error| source_cause("normalized_result", error))?;
    // Exercise the owning serde contract; the nullable historical facts stay in normalized.
    let typed_rows = match &typed {
        NativeExports::Pe { exports, .. } => exports.len(),
        NativeExports::Elf { exports, .. } => exports.len(),
    };
    if typed_rows > MAX_NATIVE_EXPORT_ROWS || normalized["coverage"]["exports"] != json!(typed_rows)
    {
        return Err(source_issue("normalized_result"));
    }
    validate_report_values(&normalized)?;
    Ok(normalized)
}

fn require_keys(value: &Value, required: &[&str]) -> Result<(), AnalysisError> {
    let members = value
        .as_object()
        .ok_or_else(|| source_issue("normalized_result"))?;
    if required.iter().any(|key| !members.contains_key(*key)) {
        return Err(source_issue("normalized_result"));
    }
    Ok(())
}

fn validate_required_members(report: &Value) -> Result<(), AnalysisError> {
    require_keys(&report["artifact"], &["path", "sha256", "bytes"])?;
    if report["artifact"]
        .as_object()
        .is_some_and(|members| members.len() != 3)
    {
        return Err(source_issue("normalized_result"));
    }
    require_keys(&report["coverage"], &["reason"])?;
    if report["format"] == "pe" {
        require_keys(report, &["export_directory"])?;
        if !report["export_directory"].is_null() {
            require_keys(&report["export_directory"], &["dll_name"])?;
        }
    }
    let rows = report["exports"]
        .as_array()
        .ok_or_else(|| source_issue("normalized_result"))?;
    for row in rows {
        if report["format"] == "pe" {
            require_keys(row, &["name", "address", "forwarder"])?;
        } else {
            require_keys(row, &["version"])?;
            if row["version"].is_object() {
                require_keys(&row["version"], &["name"])?;
            }
        }
    }
    let issues = report["issues"]
        .as_array()
        .ok_or_else(|| source_issue("normalized_result"))?;
    for issue in issues {
        require_keys(issue, &["location"])?;
    }
    Ok(())
}

fn validate_report_values(report: &Value) -> Result<(), AnalysisError> {
    let nonempty = |value: &Value| value.as_str().is_some_and(|text| !text.is_empty());
    let optional_nonempty = |value: &Value| value.is_null() || nonempty(value);
    let address = |value: &Value| {
        value
            .as_str()
            .and_then(|text| text.strip_prefix("0x"))
            .is_some_and(|digits| {
                !digits.is_empty()
                    && digits
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
    };
    let mut valid = nonempty(&report["architecture"])
        && matches!(report["bits"].as_u64(), Some(32 | 64))
        && optional_nonempty(&report["coverage"]["reason"]);
    if let Some(values) = report["limitations"].as_array() {
        valid &= values.iter().all(nonempty);
    }
    if let Some(issues) = report["issues"].as_array() {
        valid &= issues.iter().all(|issue| {
            optional_nonempty(&issue["location"])
                && nonempty(&issue["message"])
                && [
                    "malformed_entry",
                    "name_unreadable",
                    "version_unresolved",
                    "table_unavailable",
                ]
                .contains(&issue["code"].as_str().unwrap_or(""))
        });
    }
    let rows = report["exports"]
        .as_array()
        .ok_or_else(|| source_issue("normalized_result"))?;
    if report["format"] == "pe" {
        valid &= rows.iter().all(|row| {
            optional_nonempty(&row["name"])
                && row["ordinal"]
                    .as_u64()
                    .is_some_and(|ordinal| ordinal <= 0x1_ffff_fffd)
                && (row["address"].is_null() || address(&row["address"]))
                && optional_nonempty(&row["forwarder"])
        });
    } else {
        valid &= matches!(report["byte_order"].as_str(), Some("little" | "big"));
        for row in rows {
            valid &= nonempty(&row["name"])
                && address(&row["value"])
                && row["size"].as_str().is_some_and(|size| {
                    !size.is_empty() && size.bytes().all(|byte| byte.is_ascii_digit())
                })
                && matches!(
                    row["type"].as_str(),
                    Some("function" | "ifunc" | "object" | "tls" | "other")
                )
                && matches!(row["binding"].as_str(), Some("global" | "weak" | "unique"))
                && matches!(
                    row["visibility"].as_str(),
                    Some("default" | "protected" | "unknown")
                );
            validate_encoding(row)?;
            valid &= row["version"].is_null()
                || row["version"] == "unknown"
                || row["version"].is_object();
            if row["version"].is_object() {
                let version = &row["version"];
                valid &= version["index"]
                    .as_u64()
                    .is_some_and(|index| (2..=0x7fff).contains(&index))
                    && optional_nonempty(&version["name"]);
                validate_encoding(version)?;
            }
        }
    }
    if valid {
        Ok(())
    } else {
        Err(source_issue("normalized_result"))
    }
}

fn validate_encoding(row: &Value) -> Result<(), AnalysisError> {
    if let Some(encoded) = row["name_bytes_base64"].as_str() {
        let bytes = decode_base64(encoded).ok_or_else(|| source_issue("normalized_result"))?;
        if let Some(utf8) = row["name_utf8_decodable"].as_bool() {
            let (decoded, decodable, _) = decode_elf_export_name(&bytes);
            if row["name"] != decoded || utf8 != decodable {
                return Err(source_issue("normalized_result"));
            }
        }
    }
    Ok(())
}

fn decode_base64(encoded: &str) -> Option<Vec<u8>> {
    if !encoded.len().is_multiple_of(4) {
        return None;
    }
    let mut decoded = Vec::with_capacity(encoded.len() / 4 * 3);
    let (chunks, _) = encoded.as_bytes().as_chunks::<4>();
    let count = chunks.len();
    for (index, chunk) in chunks.iter().enumerate() {
        let a = base64_digit(chunk[0])?;
        let b = base64_digit(chunk[1])?;
        decoded.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if chunk[3] != b'=' || b & 15 != 0 || index + 1 != count {
                return None;
            }
        } else {
            let c = base64_digit(chunk[2])?;
            decoded.push((b << 4) | (c >> 2));
            if chunk[3] == b'=' {
                if c & 3 != 0 || index + 1 != count {
                    return None;
                }
            } else {
                decoded.push((c << 6) | base64_digit(chunk[3])?);
            }
        }
    }
    Some(decoded)
}

fn base64_digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn verify_subject(parent: &Evidence, report: &Value) -> Result<(), AnalysisError> {
    let elf = report["format"] == "elf";
    let architecture = report["architecture"]
        .as_str()
        .ok_or_else(|| source_issue("normalized_result"))?;
    let expected_architecture = match architecture {
        "386" => Some(BinaryArchitecture::X86),
        "amd64" => Some(BinaryArchitecture::X86_64),
        "arm" => Some(BinaryArchitecture::Arm),
        "arm64" => Some(BinaryArchitecture::Arm64),
        "ppc" | "ppc64" if elf => Some(BinaryArchitecture::PowerPc),
        "mips" if elf => Some(BinaryArchitecture::Mips),
        "riscv" if elf => Some(BinaryArchitecture::RiscV),
        label => {
            let prefix = if elf { "elf-machine-" } else { "pe-machine-" };
            match label.strip_prefix(prefix) {
                Some(digits) => {
                    let machine = digits
                        .parse::<u16>()
                        .map_err(|error| source_issue("normalized_result").with_cause(error))?;
                    if elf {
                        BinaryArchitecture::from_elf_machine(machine)
                    } else {
                        BinaryArchitecture::from_pe_machine(machine)
                    }
                }
                None => None,
            }
        }
    };
    if parent.subject.as_ref().is_some_and(|subject| {
        subject.local_path == report["artifact"]["path"].as_str().unwrap_or("")
            && subject.digest.sha256.to_string()
                == report["artifact"]["sha256"].as_str().unwrap_or("")
            && subject.format
                == if elf {
                    SubjectFormat::Elf
                } else {
                    SubjectFormat::Pe
                }
            && subject.architecture == expected_architecture
    }) {
        Ok(())
    } else {
        Err(source_issue("subject"))
    }
}

pub(crate) fn bounded_messages<'a>(
    values: impl Iterator<Item = &'a str>,
    evidence_id: &str,
) -> Vec<String> {
    const MAX_BYTES: usize = 256 * 1024;
    let unique: BTreeSet<&str> = values.collect();
    let wire_bytes = |value: &str| {
        value
            .encode_utf16()
            .count()
            .saturating_mul(18)
            .saturating_add(6)
            .saturating_mul(3)
    };
    if unique.iter().fold(0_usize, |total, value| {
        total.saturating_add(wire_bytes(value))
    }) <= MAX_BYTES
    {
        return unique.into_iter().map(str::to_owned).collect();
    }
    let notice = |omitted: usize| {
        format!(
            "{omitted} additional limitations omitted from this view; consult source parent Evidence {evidence_id} for the complete list (the caller-supplied record, or its retaining session)."
        )
    };
    let mut remaining = MAX_BYTES.saturating_sub(wire_bytes(&notice(unique.len())));
    let mut retained = Vec::new();
    for value in &unique {
        let bytes = wire_bytes(value);
        if bytes <= remaining {
            retained.push((*value).to_owned());
            remaining -= bytes;
        }
    }
    let omitted = unique.len() - retained.len();
    if omitted != 0 {
        retained.push(notice(omitted));
    }
    retained
}

pub(crate) fn view_issue(path: &[&str], reason: InputIssueReason, message: &str) -> AnalysisError {
    AnalysisError::input(
        VIEW_OPERATION,
        [
            InputIssue::new(std::iter::once("view").chain(path.iter().copied()), reason)
                .with_message(message),
        ],
    )
}

pub(crate) fn array_issue(key: &str, index: usize, message: &str) -> AnalysisError {
    AnalysisError::input(
        VIEW_OPERATION,
        [InputIssue::new(
            [
                IssuePathSegment::from("view"),
                IssuePathSegment::from(key),
                IssuePathSegment::Index(index as u64),
            ],
            InputIssueReason::InvalidValue,
        )
        .with_message(message)],
    )
}

const SOURCE_MESSAGE: &str =
    "The native-export parent Evidence is invalid or does not identify this report.";

fn source_issue(field: &str) -> AnalysisError {
    source_message(field, SOURCE_MESSAGE)
}

fn source_cause<E>(field: &str, cause: E) -> AnalysisError
where
    E: std::error::Error + Send + Sync + 'static,
{
    let message = format!("{SOURCE_MESSAGE} Cause: {cause}");
    source_message(field, &message).with_cause(cause)
}

pub(crate) fn source_message(field: &str, message: &str) -> AnalysisError {
    AnalysisError::input(
        VIEW_OPERATION,
        [
            InputIssue::new(["source", field], InputIssueReason::InvalidValue)
                .with_message(message),
        ],
    )
}
