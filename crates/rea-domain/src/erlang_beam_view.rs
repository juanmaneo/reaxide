//! Summary and table pages over retained Erlang BEAM Evidence.
//!
//! Upstream reference: `upstream:src/domain/analysisView/erlangBeamView.ts`.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::erlang::beam::ErlangBeam;
use crate::error::{AnalysisError, InputIssueReason};
use crate::evidence::{ANALYSIS_EVIDENCE_PREDICATE, Evidence, SubjectFormat};
use crate::native_exports_view::{
    Page, array_issue, bounded_messages, check_keys, normalize_integer_numbers, optional_array,
    page_coverage, page_integer, safe_integer, select_rows, source_message, view_issue,
};

const OPERATION: &str = "inspect_erlang_beam";
const SOURCE_MESSAGE: &str =
    "The BEAM parent Evidence is invalid or does not identify this report.";
const BASE_KEYS: &[&str] = &[
    "kind",
    "collection",
    "names",
    "indices",
    "offset",
    "limit",
    "fields",
];
const COLLECTIONS: &[(&str, &[&str])] = &[
    ("atoms", &["index", "name"]),
    ("exports", &["function_index", "function", "arity", "label"]),
    (
        "imports",
        &[
            "module_index",
            "module",
            "function_index",
            "function",
            "arity",
        ],
    ),
    (
        "lambdas",
        &[
            "function_index",
            "function",
            "arity",
            "label",
            "index",
            "free_vars",
            "old_unique",
        ],
    ),
    ("chunks", &["index", "name", "location", "payload"]),
];
/// Tables that may be absent from a decoded form, in upstream report order.
const NULLABLE_TABLES: [&str; 4] = ["atoms", "exports", "imports", "lambdas"];
const TABLE_MEMBERS: [&str; 5] = ["chunks", "atoms", "exports", "imports", "lambdas"];

/// An admitted BEAM summary or table-page selector, independent of its parent.
#[derive(Debug, Clone, PartialEq)]
pub struct ErlangBeamView {
    selector: Selector,
}

#[derive(Debug, Clone, PartialEq)]
enum Selector {
    Summary,
    Table(Table),
}

#[derive(Debug, Clone, PartialEq)]
struct Table {
    collection: &'static str,
    page: Page,
    names: Option<Vec<String>>,
    indices: Option<Vec<u64>>,
    modules: Option<Vec<String>>,
    fields: Option<Vec<String>>,
}

impl ErlangBeamView {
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
        let selector = match object.get("kind").and_then(Value::as_str) {
            Some("summary") => {
                check_keys(object, &["kind"])?;
                Selector::Summary
            }
            Some("beam") => Selector::Table(Table::parse(object)?),
            _ => {
                return Err(view_issue(
                    &["kind"],
                    InputIssueReason::InvalidValue,
                    "BEAM Evidence supports summary and beam views.",
                ));
            }
        };
        Ok(Self { selector })
    }

    /// Normalized selector for application Evidence parameters; arrays retain caller order.
    pub fn normalized(&self) -> Value {
        match &self.selector {
            Selector::Summary => json!({"kind": "summary"}),
            Selector::Table(table) => table.normalized(),
        }
    }
}

impl Table {
    fn parse(object: &Map<String, Value>) -> Result<Self, AnalysisError> {
        let (collection, known_fields) = object
            .get("collection")
            .and_then(Value::as_str)
            .and_then(|name| COLLECTIONS.iter().find(|(known, _)| *known == name))
            .copied()
            .ok_or_else(|| {
                view_issue(
                    &["collection"],
                    InputIssueReason::InvalidValue,
                    "Expected atoms, exports, imports, lambdas, or chunks.",
                )
            })?;
        let mut allowed = BASE_KEYS.to_vec();
        if collection == "imports" {
            allowed.push("modules");
        }
        check_keys(object, &allowed)?;
        Ok(Self {
            collection,
            page: Page {
                offset: page_integer(object.get("offset"), "offset", 0, 0)?,
                limit: page_integer(object.get("limit"), "limit", 1, 64)?,
            },
            names: strings(object, "names", "Expected an exact name string.")?,
            indices: optional_array(object, "indices", |value, index| {
                safe_integer(value, 0).ok_or_else(|| {
                    array_issue("indices", index, "Expected a nonnegative safe integer.")
                })
            })?,
            modules: strings(object, "modules", "Expected an exact module string.")?,
            fields: optional_array(object, "fields", |value, index| {
                value
                    .as_str()
                    .filter(|name| known_fields.contains(name))
                    .map(str::to_owned)
                    .ok_or_else(|| array_issue("fields", index, "Unknown BEAM field."))
            })?,
        })
    }

    fn normalized(&self) -> Value {
        let mut output = Map::new();
        output.insert("kind".to_owned(), json!("beam"));
        if let Some(names) = &self.names {
            output.insert("names".to_owned(), json!(names));
        }
        if let Some(indices) = &self.indices {
            output.insert("indices".to_owned(), json!(indices));
        }
        output.insert("offset".to_owned(), json!(self.page.offset));
        output.insert("limit".to_owned(), json!(self.page.limit));
        output.insert("collection".to_owned(), json!(self.collection));
        if let Some(modules) = &self.modules {
            output.insert("modules".to_owned(), json!(modules));
        }
        if let Some(fields) = &self.fields {
            output.insert("fields".to_owned(), json!(fields));
        }
        Value::Object(output)
    }

    /// Select a page of retained rows; function names match every arity.
    fn select(&self, rows: &[Value]) -> (Vec<Value>, u64) {
        let names = self.names.as_deref();
        let modules = self.modules.as_deref();
        let columns: Option<BTreeSet<&str>> = self
            .fields
            .as_ref()
            .map(|fields| fields.iter().map(String::as_str).collect());
        let matches = |row: &Value| {
            let name = row.get("name").or_else(|| row.get("function"));
            names.is_none_or(|selected| {
                name.and_then(Value::as_str)
                    .is_some_and(|text| selected.iter().any(|candidate| candidate == text))
            }) && modules.is_none_or(|selected| {
                row.get("module")
                    .and_then(Value::as_str)
                    .is_some_and(|text| selected.iter().any(|candidate| candidate == text))
            })
        };
        select_rows(
            rows,
            &self.page,
            self.indices.as_deref(),
            matches,
            columns.as_ref(),
        )
    }
}

fn strings(
    object: &Map<String, Value>,
    key: &str,
    message: &'static str,
) -> Result<Option<Vec<String>>, AnalysisError> {
    optional_array(object, key, |value, index| {
        value
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| array_issue(key, index, message))
    })
}

/// Projected JSON and the limitations to inherit on the view's Evidence envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct ErlangBeamViewProjection {
    /// Summary or page result, without an application-owned view digest.
    pub result: Value,
    /// Bounded, unique, sorted parent/report limitations, also included in `result`.
    pub limitations: Vec<String>,
}

/// Project retained BEAM facts without reopening the artifact or reinterpreting chunks.
///
/// # Errors
/// Returns a typed input error when the parent Evidence is not intact,
/// is not an `inspect_erlang_beam` observation, holds an invalid report, or
/// does not identify the report's artifact.
pub fn project_erlang_beam_view(
    parent: &Evidence,
    view: &ErlangBeamView,
) -> Result<ErlangBeamViewProjection, AnalysisError> {
    parent
        .verify()
        .map_err(|error| source_cause("evidence_id", error))?;
    if parent.operation != OPERATION || parent.predicate_type != ANALYSIS_EVIDENCE_PREDICATE {
        return Err(source_message("operation", SOURCE_MESSAGE));
    }
    // JavaScript integers have no float/integer distinction, so integral floats are accepted as upstream does.
    let mut normalized = parent.normalized_result.clone();
    normalize_integer_numbers(&mut normalized);
    let report: ErlangBeam = serde_json::from_value(normalized)
        .map_err(|error| source_cause("normalized_result", error))?;
    let subject_matches = parent.subject.as_ref().is_some_and(|subject| {
        // Upstream binds only the digest; the subject path is a rebindable presentation.
        subject.digest.sha256 == report.artifact.sha256
            && subject.format == SubjectFormat::File
            && subject.architecture.is_none()
    });
    if !subject_matches {
        return Err(source_message("subject", SOURCE_MESSAGE));
    }
    let retained =
        serde_json::to_value(&report).map_err(|error| source_cause("normalized_result", error))?;
    if !has_required_members(&parent.normalized_result, &retained)
        || report
            .chunks
            .iter()
            .any(|chunk| chunk.name.encode_utf16().count() != 4)
    {
        return Err(source_message("normalized_result", SOURCE_MESSAGE));
    }
    let mut summary = retained.clone();
    if let Some(members) = summary.as_object_mut() {
        members.retain(|key, _| key != "limitations" && !TABLE_MEMBERS.contains(&key.as_str()));
        members.insert(
            "counts".to_owned(),
            json!({
                "atoms": report.atoms.as_ref().map(Vec::len),
                "exports": report.exports.as_ref().map(Vec::len),
                "imports": report.imports.as_ref().map(Vec::len),
                "lambdas": report.lambdas.as_ref().map(Vec::len),
                "chunks": report.chunks.len(),
            }),
        );
        members.insert(
            "limitation_count".to_owned(),
            json!(report.limitations.len()),
        );
    }
    let evidence_id = parent.evidence_id.to_string();
    let limitations = bounded_messages(
        parent
            .limitations
            .iter()
            .chain(&report.limitations)
            .map(String::as_str),
        &evidence_id,
    );
    let unknowns: Vec<String> = NULLABLE_TABLES
        .iter()
        .filter(|table| retained[**table].is_null())
        .map(|table| format!("No {table} table was decoded; runtime absence is not established."))
        .collect();
    let mut result = json!({
        "parent_evidence_id": evidence_id,
        "parent_operation": OPERATION,
        "parent_digest": parent.evidence_id.digest().to_string(),
        "artifact": {"path": report.artifact.path, "sha256": report.artifact.sha256},
        "limitations": limitations,
        "unknowns": unknowns,
        "view": view.normalized(),
    });
    match &view.selector {
        Selector::Summary => {
            let total = report.chunks.len();
            result["kind"] = json!("summary");
            result["summary"] = summary;
            result["coverage"] = json!({
                "status": "complete-within-view", "examined": total, "total": total,
                "next_offset": null, "exhausted": true,
            });
        }
        Selector::Table(table) => {
            // A null table was not decoded; upstream selects over it as zero rows.
            let rows: &[Value] = match retained[table.collection].as_array() {
                Some(rows) => rows,
                None => &[],
            };
            let (items, total) = table.select(rows);
            result["kind"] = json!("beam");
            result["beam"] = summary;
            result["coverage"] = page_coverage(&table.page, items.len(), total);
            result["page"] = json!({"collection": table.collection, "items": items});
        }
    }
    Ok(ErlangBeamViewProjection {
        result,
        limitations,
    })
}

// Serde accepts absent Option fields, while the upstream schema requires explicit nulls.
fn has_required_members(raw: &Value, normalized: &Value) -> bool {
    match (raw, normalized) {
        (Value::Object(source), Value::Object(expected)) => expected.iter().all(|(key, value)| {
            source
                .get(key)
                .is_some_and(|member| has_required_members(member, value))
        }),
        (Value::Array(source), Value::Array(expected)) => {
            source.len() == expected.len()
                && source
                    .iter()
                    .zip(expected)
                    .all(|(left, right)| has_required_members(left, right))
        }
        _ => true,
    }
}

fn source_cause<E>(field: &str, cause: E) -> AnalysisError
where
    E: std::error::Error + Send + Sync + 'static,
{
    let message = format!("{SOURCE_MESSAGE} Cause: {cause}");
    source_message(field, &message).with_cause(cause)
}
