//! Compact views over verified, retained Go binary Evidence.
//!
//! Upstream reference: `upstream:src/domain/analysisView/goBinaryView.ts`.

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::error::{AnalysisError, InputIssue, InputIssueReason};
use crate::evidence::{ANALYSIS_EVIDENCE_PREDICATE, Evidence};
use crate::go::GoModule;
use crate::go_binary::{GoBinary, binary_architecture, subject_format, validate_go_binary_report};

/// The optional dependency fields a Go row may expose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GoDependencyField {
    /// Module import path.
    Path,
    /// Observed module version.
    Version,
    /// Go checksum, when present.
    Sum,
    /// Replacement identity, when present.
    Replacement,
}

/// The optional setting fields a Go row may expose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GoSettingField {
    /// Build setting key.
    Key,
    /// Build setting value.
    Value,
}

/// Admitted page controls shared by Go metadata collections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoBinaryPageRequest<F> {
    /// Matching-row offset, before page slicing.
    pub offset: usize,
    /// Maximum rows returned; must be positive.
    pub limit: usize,
    /// Exact original source indices to include.
    pub indices: Option<Vec<usize>>,
    /// Exact output fields to include; an empty list emits only each row's index.
    pub fields: Option<Vec<F>>,
}

/// A typed Go analysis-view request that has passed adapter input admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoBinaryViewRequest {
    /// Return compact build identity and counts.
    Summary,
    /// Page retained dependency rows.
    Dependencies {
        /// Shared page selection.
        page: GoBinaryPageRequest<GoDependencyField>,
        /// Exact module paths; an empty list selects no rows.
        paths: Option<Vec<String>>,
    },
    /// Page retained build-setting rows.
    Settings {
        /// Shared page selection.
        page: GoBinaryPageRequest<GoSettingField>,
        /// Exact setting keys; an empty list selects no rows.
        keys: Option<Vec<String>>,
    },
}

/// Project a compact summary or stable page from complete Go parent Evidence.
///
/// This function never reads the artifact. The Evidence must be intact,
/// produced by `inspect_go_binary`, and identify the exact report artifact.
pub fn project_go_binary_view(
    parent: &Evidence,
    request: &GoBinaryViewRequest,
) -> Result<Value, AnalysisError> {
    parent.verify().map_err(|_| source_issue("evidence_id"))?;
    if parent.operation != "inspect_go_binary"
        || parent.predicate_type != ANALYSIS_EVIDENCE_PREDICATE
    {
        return Err(source_issue("operation"));
    }
    let report: GoBinary = serde_json::from_value(parent.normalized_result.clone())
        .map_err(|_| source_issue("normalized_result"))?;
    if !validate_go_binary_report(&report) {
        return Err(source_issue("normalized_result"));
    }
    if !parent.subject.as_ref().is_some_and(|subject| {
        subject.digest.sha256.to_string() == report.artifact.sha256.to_string()
            && subject.format == subject_format(report.format, report.selected_slice.is_some())
            && subject.architecture == binary_architecture(&report.architecture)
    }) {
        return Err(source_issue("subject"));
    }

    match request {
        GoBinaryViewRequest::Summary => Ok(summary(parent, &report)),
        GoBinaryViewRequest::Dependencies { page, paths } => {
            validate_page(page.limit)?;
            Ok(dependencies(parent, &report, page, paths.as_deref()))
        }
        GoBinaryViewRequest::Settings { page, keys } => {
            validate_page(page.limit)?;
            Ok(settings(parent, &report, page, keys.as_deref()))
        }
    }
}

fn summary(parent: &Evidence, report: &GoBinary) -> Value {
    let build_info = report.build_info.as_ref();
    let runtime_unknown =
        "Embedded build records do not establish complete runtime dependencies or target behavior.";
    let mut unknown_messages = vec![runtime_unknown.to_owned()];
    match build_info {
        None => unknown_messages.push(
            "Build information is unavailable; language and dependencies remain unknown."
                .to_owned(),
        ),
        Some(module_info) => {
            if !module_info.module.complete {
                unknown_messages.push(
                    "Some module records were not parsed; consult the complete parent Evidence for original lines and bytes."
                        .to_owned(),
                );
            }
            if module_info.module.main.is_none() {
                unknown_messages.push(
                    "No main module was decoded; embedded dependency coverage remains unknown."
                        .to_owned(),
                );
            }
        }
    }
    let limitations = bounded_messages(
        parent
            .limitations
            .iter()
            .chain(report.limitations.iter())
            .cloned(),
        &parent.evidence_id.to_string(),
        "limitations",
        &[],
    );
    let bounded_unknowns = bounded_messages(
        unknown_messages,
        &parent.evidence_id.to_string(),
        "unknowns",
        &[runtime_unknown],
    );
    let mut summary = json!({
        "bytes": report.artifact.bytes,
        "format": report.format,
        "architecture": report.architecture,
        "bits": report.bits,
        "byte_order": report.byte_order,
        "build_info": build_info.map(summary_build_info),
    });
    if let Some(slice) = &report.selected_slice {
        summary["selected_slice"] = json!(slice);
    }
    json!({
        "kind": "summary",
        "view": {"kind": "summary"},
        "parent_evidence_id": parent.evidence_id.to_string(),
        "parent_operation": "inspect_go_binary",
        "parent_digest": parent.evidence_id.digest().to_string(),
        "artifact": {
            "path": report.artifact.path,
            "sha256": report.artifact.sha256,
        },
        "source_coverage": {
            "build_info_available": build_info.is_some(),
            "module_parse_complete": build_info.map(|module_info| module_info.module.complete),
            "runtime_dependencies": "unknown",
        },
        "limitations": limitations,
        "unknowns": bounded_unknowns,
        "summary": summary,
        "coverage": complete_coverage(),
    })
}

fn summary_build_info(info: &crate::go::GoBuildInfo) -> Value {
    json!({
        "header_offset": info.header_offset,
        "encoding": info.encoding,
        "go_version": info.go_version,
        "version_location": info.version_location,
        "module_location": info.module_location,
        "module": {
            "path": info.module.path,
            "main": info.module.main,
            "complete": info.module.complete,
            "available_counts": {
                "dependencies": info.module.dependencies.len(),
                "settings": info.module.settings.len(),
                "unparsed_lines": info.module.unparsed_lines.len(),
                "unparsed_line_bytes_base64": info.module.unparsed_line_bytes_base64.len(),
            },
        },
    })
}

fn dependencies(
    parent: &Evidence,
    report: &GoBinary,
    page: &GoBinaryPageRequest<GoDependencyField>,
    paths: Option<&[String]>,
) -> Value {
    let rows = match report.build_info.as_ref() {
        Some(build_info) => build_info.module.dependencies.as_slice(),
        None => &[],
    };
    let indices = page
        .indices
        .as_deref()
        .map(|values| values.iter().copied().collect::<BTreeSet<_>>());
    let path_set = paths.map(|values| values.iter().cloned().collect::<BTreeSet<_>>());
    let fields = page
        .fields
        .as_deref()
        .map(|values| values.iter().copied().collect::<BTreeSet<_>>());
    let (selected, total) = select_rows(
        rows,
        page,
        |row, index| {
            indices
                .as_ref()
                .is_none_or(|set: &BTreeSet<usize>| set.contains(&index))
                && path_set
                    .as_ref()
                    .is_none_or(|set: &BTreeSet<String>| set.contains(&row.path))
        },
        |row, index| dependency_value(row, index, fields.as_ref()),
    );
    let coverage = page_coverage(page.offset, selected.len(), total);
    page_result(
        parent,
        report,
        "dependencies",
        dependency_view(page, paths),
        selected,
        coverage,
    )
}

fn settings(
    parent: &Evidence,
    report: &GoBinary,
    page: &GoBinaryPageRequest<GoSettingField>,
    keys: Option<&[String]>,
) -> Value {
    let rows = match report.build_info.as_ref() {
        Some(build_info) => build_info.module.settings.as_slice(),
        None => &[],
    };
    let indices = page
        .indices
        .as_deref()
        .map(|values| values.iter().copied().collect::<BTreeSet<_>>());
    let key_set = keys.map(|values| values.iter().cloned().collect::<BTreeSet<_>>());
    let fields = page
        .fields
        .as_deref()
        .map(|values| values.iter().copied().collect::<BTreeSet<_>>());
    let (selected, total) = select_rows(
        rows,
        page,
        |row, index| {
            indices
                .as_ref()
                .is_none_or(|set: &BTreeSet<usize>| set.contains(&index))
                && key_set
                    .as_ref()
                    .is_none_or(|set: &BTreeSet<String>| set.contains(&row.key))
        },
        |row, index| setting_value(row, index, fields.as_ref()),
    );
    let coverage = page_coverage(page.offset, selected.len(), total);
    page_result(
        parent,
        report,
        "settings",
        setting_view(page, keys),
        selected,
        coverage,
    )
}

fn dependency_value(
    module: &GoModule,
    index: usize,
    fields: Option<&BTreeSet<GoDependencyField>>,
) -> Value {
    let mut row = Map::new();
    row.insert("index".to_owned(), json!(index));
    if wants(fields, GoDependencyField::Path) {
        row.insert("path".to_owned(), json!(module.path));
    }
    if wants(fields, GoDependencyField::Version) {
        row.insert("version".to_owned(), json!(module.version));
    }
    if wants(fields, GoDependencyField::Sum) {
        row.insert("sum".to_owned(), json!(module.sum));
    }
    if wants(fields, GoDependencyField::Replacement) {
        row.insert("replacement".to_owned(), json!(module.replacement));
    }
    Value::Object(row)
}

fn setting_value(
    setting: &crate::go::GoBuildSetting,
    index: usize,
    fields: Option<&BTreeSet<GoSettingField>>,
) -> Value {
    let mut row = Map::new();
    row.insert("index".to_owned(), json!(index));
    if wants(fields, GoSettingField::Key) {
        row.insert("key".to_owned(), json!(setting.key));
    }
    if wants(fields, GoSettingField::Value) {
        row.insert("value".to_owned(), json!(setting.value));
    }
    Value::Object(row)
}

fn wants<T: Ord>(fields: Option<&BTreeSet<T>>, field: T) -> bool {
    fields.is_none_or(|available_fields| available_fields.contains(&field))
}

fn select_rows<T, F: Copy>(
    rows: &[T],
    page: &GoBinaryPageRequest<F>,
    mut matches: impl FnMut(&T, usize) -> bool,
    mut project: impl FnMut(&T, usize) -> Value,
) -> (Vec<Value>, usize) {
    let mut selected = Vec::new();
    let mut total = 0_usize;
    for (index, row) in rows.iter().enumerate() {
        if !matches(row, index) {
            continue;
        }
        if total >= page.offset && selected.len() < page.limit {
            selected.push(project(row, index));
        }
        total += 1;
    }
    (selected, total)
}

fn dependency_view(
    page: &GoBinaryPageRequest<GoDependencyField>,
    path_filters: Option<&[String]>,
) -> Value {
    let mut view = json!({"kind": "go", "collection": "dependencies", "offset": page.offset, "limit": page.limit});
    if let Some(indices) = &page.indices {
        view["indices"] = json!(indices);
    }
    if let Some(selected_paths) = path_filters {
        view["paths"] = json!(selected_paths);
    }
    if let Some(fields) = &page.fields {
        view["fields"] = json!(fields);
    }
    view
}

fn setting_view(
    page: &GoBinaryPageRequest<GoSettingField>,
    key_filters: Option<&[String]>,
) -> Value {
    let mut view =
        json!({"kind": "go", "collection": "settings", "offset": page.offset, "limit": page.limit});
    if let Some(indices) = &page.indices {
        view["indices"] = json!(indices);
    }
    if let Some(selected_keys) = key_filters {
        view["keys"] = json!(selected_keys);
    }
    if let Some(fields) = &page.fields {
        view["fields"] = json!(fields);
    }
    view
}

fn page_result(
    parent: &Evidence,
    report: &GoBinary,
    collection: &str,
    view: Value,
    rows: Vec<Value>,
    coverage: Value,
) -> Value {
    let mut result = shared_fields(parent, report);
    result.insert("kind".to_owned(), json!("go"));
    result.insert("view".to_owned(), view);
    result.insert(
        "page".to_owned(),
        json!({"collection": collection, "rows": rows}),
    );
    result.insert("coverage".to_owned(), coverage);
    Value::Object(result)
}

fn shared_fields(parent: &Evidence, report: &GoBinary) -> Map<String, Value> {
    let build_info = report.build_info.as_ref();
    let mut unknowns = vec![
        "Embedded build records do not establish complete runtime dependencies or target behavior."
            .to_owned(),
    ];
    match build_info {
        None => unknowns.push(
            "Build information is unavailable; language and dependencies remain unknown."
                .to_owned(),
        ),
        Some(module_info) => {
            if !module_info.module.complete {
                unknowns.push(
                    "Some module records were not parsed; consult the complete parent Evidence for original lines and bytes."
                        .to_owned(),
                );
            }
            if module_info.module.main.is_none() {
                unknowns.push(
                    "No main module was decoded; embedded dependency coverage remains unknown."
                        .to_owned(),
                );
            }
        }
    }

    let mut fields = Map::new();
    fields.insert(
        "parent_evidence_id".to_owned(),
        json!(parent.evidence_id.to_string()),
    );
    fields.insert("parent_operation".to_owned(), json!("inspect_go_binary"));
    fields.insert(
        "parent_digest".to_owned(),
        json!(parent.evidence_id.digest().to_string()),
    );
    fields.insert(
        "artifact".to_owned(),
        json!({
            "path": report.artifact.path,
            "sha256": report.artifact.sha256,
        }),
    );
    fields.insert(
        "source_coverage".to_owned(),
        json!({
            "build_info_available": build_info.is_some(),
            "module_parse_complete": build_info.map(|module_info| module_info.module.complete),
            "runtime_dependencies": "unknown",
        }),
    );
    fields.insert(
        "limitations".to_owned(),
        json!(bounded_messages(
            parent
                .limitations
                .iter()
                .chain(report.limitations.iter())
                .cloned(),
            &parent.evidence_id.to_string(),
            "limitations",
            &[],
        )),
    );
    fields.insert(
        "unknowns".to_owned(),
        json!(bounded_messages(
            unknowns,
            &parent.evidence_id.to_string(),
            "unknowns",
            &["Embedded build records do not establish complete runtime dependencies or target behavior."],
        )),
    );
    fields
}

fn complete_coverage() -> Value {
    json!({
        "status": "complete-within-view",
        "examined": 1,
        "total": 1,
        "next_offset": null,
        "exhausted": true,
    })
}

fn page_coverage(offset: usize, examined: usize, total: usize) -> Value {
    let exhausted = offset >= total || examined >= total - offset;
    let next_offset = if exhausted {
        None
    } else {
        Some(offset + examined)
    };
    let status = if examined == 0 { "empty" } else { "page" };
    json!({
        "status": status,
        "examined": examined,
        "total": total,
        "next_offset": next_offset,
        "exhausted": exhausted,
    })
}

fn bounded_messages(
    values: impl IntoIterator<Item = String>,
    evidence_id: &str,
    field: &str,
    required: &[&str],
) -> Vec<String> {
    const MAX_BYTES: usize = 256 * 1024;
    let mut unique: BTreeSet<String> = values.into_iter().collect();
    unique.extend(required.iter().map(|value| (*value).to_owned()));
    let complete: Vec<String> = unique.iter().cloned().collect();
    let total = complete.iter().fold(0_usize, |total, value| {
        total.saturating_add(message_wire_bytes(value))
    });
    if total <= MAX_BYTES {
        return complete;
    }

    let notice = |omitted: usize| {
        format!(
            "{omitted} additional {field} omitted from this view; consult source parent Evidence {evidence_id} for the complete list (the caller-supplied record, or its retaining session)."
        )
    };
    let mut retained = BTreeSet::new();
    let mut remaining = MAX_BYTES.saturating_sub(message_wire_bytes(&notice(complete.len())));
    for value in required
        .iter()
        .map(|value| (*value).to_owned())
        .chain(complete.iter().cloned())
    {
        if retained.contains(&value) {
            continue;
        }
        let bytes = message_wire_bytes(&value);
        if bytes <= remaining {
            retained.insert(value);
            remaining -= bytes;
        }
    }
    let omitted = complete.len().saturating_sub(retained.len());
    if omitted == 0 {
        complete
    } else {
        let mut messages: Vec<_> = retained.into_iter().collect();
        messages.push(notice(omitted));
        messages
    }
}

fn message_wire_bytes(value: &str) -> usize {
    value
        .encode_utf16()
        .count()
        .saturating_mul(18)
        .saturating_add(6)
        .saturating_mul(3)
}

fn validate_page(limit: usize) -> Result<(), AnalysisError> {
    if limit == 0 {
        return Err(AnalysisError::input(
            "inspect_analysis_view",
            [
                InputIssue::new(["view", "limit"], InputIssueReason::OutOfRange)
                    .with_range(Some(1_u64.into()), None),
            ],
        ));
    }
    Ok(())
}

fn source_issue(field: &'static str) -> AnalysisError {
    AnalysisError::input(
        "inspect_analysis_view",
        [
            InputIssue::new(["source", field], InputIssueReason::InvalidValue).with_message(
                "The Go parent Evidence is invalid or does not identify this report.",
            ),
        ],
    )
}
