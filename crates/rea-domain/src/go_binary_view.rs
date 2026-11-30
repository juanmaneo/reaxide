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
    let info = report.build_info.as_ref();
    let runtime_unknown =
        "Embedded build records do not establish complete runtime dependencies or target behavior.";
    let mut unknowns = vec![runtime_unknown.to_owned()];
    match info {
        None => unknowns.push(
            "Build information is unavailable; language and dependencies remain unknown."
                .to_owned(),
        ),
        Some(info) => {
            if !info.module.complete {
                unknowns.push(
                    "Some module records were not parsed; consult the complete parent Evidence for original lines and bytes."
                        .to_owned(),
                );
            }
            if info.module.main.is_none() {
                unknowns.push(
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
    let unknowns = bounded_messages(
        unknowns,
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
        "build_info": info.map(summary_build_info),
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
            "build_info_available": info.is_some(),
            "module_parse_complete": info.map(|info| info.module.complete),
            "runtime_dependencies": "unknown",
        },
        "limitations": limitations,
        "unknowns": unknowns,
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
    let rows = report
        .build_info
        .as_ref()
        .map(|info| info.module.dependencies.as_slice())
        .unwrap_or_default();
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
    let rows = report
        .build_info
        .as_ref()
        .map(|info| info.module.settings.as_slice())
        .unwrap_or_default();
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
    fields.is_none_or(|fields| fields.contains(&field))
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
    paths: Option<&[String]>,
) -> Value {
    let mut view = json!({"kind": "go", "collection": "dependencies", "offset": page.offset, "limit": page.limit});
    if let Some(indices) = &page.indices {
        view["indices"] = json!(indices);
    }
    if let Some(paths) = paths {
        view["paths"] = json!(paths);
    }
    if let Some(fields) = &page.fields {
        view["fields"] = json!(fields);
    }
    view
}

fn setting_view(page: &GoBinaryPageRequest<GoSettingField>, keys: Option<&[String]>) -> Value {
    let mut view =
        json!({"kind": "go", "collection": "settings", "offset": page.offset, "limit": page.limit});
    if let Some(indices) = &page.indices {
        view["indices"] = json!(indices);
    }
    if let Some(keys) = keys {
        view["keys"] = json!(keys);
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
    let shared = shared_fields(parent, report);
    let mut result = shared.as_object().cloned().unwrap_or_default();
    result.insert("kind".to_owned(), json!("go"));
    result.insert("view".to_owned(), view);
    result.insert(
        "page".to_owned(),
        json!({"collection": collection, "rows": rows}),
    );
    result.insert("coverage".to_owned(), coverage);
    Value::Object(result)
}

fn shared_fields(parent: &Evidence, report: &GoBinary) -> Value {
    let info = report.build_info.as_ref();
    let mut unknowns = vec![
        "Embedded build records do not establish complete runtime dependencies or target behavior."
            .to_owned(),
    ];
    match info {
        None => unknowns.push(
            "Build information is unavailable; language and dependencies remain unknown."
                .to_owned(),
        ),
        Some(info) => {
            if !info.module.complete {
                unknowns.push(
                    "Some module records were not parsed; consult the complete parent Evidence for original lines and bytes."
                        .to_owned(),
                );
            }
            if info.module.main.is_none() {
                unknowns.push(
                    "No main module was decoded; embedded dependency coverage remains unknown."
                        .to_owned(),
                );
            }
        }
    }
    json!({
        "parent_evidence_id": parent.evidence_id.to_string(),
        "parent_operation": "inspect_go_binary",
        "parent_digest": parent.evidence_id.digest().to_string(),
        "artifact": {
            "path": report.artifact.path,
            "sha256": report.artifact.sha256,
        },
        "source_coverage": {
            "build_info_available": info.is_some(),
            "module_parse_complete": info.map(|info| info.module.complete),
            "runtime_dependencies": "unknown",
        },
        "limitations": bounded_messages(
            parent.limitations.iter().chain(report.limitations.iter()).cloned(),
            &parent.evidence_id.to_string(),
            "limitations",
            &[],
        ),
        "unknowns": bounded_messages(
            unknowns,
            &parent.evidence_id.to_string(),
            "unknowns",
            &["Embedded build records do not establish complete runtime dependencies or target behavior."],
        ),
    })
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

#[cfg(test)]
mod tests {
    use serde_json::{Map, json};

    use super::{
        GoBinaryPageRequest, GoBinaryViewRequest, GoDependencyField, GoSettingField,
        project_go_binary_view,
    };
    use crate::digest::Sha256Digest;
    use crate::error::AnalysisErrorTag;
    use crate::evidence::{Evidence, EvidenceObservation, EvidenceProvider, EvidenceSubjectTarget};
    use crate::go::{
        GoBuildInfo, GoBuildInfoEncoding, GoStringLocation, encode_go_bytes_base64,
        parse_go_module_bytes,
    };
    use crate::go_binary::{GoBinary, GoBinaryByteOrder, GoBinaryFormat, subject_format};
    use crate::native::elf::InspectedArtifact;

    fn report() -> GoBinary {
        const MODULE_START: &[u8; 16] = &[
            0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6,
            0x18, 0xe6,
        ];
        const MODULE_END: &[u8; 16] = &[
            0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16,
            0xd8, 0xf2,
        ];
        let module_text = concat!(
            "path\texample/main\n",
            "mod\texample/main\t(devel)\t\n",
            "dep\texample/one\tv1.0.0\t\n",
            "dep\texample/two\tv2.0.0\th1:checksum\n",
            "build\tGOOS=linux\n",
            "build\tGOARCH=amd64\n",
            "future\tunknown\n",
        );
        let mut module_bytes = MODULE_START.to_vec();
        module_bytes.extend_from_slice(module_text.as_bytes());
        module_bytes.extend_from_slice(MODULE_END);
        let module_length = module_bytes.len();
        GoBinary {
            artifact: InspectedArtifact {
                path: "/artifacts/program".to_owned(),
                sha256: "a".repeat(64).parse().unwrap(),
                bytes: 512,
            },
            format: GoBinaryFormat::Elf,
            architecture: "amd64".to_owned(),
            bits: 64,
            byte_order: GoBinaryByteOrder::Little,
            selected_slice: None,
            build_info: Some(GoBuildInfo {
                header_offset: 128,
                encoding: GoBuildInfoEncoding::Inline,
                go_version: Some("go1.23.0".to_owned()),
                go_version_bytes_base64: encode_go_bytes_base64(b"go1.23.0"),
                module_text: Some(module_text.to_owned()),
                module_bytes_base64: encode_go_bytes_base64(&module_bytes),
                version_location: GoStringLocation {
                    offset: 160,
                    bytes: 8,
                },
                module_location: GoStringLocation {
                    offset: 176,
                    bytes: module_length,
                },
                module: parse_go_module_bytes(module_text.as_bytes()),
            }),
            limitations: vec!["bounded test limitation".to_owned()],
        }
    }

    fn parent(report: &GoBinary) -> Evidence {
        parent_with_limitations(report, Vec::new())
    }

    fn parent_with_limitations(report: &GoBinary, limitations: Vec<String>) -> Evidence {
        let target = EvidenceSubjectTarget {
            path: report.artifact.path.clone(),
            sha256: report.artifact.sha256,
            format: subject_format(report.format, report.selected_slice.is_some()),
            architecture: crate::go_binary::binary_architecture(&report.architecture),
        };
        let provider = EvidenceProvider {
            id: "go-build-info".to_owned(),
            name: "REA Go build-information reader".to_owned(),
            version: Some("1".to_owned()),
        };
        let parameters = Map::from_iter([("path".to_owned(), json!(report.artifact.path))]);
        let mut observation = EvidenceObservation::new(
            "inspect_go_binary",
            parameters,
            serde_json::to_value(report).unwrap(),
        );
        observation.limitations = limitations;
        Evidence::create(Some(&target), &provider, observation).unwrap()
    }

    fn page<F>(
        offset: usize,
        limit: usize,
        indices: Option<Vec<usize>>,
        fields: Option<Vec<F>>,
    ) -> GoBinaryPageRequest<F> {
        GoBinaryPageRequest {
            offset,
            limit,
            indices,
            fields,
        }
    }

    #[test]
    fn dependency_filters_intersect_and_preserve_parent_indices_through_paging() {
        let report = report();
        let parent = parent(&report);
        let request = GoBinaryViewRequest::Dependencies {
            page: page(0, 1, Some(vec![1, 0]), Some(vec![GoDependencyField::Path])),
            paths: Some(vec!["example/two".to_owned()]),
        };
        let result = project_go_binary_view(&parent, &request).unwrap();
        assert_eq!(
            result["view"],
            json!({
                "kind": "go",
                "collection": "dependencies",
                "offset": 0,
                "limit": 1,
                "indices": [1, 0],
                "paths": ["example/two"],
                "fields": ["path"],
            })
        );
        assert_eq!(
            result["page"]["rows"],
            json!([{"index": 1, "path": "example/two"}])
        );
        assert_eq!(result["coverage"]["total"], 1);
        assert_eq!(result["coverage"]["status"], "page");
        assert!(result["coverage"]["exhausted"].as_bool().unwrap());
    }

    #[test]
    fn empty_filters_select_nothing_and_empty_fields_keep_only_the_index() {
        let report = report();
        let parent = parent(&report);
        let none = project_go_binary_view(
            &parent,
            &GoBinaryViewRequest::Dependencies {
                page: page(0, 10, Some(Vec::new()), None),
                paths: None,
            },
        )
        .unwrap();
        assert_eq!(none["page"]["rows"], json!([]));
        assert_eq!(none["coverage"]["total"], 0);
        assert_eq!(none["coverage"]["status"], "empty");

        let only_index = project_go_binary_view(
            &parent,
            &GoBinaryViewRequest::Dependencies {
                page: page(0, 1, None, Some(Vec::new())),
                paths: None,
            },
        )
        .unwrap();
        assert_eq!(only_index["page"]["rows"], json!([{"index": 0}]));
        assert_eq!(only_index["coverage"]["next_offset"], 1);
    }

    #[test]
    fn offset_past_the_filtered_collection_is_empty_and_exhausted() {
        let report = report();
        let parent = parent(&report);
        let result = project_go_binary_view(
            &parent,
            &GoBinaryViewRequest::Dependencies {
                page: page(3, 1, None, None),
                paths: Some(vec!["example/two".to_owned()]),
            },
        )
        .unwrap();
        assert_eq!(result["page"]["rows"], json!([]));
        assert_eq!(result["coverage"]["total"], 1);
        assert!(result["coverage"]["next_offset"].is_null());
        assert_eq!(result["coverage"]["exhausted"], true);
    }

    #[test]
    fn settings_page_keeps_original_index_and_explicit_nulls_are_preserved() {
        let report = report();
        let parent = parent(&report);
        let result = project_go_binary_view(
            &parent,
            &GoBinaryViewRequest::Settings {
                page: page(1, 1, None, Some(vec![GoSettingField::Value])),
                keys: None,
            },
        )
        .unwrap();
        assert_eq!(
            result["page"]["rows"],
            json!([{"index": 1, "value": "amd64"}])
        );
        assert_eq!(result["coverage"]["total"], 2);
        assert!(result["coverage"]["exhausted"].as_bool().unwrap());
    }

    #[test]
    fn summary_keeps_parent_reference_unknown_runtime_coverage_and_counts_only() {
        let report = report();
        let parent = parent(&report);
        let result = project_go_binary_view(&parent, &GoBinaryViewRequest::Summary).unwrap();
        assert_eq!(result["kind"], "summary");
        assert_eq!(result["parent_evidence_id"], parent.evidence_id.to_string());
        assert_eq!(result["source_coverage"]["runtime_dependencies"], "unknown");
        assert_eq!(
            result["summary"]["build_info"]["module"]["available_counts"]["dependencies"],
            2
        );
        assert_eq!(
            result["summary"]["build_info"]["module"]["available_counts"]["settings"],
            2
        );
        assert!(result["summary"]["build_info"].get("module_text").is_none());
        assert!(
            result["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| { item.as_str().unwrap().contains("runtime dependencies") })
        );
    }

    #[test]
    fn refuses_structurally_valid_but_semantically_invalid_retained_reports() {
        let mut report = report();
        let info = report.build_info.as_mut().unwrap();
        info.module_location.offset = usize::MAX;
        let parent = parent(&report);
        assert!(project_go_binary_view(&parent, &GoBinaryViewRequest::Summary).is_err());
    }

    #[test]
    fn bounds_inherited_messages_and_keeps_the_complete_parent_reference() {
        let report = report();
        let limitations = (0..8)
            .map(|index| format!("{index}-{}", "x".repeat(6_000)))
            .collect();
        let parent = parent_with_limitations(&report, limitations);
        let result = project_go_binary_view(&parent, &GoBinaryViewRequest::Summary).unwrap();
        let messages = result["limitations"].as_array().unwrap();
        assert!(messages.iter().any(|message| {
            message
                .as_str()
                .is_some_and(|message| message.contains(&parent.evidence_id.to_string()))
        }));
        let estimated_bytes: usize = messages
            .iter()
            .map(|message| super::message_wire_bytes(message.as_str().unwrap()))
            .sum();
        assert!(estimated_bytes <= 256 * 1024);
    }

    #[test]
    fn refuses_a_verified_evidence_record_with_a_conflicting_subject() {
        let report = report();
        let provider = EvidenceProvider {
            id: "go-build-info".to_owned(),
            name: "REA Go build-information reader".to_owned(),
            version: Some("1".to_owned()),
        };
        let wrong_target = EvidenceSubjectTarget {
            path: report.artifact.path.clone(),
            sha256: Sha256Digest::of(b"different artifact"),
            format: subject_format(report.format, false),
            architecture: Some(crate::evidence::BinaryArchitecture::Arm64),
        };
        let observation = EvidenceObservation::new(
            "inspect_go_binary",
            Map::from_iter([("path".to_owned(), json!(report.artifact.path))]),
            serde_json::to_value(&report).unwrap(),
        );
        let parent = Evidence::create(Some(&wrong_target), &provider, observation).unwrap();
        assert!(project_go_binary_view(&parent, &GoBinaryViewRequest::Summary).is_err());
    }

    #[test]
    fn refuses_zero_page_limit() {
        let report = report();
        let parent = parent(&report);
        let error = project_go_binary_view(
            &parent,
            &GoBinaryViewRequest::Settings {
                page: page(0, 0, None, None),
                keys: None,
            },
        )
        .unwrap_err();
        assert_eq!(error.tag(), AnalysisErrorTag::AnalysisInputError);
    }
}
