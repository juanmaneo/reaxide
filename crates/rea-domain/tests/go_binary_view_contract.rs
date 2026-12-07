//! Contract tests for compact views projected from retained Go binary Evidence.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::digest::Sha256Digest;
use rea_domain::error::AnalysisErrorTag;
use rea_domain::evidence::{
    BinaryArchitecture, Evidence, EvidenceObservation, EvidenceProvider, EvidenceSubjectTarget,
};
use rea_domain::go::{
    GoBuildInfo, GoBuildInfoEncoding, GoStringLocation, encode_go_bytes_base64,
    parse_go_module_bytes,
};
use rea_domain::go_binary::{
    GoBinary, GoBinaryByteOrder, GoBinaryFormat, binary_architecture, subject_format,
};
use rea_domain::go_binary_view::{
    GoBinaryPageRequest, GoBinaryViewRequest, GoDependencyField, GoSettingField,
    project_go_binary_view,
};
use rea_domain::native::elf::InspectedArtifact;
use serde_json::{Map, Value, json};

/// The view's message budget, measured in its wire-size estimate.
const MESSAGE_BUDGET: usize = 256 * 1024;

fn go_report() -> GoBinary {
    const MODULE_START: &[u8; 16] = &[
        0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18,
        0xe6,
    ];
    const MODULE_END: &[u8; 16] = &[
        0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8,
        0xf2,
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
            sha256: "a"
                .repeat(64)
                .parse()
                .expect("64 lowercase hex characters should parse as a digest"),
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

fn go_provider() -> EvidenceProvider {
    EvidenceProvider {
        id: "go-build-info".to_owned(),
        name: "REA Go build-information reader".to_owned(),
        version: Some("1".to_owned()),
    }
}

fn parent_of(report: &GoBinary, limitations: Vec<String>) -> Evidence {
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: subject_format(report.format, report.selected_slice.is_some()),
        architecture: binary_architecture(&report.architecture),
    };
    let parameters = Map::from_iter([("path".to_owned(), json!(report.artifact.path))]);
    let mut observation = EvidenceObservation::new(
        "inspect_go_binary",
        parameters,
        serde_json::to_value(report).expect("the Go report should serialize"),
    );
    observation.limitations = limitations;
    Evidence::create(Some(&target), &go_provider(), observation)
        .expect("parent evidence for the report should be created")
}

fn fixture_parent() -> Evidence {
    parent_of(&go_report(), Vec::new())
}

fn page_request<F>(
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

fn project(parent: &Evidence, request: &GoBinaryViewRequest) -> Value {
    project_go_binary_view(parent, request).expect("the view should be projected")
}

fn dependencies_view(
    page: GoBinaryPageRequest<GoDependencyField>,
    paths: Option<Vec<String>>,
) -> Value {
    project(
        &fixture_parent(),
        &GoBinaryViewRequest::Dependencies { page, paths },
    )
}

fn settings_view(page: GoBinaryPageRequest<GoSettingField>) -> Value {
    project(
        &fixture_parent(),
        &GoBinaryViewRequest::Settings { page, keys: None },
    )
}

fn intersecting_filters_view() -> Value {
    dependencies_view(
        page_request(0, 1, Some(vec![1, 0]), Some(vec![GoDependencyField::Path])),
        Some(vec!["example/two".to_owned()]),
    )
}

fn limitation_messages(result: &Value) -> Vec<&str> {
    result["limitations"]
        .as_array()
        .expect("limitations should be an array")
        .iter()
        .map(|message| {
            message
                .as_str()
                .expect("each limitation should be a string")
        })
        .collect()
}

fn oversized_limitations_view() -> (Evidence, Value) {
    let limitations = (0..8)
        .map(|index| format!("{index}-{}", "x".repeat(6_000)))
        .collect();
    let parent = parent_of(&go_report(), limitations);
    let result = project(&parent, &GoBinaryViewRequest::Summary);
    (parent, result)
}

/// The view measures its message budget with a private per-message wire-size
/// estimate: 18 bytes per UTF-16 code unit plus 6, times 3. It is not exposed,
/// so the budget test restates it.
fn estimated_wire_bytes(message: &str) -> usize {
    message
        .encode_utf16()
        .count()
        .saturating_mul(18)
        .saturating_add(6)
        .saturating_mul(3)
}

#[test]
fn dependency_view_echoes_the_admitted_request() {
    assert_eq!(
        intersecting_filters_view()["view"],
        json!({
            "kind": "go",
            "collection": "dependencies",
            "offset": 0,
            "limit": 1,
            "indices": [1, 0],
            "paths": ["example/two"],
            "fields": ["path"],
        }),
        "the view should echo the collection and the admitted page, filters, and fields"
    );
}

#[test]
fn dependency_filters_intersect_and_keep_parent_indices() {
    assert_eq!(
        intersecting_filters_view()["page"]["rows"],
        json!([{"index": 1, "path": "example/two"}]),
        "only the dependency matching both filters should remain, with its parent index"
    );
}

#[test]
fn dependency_coverage_counts_only_filtered_rows() {
    assert_eq!(
        intersecting_filters_view()["coverage"],
        json!({
            "status": "page",
            "examined": 1,
            "total": 1,
            "next_offset": null,
            "exhausted": true,
        }),
        "coverage should count only the rows that matched both filters"
    );
}

#[test]
fn empty_index_filter_selects_no_rows() {
    let result = dependencies_view(page_request(0, 10, Some(Vec::new()), None), None);
    assert_eq!(
        result["page"]["rows"],
        json!([]),
        "an empty index filter should select no rows"
    );
}

#[test]
fn empty_index_filter_reports_empty_coverage() {
    let result = dependencies_view(page_request(0, 10, Some(Vec::new()), None), None);
    assert_eq!(
        (&result["coverage"]["total"], &result["coverage"]["status"]),
        (&json!(0), &json!("empty")),
        "an empty index filter should report zero total rows and empty status"
    );
}

#[test]
fn empty_field_list_keeps_only_the_row_index() {
    let result = dependencies_view(page_request(0, 1, None, Some(Vec::new())), None);
    assert_eq!(
        result["page"]["rows"],
        json!([{"index": 0}]),
        "an empty field list should emit only each row's index"
    );
}

#[test]
fn page_with_remaining_rows_reports_the_next_offset() {
    let result = dependencies_view(page_request(0, 1, None, Some(Vec::new())), None);
    assert_eq!(
        result["coverage"]["next_offset"], 1,
        "a page that stopped before the last row should continue at the next offset"
    );
}

#[test]
fn offset_past_the_filtered_collection_selects_no_rows() {
    let result = dependencies_view(
        page_request(3, 1, None, None),
        Some(vec!["example/two".to_owned()]),
    );
    assert_eq!(
        result["page"]["rows"],
        json!([]),
        "an offset past the filtered collection should select no rows"
    );
}

#[test]
fn offset_past_the_filtered_collection_is_empty_and_exhausted() {
    let result = dependencies_view(
        page_request(3, 1, None, None),
        Some(vec!["example/two".to_owned()]),
    );
    assert_eq!(
        result["coverage"],
        json!({
            "status": "empty",
            "examined": 0,
            "total": 1,
            "next_offset": null,
            "exhausted": true,
        }),
        "an offset past the filtered collection should be empty, exhausted, and have no next offset"
    );
}

#[test]
fn settings_page_keeps_original_index_and_selected_fields() {
    let result = settings_view(page_request(1, 1, None, Some(vec![GoSettingField::Value])));
    assert_eq!(
        result["page"]["rows"],
        json!([{"index": 1, "value": "amd64"}]),
        "a settings page should keep the original index and only the selected field"
    );
}

#[test]
fn settings_page_at_the_end_is_exhausted() {
    let result = settings_view(page_request(1, 1, None, Some(vec![GoSettingField::Value])));
    assert_eq!(
        result["coverage"],
        json!({
            "status": "page",
            "examined": 1,
            "total": 2,
            "next_offset": null,
            "exhausted": true,
        }),
        "the last settings page should count both settings and be exhausted"
    );
}

#[test]
fn summary_has_the_summary_kind() {
    let result = project(&fixture_parent(), &GoBinaryViewRequest::Summary);
    assert_eq!(
        result["kind"], "summary",
        "a summary request should produce a summary view"
    );
}

#[test]
fn summary_references_the_parent_evidence() {
    let parent = fixture_parent();
    let result = project(&parent, &GoBinaryViewRequest::Summary);
    assert_eq!(
        result["parent_evidence_id"],
        parent.evidence_id.to_string(),
        "the summary should reference the complete parent evidence"
    );
}

#[test]
fn summary_keeps_runtime_dependency_coverage_unknown() {
    let result = project(&fixture_parent(), &GoBinaryViewRequest::Summary);
    assert_eq!(
        result["source_coverage"]["runtime_dependencies"], "unknown",
        "embedded build records should not claim runtime dependency coverage"
    );
}

#[test]
fn summary_reports_collection_counts_only() {
    let result = project(&fixture_parent(), &GoBinaryViewRequest::Summary);
    assert_eq!(
        result["summary"]["build_info"]["module"]["available_counts"],
        json!({
            "dependencies": 2,
            "settings": 2,
            "unparsed_lines": 1,
            "unparsed_line_bytes_base64": 0,
        }),
        "the summary should report how many rows each collection holds"
    );
}

#[test]
fn summary_omits_the_module_text() {
    let result = project(&fixture_parent(), &GoBinaryViewRequest::Summary);
    assert!(
        result["summary"]["build_info"].get("module_text").is_none(),
        "the summary should not embed the module text"
    );
}

#[test]
fn summary_unknowns_name_runtime_dependencies() {
    let result = project(&fixture_parent(), &GoBinaryViewRequest::Summary);
    let unknowns = result["unknowns"]
        .as_array()
        .expect("unknowns should be an array");
    assert!(
        unknowns.iter().any(|item| item
            .as_str()
            .expect("each unknown should be a string")
            .contains("runtime dependencies")),
        "the unknowns should state that runtime dependencies are not established"
    );
}

#[test]
fn semantically_invalid_retained_report_is_refused() {
    let mut report = go_report();
    report
        .build_info
        .as_mut()
        .expect("the fixture should have build info")
        .module_location
        .offset = usize::MAX;
    let parent = parent_of(&report, Vec::new());
    let error = project_go_binary_view(&parent, &GoBinaryViewRequest::Summary)
        .expect_err("a report with an out-of-range module location should be refused");
    assert_eq!(
        error.tag(),
        AnalysisErrorTag::AnalysisInputError,
        "an invalid retained report should be reported as an input error"
    );
}

#[test]
fn oversized_inherited_messages_keep_a_notice_naming_the_parent() {
    let (parent, result) = oversized_limitations_view();
    let parent_id = parent.evidence_id.to_string();
    assert!(
        limitation_messages(&result)
            .iter()
            .any(|message| message.contains(&parent_id)),
        "omitted limitations should be replaced by a notice naming the complete parent evidence"
    );
}

#[test]
fn oversized_inherited_messages_fit_the_message_budget() {
    let (_parent, result) = oversized_limitations_view();
    let estimated_bytes = limitation_messages(&result)
        .iter()
        .fold(0_usize, |total, message| {
            total.saturating_add(estimated_wire_bytes(message))
        });
    assert!(
        estimated_bytes <= MESSAGE_BUDGET,
        "inherited limitations should fit the 256 KiB budget but estimated {estimated_bytes} bytes"
    );
}

#[test]
fn verified_evidence_with_a_conflicting_subject_is_refused() {
    let report = go_report();
    let wrong_target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: Sha256Digest::of(b"different artifact"),
        format: subject_format(report.format, false),
        architecture: Some(BinaryArchitecture::Arm64),
    };
    let observation = EvidenceObservation::new(
        "inspect_go_binary",
        Map::from_iter([("path".to_owned(), json!(report.artifact.path))]),
        serde_json::to_value(&report).expect("the Go report should serialize"),
    );
    let parent = Evidence::create(Some(&wrong_target), &go_provider(), observation)
        .expect("evidence with a conflicting subject should still be created");
    let error = project_go_binary_view(&parent, &GoBinaryViewRequest::Summary)
        .expect_err("evidence whose subject does not match its report should be refused");
    assert_eq!(
        error.tag(),
        AnalysisErrorTag::AnalysisInputError,
        "a conflicting subject should be reported as an input error"
    );
}

#[test]
fn zero_page_limit_is_refused() {
    let error = project_go_binary_view(
        &fixture_parent(),
        &GoBinaryViewRequest::Settings {
            page: page_request(0, 0, None, None),
            keys: None,
        },
    )
    .expect_err("a zero page limit should be refused");
    assert_eq!(
        error.tag(),
        AnalysisErrorTag::AnalysisInputError,
        "a zero page limit should be reported as an input error"
    );
}
