//! Public-API contracts for retained native-export summaries and matching-row pages.

// Fixture construction and negative assertions intentionally panic on a broken contract.
#![allow(clippy::expect_used)]

use std::error::Error;
use std::io::Write;
use std::process::{Command, Stdio};

use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind, InputIssueReason};
use rea_domain::evidence::{
    BinaryArchitecture, Evidence, EvidenceObservation, EvidenceSubjectTarget, SubjectFormat,
};
use rea_domain::json::MAX_SAFE_INTEGER as MAX_SAFE;
use rea_domain::native_exports_view::{
    NativeExportsView, NativeExportsViewProjection, project_native_exports_view,
};
use rea_domain::providers::NATIVE_EXPORTS_PROVIDER;
use serde_json::{Map, Value, json};

const PATH: &str = "/fixtures/exports";
const ENCODING_UNKNOWN: &str = "Some ELF names lack retained encoding facts and cannot be matched by UTF-8 identity; select their source indices. A no-match page does not establish their absence.";
const COVERAGE_UNKNOWN: &str =
    "Export-table coverage is incomplete; no-match pages do not prove absence.";

fn artifact() -> Value {
    json!({"path": PATH, "sha256": Sha256Digest::of(b"native export fixture"), "bytes": 2048})
}

fn pe() -> Value {
    json!({
        "artifact": artifact(), "format": "pe", "architecture": "amd64", "bits": 64,
        "export_directory": {"rva": 4096, "size": 256, "dll_name": "fixture.dll", "ordinal_base": 65536, "timestamp": 0},
        "exports": [
            {"name": "AliasA", "ordinal": 65536, "address": "0x180002000", "forwarder": null},
            {"name": "AliasB", "ordinal": 65536, "address": "0x180002000", "forwarder": null},
            {"name": "Forwarded", "ordinal": 65537, "address": null, "forwarder": "other.Target"},
            {"name": null, "ordinal": 65538, "address": "0x180002000", "forwarder": null}
        ],
        "coverage": {"status": "complete", "reason": null, "examined_entries": 3, "exports": 4},
        "issues": [], "limitations": ["Report limitation.", "Shared limitation.", "Shared limitation."]
    })
}

fn elf_row(name: &str, encoded: Option<&str>, decodable: Option<bool>, version: Value) -> Value {
    json!({"name": name, "name_bytes_base64": encoded, "name_utf8_decodable": decodable,
        "value": "0x1234", "size": "16", "type": "function", "binding": "global",
        "visibility": "default", "version": version})
}

fn version(index: u16, hidden: bool) -> Value {
    json!({"index": index, "name": format!("V{index}"), "name_bytes_base64": null,
        "name_utf8_decodable": true, "hidden": hidden})
}

fn elf() -> Value {
    json!({
        "artifact": artifact(), "format": "elf", "architecture": "amd64", "bits": 64, "byte_order": "little",
        "exports": [
            elf_row("same", None, Some(true), version(2, false)),
            elf_row("other", None, Some(true), Value::Null),
            elf_row("same", None, Some(true), version(3, true)),
            elf_row("café", Some("Y2Fmw6k="), Some(true), Value::Null),
            elf_row("café", Some("Y2Fm6Q=="), Some(false), Value::Null)
        ],
        "coverage": {"status": "complete", "reason": null, "examined_entries": 6, "exports": 5},
        "issues": [], "limitations": ["Report limitation.", "Shared limitation.", "Shared limitation."]
    })
}

fn parent_with(
    report: Value,
    operation: &str,
    target: Option<&EvidenceSubjectTarget>,
    predicate: Option<&str>,
) -> Evidence {
    let mut observation = EvidenceObservation::new(
        operation,
        Map::from_iter([("path".to_owned(), json!(PATH))]),
        report,
    );
    observation.limitations = vec![
        "Parent limitation.".to_owned(),
        "Shared limitation.".to_owned(),
    ];
    observation.predicate_type = predicate.map(str::to_owned);
    Evidence::create(
        target,
        &NATIVE_EXPORTS_PROVIDER.to_evidence_provider(),
        observation,
    )
    .expect("fixture Evidence should be constructible")
}

fn target_for(report: &Value) -> EvidenceSubjectTarget {
    EvidenceSubjectTarget {
        path: PATH.to_owned(),
        sha256: Sha256Digest::of(b"native export fixture"),
        format: if report["format"] == "pe" {
            SubjectFormat::Pe
        } else {
            SubjectFormat::Elf
        },
        architecture: Some(BinaryArchitecture::X86_64),
    }
}

fn parent(report: Value) -> Evidence {
    let target = target_for(&report);
    parent_with(report, "inspect_native_exports", Some(&target), None)
}

fn parse(raw: Value) -> NativeExportsView {
    NativeExportsView::parse(&raw).expect("fixture view should be admitted")
}

fn project(report: Value, raw: Value) -> NativeExportsViewProjection {
    project_native_exports_view(&parent(report), &parse(raw))
        .expect("valid retained exports should project")
}

fn issue(error: &AnalysisError) -> (Value, InputIssueReason) {
    assert!(
        matches!(error.kind(), AnalysisErrorKind::Input(_)),
        "expected a typed input error: {error:?}"
    );
    if let AnalysisErrorKind::Input(input) = error.kind() {
        let first = input
            .issues
            .first()
            .expect("input errors should carry an issue");
        (
            Value::Array(first.path.iter().map(Value::from).collect()),
            first.reason,
        )
    } else {
        unreachable!("the typed variant was asserted above")
    }
}

#[test]
fn summaries_preserve_identity_counts_and_source_coverage_for_both_formats() {
    for report in [pe(), elf()] {
        let evidence = parent(report.clone());
        let snapshot = evidence.clone();
        let projection = project_native_exports_view(&evidence, &parse(json!({"kind": "summary"})))
            .expect("a verified parent should summarize");
        let count = report["exports"]
            .as_array()
            .expect("fixture exports array")
            .len();
        let mut expected_summary = report.clone();
        let members = expected_summary
            .as_object_mut()
            .expect("fixture report object");
        members.remove("exports");
        members.remove("issues");
        members.remove("limitations");
        members.insert("export_count".to_owned(), json!(count));
        members.insert("issue_count".to_owned(), json!(0));
        members.insert("limitation_count".to_owned(), json!(3));
        assert_eq!(
            projection.result,
            json!({
                "parent_evidence_id": evidence.evidence_id.to_string(),
                "parent_operation": "inspect_native_exports", "parent_digest": evidence.evidence_id.digest().to_string(),
                "artifact": {"path": PATH, "sha256": report["artifact"]["sha256"]},
                "limitations": ["Parent limitation.", "Report limitation.", "Shared limitation."],
                "unknowns": [], "kind": "summary", "view": {"kind": "summary"}, "summary": expected_summary,
                "coverage": {"status": "complete-within-view", "examined": count, "total": count, "next_offset": null, "exhausted": true}
            })
        );
        assert_eq!(
            json!(projection.limitations),
            projection.result["limitations"]
        );
        assert_eq!(
            evidence, snapshot,
            "projections must not alter retained Evidence"
        );
    }
}

#[test]
fn omitted_fields_preserve_pe_aliases_forwarders_and_ordinal_only_rows() {
    let output = project(
        pe(),
        json!({"kind": "native-exports", "collection": "exports", "offset": 1, "limit": 9}),
    );
    assert_eq!(
        output.result["items"],
        json!([
            {"source_index": 1, "name": "AliasB", "ordinal": 65536, "address": "0x180002000", "forwarder": null},
            {"source_index": 2, "name": "Forwarded", "ordinal": 65537, "address": null, "forwarder": "other.Target"},
            {"source_index": 3, "name": null, "ordinal": 65538, "address": "0x180002000", "forwarder": null}
        ])
    );
    assert_eq!(
        output.result["coverage"],
        json!({"status": "page", "examined": 3, "total": 4, "next_offset": null, "exhausted": true})
    );
}

#[test]
fn same_name_elf_versions_keep_original_indices_and_matching_page_coordinates() {
    let raw = json!({"kind": "native-exports", "collection": "exports", "names": ["same", "same"],
        "fields": ["name", "value", "version", "version"], "limit": 1});
    let first = project(elf(), raw.clone());
    assert_eq!(
        first.result["items"],
        json!([{"source_index": 0, "name": "same", "value": "0x1234",
        "name_bytes_base64": null, "name_utf8_decodable": true, "version": version(2, false)}])
    );
    assert_eq!(
        first.result["coverage"],
        json!({"status": "page", "examined": 1, "total": 2, "next_offset": 1, "exhausted": false})
    );
    let mut continuation = raw;
    continuation["offset"] = json!(1);
    let second = project(elf(), continuation);
    assert_eq!(second.result["items"][0]["source_index"], 2);
    assert_eq!(second.result["items"][0]["version"], version(3, true));
    assert_eq!(
        second.result["coverage"],
        json!({"status": "page", "examined": 1, "total": 2, "next_offset": null, "exhausted": true})
    );
}

#[test]
fn filters_intersect_without_reordering_or_duplicating_source_rows() {
    let output = project(
        elf(),
        json!({"kind": "native-exports", "collection": "exports",
        "names": ["same", "other"], "indices": [2, 2, 99, 0], "fields": [], "offset": 1}),
    );
    assert_eq!(output.result["items"], json!([{"source_index": 2}]));
    assert_eq!(output.result["coverage"]["total"], 2);
    let reversed = project(
        pe(),
        json!({"kind": "native-exports", "collection": "exports", "indices": [3, 0, 3], "fields": []}),
    );
    assert_eq!(
        reversed.result["items"],
        json!([{"source_index": 0}, {"source_index": 3}])
    );
}

#[test]
fn empty_filters_match_none_and_offset_past_matches_has_empty_exhausted_coverage() {
    for filters in [
        json!({"names": []}),
        json!({"indices": []}),
        json!({"names": ["missing"]}),
        json!({"names": ["same"], "offset": 2}),
        json!({"offset": MAX_SAFE}),
    ] {
        let mut raw = json!({"kind": "native-exports", "collection": "exports"});
        raw.as_object_mut()
            .expect("fixture selector object")
            .extend(filters.as_object().expect("fixture filters object").clone());
        let output = project(elf(), raw);
        assert_eq!(output.result["items"], json!([]));
        assert_eq!(output.result["coverage"]["status"], "empty");
        assert_eq!(output.result["coverage"]["examined"], 0);
        assert_eq!(output.result["coverage"]["next_offset"], Value::Null);
        assert_eq!(output.result["coverage"]["exhausted"], true);
    }
}

#[test]
fn pe_name_matching_is_exact_and_never_matches_ordinal_only_exports() {
    for names in [
        json!(["aliasa"]),
        json!(["Alias*"]),
        json!([""]),
        json!(["other.Target"]),
    ] {
        let output = project(
            pe(),
            json!({"kind": "native-exports", "collection": "exports", "names": names}),
        );
        assert_eq!(output.result["coverage"]["total"], 0);
    }
    let matched = project(
        pe(),
        json!({"kind": "native-exports", "collection": "exports", "names": ["AliasA", "AliasB"], "fields": ["ordinal"]}),
    );
    assert_eq!(
        matched.result["items"],
        json!([{"source_index": 0, "ordinal": 65536}, {"source_index": 1, "ordinal": 65536}])
    );
}

#[test]
fn elf_utf8_identity_does_not_conflate_latin1_display_or_unicode_normalization() {
    let selected = project(
        elf(),
        json!({"kind": "native-exports", "collection": "exports", "names": ["café"], "fields": ["name"]}),
    );
    assert_eq!(
        selected.result["items"],
        json!([{"source_index": 3, "name": "café", "name_bytes_base64": "Y2Fmw6k=", "name_utf8_decodable": true}])
    );
    let decomposed = project(
        elf(),
        json!({"kind": "native-exports", "collection": "exports", "names": ["cafe\u{301}"]}),
    );
    assert_eq!(decomposed.result["coverage"]["total"], 0);
    let latin1 = project(
        elf(),
        json!({"kind": "native-exports", "collection": "exports", "indices": [4], "fields": ["name"]}),
    );
    assert_eq!(
        latin1.result["items"],
        json!([{"source_index": 4, "name": "café", "name_bytes_base64": "Y2Fm6Q==", "name_utf8_decodable": false}])
    );
}

#[test]
fn omitted_fields_include_all_elf_facts_but_empty_or_selected_fields_inject_no_defaults() {
    let default = project(
        elf(),
        json!({"kind": "native-exports", "collection": "exports", "indices": [0]}),
    );
    let mut full_row = elf()["exports"][0].clone();
    full_row["source_index"] = json!(0);
    assert_eq!(default.result["items"], json!([full_row]));
    for (fields, expected) in [
        (json!([]), json!([{"source_index": 0}])),
        (
            json!(["value"]),
            json!([{"source_index": 0, "value": "0x1234"}]),
        ),
        (
            json!(["visibility"]),
            json!([{"source_index": 0, "visibility": "default"}]),
        ),
        (
            json!(["name_bytes_base64"]),
            json!([{"source_index": 0, "name_bytes_base64": null}]),
        ),
    ] {
        let output = project(
            elf(),
            json!({"kind": "native-exports", "collection": "exports", "indices": [0], "fields": fields}),
        );
        assert_eq!(output.result["items"], expected);
    }
}

#[test]
fn historical_elf_omissions_remain_unknown_and_do_not_mutate_evidence() {
    let mut report = elf();
    for row in report["exports"]
        .as_array_mut()
        .expect("fixture exports array")
    {
        let members = row.as_object_mut().expect("fixture row object");
        members.remove("name_bytes_base64");
        members.remove("name_utf8_decodable");
        members.remove("visibility");
        if let Some(version_members) = members.get_mut("version").and_then(Value::as_object_mut) {
            version_members.remove("name_bytes_base64");
            version_members.remove("name_utf8_decodable");
        }
    }
    let evidence = parent(report);
    let before = evidence.clone();
    for _attempt in 0..2 {
        let named = project_native_exports_view(
            &evidence,
            &parse(json!({"kind": "native-exports", "collection": "exports", "names": ["same"]})),
        )
        .expect("historical encoding omissions should remain admissible");
        assert_eq!(named.result["items"], json!([]));
        assert_eq!(named.result["unknowns"], json!([ENCODING_UNKNOWN]));
        let indexed = project_native_exports_view(&evidence, &parse(json!({"kind": "native-exports", "collection": "exports", "indices": [0], "fields": ["name", "visibility", "version"]})))
            .expect("indices should identify historical rows");
        assert_eq!(
            indexed.result["items"],
            json!([{"source_index": 0, "name": "same", "name_bytes_base64": null,
            "name_utf8_decodable": null, "visibility": "unknown", "version": {"index": 2, "name": "V2",
                "name_bytes_base64": null, "name_utf8_decodable": null, "hidden": false}}])
        );
        assert_eq!(indexed.result["unknowns"], json!([]));
        let empty = project_native_exports_view(
            &evidence,
            &parse(json!({"kind": "native-exports", "collection": "exports", "names": []})),
        )
        .expect("empty filters should not add encoding warnings");
        assert_eq!(empty.result["unknowns"], json!([]));
    }
    assert_eq!(evidence, before);
}

#[test]
fn utf8_non_ascii_names_without_bytes_are_not_identity_matches() {
    let mut report = elf();
    report["exports"][3]["name_bytes_base64"] = Value::Null;
    let output = project(
        report,
        json!({"kind": "native-exports", "collection": "exports", "names": ["café", "same"], "fields": []}),
    );
    assert_eq!(
        output.result["items"],
        json!([{"source_index": 0}, {"source_index": 2}])
    );
    assert_eq!(output.result["unknowns"], json!([ENCODING_UNKNOWN]));
}

#[test]
fn protected_visibility_unknown_versions_and_version_name_bytes_survive_projection() {
    let mut report = elf();
    report["exports"][0]["visibility"] = json!("protected");
    report["exports"][0]["version"] = json!("unknown");
    report["exports"][2]["version"] = json!({"index": 3, "name": "café", "name_bytes_base64": "Y2Fm6Q==", "name_utf8_decodable": false, "hidden": true});
    let output = project(
        report,
        json!({"kind": "native-exports", "collection": "exports", "names": ["same"], "fields": ["visibility", "version"]}),
    );
    assert_eq!(
        output.result["items"],
        json!([
            {"source_index": 0, "visibility": "protected", "version": "unknown"},
            {"source_index": 2, "visibility": "default", "version": {"index": 3, "name": "café", "name_bytes_base64": "Y2Fm6Q==", "name_utf8_decodable": false, "hidden": true}}
        ])
    );
}

fn with_issues(mut report: Value, status: &str, reason: Value) -> Value {
    report["coverage"]["status"] = json!(status);
    report["coverage"]["reason"] = reason;
    report["issues"] = json!([
        {"code": "table_unavailable", "location": null, "message": "Unobserved table"},
        {"code": "name_unreadable", "location": "0x12", "message": "Unreadable name"},
        {"code": "version_unresolved", "location": "0x34", "message": "Unresolved version"}
    ]);
    report
}

#[test]
fn partial_and_unsupported_source_coverage_survive_empty_pages_and_summaries() {
    // Upstream's owning view schema permits retained rows for either status.
    for status in ["partial", "unsupported"] {
        for reason in [Value::Null, json!("Selected tables remain incomplete")] {
            let report = with_issues(elf(), status, reason.clone());
            let expected_unknown = reason.as_str().unwrap_or(COVERAGE_UNKNOWN);
            let output = project(
                report.clone(),
                json!({"kind": "native-exports", "collection": "exports", "names": ["missing"]}),
            );
            assert_eq!(output.result["items"], json!([]));
            assert_eq!(
                output.result["coverage"],
                json!({"status": "empty", "examined": 0, "total": 0, "next_offset": null, "exhausted": true})
            );
            assert_eq!(output.result["exports"]["coverage"], report["coverage"]);
            assert_eq!(output.result["exports"]["issue_count"], 3);
            assert_eq!(output.result["unknowns"], json!([expected_unknown]));
            let summary = project(report, json!({"kind": "summary"}));
            assert_eq!(summary.result["coverage"]["status"], "complete-within-view");
            assert_eq!(summary.result["summary"]["coverage"]["status"], status);
            assert_eq!(summary.result["unknowns"], json!([expected_unknown]));
        }
    }
}

#[test]
fn coverage_and_encoding_unknowns_are_kept_in_oracle_order() {
    let mut report = with_issues(elf(), "partial", Value::Null);
    report["exports"][0]["name_utf8_decodable"] = Value::Null;
    let output = project(
        report,
        json!({"kind": "native-exports", "collection": "exports", "names": ["missing"], "indices": []}),
    );
    assert_eq!(
        output.result["unknowns"],
        json!([COVERAGE_UNKNOWN, ENCODING_UNKNOWN])
    );
}

#[test]
fn issue_pages_filter_before_paging_and_always_retain_full_issue_facts() {
    let report = with_issues(pe(), "partial", json!("Incomplete"));
    let first = project(
        report.clone(),
        json!({"kind": "native-exports", "collection": "issues", "limit": 1}),
    );
    assert_eq!(
        first.result["items"],
        json!([{"source_index": 0, "code": "table_unavailable", "location": null, "message": "Unobserved table"}])
    );
    assert_eq!(
        first.result["coverage"],
        json!({"status": "page", "examined": 1, "total": 3, "next_offset": 1, "exhausted": false})
    );
    let filtered = project(
        report.clone(),
        json!({"kind": "native-exports", "collection": "issues", "indices": [2, 2, 0, 99], "offset": 1, "limit": 1}),
    );
    assert_eq!(
        filtered.result["items"],
        json!([{"source_index": 2, "code": "version_unresolved", "location": "0x34", "message": "Unresolved version"}])
    );
    assert_eq!(filtered.result["coverage"]["total"], 2);
    assert_eq!(filtered.result["coverage"]["exhausted"], true);
    let empty = project(
        report,
        json!({"kind": "native-exports", "collection": "issues", "indices": []}),
    );
    assert_eq!(empty.result["coverage"]["total"], 0);
}

#[test]
fn normalized_selectors_apply_defaults_preserve_duplicates_and_round_trip() {
    for (raw, expected) in [
        (json!({"kind": "summary"}), json!({"kind": "summary"})),
        (
            json!({"kind": "native-exports", "collection": "issues"}),
            json!({"kind": "native-exports", "collection": "issues", "offset": 0, "limit": 64}),
        ),
        (
            json!({"kind": "native-exports", "collection": "exports", "names": ["", "same", "same"], "indices": [], "fields": ["name", "name"]}),
            json!({"kind": "native-exports", "collection": "exports", "offset": 0, "limit": 64, "names": ["", "same", "same"], "indices": [], "fields": ["name", "name"]}),
        ),
        (
            json!({"kind": "native-exports", "collection": "exports", "offset": 1.0, "limit": 2.0, "indices": [0.0]}),
            json!({"kind": "native-exports", "collection": "exports", "offset": 1, "limit": 2, "indices": [0]}),
        ),
    ] {
        let before = raw.clone();
        let view = NativeExportsView::parse(&raw).expect("valid selector should normalize");
        assert_eq!(view.normalized(), expected);
        assert_eq!(view.clone(), parse(expected));
        assert_eq!(raw, before);
    }
}

#[test]
fn safe_integer_page_extremes_are_admitted_without_arbitrary_caps_or_overflow() {
    for collection in ["exports", "issues"] {
        let huge = project(
            elf(),
            json!({"kind": "native-exports", "collection": collection, "offset": MAX_SAFE, "limit": MAX_SAFE, "indices": [MAX_SAFE]}),
        );
        assert_eq!(huge.result["items"], json!([]));
        assert_eq!(huge.result["coverage"]["exhausted"], true);
    }
    let entire = project(
        elf(),
        json!({"kind": "native-exports", "collection": "exports", "limit": MAX_SAFE}),
    );
    assert_eq!(
        entire.result["items"]
            .as_array()
            .expect("projected items array")
            .len(),
        5
    );
}

#[test]
fn invalid_selectors_report_typed_view_paths_without_mutating_inputs() {
    for (raw, path) in [
        (Value::Null, json!(["view"])),
        (json!([]), json!(["view"])),
        (json!({}), json!(["view", "kind"])),
        (json!({"kind": "page"}), json!(["view", "kind"])),
        (
            json!({"kind": "summary", "limit": 1}),
            json!(["view", "limit"]),
        ),
        (
            json!({"kind": "native-exports"}),
            json!(["view", "collection"]),
        ),
        (
            json!({"kind": "native-exports", "collection": "symbols"}),
            json!(["view", "collection"]),
        ),
        (
            json!({"kind": "native-exports", "collection": "issues", "names": []}),
            json!(["view", "names"]),
        ),
        (
            json!({"kind": "native-exports", "collection": "issues", "fields": []}),
            json!(["view", "fields"]),
        ),
        (
            json!({"kind": "native-exports", "collection": "exports", "extra": true}),
            json!(["view", "extra"]),
        ),
        (
            json!({"kind": "native-exports", "collection": "exports", "names": null}),
            json!(["view", "names"]),
        ),
        (
            json!({"kind": "native-exports", "collection": "exports", "names": [1]}),
            json!(["view", "names", 0]),
        ),
        (
            json!({"kind": "native-exports", "collection": "exports", "fields": ["source_index"]}),
            json!(["view", "fields", 0]),
        ),
        (
            json!({"kind": "native-exports", "collection": "exports", "fields": [null]}),
            json!(["view", "fields", 0]),
        ),
        (
            json!({"kind": "native-exports", "collection": "exports", "indices": [1.5]}),
            json!(["view", "indices", 0]),
        ),
        (
            json!({"kind": "native-exports", "collection": "exports", "indices": [MAX_SAFE + 1]}),
            json!(["view", "indices", 0]),
        ),
    ] {
        let before = raw.clone();
        let error = NativeExportsView::parse(&raw).expect_err("invalid selector should be refused");
        assert_eq!(issue(&error).0, path, "selector: {raw}");
        assert_eq!(raw, before);
    }
    for (field, invalid) in [
        ("offset", json!(-1)),
        ("offset", json!(1.5)),
        ("offset", json!(MAX_SAFE + 1)),
        ("offset", Value::Null),
        ("limit", json!(0)),
        ("limit", json!(-1)),
        ("limit", json!(1.5)),
        ("limit", json!(MAX_SAFE + 1)),
        ("limit", json!("64")),
        ("limit", Value::Null),
    ] {
        let mut raw = json!({"kind": "native-exports", "collection": "exports"});
        raw[field] = invalid;
        let error = NativeExportsView::parse(&raw)
            .expect_err("unsafe or invalid page integer should be refused");
        assert_eq!(
            issue(&error),
            (json!(["view", field]), InputIssueReason::OutOfRange)
        );
    }
}

#[test]
fn format_incompatible_fields_fail_even_for_empty_filters() {
    for (report, field, format) in [
        (pe(), "value", "pe"),
        (pe(), "visibility", "pe"),
        (elf(), "ordinal", "elf"),
        (elf(), "forwarder", "elf"),
    ] {
        let view = parse(
            json!({"kind": "native-exports", "collection": "exports", "names": [], "fields": [field]}),
        );
        let error = project_native_exports_view(&parent(report), &view)
            .expect_err("fields must belong to the parent format");
        assert_eq!(issue(&error).0, json!(["view"]));
        if let AnalysisErrorKind::Input(input) = error.kind() {
            assert!(
                input.issues[0]
                    .message
                    .as_deref()
                    .expect("field rejection should explain available fields")
                    .starts_with(&format!(
                        "Selected export fields do not belong to {format}; available fields: "
                    ))
            );
        }
    }
}

#[test]
fn verification_error_retains_typed_cause_and_issue_message() {
    let mut evidence = parent(pe());
    evidence.normalized_result["exports"][0]["name"] = json!("tampered");
    let underlying = evidence
        .verify()
        .expect_err("tampering must fail verification");
    let error = project_native_exports_view(&evidence, &parse(json!({"kind": "summary"})))
        .expect_err("tampered evidence must fail");
    let source = error.source().expect("verification cause must be retained");
    assert!(
        source.is::<rea_domain::evidence::EvidenceError>(),
        "verification cause must retain its type"
    );
    assert_eq!(
        source.to_string(),
        underlying.to_string(),
        "verification cause must be unchanged"
    );
    if let AnalysisErrorKind::Input(input) = error.kind() {
        assert_eq!(input.issues[0].message.as_deref(), Some(format!("The native-export parent Evidence is invalid or does not identify this report. Cause: {underlying}").as_str()), "existing projection message must remain unchanged");
    } else {
        panic!("expected input error");
    }
    assert!(
        error.clone().source().is_some(),
        "cloning must retain the cause"
    );
}

#[test]
fn deserialization_error_retains_typed_cause() {
    let mut report = pe();
    report["exports"][0]["ordinal"] = json!("invalid");
    let error = project_native_exports_view(&parent(report), &parse(json!({"kind": "summary"})))
        .expect_err("invalid ordinal must fail deserialization");
    let source = error
        .source()
        .expect("deserialization cause must be retained");
    assert!(
        source.is::<serde_json::Error>(),
        "deserialization cause must retain its type"
    );
    if let AnalysisErrorKind::Input(input) = error.kind() {
        assert_eq!(input.issues[0].message.as_deref(), Some(format!("The native-export parent Evidence is invalid or does not identify this report. Cause: {source}").as_str()), "existing projection message must remain unchanged");
    } else {
        panic!("expected input error");
    }
}

#[test]
fn architecture_parse_error_retains_typed_cause() {
    let mut report = pe();
    report["architecture"] = json!("pe-machine-not-a-number");
    let error = project_native_exports_view(&parent(report), &parse(json!({"kind": "summary"})))
        .expect_err("invalid machine number must fail parsing");
    assert!(
        error
            .source()
            .expect("parse cause must be retained")
            .is::<std::num::ParseIntError>(),
        "parse cause must retain its type"
    );
    assert_eq!(
        issue(&error).0,
        json!(["source", "normalized_result"]),
        "projection path must remain unchanged"
    );
    if let AnalysisErrorKind::Input(input) = error.kind() {
        assert_eq!(
            input.issues[0].message.as_deref(),
            Some("The native-export parent Evidence is invalid or does not identify this report."),
            "parse projection message must remain unchanged"
        );
    } else {
        panic!("expected input error");
    }
}

#[test]
fn evidence_verification_and_operation_predicate_identity_fail_closed() {
    let report = pe();
    let view = parse(json!({"kind": "summary"}));
    let mut changed = parent(report.clone());
    changed.normalized_result["exports"][0]["name"] = json!("tampered");
    let tamper_error = project_native_exports_view(&changed, &view)
        .expect_err("changed semantic Evidence must not project");
    assert_eq!(issue(&tamper_error).0, json!(["source", "evidence_id"]));
    let target = target_for(&report);
    for (operation, predicate, field) in [
        ("inspect_other", None, "operation"),
        (
            "inspect_native_exports",
            Some("rea.other"),
            "predicate_type",
        ),
    ] {
        let evidence = parent_with(report.clone(), operation, Some(&target), predicate);
        let error = project_native_exports_view(&evidence, &view)
            .expect_err("wrong parent identity should be refused");
        assert_eq!(issue(&error).0, json!(["source", field]));
    }
}

#[test]
fn subject_digest_path_format_architecture_and_presence_are_verified() {
    let report = pe();
    let original = target_for(&report);
    let mut wrong_digest = original.clone();
    wrong_digest.sha256 = Sha256Digest::of(b"different");
    let mut wrong_path = original.clone();
    wrong_path.path = "/different".to_owned();
    let mut wrong_format = original.clone();
    wrong_format.format = SubjectFormat::Elf;
    let mut wrong_architecture = original;
    wrong_architecture.architecture = Some(BinaryArchitecture::X86);
    for target in [
        Some(wrong_digest),
        Some(wrong_path),
        Some(wrong_format),
        Some(wrong_architecture),
        None,
    ] {
        let evidence = parent_with(
            report.clone(),
            "inspect_native_exports",
            target.as_ref(),
            None,
        );
        let error = project_native_exports_view(&evidence, &parse(json!({"kind": "summary"})))
            .expect_err("subject must identify the retained report");
        assert_eq!(issue(&error).0, json!(["source", "subject"]));
    }
    // Subject presentation paths are not part of the Evidence digest, so check them separately.
    let mut presentation_changed = parent(report);
    presentation_changed
        .subject
        .as_mut()
        .expect("fixture subject present")
        .local_path = "/changed".to_owned();
    presentation_changed
        .verify()
        .expect("presentation edits do not invalidate the semantic identifier");
    let error =
        project_native_exports_view(&presentation_changed, &parse(json!({"kind": "summary"})))
            .expect_err("a valid digest alone is insufficient to authenticate artifact path");
    assert_eq!(issue(&error).0, json!(["source", "subject"]));
}

#[test]
fn integral_json_floats_in_retained_numeric_fields_are_accepted() {
    let mut report = pe();
    report["bits"] = json!(64.0);
    report["artifact"]["bytes"] = json!(2048.0);
    report["export_directory"]["rva"] = json!(4096.0);
    report["exports"][0]["ordinal"] = json!(65536.0);
    report["coverage"]["exports"] = json!(4.0);
    let output = project(report, json!({"kind": "summary"}));
    assert_eq!(
        output.result["summary"]["bits"], 64,
        "integral numeric facts must normalize as upstream numbers"
    );
}

#[test]
fn malformed_retained_reports_are_validated_before_any_selection() {
    let mut invalid_reports = vec![json!({}), Value::Null];
    for (pointer, replacement) in [
        ("/coverage/exports", json!(99)),
        ("/coverage/reason", json!("")),
        ("/coverage/status", json!("unknown")),
        ("/bits", json!(128)),
        ("/architecture", json!("")),
        ("/byte_order", json!("middle")),
        ("/exports/0/value", json!("0xAB")),
        ("/exports/0/size", json!("-1")),
        ("/exports/0/type", json!("invalid")),
        ("/exports/0/binding", json!("local")),
        ("/exports/0/visibility", json!("hidden")),
        ("/exports/0/version/index", json!(1)),
        ("/exports/0/version/name", json!("")),
        ("/exports/0/version/hidden", json!("false")),
        ("/exports/0/name", json!("")),
        ("/exports/0/name_utf8_decodable", json!("true")),
        ("/limitations/0", json!("")),
        ("/artifact/bytes", json!(-1)),
    ] {
        let mut report = elf();
        *report
            .pointer_mut(pointer)
            .expect("fixture validation path exists") = replacement;
        invalid_reports.push(report);
    }
    for field in ["name", "address", "forwarder"] {
        let mut report = pe();
        report["exports"][0]
            .as_object_mut()
            .expect("fixture row object")
            .remove(field);
        invalid_reports.push(report);
    }
    let mut wrong_ordinal = pe();
    wrong_ordinal["exports"][0]["ordinal"] = json!(0x1_ffff_fffe_u64);
    invalid_reports.push(wrong_ordinal);
    let mut unknown_member = elf();
    unknown_member["exports"][0]["extra"] = json!(true);
    invalid_reports.push(unknown_member);
    let mut missing_version = elf();
    missing_version["exports"][0]
        .as_object_mut()
        .expect("fixture row object")
        .remove("version");
    invalid_reports.push(missing_version);
    for report in invalid_reports {
        let error = project_native_exports_view(
            &parent(report),
            &parse(json!({"kind": "native-exports", "collection": "exports", "indices": []})),
        )
        .expect_err("empty selections must not conceal malformed source reports");
        assert_eq!(issue(&error).0, json!(["source", "normalized_result"]));
    }
}

#[test]
fn invalid_elf_symbol_and_version_encodings_are_refused_before_filtering() {
    for target in ["symbol", "version"] {
        for encoded in ["Y2Fmw6k", "Y2Fmw6l=", "not base64", "====", "YQ==YQ=="] {
            let mut report = elf();
            let row = if target == "symbol" {
                &mut report["exports"][0]
            } else {
                &mut report["exports"][0]["version"]
            };
            row["name_bytes_base64"] = json!(encoded);
            let error = project_native_exports_view(&parent(report), &parse(json!({"kind": "native-exports", "collection": "exports", "names": ["missing"]})))
                .expect_err("noncanonical or malformed base64 is untrustworthy");
            assert_eq!(issue(&error).0, json!(["source", "normalized_result"]));
        }
        for utf8 in [true, false] {
            let mut report = elf();
            let row = if target == "symbol" {
                &mut report["exports"][0]
            } else {
                &mut report["exports"][0]["version"]
            };
            row["name_bytes_base64"] = json!("Y2Fmw6k=");
            row["name"] = json!(if utf8 { "different" } else { "café" });
            row["name_utf8_decodable"] = json!(utf8);
            let error =
                project_native_exports_view(&parent(report), &parse(json!({"kind": "summary"})))
                    .expect_err("retained text and encoding must agree with exact bytes");
            assert_eq!(issue(&error).0, json!(["source", "normalized_result"]));
        }
    }
}

#[test]
fn limitation_messages_are_sorted_deduplicated_bounded_and_do_not_change_counts() {
    let mut report = elf();
    report["limitations"] = json!(["z", "\u{10000}", "\u{e000}", "a", "z", "x".repeat(10_000)]);
    let evidence = parent(report);
    let before = evidence.clone();
    let output = project_native_exports_view(&evidence, &parse(json!({"kind": "summary"})))
        .expect("oversized messages should be bounded, not reject the report");
    let notice = format!(
        "1 additional limitations omitted from this view; consult source parent Evidence {} for the complete list (the caller-supplied record, or its retaining session).",
        evidence.evidence_id
    );
    assert_eq!(
        output.limitations,
        vec![
            "Parent limitation.",
            "Shared limitation.",
            "a",
            "z",
            "\u{e000}",
            "\u{10000}",
            &notice
        ]
    );
    assert_eq!(output.result["summary"]["limitation_count"], 6);
    assert_eq!(evidence, before);
}

#[test]
fn empty_inventories_summarize_and_page_without_claiming_incomplete_sources_are_complete() {
    for base in [pe(), elf()] {
        for status in ["complete", "partial", "unsupported"] {
            let mut report = base.clone();
            report["exports"] = json!([]);
            report["coverage"]["exports"] = json!(0);
            report["coverage"]["status"] = json!(status);
            let summary = project(report.clone(), json!({"kind": "summary"}));
            assert_eq!(summary.result["coverage"]["total"], 0);
            assert_eq!(summary.result["coverage"]["status"], "complete-within-view");
            let page = project(
                report,
                json!({"kind": "native-exports", "collection": "exports"}),
            );
            assert_eq!(page.result["coverage"]["status"], "empty");
            assert_eq!(page.result["exports"]["coverage"]["status"], status);
        }
    }
}

#[test]
fn mcp_schema_advertises_only_strict_collection_specific_selectors_and_safe_defaults() {
    let schema = NativeExportsView::schema();
    let alternatives = schema["anyOf"]
        .as_array()
        .expect("view schema alternatives");
    assert_eq!(alternatives.len(), 3);
    for alternative in alternatives {
        assert_eq!(alternative["type"], "object");
        assert_eq!(alternative["additionalProperties"], false);
    }
    assert_eq!(alternatives[0]["required"], json!(["kind"]));
    for alternative in &alternatives[1..] {
        assert_eq!(alternative["required"], json!(["kind", "collection"]));
        assert_eq!(alternative["properties"]["offset"]["default"], 0);
        assert_eq!(alternative["properties"]["limit"]["default"], 64);
        assert_eq!(alternative["properties"]["limit"]["minimum"], 1);
        assert_eq!(alternative["properties"]["limit"]["maximum"], MAX_SAFE);
        assert_eq!(
            alternative["properties"]["indices"]["items"]["maximum"],
            MAX_SAFE
        );
    }
    assert!(alternatives[2]["properties"].get("fields").is_none());
    assert!(alternatives[2]["properties"].get("names").is_none());
    let field_names = alternatives[1]["properties"]["fields"]["items"]["enum"]
        .as_array()
        .expect("advertised export fields");
    for field in field_names {
        NativeExportsView::parse(
            &json!({"kind": "native-exports", "collection": "exports", "fields": [field]}),
        )
        .expect("every advertised field should be admitted before format-specific validation");
    }
}

struct DifferentialCase {
    name: String,
    evidence: Evidence,
    view: NativeExportsView,
}

fn differential_cases() -> Vec<DifferentialCase> {
    let mut cases = Vec::new();
    let mut bounded_report = elf();
    bounded_report["limitations"] = json!(["a", "\u{10000}", "\u{e000}", "z".repeat(10_000)]);
    let mut unknown_report = elf();
    unknown_report["exports"][0]["version"] = json!("unknown");
    for (report_name, report) in [
        ("pe-complete", pe()),
        ("elf-complete", elf()),
        ("elf-partial", with_issues(elf(), "partial", Value::Null)),
        (
            "pe-unsupported",
            with_issues(pe(), "unsupported", json!("Incomplete")),
        ),
        ("elf-bounded-limitations", bounded_report),
        ("elf-unknown-version", unknown_report),
    ] {
        let evidence = parent(report);
        for (view_name, raw) in [
            ("summary", json!({"kind": "summary"})),
            (
                "default-exports",
                json!({"kind": "native-exports", "collection": "exports"}),
            ),
            (
                "offset-exports",
                json!({"kind": "native-exports", "collection": "exports", "offset": 1, "limit": 1}),
            ),
            (
                "exact-name-page",
                json!({"kind": "native-exports", "collection": "exports", "names": ["same", "café"], "fields": ["name"], "offset": 1, "limit": 1}),
            ),
            (
                "index-filter-empty-fields",
                json!({"kind": "native-exports", "collection": "exports", "indices": [3, 0, 3, 99], "fields": []}),
            ),
            (
                "empty-name-filter",
                json!({"kind": "native-exports", "collection": "exports", "names": []}),
            ),
            (
                "safe-integer-extremes",
                json!({"kind": "native-exports", "collection": "exports", "offset": MAX_SAFE, "limit": MAX_SAFE}),
            ),
            (
                "issues-first-page",
                json!({"kind": "native-exports", "collection": "issues", "limit": 1}),
            ),
            (
                "issues-filtered-page",
                json!({"kind": "native-exports", "collection": "issues", "indices": [2, 0, 99], "offset": 1, "limit": 1}),
            ),
        ] {
            cases.push(DifferentialCase {
                name: format!("{report_name}/{view_name}"),
                evidence: evidence.clone(),
                view: parse(raw),
            });
        }
    }
    assert_eq!(
        cases.len(),
        54,
        "the differential matrix must stay complete"
    );
    cases
}

fn recorded_oracle() -> Value {
    serde_json::from_str(include_str!("fixtures/native_exports_view_oracle.json"))
        .expect("persisted upstream oracle vectors should be valid JSON")
}

#[test]
fn persisted_upstream_oracle_matches_all_54_projection_cases_offline() {
    // Expected results came from Node executing the original, commit-pinned
    // upstream projector, not from the Rust implementation. No process, Git
    // repository, Node installation, clock, or network is needed to replay them.
    let vectors = recorded_oracle();
    let recorded_cases = vectors["cases"].as_array().expect("recorded oracle cases");
    let cases = differential_cases();
    assert_eq!(recorded_cases.len(), cases.len());
    for (case, recorded) in cases.iter().zip(recorded_cases) {
        assert_eq!(recorded["case"], case.name, "oracle case ordering");
        let projection = project_native_exports_view(&case.evidence, &case.view)
            .expect("valid differential fixture should project");
        assert_eq!(
            projection.result, recorded["result"],
            "oracle case {}",
            case.name
        );
        assert_eq!(
            json!(projection.limitations),
            recorded["result"]["limitations"],
            "Evidence-envelope limitations for oracle case {}",
            case.name
        );
    }
}

#[test]
#[ignore = "requires Node with stripTypeScriptTypes and the recorded local upstream Git objects"]
fn local_node_oracle_matches_all_54_projection_cases() {
    // This opt-in harness executes the original projector, paging and message
    // helpers from the recorded commit, never a remote or the moving branch tip.
    // The reader adapter accepts only valid, fully populated fixtures: Zod
    // admission, historical-default normalization, and Evidence construction
    // are NOT differential-tested. JSON member serialization order is ignored.
    let script = r#"
const fs = require('node:fs');
const { execFileSync } = require('node:child_process');
const { stripTypeScriptTypes } = require('node:module');
const input = JSON.parse(fs.readFileSync(0,'utf8'));
const read = path => execFileSync('git', ['--no-pager', 'show', input.upstream_commit + ':' + path], {encoding:'utf8'});
const strip = source => stripTypeScriptTypes(source.replaceAll('export const ', 'const '), {mode:'strip'});
const projectionSource = read('src/domain/analysisView/nativeExportsView.ts');
const coverageSource = read('src/domain/analysisView/analysisViewCoverage.ts');
const selectionSource = read('src/domain/analysisView/selectViewRows.ts');
const code = strip(projectionSource.slice(projectionSource.indexOf('export const projectNativeExportsView')));
const coverage = strip(coverageSource.slice(coverageSource.indexOf('export const completeWithinViewCoverage')));
const selection = strip(selectionSource);
const prelude = `
const ok = value => ({ok:true, value});
const err = error => ({ok:false, error});
const analysisViewInputError = issues => ({issues});
const assertOwnedView = () => {};
const readReport = parent => ok(parent.normalizedResult);
const peRow = {keyof: () => ({options:['name','ordinal','address','forwarder']})};
const elfRow = {keyof: () => ({options:['name','name_bytes_base64','name_utf8_decodable','value','size','type','binding','visibility','version']})};
const uniqueSorted = values => [...new Set(values)].sort((left,right) => {
  const a = Array.from(left, char => char.codePointAt(0));
  const b = Array.from(right, char => char.codePointAt(0));
  for (let i=0; i<Math.min(a.length,b.length); i++) if(a[i]!==b[i]) return a[i]-b[i];
  return a.length-b.length;
});
`;
const run = new Function('fixtures', prelude + coverage + selection + code + `
return fixtures.map(fixture => {
  const output = projectNativeExportsView(fixture.parent, fixture.view);
  if (!output.ok) throw new Error(JSON.stringify(output.error));
  return output.value;
});`);
process.stdout.write(JSON.stringify(run(input.fixtures)));
"#;
    let cases = differential_cases();
    let mut fixtures = Vec::new();
    let mut expected = Vec::new();
    for case in &cases {
        expected.push(
            project_native_exports_view(&case.evidence, &case.view)
                .expect("oracle fixture should project")
                .result,
        );
        fixtures.push(json!({"parent": {"evidenceId": case.evidence.evidence_id.to_string(),
            "operation": case.evidence.operation, "predicateType": case.evidence.predicate_type,
            "normalizedResult": case.evidence.normalized_result, "limitations": case.evidence.limitations},
            "view": case.view.normalized()}));
    }
    let vectors = recorded_oracle();
    let input = json!({"upstream_commit": vectors["upstream_commit"], "fixtures": fixtures});
    let mut child = Command::new("node")
        .args(["--disable-warning=ExperimentalWarning", "-e", script])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("available Node should start the offline oracle");
    child
        .stdin
        .take()
        .expect("oracle stdin pipe")
        .write_all(&serde_json::to_vec(&input).expect("oracle fixtures serialize"))
        .expect("oracle input should be delivered");
    let output = child.wait_with_output().expect("oracle should terminate");
    assert!(
        output.status.success(),
        "oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let actual: Value = serde_json::from_slice(&output.stdout).expect("oracle JSON output");
    assert_eq!(
        actual,
        json!(expected),
        "offline upstream projector fixture parity"
    );
    let snapshots: Vec<Value> = cases
        .iter()
        .zip(actual.as_array().expect("oracle result array"))
        .map(|(case, result)| json!({"case": case.name, "result": result}))
        .collect();
    println!("NATIVE_EXPORTS_ORACLE_RESULTS={}", json!(snapshots));
}
