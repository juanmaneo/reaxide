//! Contracts for retained BEAM summary and table views.
// Fixture construction and negative assertions intentionally panic on a broken contract.
#![allow(clippy::expect_used)]

use std::io::Write;
use std::process::{Command, Stdio};

use rea_domain::digest::Sha256Digest;
use rea_domain::erlang_beam_view::{ErlangBeamView, project_erlang_beam_view};
use rea_domain::evidence::{Evidence, EvidenceObservation, EvidenceSubjectTarget, SubjectFormat};
use rea_domain::json::MAX_SAFE_INTEGER as MAX_SAFE;
use rea_domain::providers::ERLANG_BEAM_PROVIDER;
use serde_json::{Value, json};

fn report() -> Value {
    let digest = Sha256Digest::of(b"beam");
    json!({"artifact":{"path":"/sample.beam","sha256":digest,"bytes":100},
      "form":{"location":{"offset":0,"bytes":100},"size":92},
      "chunks":[{"index":9,"name":"Atom","location":{"offset":12,"bytes":12},"payload":{"location":{"offset":20,"bytes":4},"bytes":4,"sha256":digest}}],
      "atoms":[{"index":1,"name":"same"},{"index":2,"name":"other"},{"index":3,"name":"same"}],
      "atom_encoding":"utf8",
      "exports":[{"function_index":1,"function":"same","arity":0,"label":4},{"function_index":1,"function":"same","arity":1,"label":5},{"function_index":0,"function":null,"arity":0,"label":0}],
      "imports":[{"module_index":1,"module":"m","function_index":2,"function":"same","arity":1},{"module_index":0,"module":null,"function_index":2,"function":"same","arity":2}],
      "lambdas":null,"code":null,"module":"same","coverage":{"status":"complete","examined_chunks":1,"atoms":3},"limitations":["report","shared"]})
}
fn parent(report: Value) -> Evidence {
    let target = EvidenceSubjectTarget {
        path: "/sample.beam".into(),
        sha256: Sha256Digest::of(b"beam"),
        format: SubjectFormat::File,
        architecture: None,
    };
    let mut obs = EvidenceObservation::new("inspect_erlang_beam", Default::default(), report);
    obs.limitations = vec!["parent".into(), "shared".into()];
    Evidence::create(
        Some(&target),
        &ERLANG_BEAM_PROVIDER.to_evidence_provider(),
        obs,
    )
    .expect("evidence")
}
fn project(parent: &Evidence, view: Value) -> Value {
    project_erlang_beam_view(parent, &ErlangBeamView::parse(&view).expect("valid view"))
        .expect("projection")
        .result
}
#[test]
fn summary_preserves_identity_and_distinguishes_missing_tables() {
    let p = parent(report());
    let snapshot = p.clone();
    let result = project(&p, json!({"kind":"summary"}));
    assert_eq!(
        result["summary"]["counts"],
        json!({"chunks":1,"atoms":3,"exports":3,"imports":2,"lambdas":null})
    );
    assert_eq!(result["summary"]["limitation_count"], 2);
    assert_eq!(
        result["unknowns"],
        json!(["No lambdas table was decoded; runtime absence is not established."])
    );
    assert_eq!(result["limitations"], json!(["parent", "report", "shared"]));
    assert_eq!(
        result["coverage"],
        json!({"status":"complete-within-view","examined":1,"total":1,"next_offset":null,"exhausted":true})
    );
    assert_eq!(result["parent_digest"], p.evidence_id.digest().to_string());
    assert_eq!(p, snapshot);
}
#[test]
fn pages_filter_before_offset_and_preserve_source_indices() {
    let p = parent(report());
    let result = project(
        &p,
        json!({"kind":"beam","collection":"exports","names":["same"],"offset":1,"limit":1,"fields":["arity"]}),
    );
    assert_eq!(
        result["page"],
        json!({"collection":"exports","items":[{"arity":1,"source_index":1}]})
    );
    assert_eq!(
        result["coverage"],
        json!({"status":"page","examined":1,"total":2,"next_offset":null,"exhausted":true})
    );
    let result = project(
        &p,
        json!({"kind":"beam","collection":"imports","names":["same"],"modules":["m"],"indices":[0,1],"fields":[]}),
    );
    assert_eq!(result["page"]["items"], json!([{"source_index":0}]));
    let result = project(
        &p,
        json!({"kind":"beam","collection":"atoms","names":["same"],"indices":[2]}),
    );
    assert_eq!(
        result["page"]["items"],
        json!([{"index":3,"name":"same","source_index":2}])
    );
    let result = project(&p, json!({"kind":"beam","collection":"lambdas"}));
    assert_eq!(
        result["coverage"],
        json!({"status":"empty","examined":0,"total":0,"next_offset":null,"exhausted":true})
    );
}
#[test]
fn oracle_parity_filters_before_paging_and_keeps_source_indices() {
    let evidence = parent(report());
    let result = project(
        &evidence,
        json!({"kind":"beam","collection":"exports","names":["same"],"indices":[1,0,1],"offset":1,"limit":1,"fields":["function","label"]}),
    );
    assert_eq!(
        result["page"]["items"],
        json!([{"function":"same","label":5,"source_index":1}]),
        "the oracle filters in source order before offset and deduplicates requested indices"
    );
    assert_eq!(
        result["coverage"],
        json!({"status":"page","examined":1,"total":2,"next_offset":null,"exhausted":true}),
        "coverage counts all matching rows before paging"
    );
}

#[test]
fn oracle_parity_handles_unavailable_tables_and_empty_field_projection() {
    let evidence = parent(report());
    let unavailable = project(
        &evidence,
        json!({"kind":"beam","collection":"lambdas","offset":4,"limit":2}),
    );
    assert_eq!(
        unavailable["page"]["items"],
        json!([]),
        "an undecoded nullable table projects as zero rows"
    );
    assert_eq!(
        unavailable["coverage"],
        json!({"status":"empty","examined":0,"total":0,"next_offset":null,"exhausted":true}),
        "an unavailable table page has empty, exhausted coverage"
    );
    let empty_fields = project(
        &evidence,
        json!({"kind":"beam","collection":"imports","fields":[]}),
    );
    assert_eq!(
        empty_fields["page"]["items"],
        json!([{"source_index":0},{"source_index":1}]),
        "an explicit empty field list preserves only source indices"
    );
}

#[test]
fn malformed_retained_reports_are_rejected() {
    let mut missing = report();
    missing
        .as_object_mut()
        .expect("report object")
        .remove("atoms");
    let mut bad_chunk = report();
    bad_chunk["chunks"][0]["name"] = json!("bad");
    for invalid in [missing, bad_chunk] {
        let evidence = parent(invalid);
        let view = ErlangBeamView::parse(&json!({"kind":"summary"})).expect("view");
        assert!(
            project_erlang_beam_view(&evidence, &view).is_err(),
            "invalid retained report must be refused"
        );
    }
}

#[test]
fn integral_float_report_numbers_match_javascript_integer_semantics() {
    let mut retained = report();
    retained["chunks"][0]["index"] = json!(9.0);
    retained["exports"][0]["arity"] = json!(0.0);
    let result = project(
        &parent(retained),
        json!({"kind":"beam","collection":"exports"}),
    );
    assert_eq!(
        result["page"]["items"][0]["arity"],
        json!(0),
        "integral JSON numbers must be accepted and normalized"
    );
}

#[test]
fn subject_presentation_path_can_differ_from_report_artifact() {
    let target = EvidenceSubjectTarget {
        path: "/other.beam".into(),
        sha256: Sha256Digest::of(b"beam"),
        format: SubjectFormat::File,
        architecture: None,
    };
    let obs = EvidenceObservation::new("inspect_erlang_beam", Default::default(), report());
    let evidence = Evidence::create(
        Some(&target),
        &ERLANG_BEAM_PROVIDER.to_evidence_provider(),
        obs,
    )
    .expect("evidence");
    let view = ErlangBeamView::parse(&json!({"kind":"summary"})).expect("view");
    let projection = project_erlang_beam_view(&evidence, &view)
        .expect("a rebound subject path with the same digest must be accepted");
    assert_eq!(projection.result["artifact"]["path"], "/sample.beam");
}

#[test]
fn subject_digest_must_match_the_report_artifact() {
    let target = EvidenceSubjectTarget {
        path: "/sample.beam".into(),
        sha256: Sha256Digest::of(b"other"),
        format: SubjectFormat::File,
        architecture: None,
    };
    let obs = EvidenceObservation::new("inspect_erlang_beam", Default::default(), report());
    let evidence = Evidence::create(
        Some(&target),
        &ERLANG_BEAM_PROVIDER.to_evidence_provider(),
        obs,
    )
    .expect("evidence");
    let view = ErlangBeamView::parse(&json!({"kind":"summary"})).expect("view");
    assert!(
        project_erlang_beam_view(&evidence, &view).is_err(),
        "a subject digest that differs from the report artifact must be refused"
    );
}

#[test]
#[ignore = "requires Node TypeScript stripping and local upstream Git objects"]
fn local_upstream_projector_matches_complete_results() {
    // The upstream projector and helpers run unchanged; schema admission and
    // Evidence verification are outside this projector-only comparison.
    let script = r#"
const fs = require('node:fs');
const {execFileSync} = require('node:child_process');
const {stripTypeScriptTypes} = require('node:module');
const fixtures = JSON.parse(fs.readFileSync(0, 'utf8'));
const read = path => execFileSync('git', ['--no-pager', 'show', '1cc979c1046947f41be817803e73846ff5c244ab:' + path], {encoding: 'utf8'});
const strip = source => stripTypeScriptTypes(source.replaceAll('export const ', 'const '), {mode:'strip'});
const view = read('src/domain/analysisView/erlangBeamView.ts');
const coverage = read('src/domain/analysisView/analysisViewCoverage.ts');
const selection = read('src/domain/analysisView/selectViewRows.ts');
const ordering = read('src/domain/unicodeCodePointOrder.ts');
const prelude = `
const ok = value => ({ok:true,value});
const err = error => ({ok:false,error});
const analysisViewInputError = issues => ({issues});
const ownedView = (view, ...kinds) => kinds.includes(view.kind) ? view : undefined;
const readReport = parent => ok(parent.normalizedResult);
`;
const source = prelude + strip(ordering) + '\nconst uniqueSorted = values => [...new Set(values)].sort(compareUnicodeCodePoints);\n' + strip(coverage.slice(coverage.indexOf('export const completeWithinViewCoverage'))) + strip(selection) + strip(view.slice(view.indexOf('/** Select already parsed rows')));
const run = new Function('fixtures', source + `
return fixtures.map(({parent, view}) => {
  const result = projectErlangBeamView(parent, view);
  if (!result.ok) throw new Error(JSON.stringify(result.error));
  return result.value;
});`);
process.stdout.write(JSON.stringify(run(fixtures)));
"#;
    let mut populated = report();
    populated["lambdas"] = json!([{"function_index":1,"function":"same","arity":2,"label":8,"index":42,"free_vars":3,"old_unique":9}]);
    populated["limitations"] = json!(["z", "\u{10000}", "\u{e000}", "x".repeat(10_000)]);
    let mut empty = report();
    empty["atoms"] = json!([]);
    empty["exports"] = Value::Null;
    let views = [
        json!({"kind":"summary"}),
        json!({"kind":"beam","collection":"atoms"}),
        json!({"kind":"beam","collection":"exports","names":["same"],"indices":[1,0,1],"offset":1,"limit":1,"fields":["function","label"]}),
        json!({"kind":"beam","collection":"imports","names":["same"],"modules":["m"],"fields":[]}),
        json!({"kind":"beam","collection":"lambdas","names":["same"]}),
        json!({"kind":"beam","collection":"chunks","names":["Atom"],"fields":["name","payload"]}),
        json!({"kind":"beam","collection":"exports","names":[]}),
        json!({"kind":"beam","collection":"atoms","offset":MAX_SAFE,"limit":MAX_SAFE}),
    ];
    let mut fixtures = Vec::new();
    let mut expected = Vec::new();
    for report_value in [report(), populated, empty] {
        let evidence = parent(report_value);
        for raw_view in &views {
            let view = ErlangBeamView::parse(raw_view).expect("oracle view should be admitted");
            expected.push(
                project_erlang_beam_view(&evidence, &view)
                    .expect("oracle fixture should project")
                    .result,
            );
            fixtures.push(json!({"parent":{"evidenceId":evidence.evidence_id.to_string(),"normalizedResult":evidence.normalized_result,"limitations":evidence.limitations},"view":view.normalized()}));
        }
    }
    let mut child = Command::new("node")
        .args(["--disable-warning=ExperimentalWarning", "-e", script])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Node should start the local upstream oracle");
    child
        .stdin
        .take()
        .expect("oracle stdin")
        .write_all(&serde_json::to_vec(&fixtures).expect("fixtures should serialize"))
        .expect("oracle input should be delivered");
    let output = child.wait_with_output().expect("oracle should terminate");
    assert!(
        output.status.success(),
        "oracle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let actual: Value = serde_json::from_slice(&output.stdout).expect("oracle should return JSON");
    assert_eq!(
        actual,
        json!(expected),
        "all 24 complete upstream projections should match"
    );
}

#[test]
fn strict_admission_and_parent_integrity() {
    for v in [
        json!({"kind":"beam","collection":"atoms","modules":[]}),
        json!({"kind":"beam","collection":"chunks","fields":["arity"]}),
        json!({"kind":"beam","collection":"exports","limit":0}),
        json!({"kind":"summary","offset":0}),
    ] {
        assert!(ErlangBeamView::parse(&v).is_err(), "{v}");
    }
    let mut p = parent(report());
    p.normalized_result["module"] = json!("changed");
    assert!(
        project_erlang_beam_view(
            &p,
            &ErlangBeamView::parse(&json!({"kind":"summary"})).expect("view")
        )
        .is_err()
    );
}
