//! `inspect_binary_hardening` through the shared service.
//!
//! The real-provider cases exercise ELF hardening decoding through the public
//! workflow; fake-provider cases cover output validation and late cancellation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(dead_code)]

#[path = "../../rea-native/tests/elf_notes/fixture.rs"]
mod fixture;
#[path = "../../rea-native/tests/pe_hardening/fixture.rs"]
mod pe_fixture;

use std::cell::Cell;
use std::fs;

use fixture::{ImageOptions, Ownership, elf_note_fixture};
use pe_fixture::pe_hardening_fixture;
use rea_application::binary_diagnostics::hardening::{BinaryHardeningPort, BinaryHardeningService};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::evidence::Evidence;
use rea_domain::native::binary_hardening::{
    BinaryHardening, BinaryHardeningProperty, InspectBinaryHardeningInput,
};
use rea_domain::providers::{BINARY_HARDENING_PROVIDER, ProviderIdentity};
use rea_native::elf::BinaryHardeningProvider;
use serde_json::json;

fn report_for(path: &str) -> BinaryHardening {
    let input = InspectBinaryHardeningInput::parse(Some(&json!({"path": path}))).unwrap();
    BinaryHardeningProvider
        .inspect(&input, &CancellationSignal::new())
        .unwrap()
}

struct FakeProvider {
    report: BinaryHardening,
    calls: Cell<usize>,
    cancel_while_completing: bool,
}

impl FakeProvider {
    fn new(report: BinaryHardening) -> Self {
        Self {
            report,
            calls: Cell::new(0),
            cancel_while_completing: false,
        }
    }
}

impl BinaryHardeningPort for &FakeProvider {
    fn identity(&self) -> ProviderIdentity {
        BINARY_HARDENING_PROVIDER
    }

    fn inspect(
        &self,
        _input: &InspectBinaryHardeningInput,
        signal: &CancellationSignal,
    ) -> Result<BinaryHardening, AnalysisError> {
        self.calls.set(self.calls.get() + 1);
        if self.cancel_while_completing {
            signal.cancel();
        }
        Ok(self.report.clone())
    }
}

fn write_fixture(dir: &std::path::Path) -> String {
    let path = dir.join("program");
    fs::write(
        &path,
        elf_note_fixture(&ImageOptions {
            ownership: Ownership::Program,
            ..ImageOptions::default()
        }),
    )
    .unwrap();
    path.to_str().unwrap().to_owned()
}

fn run(path: &str, signal: &CancellationSignal) -> Result<Evidence, AnalysisError> {
    BinaryHardeningService::new(BinaryHardeningProvider)
        .inspect(Some(&json!({"path": path})), signal)
}

#[test]
fn records_ordered_elf_hardening_rows_and_file_ranges_as_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path());

    let evidence = run(&path, &CancellationSignal::new()).unwrap();
    evidence.verify().unwrap();
    let value = serde_json::to_value(&evidence).unwrap();
    let result = &value["normalized_result"];
    let rows = result["images"][0]["rows"].as_array().unwrap();

    assert_eq!(value["operation"], "inspect_binary_hardening");
    assert_eq!(value["subject"]["format"], "elf");
    assert_eq!(value["subject"]["architecture"], "x86_64");
    assert_eq!(rows.len(), 10);
    assert_eq!(
        rows.iter()
            .map(|row| row["property"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "pie",
            "nx",
            "relro",
            "stack_protector",
            "fortify",
            "cet_ibt_shstk",
            "aarch64_bti_pac",
            "rpath",
            "runpath",
            "stripped",
        ]
    );
    assert_eq!(rows[1]["state"], "unknown");
    assert_eq!(
        value["confidence"],
        if rows.iter().any(|row| row["confidence"] == "derived") {
            "derived"
        } else {
            "observed"
        }
    );
    assert_eq!(
        value["locations"][0],
        json!({"kind": "artifact-path", "path": path})
    );
    let located_rows = rows.iter().filter(|row| !row["location"].is_null()).count();
    assert_eq!(
        value["locations"].as_array().unwrap().len(),
        located_rows + 1
    );
}

#[test]
fn records_pe_hardening_rows_and_subject_identity_as_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("program.exe");
    fs::write(&path, pe_hardening_fixture(64, 0x4160, Some(0x500))).unwrap();
    let path = path.to_str().unwrap();

    let evidence = run(path, &CancellationSignal::new()).unwrap();
    evidence.verify().unwrap();
    let value = serde_json::to_value(&evidence).unwrap();
    let rows = value["normalized_result"]["images"][0]["rows"]
        .as_array()
        .unwrap();

    assert_eq!(value["subject"]["format"], "pe");
    assert_eq!(value["subject"]["architecture"], "x86_64");
    assert_eq!(rows.len(), 9);
    assert_eq!(rows[0]["property"], "dynamic_base");
    assert_eq!(rows[6]["property"], "cfg_instrumented");
    assert_eq!(rows[6]["state"], "enabled");
}

#[test]
fn refuses_dos_mz_and_macho_until_their_readers_are_ported() {
    let dir = tempfile::tempdir().unwrap();
    let mut dos_mz = vec![0; 64];
    dos_mz[..2].copy_from_slice(b"MZ");
    for (name, bytes) in [
        ("program.mz", dos_mz.as_slice()),
        ("program.macho", b"\xfe\xed\xfa\xcf".as_slice()),
    ] {
        let path = dir.path().join(name);
        fs::write(&path, bytes).unwrap();
        let error = run(path.to_str().unwrap(), &CancellationSignal::new()).unwrap_err();
        assert!(matches!(
            error.kind(),
            AnalysisErrorKind::UnsupportedTarget(_)
        ));
    }
}

#[test]
fn applies_the_caller_selected_stable_read_budget() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path());
    let error = BinaryHardeningService::new(BinaryHardeningProvider)
        .inspect(
            Some(&json!({"path": path, "max_file_bytes": 64})),
            &CancellationSignal::new(),
        )
        .unwrap_err();

    assert!(matches!(
        error.kind(),
        AnalysisErrorKind::ResourceConstraint(_)
    ));
}

#[test]
fn rejects_provider_output_with_rows_outside_the_elf_contract() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path());
    let mut report = report_for(&path);
    report.images[0].rows[0].property = BinaryHardeningProperty::Nx;
    let provider = FakeProvider::new(report);

    let error = BinaryHardeningService::new(&provider)
        .inspect(Some(&json!({"path": path})), &CancellationSignal::new())
        .unwrap_err();

    assert!(matches!(error.kind(), AnalysisErrorKind::Output(_)));
    assert_eq!(provider.calls.get(), 1);
}

#[test]
fn retains_completed_evidence_when_cancellation_arrives_after_provider_output() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path());
    let mut provider = FakeProvider::new(report_for(&path));
    provider.cancel_while_completing = true;
    let signal = CancellationSignal::new();

    let error = BinaryHardeningService::new(&provider)
        .inspect(Some(&json!({"path": path})), &signal)
        .unwrap_err();

    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    let observation = error.partial_observation().unwrap().clone();
    let evidence: Evidence = serde_json::from_value(observation.clone()).unwrap();
    evidence.verify().unwrap();
    assert_eq!(observation["operation"], "inspect_binary_hardening");
    assert_eq!(observation["subject"]["format"], "elf");
    assert_eq!(provider.calls.get(), 1);
}
