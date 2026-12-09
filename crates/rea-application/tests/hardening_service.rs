//! `inspect_binary_hardening` through the shared service.
//!
//! The real-provider cases exercise ELF, PE and Mach-O hardening decoding through
//! the public workflow; fake-provider cases cover output validation and late cancellation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::fs;

use rea_application::binary_diagnostics::hardening::{BinaryHardeningPort, BinaryHardeningService};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::evidence::Evidence;
use rea_domain::native::binary_hardening::{
    BinaryHardening, BinaryHardeningImageStatus, BinaryHardeningProperty, BinaryHardeningState,
    InspectBinaryHardeningInput,
};
use rea_domain::providers::{BINARY_HARDENING_PROVIDER, ProviderIdentity};
use rea_native::elf::BinaryHardeningProvider;
use rea_test_fixtures::elf_notes::{ImageOptions, Ownership, elf_note_fixture};
use rea_test_fixtures::pe_hardening::pe_hardening_fixture;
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

fn macho_fixture(cpu_type: u32, flags: u32) -> Vec<u8> {
    const HEADER_SIZE: usize = 32;
    const SEGMENT_COMMAND_SIZE: u32 = 72;
    let segment_command_size =
        usize::try_from(SEGMENT_COMMAND_SIZE).expect("fixture segment size fits in usize");
    let mut bytes = vec![0; HEADER_SIZE + segment_command_size];
    bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    bytes[4..8].copy_from_slice(&cpu_type.to_le_bytes());
    bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&2u32.to_le_bytes());
    bytes[16..20].copy_from_slice(&1u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&SEGMENT_COMMAND_SIZE.to_le_bytes());
    bytes[24..28].copy_from_slice(&flags.to_le_bytes());
    bytes[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    bytes[36..40].copy_from_slice(&SEGMENT_COMMAND_SIZE.to_le_bytes());
    bytes[40..50].copy_from_slice(b"__RESTRICT");
    bytes
}

fn fat_macho_fixture() -> Vec<u8> {
    const ARCH_TABLE_END: usize = 8 + 2 * 20;
    const FIRST_OFFSET: usize = 64;
    const SECOND_OFFSET: usize = 176;
    const X86_64: u32 = 0x0100_0007;
    const ARM64: u32 = 0x0100_000c;
    let slices = [
        (X86_64, FIRST_OFFSET, macho_fixture(X86_64, 0x0020_0000)),
        (ARM64, SECOND_OFFSET, macho_fixture(ARM64, 0x0020_0002)),
    ];
    let file_size = SECOND_OFFSET + slices[1].2.len();
    let mut bytes = vec![0; file_size.max(ARCH_TABLE_END)];
    bytes[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    bytes[4..8].copy_from_slice(&2u32.to_be_bytes());
    for (index, (cpu_type, offset, slice)) in slices.iter().enumerate() {
        let entry = 8 + index * 20;
        bytes[entry..entry + 4].copy_from_slice(&cpu_type.to_be_bytes());
        bytes[entry + 4..entry + 8].copy_from_slice(&0u32.to_be_bytes());
        bytes[entry + 8..entry + 12]
            .copy_from_slice(&u32::try_from(*offset).unwrap().to_be_bytes());
        bytes[entry + 12..entry + 16]
            .copy_from_slice(&u32::try_from(slice.len()).unwrap().to_be_bytes());
        bytes[entry + 16..entry + 20].copy_from_slice(&4u32.to_be_bytes());
        bytes[*offset..*offset + slice.len()].copy_from_slice(slice);
    }
    bytes
}

fn assert_ordered_macho_rows(rows: &[serde_json::Value]) {
    assert_eq!(
        rows.iter()
            .map(|row| row["property"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "pie",
            "allow_stack_execution",
            "no_heap_execution",
            "restrict_segment",
            "code_signature_present",
            "encrypted",
            "arm64e",
            "stack_protector",
            "hardened_runtime",
        ]
    );
}

fn assert_evidence_file_range(evidence: &serde_json::Value, start: u64, end: u64) {
    assert!(evidence["locations"].as_array().unwrap().contains(&json!({
        "kind": "file-offset-range",
        "start": start,
        "end": end,
    })));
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
    let selected_path = path.to_str().unwrap();

    let evidence = run(selected_path, &CancellationSignal::new()).unwrap();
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
fn records_thin_macho_hardening_rows_and_file_offsets_as_evidence() {
    const ARM64: u32 = 0x0100_000c;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("program.macho");
    fs::write(&path, macho_fixture(ARM64, 0x0020_0002)).unwrap();
    let selected_path = path.to_str().unwrap();

    let evidence = run(selected_path, &CancellationSignal::new()).unwrap();
    evidence.verify().unwrap();
    let value = serde_json::to_value(&evidence).unwrap();
    let result = &value["normalized_result"];
    let rows = result["images"][0]["rows"].as_array().unwrap();

    assert_eq!(value["operation"], "inspect_binary_hardening");
    assert_eq!(value["subject"]["format"], "mach-o");
    assert_eq!(value["subject"]["architecture"], "arm64");
    assert_eq!(result["images"][0]["status"], "parsed");
    assert_ordered_macho_rows(rows);
    assert_eq!(rows[0]["location"], json!({"offset": 24, "bytes": 4}));
    assert_eq!(rows[3]["location"], json!({"offset": 40, "bytes": 16}));
    assert_evidence_file_range(&value, 24, 28);
    assert_evidence_file_range(&value, 40, 56);
    assert_eq!(
        value["locations"][0],
        json!({"kind": "artifact-path", "path": selected_path})
    );
}

#[test]
fn records_fat_macho_slices_and_absolute_file_offsets_as_evidence() {
    const FIRST_OFFSET: u64 = 64;
    const SECOND_OFFSET: u64 = 176;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("universal.macho");
    fs::write(&path, fat_macho_fixture()).unwrap();
    let selected_path = path.to_str().unwrap();

    let evidence = run(selected_path, &CancellationSignal::new()).unwrap();
    evidence.verify().unwrap();
    let value = serde_json::to_value(&evidence).unwrap();
    let images = value["normalized_result"]["images"].as_array().unwrap();

    assert_eq!(value["subject"]["format"], "mach-o-universal");
    assert!(value["subject"]["architecture"].is_null());
    assert_eq!(images.len(), 2);
    for image in images {
        let rows = image["rows"].as_array().unwrap();
        assert_eq!(image["status"], "parsed");
        assert_ordered_macho_rows(rows);
    }
    assert_eq!(images[0]["slice"]["index"], 0);
    assert_eq!(images[0]["slice"]["file_offset"], FIRST_OFFSET);
    assert_eq!(images[1]["slice"]["index"], 1);
    assert_eq!(images[1]["slice"]["file_offset"], SECOND_OFFSET);
    assert_eq!(
        images[0]["rows"][0]["location"],
        json!({"offset": FIRST_OFFSET + 24, "bytes": 4})
    );
    assert_eq!(
        images[1]["rows"][0]["location"],
        json!({"offset": SECOND_OFFSET + 24, "bytes": 4})
    );
    assert_evidence_file_range(&value, FIRST_OFFSET + 24, FIRST_OFFSET + 28);
    assert_evidence_file_range(&value, SECOND_OFFSET + 24, SECOND_OFFSET + 28);
    assert_evidence_file_range(&value, FIRST_OFFSET + 40, FIRST_OFFSET + 56);
    assert_evidence_file_range(&value, SECOND_OFFSET + 40, SECOND_OFFSET + 56);
    let mut expected_locations = vec![json!({"kind": "artifact-path", "path": selected_path})];
    for image in images {
        let slice_start = image["slice"]["file_offset"].as_u64().unwrap();
        let size = image["slice"]["size"].as_u64().unwrap();
        expected_locations.push(json!({
            "kind": "file-offset-range", "start": slice_start, "end": slice_start + size,
        }));
        for row in image["rows"].as_array().unwrap() {
            if let Some(row_offset) = row["location"]["offset"].as_u64() {
                let bytes = row["location"]["bytes"].as_u64().unwrap();
                expected_locations.push(json!({
                    "kind": "file-offset-range", "start": row_offset, "end": row_offset + bytes,
                }));
            }
        }
    }
    assert_eq!(value["locations"], json!(expected_locations));
}

#[test]
fn records_single_slice_universal_macho_with_its_architecture() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("single-slice.macho");
    let mut bytes = fat_macho_fixture();
    bytes[4..8].copy_from_slice(&1u32.to_be_bytes());
    bytes[28..48].fill(0);
    fs::write(&path, bytes).unwrap();

    let evidence = run(path.to_str().unwrap(), &CancellationSignal::new()).unwrap();
    evidence.verify().unwrap();
    let value = serde_json::to_value(evidence).unwrap();
    assert_eq!(value["subject"]["format"], "mach-o-universal");
    assert_eq!(value["subject"]["architecture"], "x86_64");
    assert_eq!(
        value["normalized_result"]["images"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        value["locations"][1],
        json!({
            "kind": "file-offset-range", "start": 64, "end": 168,
        })
    );
}

#[test]
fn omits_subject_architecture_even_when_multiple_slices_share_a_family() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("same-family.macho");
    let mut bytes = fat_macho_fixture();
    bytes[28..32].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    bytes[180..184].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    fs::write(&path, bytes).unwrap();

    let evidence = run(path.to_str().unwrap(), &CancellationSignal::new()).unwrap();
    evidence.verify().unwrap();
    let value = serde_json::to_value(evidence).unwrap();
    assert_eq!(value["subject"]["format"], "mach-o-universal");
    assert!(value["subject"]["architecture"].is_null());
    for image in value["normalized_result"]["images"].as_array().unwrap() {
        assert_eq!(image["architecture"], "x86_64");
    }
}

#[test]
fn preserves_failed_slice_ranges_but_cites_only_nonempty_in_bounds_ranges() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("failed-slice.macho");
    fs::write(&path, fat_macho_fixture()).unwrap();
    let selected_path = path.to_str().unwrap();
    let original = report_for(selected_path);
    let bytes = u64::from(original.artifact.bytes);
    for status in [
        BinaryHardeningImageStatus::Malformed,
        BinaryHardeningImageStatus::Unknown,
    ] {
        for (offset, size, located) in [
            (0, 1, true),
            (64, 104, true),
            (0, bytes, true),
            (0, 0, false),
            (64, 0, false),
            (bytes, 0, false),
            (bytes, 1, false),
            (bytes + 1, 1, false),
            (64, bytes, false),
            (rea_domain::json::MAX_SAFE_INTEGER + 1, 1, false),
            (1, rea_domain::json::MAX_SAFE_INTEGER, false),
            (u64::MAX, 1, false),
            (1, u64::MAX, false),
        ] {
            let mut report = original.clone();
            report.images.truncate(1);
            let image = &mut report.images[0];
            image.status = status;
            image.reason = Some("Slice could not be parsed.".to_owned());
            image.bits = None;
            image.rows.clear();
            let slice = image.slice.as_mut().unwrap();
            slice.file_offset = offset;
            slice.size = size;
            let expected_report = serde_json::to_value(&report).unwrap();
            let provider = FakeProvider::new(report);
            let evidence = BinaryHardeningService::new(&provider)
                .inspect(
                    Some(&json!({"path": selected_path})),
                    &CancellationSignal::new(),
                )
                .unwrap();
            evidence.verify().unwrap();
            let value = serde_json::to_value(evidence).unwrap();
            assert_eq!(value["normalized_result"], expected_report);
            assert_eq!(value["subject"]["format"], "mach-o-universal");
            let mut locations = vec![json!({"kind": "artifact-path", "path": selected_path})];
            if located {
                locations.push(json!({
                    "kind": "file-offset-range", "start": offset, "end": offset + size,
                }));
            }
            assert_eq!(
                value["locations"],
                json!(locations),
                "{status:?}: {offset}+{size}"
            );
        }
    }
}

#[test]
fn rejects_failed_macho_slices_without_required_failure_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("failed-slice.macho");
    fs::write(&path, fat_macho_fixture()).unwrap();
    let selected_path = path.to_str().unwrap();
    let mut original = report_for(selected_path);
    original.images.truncate(1);
    let image = &mut original.images[0];
    image.status = BinaryHardeningImageStatus::Malformed;
    image.reason = Some("Malformed slice.".to_owned());
    image.bits = None;
    image.rows.clear();
    image.slice.as_mut().unwrap().size = 0;
    for case in 0..5 {
        let mut report = original.clone();
        match case {
            0 => report.images[0].reason = None,
            1 => report.images[0].reason = Some(String::new()),
            2 => {
                report.images[0].bits =
                    Some(rea_domain::native::binary_hardening::ImageBits::Bits64)
            }
            3 => report.images[0].rows = report_for(selected_path).images[0].rows.clone(),
            4 => report.images[0].slice = None,
            _ => unreachable!(),
        }
        let provider = FakeProvider::new(report);
        let error = BinaryHardeningService::new(&provider)
            .inspect(
                Some(&json!({"path": selected_path})),
                &CancellationSignal::new(),
            )
            .unwrap_err();
        assert!(
            matches!(error.kind(), AnalysisErrorKind::Output(_)),
            "case {case}"
        );
    }
}

#[test]
fn rejects_invalid_parsed_macho_slice_ranges_and_cpu_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("parsed-slice.macho");
    fs::write(&path, fat_macho_fixture()).unwrap();
    let selected_path = path.to_str().unwrap();
    let original = report_for(selected_path);
    for case in 0..3 {
        let mut report = original.clone();
        let slice = report.images[0].slice.as_mut().unwrap();
        match case {
            0 => slice.size = 0,
            1 => slice.file_offset = u64::from(report.artifact.bytes) + 1,
            2 => slice.cpu_type = 0x0100_000c,
            _ => unreachable!(),
        }
        let provider = FakeProvider::new(report);
        let error = BinaryHardeningService::new(&provider)
            .inspect(
                Some(&json!({"path": selected_path})),
                &CancellationSignal::new(),
            )
            .unwrap_err();
        assert!(
            matches!(error.kind(), AnalysisErrorKind::Output(_)),
            "case {case}"
        );
    }
}

#[test]
fn enforces_macho_hardened_runtime_state_and_exact_next_probes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("program.macho");
    fs::write(&path, macho_fixture(0x0100_000c, 0)).unwrap();
    let selected_path = path.to_str().unwrap();
    let original = report_for(selected_path);
    for (index, row) in original.images[0].rows.iter().enumerate() {
        let states: &[BinaryHardeningState] =
            if row.property == BinaryHardeningProperty::HardenedRuntime {
                &[
                    BinaryHardeningState::Unknown,
                    BinaryHardeningState::Enabled,
                    BinaryHardeningState::Disabled,
                    BinaryHardeningState::Partial,
                    BinaryHardeningState::NotApplicable,
                ]
            } else {
                std::slice::from_ref(&row.state)
            };
        for state in states {
            for probe in [None, Some("inspect_signature"), Some("other_probe")] {
                let mut report = original.clone();
                report.images[0].rows[index].state = *state;
                report.images[0].rows[index].next_probe = probe.map(str::to_owned);
                let valid = if row.property == BinaryHardeningProperty::HardenedRuntime {
                    *state == BinaryHardeningState::Unknown && probe == Some("inspect_signature")
                } else {
                    probe.is_none()
                };
                let provider = FakeProvider::new(report);
                let result = BinaryHardeningService::new(&provider).inspect(
                    Some(&json!({"path": selected_path})),
                    &CancellationSignal::new(),
                );
                if valid {
                    result.unwrap().verify().unwrap();
                } else {
                    assert!(matches!(
                        result.unwrap_err().kind(),
                        AnalysisErrorKind::Output(_)
                    ));
                }
            }
        }
    }
}

#[test]
fn refuses_big_endian_thin_macho_and_dos_mz() {
    let dir = tempfile::tempdir().unwrap();
    let mut big_endian = macho_fixture(0x0100_000c, 0);
    big_endian[..4].copy_from_slice(&[0xfe, 0xed, 0xfa, 0xcf]);
    let mut dos_mz = vec![0; 64];
    dos_mz[..2].copy_from_slice(b"MZ");

    for (name, bytes) in [
        ("program-big-endian.macho", big_endian.as_slice()),
        ("program.mz", dos_mz.as_slice()),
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
fn rejects_unknown_file_magic_as_generic_unsupported_format() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unknown.bin");
    fs::write(&path, b"not a recognized executable format").unwrap();

    let error = run(path.to_str().unwrap(), &CancellationSignal::new()).unwrap_err();
    assert!(matches!(
        error.kind(),
        AnalysisErrorKind::UnsupportedTarget(_)
    ));
    assert!(error.to_string().contains("File is not ELF, PE, or Mach-O"));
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
