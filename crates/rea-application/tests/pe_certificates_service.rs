//! `inspect_pe_certificates` through the shared application service.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::cell::Cell;

use rea_application::binary_diagnostics::pe_certificates::{
    PeCertificatesPort, PeCertificatesService,
};
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind};
use rea_domain::evidence::Evidence;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_certificates::{
    InspectPeCertificatesInput, PeCertificateCoverage, PeCertificateCoverageStatus,
    PeCertificateDistinguishedName, PeCertificateEntry, PeCertificateNameAttribute,
    PeCertificatePayload, PeCertificatePkcs7, PeCertificateRange, PeCertificateSigner,
    PeCertificateTableLocation, PeCertificateType, PeCertificates, PeEmbeddedCertificate,
};
use rea_domain::providers::{PE_CERTIFICATES_PROVIDER, ProviderIdentity};
use serde_json::{Value, json};

const PATH: &str = "/fixtures/example.exe";
const ARTIFACT_BYTES: u32 = 0x400;

fn range(offset: u32, bytes: u32) -> PeCertificateRange {
    PeCertificateRange { offset, bytes }
}

fn name() -> PeCertificateDistinguishedName {
    PeCertificateDistinguishedName {
        text: "CN=Example".to_owned(),
        attributes: vec![PeCertificateNameAttribute {
            oid: "2.5.4.3".to_owned(),
            oid_name: Some("commonName".to_owned()),
            value: "Example".to_owned(),
        }],
    }
}

/// A single signed PE32+ image whose certificate table holds one PKCS#7 entry.
fn report() -> PeCertificates {
    let certificate = PeEmbeddedCertificate {
        location: range(0x30c, 0x10),
        der_sha256: "cd".repeat(32),
        serial_hex: "01".to_owned(),
        issuer: name(),
        subject: name(),
        not_before: "260101000000Z".to_owned(),
        not_after: "270101000000Z".to_owned(),
        signature_algorithm_oid: "1.2.840.113549.1.1.11".to_owned(),
        signature_algorithm_name: Some("sha256WithRSAEncryption".to_owned()),
    };
    let signer = PeCertificateSigner {
        digest_algorithm_oid: "2.16.840.1.101.3.4.2.1".to_owned(),
        digest_algorithm_name: Some("sha256".to_owned()),
        signature_algorithm_oid: "1.2.840.113549.1.1.1".to_owned(),
        signature_algorithm_name: Some("rsaEncryption".to_owned()),
        issuer: Some(name()),
        serial_hex: Some("01".to_owned()),
        subject_key_identifier_hex: None,
        authenticated_attributes: true,
        unsigned_attribute_oids: None,
    };
    let entry = PeCertificateEntry {
        index: 0,
        location: range(0x300, 0x20),
        length: 0x20,
        revision: 0x200,
        certificate_type: 2,
        certificate_type_name: PeCertificateType::Pkcs7,
        payload: PeCertificatePayload {
            location: range(0x308, 0x18),
            bytes: 0x18,
            sha256: "ab".repeat(32),
        },
        pkcs7: Some(PeCertificatePkcs7 {
            content_type_oid: "1.3.6.1.4.1.311.2.1.4".to_owned(),
            content_type_name: Some("spcIndirectDataContent".to_owned()),
            digest_algorithm_oids: vec!["2.16.840.1.101.3.4.2.1".to_owned()],
            certificates: vec![certificate],
            signers: vec![signer],
        }),
    };
    PeCertificates {
        artifact: InspectedArtifact {
            path: PATH.to_owned(),
            sha256: Sha256Digest::of(b"example"),
            bytes: ARTIFACT_BYTES,
        },
        format: "pe32-plus".to_owned(),
        machine: 0x8664,
        table: Some(PeCertificateTableLocation {
            location: range(0x300, 0x20),
            data_directory_location: range(0x98, 8),
        }),
        entries: vec![entry],
        coverage: PeCertificateCoverage {
            status: PeCertificateCoverageStatus::Complete,
            examined_entries: 1,
            certificates: 1,
        },
        limitations: vec!["Static certificate-table inspection only.".to_owned()],
    }
}

fn unsigned_report() -> PeCertificates {
    PeCertificates {
        table: None,
        entries: Vec::new(),
        coverage: PeCertificateCoverage {
            status: PeCertificateCoverageStatus::Complete,
            examined_entries: 0,
            certificates: 0,
        },
        ..report()
    }
}

fn first_pkcs7(report: &mut PeCertificates) -> &mut PeCertificatePkcs7 {
    report.entries[0]
        .pkcs7
        .as_mut()
        .expect("fixture entry carries PKCS#7")
}

struct FakeProvider {
    report: PeCertificates,
    calls: Cell<usize>,
    cancel_after_inspect: bool,
}

impl FakeProvider {
    fn new(report: PeCertificates) -> Self {
        Self {
            report,
            calls: Cell::new(0),
            cancel_after_inspect: false,
        }
    }
}

impl PeCertificatesPort for &FakeProvider {
    fn identity(&self) -> ProviderIdentity {
        PE_CERTIFICATES_PROVIDER
    }

    fn inspect(
        &self,
        _input: &InspectPeCertificatesInput,
        signal: &CancellationSignal,
    ) -> Result<PeCertificates, AnalysisError> {
        self.calls.set(self.calls.get() + 1);
        if self.cancel_after_inspect {
            signal.cancel();
        }
        Ok(self.report.clone())
    }
}

fn fake_run(provider: &FakeProvider, arguments: &Value) -> Result<Evidence, AnalysisError> {
    PeCertificatesService::new(provider).inspect(Some(arguments), &CancellationSignal::new())
}

fn assert_rejected_as_output(report: PeCertificates, arguments: &Value, why: &str) {
    let error = fake_run(&FakeProvider::new(report), arguments)
        .expect_err(&format!("provider output must be rejected: {why}"));
    assert!(
        matches!(error.kind(), AnalysisErrorKind::Output(_)),
        "provider output must be an output error: {why}"
    );
}

#[test]
fn validates_absolute_strict_input_before_invoking_the_provider() {
    let provider = FakeProvider::new(report());
    let relative = fake_run(&provider, &json!({ "path": "example.exe" })).unwrap_err();
    let extra = fake_run(&provider, &json!({ "path": PATH, "detail": "summary" })).unwrap_err();
    assert!(matches!(relative.kind(), AnalysisErrorKind::Input(_)));
    assert!(matches!(extra.kind(), AnalysisErrorKind::Input(_)));
    assert_eq!(provider.calls.get(), 0);
}

#[test]
fn stops_before_the_provider_when_cancelled_at_entry() {
    let provider = FakeProvider::new(report());
    let signal = CancellationSignal::new();
    signal.cancel();
    let error = PeCertificatesService::new(&provider)
        .inspect(Some(&json!({ "path": PATH })), &signal)
        .unwrap_err();
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    assert_eq!(provider.calls.get(), 0);
}

#[test]
fn records_certificate_evidence_with_artifact_and_table_locations() {
    let report = report();
    let provider = FakeProvider::new(report.clone());
    let evidence = fake_run(&provider, &json!({ "path": PATH })).unwrap();
    let value = serde_json::to_value(&evidence).unwrap();

    assert_eq!(value["operation"], "inspect_pe_certificates");
    assert_eq!(value["confidence"], "observed");
    assert_eq!(value["provider"]["id"], PE_CERTIFICATES_PROVIDER.id);
    assert_eq!(value["subject"]["format"], "pe");
    assert_eq!(value["subject"]["architecture"], "x86_64");
    assert_eq!(
        value["locations"],
        json!([
            { "kind": "artifact-path", "path": PATH },
            { "kind": "file-offset-range", "start": 0x300, "end": 0x320 }
        ]),
        "table location must be the security-directory byte range"
    );
    assert_eq!(value["limitations"], json!(report.limitations));
    assert_eq!(
        value["normalized_result"],
        serde_json::to_value(&report).unwrap()
    );
}

#[test]
fn records_artifact_path_only_when_the_image_has_no_certificate_table() {
    let provider = FakeProvider::new(unsigned_report());
    let evidence = fake_run(&provider, &json!({ "path": PATH })).expect("unsigned image is valid");
    let value = serde_json::to_value(evidence).unwrap();
    assert_eq!(
        value["locations"],
        json!([{ "kind": "artifact-path", "path": PATH }])
    );
}

#[test]
fn reports_architecture_only_for_direct_machines_with_matching_bitness() {
    for (machine, format, expected) in [
        (0x014c, "pe32", json!("x86")),
        (0x8664, "pe32-plus", json!("x86_64")),
        (0x01c4, "pe32", json!("arm")),
        (0xaa64, "pe32-plus", json!("arm64")),
        (0x8664, "pe32", Value::Null),
        (0x014c, "pe32-plus", Value::Null),
        (0x01f0, "pe32", Value::Null),
    ] {
        let mut report = report();
        report.machine = machine;
        report.format = format.to_owned();
        let evidence =
            fake_run(&FakeProvider::new(report), &json!({ "path": PATH })).expect("valid report");
        let value = serde_json::to_value(evidence).unwrap();
        assert_eq!(value["subject"]["architecture"], expected);
    }
}

#[test]
fn accepts_unsigned_attributes_as_partial_coverage() {
    let mut report = report();
    report.coverage.status = PeCertificateCoverageStatus::Partial;
    first_pkcs7(&mut report).signers[0].unsigned_attribute_oids =
        Some(vec!["1.2.840.113549.1.9.6".to_owned()]);
    fake_run(&FakeProvider::new(report), &json!({ "path": PATH }))
        .expect("partial coverage may report opaque unsigned attributes");
}

#[test]
fn rejects_complete_coverage_that_hides_unsigned_attributes() {
    let mut report = report();
    first_pkcs7(&mut report).signers[0].unsigned_attribute_oids =
        Some(vec!["1.2.840.113549.1.9.6".to_owned()]);
    assert_rejected_as_output(
        report,
        &json!({ "path": PATH }),
        "complete coverage cannot contain unsigned attributes",
    );
}

#[test]
fn rejects_coverage_counts_that_disagree_with_entries() {
    let mut entry_count = report();
    entry_count.coverage.examined_entries = 2;
    let mut certificate_count = report();
    certificate_count.coverage.certificates = 0;
    assert_rejected_as_output(
        entry_count,
        &json!({ "path": PATH }),
        "examined_entries must equal the entries returned",
    );
    assert_rejected_as_output(
        certificate_count,
        &json!({ "path": PATH }),
        "certificates must equal the decoded certificates returned",
    );
}

#[test]
fn rejects_reports_exceeding_the_caller_budgets() {
    let mut two_entries = report();
    let duplicate = two_entries.entries[0].clone();
    two_entries.entries.push(duplicate);
    two_entries.coverage.examined_entries = 2;
    two_entries.coverage.certificates = 2;
    assert_rejected_as_output(
        two_entries,
        &json!({ "path": PATH, "max_entries": 1 }),
        "examined entries must not exceed max_entries",
    );

    assert_rejected_as_output(
        report(),
        &json!({ "path": PATH, "max_file_bytes": 64 }),
        "artifact bytes must not exceed max_file_bytes",
    );
}

#[test]
fn rejects_entries_without_a_certificate_table() {
    let mut report = unsigned_report();
    report.entries = self::report().entries;
    report.coverage.examined_entries = 1;
    report.coverage.certificates = 1;
    assert_rejected_as_output(
        report,
        &json!({ "path": PATH }),
        "entries cannot exist without a table",
    );
}

#[test]
fn rejects_table_and_directory_ranges_outside_the_artifact() {
    let mut table = report();
    table.table.as_mut().expect("fixture table").location = range(ARTIFACT_BYTES - 4, 0x20);
    let mut directory = report();
    directory
        .table
        .as_mut()
        .expect("fixture table")
        .data_directory_location = range(ARTIFACT_BYTES, 8);
    assert_rejected_as_output(
        table,
        &json!({ "path": PATH }),
        "table range must lie inside the artifact",
    );
    assert_rejected_as_output(
        directory,
        &json!({ "path": PATH }),
        "data-directory range must lie inside the artifact",
    );
}

#[test]
fn rejects_entries_outside_the_certificate_table() {
    let mut report = report();
    report.entries[0].location = range(0x300, 0x40);
    assert_rejected_as_output(
        report,
        &json!({ "path": PATH }),
        "entry range must lie inside the certificate table",
    );
}

#[test]
fn rejects_payloads_outside_their_entry_and_certificates_outside_their_payload() {
    let mut payload = report();
    payload.entries[0].payload.location = range(0x308, 0x20);
    let mut certificate = report();
    first_pkcs7(&mut certificate).certificates[0].location = range(0x30c, 0x18);
    assert_rejected_as_output(
        payload,
        &json!({ "path": PATH }),
        "payload range must lie inside its entry",
    );
    assert_rejected_as_output(
        certificate,
        &json!({ "path": PATH }),
        "certificate range must lie inside its payload",
    );
}

#[test]
fn rejects_provider_output_for_a_different_artifact() {
    let mut wrong_path = report();
    wrong_path.artifact.path = "/other.exe".to_owned();
    assert_rejected_as_output(
        wrong_path,
        &json!({ "path": PATH }),
        "changed artifact identity must be rejected",
    );
}

#[test]
fn retains_completed_evidence_when_cancellation_arrives_after_provider_completion() {
    let report = report();
    let mut provider = FakeProvider::new(report.clone());
    provider.cancel_after_inspect = true;
    let error = fake_run(&provider, &json!({ "path": PATH })).unwrap_err();
    assert!(matches!(error.kind(), AnalysisErrorKind::Cancelled(_)));
    let observation = error.partial_observation().expect("completed observation");
    let evidence: Evidence = serde_json::from_value(observation.clone()).unwrap();
    evidence.verify().unwrap();
    assert_eq!(observation["operation"], "inspect_pe_certificates");
    assert_eq!(
        observation["normalized_result"],
        serde_json::to_value(report).unwrap()
    );
}
