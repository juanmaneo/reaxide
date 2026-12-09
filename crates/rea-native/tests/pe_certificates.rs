//! Public-API integration tests for PE certificate-table inspection.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{AnalysisError, AnalysisErrorKind, ResourceConstraintError, ResourceKind};
use rea_domain::native::pe_certificates::{
    InspectPeCertificatesInput, MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES, PeCertificateCoverageStatus,
    PeCertificateEntry, PeCertificatePkcs7, PeCertificateRange, PeCertificateType, PeCertificates,
    PeEmbeddedCertificate,
};
use rea_native::pe::PeCertificatesProvider;
use tempfile::TempDir;

use rea_test_fixtures::pe_certificates::{
    Certificate, Security, Signer, content_info, extension, indefinite_content_info,
    indefinite_sequence, pad_to_alignment, pe_image, sequence, subject_key_identifier_signer,
    win_certificate,
};

const PKCS7_PAYLOAD_OFFSET: u32 = 0x308;
const CONTENT_TYPE_OID: &str = "1.2.840.113549.1.7.2";
const TELETEX_LIMITATION: &str = "TeletexString values use OpenSSL's ISO-8859-1 compatibility mapping; this is not a full T.61 decoder.";
const UNSIGNED_ATTRIBUTES_LIMITATION: &str = "Signer unsigned attribute contents are not decoded; nested signatures and timestamp token certificates and times may be omitted.";

fn fixture_path(directory: &TempDir, bytes: &[u8]) -> String {
    let path = directory.path().join("certificates.exe");
    fs::write(&path, bytes).expect("fixture write succeeds");
    path.to_string_lossy().into_owned()
}

fn inspect_with(
    bytes: &[u8],
    configure: impl FnOnce(&mut InspectPeCertificatesInput),
) -> Result<PeCertificates, AnalysisError> {
    let directory = TempDir::new().expect("temporary directory");
    let path = fixture_path(&directory, bytes);
    let mut input = InspectPeCertificatesInput::new(path);
    configure(&mut input);
    PeCertificatesProvider.inspect(&input, &CancellationSignal::new())
}

fn inspect(bytes: &[u8]) -> Result<PeCertificates, AnalysisError> {
    inspect_with(bytes, |_| {})
}

fn pkcs7_image(payload: &[u8]) -> Vec<u8> {
    pe_image(false, Security::Table(&win_certificate(2, payload)))
}

fn standard_image(certificate: &[u8]) -> Vec<u8> {
    pkcs7_image(&content_info(certificate, &Signer::standard()))
}

fn certificate_with_string(string_tag: u8, value: &[u8]) -> Vec<u8> {
    Certificate {
        string_tag,
        ..Certificate::named(value)
    }
    .encode()
}

fn certificate_with_algorithm(oid: &[u8]) -> Vec<u8> {
    Certificate {
        signature_oid: oid.to_vec(),
        outer_signature_oid: oid.to_vec(),
        ..Certificate::named(b"name")
    }
    .encode()
}

fn input_message(error: &AnalysisError) -> &str {
    match error.kind() {
        AnalysisErrorKind::Input(input) => input
            .issues
            .first()
            .and_then(|issue| issue.message.as_deref())
            .expect("input error should carry a message"),
        other => panic!("expected an input error, received {other:?}"),
    }
}

fn resource_constraint(error: &AnalysisError) -> &ResourceConstraintError {
    match error.kind() {
        AnalysisErrorKind::ResourceConstraint(constraint) => constraint,
        other => panic!("expected a resource constraint, received {other:?}"),
    }
}

fn reported_limit(constraint: &ResourceConstraintError, name: &str) -> Option<u64> {
    constraint.reported_limits.as_ref()?.get(name)?.as_u64()
}

fn allowance_name(constraint: &ResourceConstraintError) -> &str {
    constraint
        .recovery
        .fixed_allowance()
        .expect("decoder limits should name a fixed allowance")
        .name
        .as_str()
}

fn has_limitation(report: &PeCertificates, text: &str) -> bool {
    report
        .limitations
        .iter()
        .any(|limitation| limitation == text)
}

fn expect_malformed(bytes: &[u8], fragment: &str) {
    let error = inspect(bytes).expect_err("malformed certificate table should be refused");
    let message = input_message(&error);
    assert!(
        message.contains(fragment),
        "malformed-input message should mention {fragment:?}, received {message:?}"
    );
}

fn first_entry(report: &PeCertificates) -> &PeCertificateEntry {
    report
        .entries
        .first()
        .expect("the certificate table should contain one entry")
}

fn pkcs7_of(entry: &PeCertificateEntry) -> &PeCertificatePkcs7 {
    entry
        .pkcs7
        .as_ref()
        .expect("a PKCS#7 entry should carry structural details")
}

fn first_certificate(pkcs7: &PeCertificatePkcs7) -> &PeEmbeddedCertificate {
    pkcs7
        .certificates
        .first()
        .expect("the signedData should carry one certificate")
}

#[test]
fn reports_absent_security_directory_for_pe32_and_pe32_plus() {
    for (plus, format) in [(false, "pe32"), (true, "pe32-plus")] {
        let bytes = pe_image(plus, Security::Zeroed);
        let report =
            inspect(&bytes).expect("an image without a security directory should be inspected");
        assert_eq!(
            report.format, format,
            "the format label should follow the optional header"
        );
        assert!(
            report.table.is_none(),
            "an absent security directory should report no table location"
        );
        assert!(
            report.entries.is_empty(),
            "an absent security directory should report no entries"
        );
        assert_eq!(
            report.coverage.examined_entries, 0,
            "an absent security directory should examine no entries"
        );
    }
}

#[test]
fn inventories_opaque_x509_entry_with_payload_location() {
    let table = win_certificate(1, &[0xa5]);
    let bytes = pe_image(false, Security::Table(&table));
    let report = inspect(&bytes).expect("an opaque X.509 entry should be inspected");
    let entry = first_entry(&report);

    assert_eq!(
        entry.certificate_type_name,
        PeCertificateType::X509,
        "certificate type 1 should be named X509"
    );
    assert_eq!(
        entry.payload.location,
        PeCertificateRange {
            offset: 0x308,
            bytes: 1
        },
        "the payload should be located after the 8-byte WIN_CERTIFICATE header"
    );
    assert_eq!(
        entry.payload.sha256,
        Sha256Digest::of(&[0xa5]).to_string(),
        "the payload digest should cover the exact payload bytes"
    );
    assert!(
        entry.pkcs7.is_none(),
        "an opaque X.509 entry should not be structurally decoded"
    );
}

#[test]
fn reports_table_location_and_complete_coverage_for_opaque_entries() {
    let table = win_certificate(1, &[0xa5]);
    let bytes = pe_image(false, Security::Table(&table));
    let report = inspect(&bytes).expect("an opaque X.509 entry should be inspected");

    assert_eq!(
        report
            .table
            .as_ref()
            .expect("a present security directory should report its table")
            .location,
        PeCertificateRange {
            offset: 0x300,
            bytes: 16
        },
        "the table should be located at its file offset with its declared size"
    );
    assert_eq!(
        report.coverage.status,
        PeCertificateCoverageStatus::Complete,
        "opaque entries should leave coverage complete"
    );
}

#[test]
fn rejects_entry_length_shorter_than_its_header() {
    let table = [7u8, 0, 0, 0, 0, 2, 1, 0];
    expect_malformed(
        &pe_image(false, Security::Table(&table)),
        "shorter than its header",
    );
}

#[test]
fn fails_closed_when_entry_budget_is_exceeded() {
    let table = win_certificate(3, &[]).repeat(2);
    let bytes = pe_image(false, Security::Table(&table));
    let error = inspect_with(&bytes, |input| input.max_entries = 1)
        .expect_err("a second entry should exceed the one-entry budget");
    let constraint = resource_constraint(&error);

    assert!(
        matches!(constraint.resource, ResourceKind::Capacity),
        "an exhausted entry budget should be a capacity constraint"
    );
    assert!(
        constraint.reason.contains("entry budget"),
        "the reason should name the entry budget, received {:?}",
        constraint.reason
    );
    assert_eq!(
        reported_limit(constraint, "max_entries"),
        Some(1),
        "the reported max_entries should be the caller-selected budget"
    );
}

#[test]
fn reports_entry_budget_remediation_for_the_ceiling() {
    let table = win_certificate(3, &[]).repeat(65);
    let bytes = pe_image(false, Security::Table(&table));
    let error = inspect_with(&bytes, |input| input.max_entries = 64)
        .expect_err("a 65th entry should exceed the 64-entry ceiling");
    let constraint = resource_constraint(&error);
    let remediation = constraint
        .recovery
        .remediation_action()
        .expect("an entry-budget refusal should carry remediation");

    assert!(
        remediation.contains("64-entry certificate-table ceiling"),
        "at the ceiling the remediation should name the fixed ceiling, received {remediation:?}"
    );
}

#[test]
fn suggests_raising_entry_budget_below_the_ceiling() {
    let table = win_certificate(3, &[]).repeat(2);
    let bytes = pe_image(false, Security::Table(&table));
    let error = inspect_with(&bytes, |input| input.max_entries = 1)
        .expect_err("a second entry should exceed the one-entry budget");
    let constraint = resource_constraint(&error);
    let remediation = constraint
        .recovery
        .remediation_action()
        .expect("an entry-budget refusal should carry remediation");

    assert!(
        remediation.contains("Raise max_entries above 1"),
        "below the ceiling the remediation should suggest a larger budget, received {remediation:?}"
    );
}

#[test]
fn decodes_certificate_and_signer_with_payload_relative_offsets() {
    let certificate = Certificate::named(b"subject").encode();
    let payload = content_info(&certificate, &Signer::standard());
    let report =
        inspect(&pkcs7_image(&payload)).expect("a valid signedData entry should be inspected");
    let entry = first_entry(&report);

    assert_eq!(
        usize::try_from(entry.payload.bytes).expect("fixture payload size fits usize"),
        payload.len(),
        "the PKCS#7 root should span the whole signedData without padding"
    );
    let pkcs7 = pkcs7_of(entry);
    assert_eq!(
        pkcs7.content_type_oid, CONTENT_TYPE_OID,
        "the content type should be the signedData OID"
    );
    assert_eq!(
        pkcs7.certificates.len(),
        1,
        "the certificate set should decode one certificate"
    );

    let certificate_entry = first_certificate(pkcs7);
    let certificate_start = payload
        .windows(certificate.len())
        .position(|window| window == certificate.as_slice())
        .expect("the certificate should appear in the signedData payload");
    assert_eq!(
        certificate_entry.location,
        PeCertificateRange {
            offset: PKCS7_PAYLOAD_OFFSET
                + u32::try_from(certificate_start).expect("test offset fits in u32"),
            bytes: u32::try_from(certificate.len()).expect("test certificate fits in u32"),
        },
        "the certificate location should be relative to the PKCS#7 payload start"
    );
    assert_eq!(
        certificate_entry.der_sha256,
        Sha256Digest::of(&certificate).to_string(),
        "the certificate digest should cover the exact DER bytes"
    );
    assert_eq!(
        certificate_entry.serial_hex, "01",
        "the serial should be the encoded integer bytes"
    );
    assert_eq!(
        certificate_entry.issuer.text, "commonName=subject",
        "the issuer should flatten to key=value text"
    );
    assert_eq!(
        certificate_entry.not_before, "240101000000Z",
        "notBefore should keep its original time string"
    );

    assert_eq!(
        pkcs7.signers.len(),
        1,
        "the signer set should decode one signer"
    );
    assert_eq!(
        pkcs7.signers[0].serial_hex.as_deref(),
        Some("01"),
        "the issuer-and-serial signer should report its serial"
    );
    assert!(
        !pkcs7.signers[0].authenticated_attributes,
        "a signer without authenticated attributes should report none"
    );
}

#[test]
fn accepts_constructed_indefinite_ber_and_reports_root_size() {
    let certificate = Certificate::named(b"issuer").encode();
    let ber = indefinite_content_info(&certificate, &Signer::standard());
    let padded = pad_to_alignment(&ber, 0);
    assert!(
        padded.len() > ber.len(),
        "the indefinite BER payload should need zero alignment padding"
    );
    let report = inspect(&pkcs7_image(&padded))
        .expect("indefinite BER with zero alignment padding should be inspected");
    let entry = first_entry(&report);

    assert_eq!(
        usize::try_from(entry.payload.bytes).expect("fixture payload size fits usize"),
        ber.len(),
        "the PKCS#7 root should end at the BER end-of-contents, excluding padding"
    );
    assert_eq!(
        pkcs7_of(entry).certificates.len(),
        1,
        "the indefinite BER signedData should decode its certificate"
    );
}

#[test]
fn rejects_unexpected_end_of_contents_marker() {
    expect_malformed(
        &pkcs7_image(&[0x30, 0x80, 0x00, 0x01, 0x00, 0x00]),
        "Unexpected end-of-contents",
    );
}

#[test]
fn rejects_indefinite_length_without_end_of_contents() {
    expect_malformed(
        &pkcs7_image(&[0x30, 0x80, 0x02, 0x01, 0x01]),
        "no end-of-contents",
    );
}

#[test]
fn rejects_nested_indefinite_length_without_end_of_contents() {
    expect_malformed(
        &pkcs7_image(&[0x30, 0x80, 0x30, 0x80, 0x00, 0x00]),
        "no end-of-contents",
    );
}

#[test]
fn rejects_indefinite_length_x509_certificate() {
    let certificate = Certificate {
        indefinite: true,
        ..Certificate::named(b"issuer")
    }
    .encode();
    expect_malformed(
        &standard_image(&certificate),
        "X.509 Certificate must use definite",
    );
}

#[test]
fn rejects_certificate_signature_algorithm_mismatch() {
    let certificate = Certificate {
        outer_signature_oid: vec![0x2a, 0x04],
        ..Certificate::named(b"name")
    }
    .encode();
    expect_malformed(&standard_image(&certificate), "signatureAlgorithm differs");
}

#[test]
fn rejects_non_calendar_not_before_time() {
    let certificate = Certificate {
        not_before: b"240231000000Z",
        ..Certificate::named(b"name")
    }
    .encode();
    expect_malformed(&standard_image(&certificate), "not a calendar time");
}

#[test]
fn rejects_signer_version_other_than_one_for_issuer_and_serial() {
    let certificate = Certificate::named(b"name").encode();
    let signer = Signer::standard().with_version(3);
    expect_malformed(
        &pkcs7_image(&content_info(&certificate, &signer)),
        "SignerInfo version must be 1",
    );
}

#[test]
fn reports_subject_key_identifier_signer_fields() {
    let certificate = Certificate::named(b"name").encode();
    let payload = content_info(&certificate, &subject_key_identifier_signer());
    let report =
        inspect(&pkcs7_image(&payload)).expect("a subjectKeyIdentifier signer should be inspected");
    let pkcs7 = pkcs7_of(first_entry(&report));
    let signer = pkcs7
        .signers
        .first()
        .expect("the signer set should decode one signer");

    assert!(
        signer.issuer.is_none(),
        "a subjectKeyIdentifier signer should report no issuer"
    );
    assert!(
        signer.serial_hex.is_none(),
        "a subjectKeyIdentifier signer should report no serial"
    );
    assert_eq!(
        signer.subject_key_identifier_hex.as_deref(),
        Some("00ab01"),
        "the subject key identifier should be lowercase hexadecimal"
    );
    assert!(
        signer.authenticated_attributes,
        "present authenticated attributes should be reported"
    );
    assert_eq!(
        signer
            .unsigned_attribute_oids
            .as_ref()
            .and_then(|oids| oids.first())
            .map(String::as_str),
        Some("1.2.3"),
        "the unsigned attribute OID should be reported"
    );
}

#[test]
fn rejects_repeated_certificate_extensions() {
    let certificate = Certificate {
        extensions: Some(extension(&[0x2a, 0x03], &[1]).repeat(2)),
        ..Certificate::named(b"name")
    }
    .encode();
    expect_malformed(&standard_image(&certificate), "repeats extension 1.2.3");
}

#[test]
fn reports_decoded_text_allowance_for_oversized_name() {
    let certificate = Certificate::named(&[b'a'; 65_537]).encode();
    let error = inspect(&standard_image(&certificate))
        .expect_err("a name beyond the decoded-text allowance should be refused");
    let constraint = resource_constraint(&error);

    assert!(
        matches!(constraint.resource, ResourceKind::Memory),
        "an exhausted decoder allowance should be a memory constraint"
    );
    assert_eq!(
        reported_limit(constraint, "max_decoded_text_bytes"),
        Some(65_536),
        "the reported limit should be the decoded-text allowance"
    );
    assert!(
        allowance_name(constraint).contains("decoded-text allowance"),
        "the fixed allowance should name the decoded-text budget, received {:?}",
        allowance_name(constraint)
    );
}

fn certificate_signature_name(oid: &[u8]) -> String {
    let report = inspect(&standard_image(&certificate_with_algorithm(oid)))
        .expect("a certificate with a wide algorithm OID should be inspected");
    first_certificate(pkcs7_of(first_entry(&report)))
        .signature_algorithm_oid
        .clone()
}

#[test]
fn decodes_wide_object_identifier_arcs() {
    let mut wide = vec![0x69];
    wide.extend(std::iter::repeat_n(0x81, 19));
    wide.push(0x00);
    let decoded = certificate_signature_name(&wide);

    assert!(
        decoded.starts_with("2.25."),
        "the first two arcs should decode from 0x69, received {decoded}"
    );
    assert!(
        decoded.len() > 40,
        "the wide arc should decode beyond a 64-bit range, received {decoded}"
    );
}

#[test]
fn rejects_non_minimal_object_identifier_component() {
    expect_malformed(
        &standard_image(&certificate_with_algorithm(&[0x80])),
        "Non-minimal OBJECT IDENTIFIER component.",
    );
}

#[test]
fn rejects_truncated_object_identifier_component() {
    expect_malformed(
        &standard_image(&certificate_with_algorithm(&[0x2a, 0x81])),
        "Truncated OBJECT IDENTIFIER component.",
    );
}

#[test]
fn reports_asn1_allowance_for_sequence_exceeding_node_budget() {
    let content = [0x05, 0x00].repeat(16_384);
    let error = inspect(&pkcs7_image(&sequence(&content)))
        .expect_err("more ASN.1 nodes than the node budget should be refused");
    let constraint = resource_constraint(&error);

    assert!(
        matches!(constraint.resource, ResourceKind::Memory),
        "an exhausted ASN.1 allowance should be a memory constraint"
    );
    assert_eq!(
        reported_limit(constraint, "max_asn1_values"),
        Some(16_384),
        "the reported limit should be the ASN.1 node budget"
    );
    assert!(
        allowance_name(constraint).contains("ASN.1 allowance"),
        "the fixed allowance should name the ASN.1 budget, received {:?}",
        allowance_name(constraint)
    );
}

#[test]
fn rejects_asn1_nesting_beyond_depth_limit() {
    let mut nested = vec![0x05, 0x00];
    for _ in 0..33 {
        nested = indefinite_sequence(&nested);
    }
    expect_malformed(&pkcs7_image(&nested), "nesting exceeds 32");
}

#[test]
fn reports_teletex_compatibility_limitation() {
    let certificate = Certificate {
        string_tag: 0x14,
        ..Certificate::named(&[0xe9])
    }
    .encode();
    let report = inspect(&standard_image(&certificate))
        .expect("a TeletexString certificate should be inspected");
    let certificate_entry = first_certificate(pkcs7_of(first_entry(&report)));

    assert_eq!(
        certificate_entry.subject.text, "commonName=\u{e9}",
        "the TeletexString value should use the ISO-8859-1 compatibility mapping"
    );
    assert!(
        has_limitation(&report, TELETEX_LIMITATION),
        "a TeletexString compatibility decode should be reported as a limitation"
    );
}

#[test]
fn rejects_odd_length_bmp_string_name_value() {
    expect_malformed(
        &standard_image(&certificate_with_string(0x1e, &[0x00, 0x61, 0x00])),
        "BMPString length is odd.",
    );
}

#[test]
fn rejects_bmp_string_surrogate_code_unit() {
    expect_malformed(
        &standard_image(&certificate_with_string(0x1e, &[0xd8, 0x00])),
        "BMPString holds a surrogate code point.",
    );
}

#[test]
fn decodes_bmp_string_non_ascii_name_value() {
    let report = inspect(&standard_image(&certificate_with_string(
        0x1e,
        &[0x00, 0xe9],
    )))
    .expect("a BMPString name with U+00E9 should be inspected");
    let certificate_entry = first_certificate(pkcs7_of(first_entry(&report)));

    assert_eq!(
        certificate_entry.subject.text, "commonName=\u{e9}",
        "a BMPString code unit below U+10000 should decode to its Unicode character"
    );
}

#[test]
fn rejects_universal_string_length_not_multiple_of_four() {
    expect_malformed(
        &standard_image(&certificate_with_string(0x1c, &[0, 0, 0, 0x61, 0, 0, 0])),
        "UniversalString length is not a multiple of 4.",
    );
}

#[test]
fn rejects_universal_string_code_point_beyond_unicode() {
    expect_malformed(
        &standard_image(&certificate_with_string(0x1c, &[0x00, 0x11, 0x00, 0x00])),
        "UniversalString holds an invalid code point.",
    );
}

#[test]
fn rejects_universal_string_surrogate_code_point() {
    expect_malformed(
        &standard_image(&certificate_with_string(0x1c, &[0, 0, 0xd8, 0])),
        "UniversalString holds a surrogate code point.",
    );
}

#[test]
fn names_known_oids_and_leaves_unknown_algorithms_unnamed() {
    let report = inspect(&standard_image(&Certificate::named(b"name").encode()))
        .expect("a certificate with a known name attribute should be inspected");
    let certificate_entry = first_certificate(pkcs7_of(first_entry(&report)));
    let attribute = certificate_entry
        .subject
        .attributes
        .first()
        .expect("the subject should decode one attribute");

    assert_eq!(
        attribute.oid, "2.5.4.3",
        "the attribute OID should be dotted-decimal"
    );
    assert_eq!(
        attribute.oid_name.as_deref(),
        Some("commonName"),
        "2.5.4.3 should be named commonName"
    );
    assert_eq!(
        certificate_entry.signature_algorithm_oid, "1.2.3",
        "the signature algorithm OID should be dotted-decimal"
    );
    assert!(
        certificate_entry.signature_algorithm_name.is_none(),
        "an unknown signature algorithm OID should remain unnamed"
    );
}

#[test]
fn reports_asn1_allowance_for_repeated_certificates() {
    let certificates = Certificate::named(b"n").encode().repeat(1000);
    let error = inspect(&standard_image(&certificates))
        .expect_err("a certificate set beyond the ASN.1 node budget should be refused");
    let constraint = resource_constraint(&error);

    assert!(
        matches!(constraint.resource, ResourceKind::Memory),
        "an exhausted ASN.1 allowance should be a memory constraint"
    );
    assert_eq!(
        reported_limit(constraint, "max_asn1_values"),
        Some(16_384),
        "the reported limit should be the ASN.1 node budget"
    );
}

#[test]
fn reports_decoded_text_allowance_for_repeated_certificates() {
    let certificates = Certificate::named(&[b'a'; 200]).encode().repeat(400);
    let error = inspect(&standard_image(&certificates))
        .expect_err("certificate names beyond the decoded-text allowance should be refused");
    let constraint = resource_constraint(&error);

    assert!(
        matches!(constraint.resource, ResourceKind::Memory),
        "an exhausted decoder allowance should be a memory constraint"
    );
    assert_eq!(
        reported_limit(constraint, "max_decoded_text_bytes"),
        Some(65_536),
        "the reported limit should be the decoded-text allowance"
    );
}

#[test]
fn reports_partial_coverage_for_unsigned_signer_attributes() {
    let certificate = Certificate::named(b"subject").encode();
    let payload = content_info(&certificate, &subject_key_identifier_signer());
    let report = inspect(&pkcs7_image(&payload))
        .expect("a signer with unsigned attributes should be inspected");

    assert_eq!(
        report.coverage.status,
        PeCertificateCoverageStatus::Partial,
        "unsigned signer attributes should leave coverage partial"
    );
    assert!(
        has_limitation(&report, UNSIGNED_ATTRIBUTES_LIMITATION),
        "unsigned signer attributes should be reported as a limitation"
    );
}

#[test]
fn reports_complete_coverage_without_unsigned_signer_attributes() {
    let report = inspect(&standard_image(&Certificate::named(b"subject").encode()))
        .expect("a signer without unsigned attributes should be inspected");

    assert_eq!(
        report.coverage.status,
        PeCertificateCoverageStatus::Complete,
        "without unsigned signer attributes coverage should be complete"
    );
    assert!(
        !has_limitation(&report, UNSIGNED_ATTRIBUTES_LIMITATION),
        "without unsigned signer attributes no unsigned-attribute limitation should be reported"
    );
}

#[test]
fn rejects_nonzero_pkcs7_alignment_padding() {
    let root = content_info(&Certificate::named(b"name").encode(), &Signer::standard());
    let padded = pad_to_alignment(&root, 1);
    assert!(
        padded.len() > root.len(),
        "the signedData root should need alignment padding for this fixture"
    );
    expect_malformed(&pkcs7_image(&padded), "invalid PKCS#7 alignment padding");
}

#[test]
fn reads_once_and_returns_the_stable_artifact_identity() {
    let directory = TempDir::new().expect("temporary directory");
    let bytes = standard_image(&Certificate::named(b"name").encode());
    let path = fixture_path(&directory, &bytes);
    let input = InspectPeCertificatesInput::new(&path);
    let report = PeCertificatesProvider
        .inspect(&input, &CancellationSignal::new())
        .expect("a valid certificate fixture should be inspected");

    assert_eq!(PeCertificatesProvider::IDENTITY.id, "rea-pe-certificates");
    assert_eq!(report.artifact.path, path);
    assert_eq!(report.artifact.sha256, Sha256Digest::of(&bytes));
    assert_eq!(
        usize::try_from(report.artifact.bytes).expect("fixture artifact size fits usize"),
        bytes.len(),
        "the artifact size should be the number of bytes read"
    );
}

#[test]
fn rejects_non_pe_bytes_as_malformed_input() {
    let error = inspect(b"not a PE image").expect_err("non-PE bytes should be refused");
    assert!(
        matches!(error.kind(), AnalysisErrorKind::Input(_)),
        "non-PE bytes should be reported as malformed input"
    );
}

#[test]
fn reports_dos_header_without_pe_offset_as_unsupported_target() {
    let mut bytes = vec![0u8; 64];
    bytes[..2].copy_from_slice(b"MZ");
    let error = inspect(&bytes).expect_err("a DOS header without a PE offset should be refused");
    assert!(
        matches!(error.kind(), AnalysisErrorKind::UnsupportedTarget(_)),
        "a DOS header with pe_offset 0 should be reported as an unsupported target"
    );
}

#[test]
fn preserves_cancellation_as_a_typed_analysis_error() {
    let directory = TempDir::new().expect("temporary directory");
    let bytes = pe_image(false, Security::Zeroed);
    let path = fixture_path(&directory, &bytes);
    let input = InspectPeCertificatesInput::new(path);
    let signal = CancellationSignal::new();
    signal.cancel();

    let error = PeCertificatesProvider
        .inspect(&input, &signal)
        .expect_err("a pre-cancelled inspection should be refused");
    assert!(
        matches!(error.kind(), AnalysisErrorKind::Cancelled(_)),
        "a pre-cancelled inspection should be reported as cancelled"
    );
}

#[test]
fn reports_the_fixed_file_size_ceiling_for_an_oversized_sparse_file() {
    let directory = TempDir::new().expect("temporary directory");
    let path = directory.path().join("oversized.exe");
    fs::File::create(&path)
        .expect("create sparse oversized fixture")
        .set_len(MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES + 1)
        .expect("set sparse fixture length");
    let mut input = InspectPeCertificatesInput::new(path.to_string_lossy().into_owned());
    input.max_file_bytes = u64::MAX;

    let error = PeCertificatesProvider
        .inspect(&input, &CancellationSignal::new())
        .expect_err("an artifact above the fixed ceiling should be rejected");
    let constraint = resource_constraint(&error);

    assert!(
        matches!(constraint.resource, ResourceKind::FileSize),
        "the fixed input ceiling should be a file-size constraint"
    );
    assert_eq!(
        reported_limit(constraint, "max_file_bytes"),
        Some(MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES),
        "the fixed input ceiling should be reported"
    );
    let remediation = constraint
        .recovery
        .remediation_action()
        .expect("a fixed file-size ceiling should carry remediation");
    assert!(
        remediation.contains("input ceiling this operation accepts"),
        "the refusal should explain that the limit is fixed"
    );
    assert_eq!(
        constraint.recovery.retryable(),
        Some(false),
        "a fixed file-size ceiling refusal should not be retryable"
    );
}

#[test]
fn reports_file_size_budget_as_resource_constraint() {
    let bytes = pe_image(false, Security::Zeroed);
    let error = inspect_with(&bytes, |input| input.max_file_bytes = 64)
        .expect_err("the stable read should exceed the 64-byte budget");
    let constraint = resource_constraint(&error);

    assert!(
        matches!(constraint.resource, ResourceKind::FileSize),
        "an exhausted read budget should be a file-size constraint"
    );
    assert_eq!(
        reported_limit(constraint, "max_file_bytes"),
        Some(64),
        "the reported limit should be the caller-selected byte budget"
    );
    assert_eq!(
        constraint.recovery.retryable(),
        Some(false),
        "a file-size budget refusal should not be retryable"
    );
}
