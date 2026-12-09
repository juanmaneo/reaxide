//! Result contract and caller input for `inspect_pe_certificates`.
//!
//! Upstream reference: `upstream:src/domain/native/peCertificates.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::InputIssue;
use crate::input::InputObject;
use crate::native::elf::InspectedArtifact;

/// Hard ceiling on the caller-selected PE image read budget (512 MiB).
pub const MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES: u64 = 536_870_912;
/// Default stable artifact read budget (64 MiB).
pub const DEFAULT_INSPECT_PE_CERTIFICATE_FILE_BYTES: u64 = 67_108_864;
/// Hard ceiling on concatenated `WIN_CERTIFICATE` entries.
pub const MAX_INSPECT_PE_CERTIFICATE_ENTRIES: u64 = 64;
/// Default certificate-table entry budget.
pub const DEFAULT_INSPECT_PE_CERTIFICATE_ENTRIES: u64 = 8;

/// Strict caller input for `inspect_pe_certificates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectPeCertificatesInput {
    /// Absolute filesystem path to a PE image.
    pub path: String,
    /// Maximum stable artifact bytes to read.
    pub max_file_bytes: u64,
    /// Maximum `WIN_CERTIFICATE` entries to examine.
    pub max_entries: u64,
}

impl InspectPeCertificatesInput {
    /// Input for `path` with upstream default budgets.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            max_file_bytes: DEFAULT_INSPECT_PE_CERTIFICATE_FILE_BYTES,
            max_entries: DEFAULT_INSPECT_PE_CERTIFICATE_ENTRIES,
        }
    }

    /// Admit raw caller arguments; `None` means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let max_file_bytes = object.integer(
            "max_file_bytes",
            64,
            MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES,
            DEFAULT_INSPECT_PE_CERTIFICATE_FILE_BYTES,
        );
        let max_entries = object.integer(
            "max_entries",
            1,
            MAX_INSPECT_PE_CERTIFICATE_ENTRIES,
            DEFAULT_INSPECT_PE_CERTIFICATE_ENTRIES,
        );
        object.finish()?;
        match (path, max_file_bytes, max_entries) {
            (Some(admitted_path), Some(admitted_max_file_bytes), Some(admitted_max_entries)) => {
                Ok(Self {
                    path: admitted_path,
                    max_file_bytes: admitted_max_file_bytes,
                    max_entries: admitted_max_entries,
                })
            }
            _ => Err(Vec::new()),
        }
    }
}

/// A file span consumed or reported by certificate inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeCertificateRange {
    /// Starting file offset.
    pub offset: u32,
    /// Span length in bytes.
    pub bytes: u32,
}

/// Location and declared span of `IMAGE_DIRECTORY_ENTRY_SECURITY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeCertificateTableLocation {
    /// Security-directory table range; address is a file offset, not an RVA.
    pub location: PeCertificateRange,
    /// File location of the security data-directory record.
    pub data_directory_location: PeCertificateRange,
}

/// Static certificate-table coverage; no signature verification is implied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeCertificateCoverage {
    /// `partial` means unsigned signer attributes were present but not decoded.
    pub status: PeCertificateCoverageStatus,
    /// `WIN_CERTIFICATE` entries examined.
    pub examined_entries: u32,
    /// Embedded X.509 certificates structurally decoded.
    pub certificates: u32,
}

/// Coverage state of the bounded certificate-table projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeCertificateCoverageStatus {
    /// No unsigned attributes indicate omitted nested signature information.
    #[serde(rename = "complete")]
    Complete,
    /// Unsigned attribute values were not decoded.
    #[serde(rename = "partial")]
    Partial,
}

/// A distinguished-name attribute in its encoded order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeCertificateNameAttribute {
    /// Dotted-decimal object identifier.
    pub oid: String,
    /// Friendly name when known in the finite local registry.
    pub oid_name: Option<String>,
    /// Decoded string value.
    pub value: String,
}

/// A projected X.509 distinguished name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeCertificateDistinguishedName {
    /// Flattened `key=value` text in encoded attribute order.
    pub text: String,
    /// Original-order attributes.
    pub attributes: Vec<PeCertificateNameAttribute>,
}

/// One structurally decoded embedded X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeEmbeddedCertificate {
    /// Certificate DER file range.
    pub location: PeCertificateRange,
    /// SHA-256 of the exact certificate DER bytes.
    pub der_sha256: String,
    /// Lowercase hexadecimal serial integer bytes.
    pub serial_hex: String,
    /// Issuer distinguished name.
    pub issuer: PeCertificateDistinguishedName,
    /// Subject distinguished name.
    pub subject: PeCertificateDistinguishedName,
    /// Original notBefore time string.
    pub not_before: String,
    /// Original notAfter time string.
    pub not_after: String,
    /// Signature algorithm object identifier.
    pub signature_algorithm_oid: String,
    /// Friendly algorithm name when known.
    pub signature_algorithm_name: Option<String>,
}

/// One signer identifier and its structurally observed algorithms/attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeCertificateSigner {
    /// Digest algorithm object identifier.
    pub digest_algorithm_oid: String,
    /// Friendly digest algorithm name when known.
    pub digest_algorithm_name: Option<String>,
    /// Signature algorithm object identifier.
    pub signature_algorithm_oid: String,
    /// Friendly signature algorithm name when known.
    pub signature_algorithm_name: Option<String>,
    /// Issuer distinguished name for issuer-and-serial signer identifiers.
    pub issuer: Option<PeCertificateDistinguishedName>,
    /// Lowercase hexadecimal serial for issuer-and-serial signer identifiers.
    pub serial_hex: Option<String>,
    /// Lowercase hexadecimal subject key identifier, when used.
    pub subject_key_identifier_hex: Option<String>,
    /// Whether authenticated attributes were present; their values are opaque.
    pub authenticated_attributes: bool,
    /// Unsigned attribute OIDs, or null when absent. Attribute values remain opaque.
    pub unsigned_attribute_oids: Option<Vec<String>>,
}

/// Structurally decoded PKCS#7 signedData content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeCertificatePkcs7 {
    /// Encapsulated content type object identifier.
    pub content_type_oid: String,
    /// Friendly content type when known.
    pub content_type_name: Option<String>,
    /// Digest algorithms declared by signedData.
    pub digest_algorithm_oids: Vec<String>,
    /// Embedded X.509 certificates recognized in the certificate set.
    pub certificates: Vec<PeEmbeddedCertificate>,
    /// Signer-info projections.
    pub signers: Vec<PeCertificateSigner>,
}

/// One `WIN_CERTIFICATE` entry and payload digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeCertificateEntry {
    /// Zero-based table order.
    pub index: u32,
    /// Complete `WIN_CERTIFICATE` entry range.
    pub location: PeCertificateRange,
    /// Declared `dwLength`.
    pub length: u32,
    /// `wRevision` value.
    pub revision: u32,
    /// `wCertificateType` value.
    pub certificate_type: u32,
    /// Named certificate type.
    pub certificate_type_name: PeCertificateType,
    /// Opaque payload bytes after PKCS#7's ASN.1-root and alignment handling.
    pub payload: PeCertificatePayload,
    /// Structural PKCS#7 details for type 2, otherwise null.
    pub pkcs7: Option<PeCertificatePkcs7>,
}

/// Payload range and exact-byte digest for a certificate entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeCertificatePayload {
    /// Payload range in the image.
    pub location: PeCertificateRange,
    /// Payload length in bytes.
    pub bytes: u32,
    /// SHA-256 of the exact payload bytes.
    pub sha256: String,
}

/// Named `WIN_CERTIFICATE` type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeCertificateType {
    /// X.509 certificate payload (not structurally decoded by this operation).
    X509,
    /// PKCS#7 signedData payload.
    Pkcs7,
    /// Reserved certificate type.
    Reserved,
    /// Terminal Services stack-signed payload.
    TsStackSigned,
    /// Other numeric certificate type.
    Unknown,
}

/// Complete static PE32/PE32+ security-directory and certificate-table report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeCertificates {
    /// Stable-read artifact identity.
    pub artifact: InspectedArtifact,
    /// PE32 or PE32+ format label.
    pub format: String,
    /// COFF machine value.
    pub machine: u32,
    /// Security directory and table ranges, or null when absent.
    pub table: Option<PeCertificateTableLocation>,
    /// Bounded `WIN_CERTIFICATE` entries in table order.
    pub entries: Vec<PeCertificateEntry>,
    /// Complete table-entry and decoded-certificate counts.
    pub coverage: PeCertificateCoverage,
    /// Scope and interpretation limitations.
    pub limitations: Vec<String>,
}
