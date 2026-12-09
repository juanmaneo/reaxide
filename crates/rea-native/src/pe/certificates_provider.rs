//! Stable-read provider for PE certificate tables.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{
    AnalysisError, FixedAllowance, FixedAllowanceKind, ResourceConstraintError,
    ResourceConstraintRecovery, ResourceKind,
};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_certificates::{
    InspectPeCertificatesInput, MAX_INSPECT_PE_CERTIFICATE_ENTRIES,
    MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES, PeCertificates,
};
use rea_domain::providers::{PE_CERTIFICATES_PROVIDER, ProviderIdentity};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use super::certificates::{PeCertificatesFailure, parse_pe_certificates};
use super::certificates_asn1::DecodeAllowance;
use crate::artifact_read::{ReadSubject, invalid_format, read_failure};

const OPERATION: &str = "inspect_pe_certificates";

/// Portable PE certificate parser over one bounded, identity-checked regular file.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeCertificatesProvider;

impl PeCertificatesProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = PE_CERTIFICATES_PROVIDER;

    /// Read `input.path` once and decode its complete certificate table.
    ///
    /// # Errors
    ///
    /// Returns a typed [`AnalysisError`] for unreadable or changed files, files
    /// over `max_file_bytes`, malformed or unsupported PE structures, exhausted
    /// `max_entries`, exhausted fixed PKCS#7 decoder allowances, or cancellation.
    pub fn inspect(
        &self,
        input: &InspectPeCertificatesInput,
        signal: &CancellationSignal,
    ) -> Result<PeCertificates, AnalysisError> {
        let subject = ReadSubject {
            operation: OPERATION,
            noun: "Selected PE image",
            path: &input.path,
        };
        let maximum_bytes = input
            .max_file_bytes
            .min(MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES);
        let snapshot = read_stable_artifact(Path::new(&input.path), maximum_bytes, signal)
            .map_err(|failure| {
                read_failure(failure, &subject, |message| {
                    file_size_failure(message, input)
                })
            })?;
        let bytes = u32::try_from(snapshot.bytes.len()).map_err(|_| {
            file_size_failure(
                format!(
                    "Selected artifact exceeds {} bytes: {}",
                    input.max_file_bytes, input.path
                ),
                input,
            )
        })?;
        let artifact = InspectedArtifact {
            path: input.path.clone(),
            sha256: snapshot.sha256,
            bytes,
        };
        parse_pe_certificates(&snapshot.bytes, artifact, input, signal)
            .map_err(|failure| parse_failure(failure, input))
    }
}

fn parse_failure(
    failure: PeCertificatesFailure,
    input: &InspectPeCertificatesInput,
) -> AnalysisError {
    let message = failure.to_string();
    match failure {
        PeCertificatesFailure::Malformed(_) => invalid_format(
            OPERATION,
            format!("Selected artifact {}: {message}", input.path),
            None,
        ),
        PeCertificatesFailure::Unsupported(_) => {
            AnalysisError::unsupported_target(OPERATION, input.path.clone(), message)
        }
        PeCertificatesFailure::Cancelled => AnalysisError::cancelled(OPERATION),
        PeCertificatesFailure::EntryLimit(_) => {
            let mut limits = Map::new();
            limits.insert("max_file_bytes".into(), Value::from(input.max_file_bytes));
            limits.insert("max_entries".into(), Value::from(input.max_entries));
            let remediation = if input.max_entries >= MAX_INSPECT_PE_CERTIFICATE_ENTRIES {
                format!(
                    "The image exceeds the {MAX_INSPECT_PE_CERTIFICATE_ENTRIES}-entry certificate-table ceiling this operation accepts. This release has no runtime override. Select a smaller artifact."
                )
            } else {
                format!(
                    "Raise max_entries above {} or select a smaller artifact; the limit is the caller-selected certificate entry budget.",
                    input.max_entries
                )
            };
            ResourceConstraintError::new(OPERATION, ResourceKind::Capacity, message, Some(limits))
                .with_recovery(ResourceConstraintRecovery::non_retryable(remediation))
                .into()
        }
        PeCertificatesFailure::DecoderLimit {
            allowance, limit, ..
        } => {
            let (limit_name, allowance_name) = match allowance {
                DecodeAllowance::Asn1Nodes => (
                    "max_asn1_values",
                    format!(
                        "The PE certificate ASN.1 allowance of {limit} values per PKCS#7 payload (this release has no runtime override)"
                    ),
                ),
                DecodeAllowance::DecodedTextBytes => (
                    "max_decoded_text_bytes",
                    format!(
                        "The PE certificate decoded-text allowance of {limit} bytes per PKCS#7 payload (this release has no runtime override)"
                    ),
                ),
            };
            let mut limits = Map::new();
            limits.insert(limit_name.into(), Value::from(limit));
            ResourceConstraintError::new(
                OPERATION,
                ResourceKind::Memory,
                format!("PKCS#7 signedData exceeds a fixed decoder allowance: {message}"),
                Some(limits),
            )
            .with_recovery(ResourceConstraintRecovery::fixed(FixedAllowance::new(
                allowance_name,
                FixedAllowanceKind::Parser,
            )))
            .into()
        }
    }
}

fn file_size_failure(message: String, input: &InspectPeCertificatesInput) -> AnalysisError {
    let remediation = if input.max_file_bytes >= MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES {
        format!(
            "The image exceeds the {MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES}-byte input ceiling this operation accepts. This release has no runtime override. Select a smaller artifact."
        )
    } else {
        format!(
            "Raise max_file_bytes above {} bytes or select a smaller artifact; the limit is the caller-selected input read budget.",
            input.max_file_bytes
        )
    };
    let mut limits = Map::new();
    limits.insert(
        "max_file_bytes".into(),
        Value::from(
            input
                .max_file_bytes
                .min(MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES),
        ),
    );
    ResourceConstraintError::new(OPERATION, ResourceKind::FileSize, message, Some(limits))
        .with_recovery(ResourceConstraintRecovery::non_retryable(remediation))
        .into()
}
