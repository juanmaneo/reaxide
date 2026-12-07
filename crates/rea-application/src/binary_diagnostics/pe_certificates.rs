//! `inspect_pe_certificates`: strict input, output validation, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/PeCertificatesService.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget, SubjectFormat,
};
use rea_domain::native::pe_certificates::{
    InspectPeCertificatesInput, PeCertificateCoverageStatus, PeCertificateRange,
    PeCertificateTableLocation, PeCertificates,
};
use rea_domain::providers::ProviderIdentity;
use rea_native::pe::PeCertificatesProvider;
use serde_json::Value;

use super::pe_subject::pe_subject_architecture;
use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_pe_certificates";

const MALFORMED_OUTPUT: &str =
    "PE certificate provider returned malformed output or changed artifact identity.";

/// Static certificate-table decoding, independent of a disassembler session.
pub trait PeCertificatesPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Decode the certificate table of the admitted input.
    fn inspect(
        &self,
        input: &InspectPeCertificatesInput,
        signal: &CancellationSignal,
    ) -> Result<PeCertificates, AnalysisError>;
}

impl PeCertificatesPort for PeCertificatesProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }

    fn inspect(
        &self,
        input: &InspectPeCertificatesInput,
        signal: &CancellationSignal,
    ) -> Result<PeCertificates, AnalysisError> {
        PeCertificatesProvider::inspect(self, input, signal)
    }
}

/// The `inspect_pe_certificates` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct PeCertificatesService<P = PeCertificatesProvider> {
    provider: P,
}

impl<P: PeCertificatesPort> PeCertificatesService<P> {
    /// A service over `provider`.
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Validate caller arguments, run the provider, and record Evidence.
    ///
    /// # Errors
    ///
    /// Returns an input error for malformed or relative arguments, a cancelled
    /// error when `signal` is set before or after the provider runs, the
    /// provider's own error, or an output error when the provider's report is
    /// internally inconsistent or names a different artifact.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectPeCertificatesInput::parse(raw)
            .map_err(|issues| AnalysisError::input(OPERATION, issues))?;
        if !Path::new(&input.path).is_absolute() {
            return Err(AnalysisError::input(
                OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidFormat)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }
        let report = self.provider.inspect(&input, signal)?;
        if report.artifact.path != input.path || !valid_report(&report, &input) {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        }
        let evidence = evidence(&report, &input, self.provider.identity())?;
        complete_provider_evidence(evidence, signal)
    }
}

fn evidence(
    report: &PeCertificates,
    input: &InspectPeCertificatesInput,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let malformed = |error: serde_json::Error| {
        AnalysisError::output(OPERATION, format!("{MALFORMED_OUTPUT} {error}"))
    };
    let Value::Object(parameters) = serde_json::to_value(input).map_err(malformed)? else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report).map_err(malformed)?;
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report.limitations.clone();
    observation.locations = std::iter::once(EvidenceLocation::ArtifactPath {
        path: report.artifact.path.clone(),
    })
    .chain(report.table.map(table_range))
    .collect();

    let architecture = pe_subject_architecture(report.machine, &report.format);
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: SubjectFormat::Pe,
        architecture,
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

fn table_range(table: PeCertificateTableLocation) -> EvidenceLocation {
    EvidenceLocation::FileOffsetRange {
        start: u64::from(table.location.offset),
        end: u64::from(table.location.offset) + u64::from(table.location.bytes),
    }
}

/// Validate cross-field invariants before provider output becomes public Evidence.
fn valid_report(report: &PeCertificates, input: &InspectPeCertificatesInput) -> bool {
    let artifact_bytes = report.artifact.bytes;
    let inside = |range: &PeCertificateRange| {
        range.bytes <= artifact_bytes && range.offset <= artifact_bytes - range.bytes
    };
    let contains = |outer: &PeCertificateRange, inner: &PeCertificateRange| {
        inner.bytes <= outer.bytes
            && inner.offset >= outer.offset
            && inner.offset - outer.offset <= outer.bytes - inner.bytes
    };
    let pkcs7_details = || {
        report
            .entries
            .iter()
            .filter_map(|entry| entry.pkcs7.as_ref())
    };
    let certificate_count: usize = pkcs7_details().map(|pkcs7| pkcs7.certificates.len()).sum();

    if u64::from(artifact_bytes) > input.max_file_bytes
        || u64::from(report.coverage.examined_entries) > input.max_entries
        || usize::try_from(report.coverage.examined_entries) != Ok(report.entries.len())
        || usize::try_from(report.coverage.certificates) != Ok(certificate_count)
    {
        return false;
    }

    if report.coverage.status == PeCertificateCoverageStatus::Complete
        && pkcs7_details().any(|pkcs7| {
            pkcs7
                .signers
                .iter()
                .any(|signer| signer.unsigned_attribute_oids.is_some())
        })
    {
        return false;
    }

    let Some(table) = report.table else {
        return report.entries.is_empty();
    };
    if !inside(&table.location) || !inside(&table.data_directory_location) {
        return false;
    }

    report.entries.iter().all(|entry| {
        contains(&table.location, &entry.location)
            && contains(&entry.location, &entry.payload.location)
            && entry.pkcs7.as_ref().is_none_or(|pkcs7| {
                pkcs7
                    .certificates
                    .iter()
                    .all(|certificate| contains(&entry.payload.location, &certificate.location))
            })
    })
}
