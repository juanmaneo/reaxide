//! `inspect_binary_hardening`: caller validation, output checks, and Evidence
//! provenance shared by the CLI and MCP adapters.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/BinaryHardeningService.ts`
//! and `BinaryHardeningPort.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    BinaryArchitecture, Confidence, Evidence, EvidenceLocation, EvidenceObservation,
    EvidenceSubjectTarget, SubjectFormat,
};
use rea_domain::native::binary_hardening::{
    BINARY_HARDENING_LIMITATIONS, BinaryHardening, BinaryHardeningConfidence,
    BinaryHardeningFormat, BinaryHardeningImageStatus, BinaryHardeningProperty,
    ELF_HARDENING_PROPERTIES, ImageBits, InspectBinaryHardeningInput,
};
use rea_domain::providers::ProviderIdentity;
use rea_native::elf::BinaryHardeningProvider;
use serde_json::Value;

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_binary_hardening";

const MALFORMED_OUTPUT: &str =
    "Binary hardening provider returned malformed output or changed artifact identity.";

/// Stable read and ELF hardening decoding, independent of a disassembler session.
pub trait BinaryHardeningPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Decode the hardening facts of the admitted input.
    fn inspect(
        &self,
        input: &InspectBinaryHardeningInput,
        signal: &CancellationSignal,
    ) -> Result<BinaryHardening, AnalysisError>;
}

impl BinaryHardeningPort for BinaryHardeningProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }

    fn inspect(
        &self,
        input: &InspectBinaryHardeningInput,
        signal: &CancellationSignal,
    ) -> Result<BinaryHardening, AnalysisError> {
        BinaryHardeningProvider::inspect(self, input, signal)
    }
}

/// The `inspect_binary_hardening` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct BinaryHardeningService<P = BinaryHardeningProvider> {
    provider: P,
}

impl<P: BinaryHardeningPort> BinaryHardeningService<P> {
    /// A service over `provider`.
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Validate raw caller arguments, run the provider, and record Evidence.
    ///
    /// `raw` of `None` means no arguments were supplied.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectBinaryHardeningInput::parse(raw)
            .map_err(|issues| AnalysisError::input(OPERATION, issues))?;
        if !Path::new(&input.path).is_absolute() {
            return Err(AnalysisError::input(
                OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidFormat)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }
        let report = self.provider.inspect(&input, signal)?;
        if !valid_report(&report, &input) {
            return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
        }
        let evidence = evidence(&report, &input, self.provider.identity())?;
        complete_provider_evidence(evidence, signal)
    }
}

fn evidence(
    report: &BinaryHardening,
    input: &InspectBinaryHardeningInput,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let malformed = |_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT);
    let Value::Object(parameters) = serde_json::to_value(input).map_err(malformed)? else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report).map_err(malformed)?;
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report.limitations.clone();
    let image = report
        .images
        .first()
        .ok_or_else(|| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
    observation.locations = std::iter::once(EvidenceLocation::ArtifactPath {
        path: report.artifact.path.clone(),
    })
    .chain(image.rows.iter().filter_map(|row| {
        row.location.map(|range| EvidenceLocation::FileOffsetRange {
            start: u64::from(range.offset),
            end: u64::from(range.offset) + u64::from(range.bytes),
        })
    }))
    .collect();
    if image
        .rows
        .iter()
        .any(|row| row.confidence == BinaryHardeningConfidence::Derived)
    {
        observation.confidence = Confidence::Derived;
    }
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: SubjectFormat::Elf,
        architecture: image.architecture,
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

/// Validate the ELF-only provider result before it becomes Evidence.
fn valid_report(report: &BinaryHardening, input: &InspectBinaryHardeningInput) -> bool {
    let Some(image) = report.images.first() else {
        return false;
    };
    let Some(machine) = image.machine else {
        return false;
    };
    let expected_architecture = u16::try_from(machine)
        .ok()
        .and_then(BinaryArchitecture::from_elf_machine);
    let artifact_bytes = u64::from(report.artifact.bytes);
    let inside = |range: &rea_domain::native::elf::ElfFileRange| {
        range.bytes > 0
            && u64::from(range.offset) <= artifact_bytes
            && u64::from(range.bytes) <= artifact_bytes - u64::from(range.offset)
    };
    report.artifact.path == input.path
        && artifact_bytes <= input.max_file_bytes
        && report.format == BinaryHardeningFormat::Elf
        && report.images.len() == 1
        && report
            .limitations
            .iter()
            .map(String::as_str)
            .eq(BINARY_HARDENING_LIMITATIONS)
        && image.format == BinaryHardeningFormat::Elf
        && image.status == BinaryHardeningImageStatus::Parsed
        && image.reason.is_none()
        && image.architecture == expected_architecture
        && image
            .bits
            .is_some_and(|bits| matches!(bits, ImageBits::Bits32 | ImageBits::Bits64))
        && image.byte_order.is_some()
        && image.slice.is_none()
        && image.rows.len() == ELF_HARDENING_PROPERTIES.len()
        && image
            .rows
            .iter()
            .zip(ELF_HARDENING_PROPERTIES)
            .all(|(row, property)| {
                row.property == property
                    && !row.basis.is_empty()
                    && row.next_probe.is_none()
                    && row.location.as_ref().is_none_or(inside)
            })
        && image.rows.iter().map(|row| row.property).all(|property| {
            matches!(
                property,
                BinaryHardeningProperty::Pie
                    | BinaryHardeningProperty::Nx
                    | BinaryHardeningProperty::Relro
                    | BinaryHardeningProperty::StackProtector
                    | BinaryHardeningProperty::Fortify
                    | BinaryHardeningProperty::CetIbtShstk
                    | BinaryHardeningProperty::AarchBtiPac
                    | BinaryHardeningProperty::Rpath
                    | BinaryHardeningProperty::Runpath
                    | BinaryHardeningProperty::Stripped
            )
        })
}
