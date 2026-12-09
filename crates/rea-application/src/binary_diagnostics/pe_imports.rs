//! `inspect_pe_imports`: caller validation, output checks, and Evidence
//! provenance shared by the CLI and MCP adapters.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/PeImportsService.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    BinaryArchitecture, Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::native::elf::ElfFileRange;
use rea_domain::native::pe_imports::{InspectPeImportsInput, PeImportDirectory, PeImports};
use rea_domain::providers::ProviderIdentity;
use rea_native::pe::PeImportsProvider;
use serde_json::Value;

use crate::evidence::{checked_machine_architecture, complete_provider_evidence};

/// Public operation name.
pub const OPERATION: &str = "inspect_pe_imports";

const MALFORMED_OUTPUT: &str =
    "PE import provider returned malformed output or changed artifact identity.";

/// Stable read and PE import-table decoding, independent of a disassembler session.
pub trait PeImportsPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Decode the import directories of the admitted input.
    fn inspect(
        &self,
        input: &InspectPeImportsInput,
        signal: &CancellationSignal,
    ) -> Result<PeImports, AnalysisError>;
}

impl PeImportsPort for PeImportsProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }

    fn inspect(
        &self,
        input: &InspectPeImportsInput,
        signal: &CancellationSignal,
    ) -> Result<PeImports, AnalysisError> {
        PeImportsProvider::inspect(self, input, signal)
    }
}

/// The `inspect_pe_imports` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct PeImportsService<P = PeImportsProvider> {
    provider: P,
}

impl<P: PeImportsPort> PeImportsService<P> {
    /// A service over `provider`.
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Validate raw caller arguments, run the provider, and record Evidence.
    ///
    /// `raw` of `None` means the caller supplied no arguments.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectPeImportsInput::parse(raw)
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
    report: &PeImports,
    input: &InspectPeImportsInput,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let malformed = |_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT);
    let Value::Object(parameters) = serde_json::to_value(input).map_err(malformed)? else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report).map_err(malformed)?;
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report.limitations.clone();
    observation.locations = std::iter::once(EvidenceLocation::ArtifactPath {
        path: report.artifact.path.clone(),
    })
    .chain(
        ranges(report)
            .into_iter()
            .map(|range| EvidenceLocation::FileOffsetRange {
                start: u64::from(range.offset),
                end: u64::from(range.offset) + u64::from(range.bytes),
            }),
    )
    .collect();
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: SubjectFormat::Pe,
        architecture: checked_machine_architecture(
            report.machine,
            BinaryArchitecture::from_pe_machine,
            OPERATION,
            MALFORMED_OUTPUT,
        )?,
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

/// The consumed descriptor-directory ranges, in upstream Evidence order.
fn ranges(report: &PeImports) -> Vec<ElfFileRange> {
    directory_ranges(report.import_directory.as_ref())
        .into_iter()
        .chain(directory_ranges(report.delay_import_directory.as_ref()))
        .collect()
}

fn directory_ranges(import_directory: Option<&PeImportDirectory>) -> Vec<ElfFileRange> {
    import_directory
        .into_iter()
        .flat_map(|directory_record| directory_record.locations.iter().copied())
        .collect()
}

/// Counts, ranges, and directory metadata stay within the admitted artifact and budgets.
fn valid_report(report: &PeImports, input: &InspectPeImportsInput) -> bool {
    let bytes = report.artifact.bytes;
    let inside = |range: &ElfFileRange| {
        range.bytes <= bytes && range.offset <= bytes.saturating_sub(range.bytes)
    };
    let dlls = report
        .imports
        .len()
        .saturating_add(report.delay_imports.len());
    let imports = report.imports.iter().fold(0usize, |total, dll| {
        total.saturating_add(dll.functions.len())
    });
    let delay_imports = report.delay_imports.iter().fold(0usize, |total, dll| {
        total.saturating_add(dll.functions.len())
    });
    let Ok(examined_dlls) = usize::try_from(report.coverage.examined_dlls) else {
        return false;
    };
    let Ok(reported_imports) = usize::try_from(report.coverage.imports) else {
        return false;
    };
    let Ok(reported_delay_imports) = usize::try_from(report.coverage.delay_imports) else {
        return false;
    };
    let Ok(total_functions) = u64::try_from(imports.saturating_add(delay_imports)) else {
        return false;
    };
    let directories = [
        report.import_directory.as_ref(),
        report.delay_import_directory.as_ref(),
    ];
    let locations_fit = ranges(report).iter().all(inside)
        && directories.into_iter().flatten().all(|directory| {
            directory.locations.iter().all(inside)
                && (!directory.locations.is_empty()
                    || report.coverage.status
                        != rea_domain::native::pe_imports::PeImportCoverageStatus::Complete)
        })
        && report.imports.iter().all(|dll| inside(&dll.location))
        && report.delay_imports.iter().all(|dll| inside(&dll.location));
    u64::from(bytes) <= input.max_file_bytes
        && u64::from(report.coverage.examined_dlls) <= input.max_dlls
        && dlls <= examined_dlls
        && imports == reported_imports
        && delay_imports == reported_delay_imports
        && total_functions <= input.max_functions
        && (report.coverage.status
            != rea_domain::native::pe_imports::PeImportCoverageStatus::Complete
            || (dlls == examined_dlls && report.issues.is_empty()))
        && (report.coverage.status
            != rea_domain::native::pe_imports::PeImportCoverageStatus::Partial
            || !report.issues.is_empty())
        && locations_fit
}
