//! `inspect_pe_resources`: strict input, output validation, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/PeResourcesService.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget, SubjectFormat,
};
use rea_domain::native::pe_resources::{
    InspectPeResourcesInput, PeResourceDirectoryLocation, PeResourceIdentity, PeResourceRange,
    PeResources,
};
use rea_domain::providers::ProviderIdentity;
use rea_native::pe::PeResourcesProvider;
use serde_json::Value;

use super::pe_subject::pe_subject_architecture;
use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_pe_resources";

const MALFORMED_OUTPUT: &str =
    "PE resource provider returned malformed output or changed artifact identity.";

/// Stable read and PE resource-tree decoding, independent of a disassembler session.
pub trait PeResourcesPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Decode the resource tree of the admitted input.
    fn inspect(
        &self,
        input: &InspectPeResourcesInput,
        signal: &CancellationSignal,
    ) -> Result<PeResources, AnalysisError>;
}

impl PeResourcesPort for PeResourcesProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }

    fn inspect(
        &self,
        input: &InspectPeResourcesInput,
        signal: &CancellationSignal,
    ) -> Result<PeResources, AnalysisError> {
        PeResourcesProvider::inspect(self, input, signal)
    }
}

/// The `inspect_pe_resources` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct PeResourcesService<P = PeResourcesProvider> {
    provider: P,
}

impl<P: PeResourcesPort> PeResourcesService<P> {
    /// A service over `provider`.
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Validate caller arguments, run the provider, and record Evidence.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectPeResourcesInput::parse(raw)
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
    report: &PeResources,
    input: &InspectPeResourcesInput,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let malformed = |_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT);
    let Value::Object(parameters) = serde_json::to_value(input).map_err(malformed)? else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report).map_err(malformed)?;
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report.limitations.clone();
    observation.locations = vec![EvidenceLocation::ArtifactPath {
        path: report.artifact.path.clone(),
    }];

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

/// Validate cross-field invariants before provider output becomes public Evidence.
fn valid_report(report: &PeResources, input: &InspectPeResourcesInput) -> bool {
    let artifact_bytes = report.artifact.bytes;
    let inside = |range: &PeResourceRange| {
        range.bytes <= artifact_bytes && range.offset <= artifact_bytes - range.bytes
    };
    let identity_inside = |identity: &PeResourceIdentity| match identity {
        PeResourceIdentity::Id { .. } => true,
        PeResourceIdentity::Name { location, .. } => inside(location),
    };
    let entries = report.directories.iter().fold(0u64, |total, directory| {
        total
            .saturating_add(u64::from(directory.named_entries))
            .saturating_add(u64::from(directory.id_entries))
    });

    let Ok(reported_resource_count) = usize::try_from(report.coverage.resources) else {
        return false;
    };
    if u64::from(artifact_bytes) > input.max_file_bytes
        || u64::from(report.coverage.examined_entries) > input.max_entries
        || reported_resource_count != report.resources.len()
        || u64::from(report.coverage.examined_entries) != entries
        || !matches!(report.format.as_str(), "pe32" | "pe32-plus")
    {
        return false;
    }

    match &report.directory {
        None if !report.directories.is_empty()
            || !report.resources.is_empty()
            || !report.icon_groups.is_empty() =>
        {
            return false;
        }
        Some(directory) if !valid_directory_location(directory, &inside) => return false,
        _ => {}
    }

    if !report.directories.iter().all(|directory| {
        directory.path.len() <= 2
            && directory.path.len() == directory.entry_locations.len()
            && directory.location.bytes >= 16
            && inside(&directory.location)
            && directory.entry_locations.iter().all(inside)
            && directory.path.iter().all(identity_inside)
    }) {
        return false;
    }

    if !report
        .resources
        .iter()
        .enumerate()
        .all(|(index, resource)| {
            let Ok(reported_index) = usize::try_from(resource.index) else {
                return false;
            };
            reported_index == index
                && resource.entry_locations.len() == 3
                && resource.entry_locations.iter().all(inside)
                && inside(&resource.data_entry_location)
                && resource.data_entry_location.bytes == 16
                && inside(&resource.payload.location)
                && identity_inside(&resource.resource_type)
                && identity_inside(&resource.name)
                && identity_inside(&resource.language)
        })
    {
        return false;
    }

    let group_count = report
        .resources
        .iter()
        .filter(|resource| is_id(&resource.resource_type, 14))
        .count();
    report.icon_groups.len() == group_count && report.icon_groups.iter().all(|group| {
        let Ok(group_resource_index) = usize::try_from(group.resource_index) else {
            return false;
        };
        let Some(group_resource) = report.resources.get(group_resource_index) else {
            return false;
        };
        if !is_id(&group_resource.resource_type, 14) {
            return false;
        }
        group.images.iter().all(|image| {
            let payload = &group_resource.payload.location;
            if image.location.bytes != 14
                || !inside(&image.location)
                || image.location.offset < payload.offset
                || image.location.bytes > payload.bytes
                || image.location.offset - payload.offset > payload.bytes - image.location.bytes
            {
                return false;
            }
            if !image.candidate_resource_indices.windows(2).all(|indices| {
                indices[0] < indices[1]
            }) {
                return false;
            }
            if !image.candidate_resource_indices.iter().all(|candidate_index| {
                match usize::try_from(*candidate_index) {
                    Ok(resource_index) => report.resources.get(resource_index).is_some_and(
                        |resource| {
                            is_id(&resource.resource_type, 3)
                                && matches!(resource.name, PeResourceIdentity::Id { id } if id == u32::from(image.resource_id))
                        },
                    ),
                    Err(_) => false,
                }
            }) {
                return false;
            }
            let matching_language = image.candidate_resource_indices.iter().copied().find_map(
                |candidate_index| {
                    let Ok(resource_index) = usize::try_from(candidate_index) else {
                        return None;
                    };
                    report
                        .resources
                        .get(resource_index)
                        .filter(|resource| {
                            same_identity(&resource.language, &group_resource.language)
                        })
                        .map(|_| candidate_index)
                },
            );
            match (matching_language, image.same_language_resource_index) {
                (None, None) => image.size_matches.is_none(),
                (Some(expected), Some(actual)) if expected == actual => {
                    match usize::try_from(actual) {
                        Ok(resource_index) => report.resources.get(resource_index).is_some_and(
                            |resource| {
                                image.size_matches
                                    == Some(
                                        resource.payload.location.bytes == image.declared_bytes,
                                    )
                            },
                        ),
                        Err(_) => false,
                    }
                }
                _ => false,
            }
        })
    })
}

fn valid_directory_location(
    directory: &PeResourceDirectoryLocation,
    inside: &impl Fn(&PeResourceRange) -> bool,
) -> bool {
    directory.location.bytes > 0
        && inside(&directory.location)
        && directory.data_directory_location.bytes == 8
        && inside(&directory.data_directory_location)
}

fn is_id(identity: &PeResourceIdentity, expected: u32) -> bool {
    matches!(identity, PeResourceIdentity::Id { id } if *id == expected)
}

fn same_identity(
    first_identity: &PeResourceIdentity,
    second_identity: &PeResourceIdentity,
) -> bool {
    match (first_identity, second_identity) {
        (PeResourceIdentity::Id { id: first_id }, PeResourceIdentity::Id { id: second_id }) => {
            first_id == second_id
        }
        (
            PeResourceIdentity::Name {
                utf16le_hex: first_name,
                ..
            },
            PeResourceIdentity::Name {
                utf16le_hex: second_name,
                ..
            },
        ) => first_name == second_name,
        _ => false,
    }
}
