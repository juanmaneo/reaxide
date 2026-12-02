//! Stable-read provider for PE resource inventories.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{
    AnalysisError, FixedAllowance, FixedAllowanceKind, ResourceConstraintError,
    ResourceConstraintRecovery, ResourceKind,
};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_resources::{
    InspectPeResourcesInput, MAX_INSPECT_PE_DIRECTORY_ENTRIES, MAX_INSPECT_PE_FILE_BYTES,
    PE_RESOURCE_METADATA_BYTES, PeResources,
};
use rea_domain::providers::{PE_RESOURCES_PROVIDER, ProviderIdentity};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use super::resources::{PeResourcesFailure, PeResourcesLimit, parse_pe_resources};
use crate::artifact_read::{ReadSubject, invalid_format, read_failure};

const OPERATION: &str = "inspect_pe_resources";

/// Portable PE resource parser over one bounded, identity-checked regular file.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeResourcesProvider;

impl PeResourcesProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = PE_RESOURCES_PROVIDER;

    /// Read `input.path` once and decode its complete resource inventory.
    pub fn inspect(
        &self,
        input: &InspectPeResourcesInput,
        signal: &CancellationSignal,
    ) -> Result<PeResources, AnalysisError> {
        let subject = ReadSubject {
            operation: OPERATION,
            noun: "Selected PE image",
            path: &input.path,
        };
        let snapshot = read_stable_artifact(Path::new(&input.path), input.max_file_bytes, signal)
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
        parse_pe_resources(&snapshot.bytes, artifact, input, signal)
            .map_err(|failure| parse_failure(failure, input))
    }
}

fn parse_failure(failure: PeResourcesFailure, input: &InspectPeResourcesInput) -> AnalysisError {
    let message = failure.to_string();
    match failure {
        PeResourcesFailure::Malformed(_) => invalid_format(
            OPERATION,
            format!("Selected artifact {}: {message}", input.path),
            None,
        ),
        PeResourcesFailure::Unsupported(_) => {
            AnalysisError::unsupported_target(OPERATION, input.path.clone(), message)
        }
        PeResourcesFailure::Cancelled => AnalysisError::cancelled(OPERATION),
        PeResourcesFailure::Limit { limit, .. } => {
            let mut limits = Map::new();
            limits.insert("max_file_bytes".into(), Value::from(input.max_file_bytes));
            limits.insert("max_entries".into(), Value::from(input.max_entries));
            let (resource, recovery) = match limit {
                PeResourcesLimit::Entries => (
                    ResourceKind::Capacity,
                    ResourceConstraintRecovery::non_retryable(
                        if input.max_entries >= MAX_INSPECT_PE_DIRECTORY_ENTRIES {
                            format!(
                                "The image exceeds the {MAX_INSPECT_PE_DIRECTORY_ENTRIES}-entry resource-directory ceiling this operation accepts. This release has no runtime override. Select a smaller artifact."
                            )
                        } else {
                            format!(
                                "Raise max_entries above {} or select a smaller artifact; the limit is the caller-selected resource directory entry budget.",
                                input.max_entries
                            )
                        },
                    ),
                ),
                PeResourcesLimit::Metadata => {
                    limits.insert(
                        "maximum_metadata_bytes".into(),
                        Value::from(PE_RESOURCE_METADATA_BYTES),
                    );
                    (
                        ResourceKind::Memory,
                        ResourceConstraintRecovery::fixed(FixedAllowance::new(
                            "The PE resource metadata allowance",
                            FixedAllowanceKind::Parser,
                        )),
                    )
                }
            };
            ResourceConstraintError::new(OPERATION, resource, message, Some(limits))
                .with_recovery(recovery)
                .into()
        }
    }
}

fn file_size_failure(message: String, input: &InspectPeResourcesInput) -> AnalysisError {
    let remediation = if input.max_file_bytes >= MAX_INSPECT_PE_FILE_BYTES {
        format!(
            "The image exceeds the {MAX_INSPECT_PE_FILE_BYTES}-byte input ceiling this operation accepts. This release has no runtime override. Select a smaller artifact."
        )
    } else {
        format!(
            "Raise max_file_bytes above {} bytes or select a smaller artifact; the limit is the caller-selected input read budget.",
            input.max_file_bytes
        )
    };
    let mut limits = Map::new();
    limits.insert("max_file_bytes".into(), Value::from(input.max_file_bytes));
    ResourceConstraintError::new(OPERATION, ResourceKind::FileSize, message, Some(limits))
        .with_recovery(ResourceConstraintRecovery::non_retryable(remediation))
        .into()
}
