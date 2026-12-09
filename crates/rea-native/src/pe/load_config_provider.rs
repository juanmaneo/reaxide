//! Stable-read provider for PE TLS and load-config inspection.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{
    AnalysisError, ResourceConstraintError, ResourceConstraintRecovery, ResourceKind,
    UnsupportedTargetError,
};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_load_config::{
    InspectPeLoadConfigInput, MAX_INSPECT_PE_LOAD_CONFIG_CALLBACKS,
    MAX_INSPECT_PE_LOAD_CONFIG_FILE_BYTES, PeLoadConfig,
};
use rea_domain::providers::{PE_LOAD_CONFIG_PROVIDER, ProviderIdentity};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use crate::artifact_read::{ReadSubject, invalid_format, read_failure};

use super::load_config::{PeLoadConfigFailure, PeLoadConfigLimit, parse_pe_load_config};

const OPERATION: &str = "inspect_pe_load_config";

/// Portable PE TLS and load-config parser over one bounded, identity-checked regular file.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeLoadConfigProvider;

impl PeLoadConfigProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = PE_LOAD_CONFIG_PROVIDER;

    /// Read the selected image once and decode TLS and load-config directories.
    pub fn inspect(
        &self,
        input: &InspectPeLoadConfigInput,
        signal: &CancellationSignal,
    ) -> Result<PeLoadConfig, AnalysisError> {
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
        parse_pe_load_config(&snapshot.bytes, artifact, input, signal)
            .map_err(|failure| parse_failure(failure, input))
    }
}

fn parse_failure(failure: PeLoadConfigFailure, input: &InspectPeLoadConfigInput) -> AnalysisError {
    let message = failure.to_string();
    match failure {
        PeLoadConfigFailure::Malformed(_) => invalid_format(
            OPERATION,
            format!("Selected artifact {}: {message}", input.path),
            None,
        ),
        PeLoadConfigFailure::Unsupported(_) => UnsupportedTargetError {
            operation: OPERATION.to_owned(),
            path: input.path.clone(),
            reason: message,
            remediation_action: None,
        }
        .into(),
        PeLoadConfigFailure::Cancelled => AnalysisError::cancelled(OPERATION),
        PeLoadConfigFailure::Limit {
            limit, allowance, ..
        } => {
            let mut limits = Map::new();
            limits.insert("max_file_bytes".into(), Value::from(input.max_file_bytes));
            limits.insert("max_callbacks".into(), Value::from(input.max_callbacks));
            limits.insert("allowance".into(), Value::from(allowance));
            let limit_name = match limit {
                PeLoadConfigLimit::Callbacks => "callbacks",
            };
            limits.insert("limit".into(), Value::from(limit_name));
            let remediation = if input.max_callbacks >= MAX_INSPECT_PE_LOAD_CONFIG_CALLBACKS {
                format!(
                    "The image exceeds the {MAX_INSPECT_PE_LOAD_CONFIG_CALLBACKS}-callback ceiling; select a smaller artifact."
                )
            } else {
                format!(
                    "Raise max_callbacks above {} or select a smaller artifact.",
                    input.max_callbacks
                )
            };
            let recovery = ResourceConstraintRecovery::non_retryable(remediation);
            ResourceConstraintError::new(OPERATION, ResourceKind::Capacity, message, Some(limits))
                .with_recovery(recovery)
                .into()
        }
    }
}

fn file_size_failure(message: String, input: &InspectPeLoadConfigInput) -> AnalysisError {
    let remediation = if input.max_file_bytes >= MAX_INSPECT_PE_LOAD_CONFIG_FILE_BYTES {
        format!(
            "The image exceeds the {MAX_INSPECT_PE_LOAD_CONFIG_FILE_BYTES}-byte input ceiling this operation accepts; select a smaller artifact."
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
