//! Stable-read provider for PE import inventory.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{
    AnalysisError, FixedAllowance, FixedAllowanceKind, ResourceConstraintError,
    ResourceConstraintRecovery, ResourceKind, UnsupportedTargetError,
};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_imports::{
    InspectPeImportsInput, MAX_INSPECT_PE_IMPORT_DLLS, MAX_INSPECT_PE_IMPORT_FILE_BYTES,
    MAX_INSPECT_PE_IMPORT_FUNCTIONS, MAX_INSPECT_PE_IMPORT_RETAINED_TEXT_BYTES, PeImports,
};
use rea_domain::providers::{PE_IMPORTS_PROVIDER, ProviderIdentity};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use super::parser::{PeImportLimit, PeImportsFailure, parse_pe_imports};
use crate::artifact_read::{ReadSubject, invalid_format, read_failure};

const OPERATION: &str = "inspect_pe_imports";

/// Portable PE import parser over one bounded, identity-checked regular file.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeImportsProvider;

impl PeImportsProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = PE_IMPORTS_PROVIDER;

    /// Read `input.path` once and decode its import directories.
    pub fn inspect(
        &self,
        input: &InspectPeImportsInput,
        signal: &CancellationSignal,
    ) -> Result<PeImports, AnalysisError> {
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
        let Ok(bytes) = u32::try_from(snapshot.bytes.len()) else {
            return Err(file_size_failure(
                format!(
                    "Selected artifact exceeds {} bytes: {}",
                    input.max_file_bytes, input.path
                ),
                input,
            ));
        };
        let artifact = InspectedArtifact {
            path: input.path.clone(),
            sha256: snapshot.sha256,
            bytes,
        };
        parse_pe_imports(&snapshot.bytes, artifact, input, signal)
            .map_err(|failure| parse_failure(failure, input))
    }
}

fn parse_failure(failure: PeImportsFailure, input: &InspectPeImportsInput) -> AnalysisError {
    let message = failure.to_string();
    match failure {
        PeImportsFailure::Malformed(_) => invalid_format(
            OPERATION,
            format!("Selected artifact {}: {message}", input.path),
            None,
        ),
        PeImportsFailure::Unsupported(_) => UnsupportedTargetError {
            operation: OPERATION.to_owned(),
            path: input.path.clone(),
            reason: message,
            remediation_action: None,
        }
        .into(),
        PeImportsFailure::Cancelled => AnalysisError::cancelled(OPERATION),
        PeImportsFailure::Limit {
            limit, allowance, ..
        } => {
            let mut limits = Map::new();
            limits.insert("max_file_bytes".into(), Value::from(input.max_file_bytes));
            limits.insert("max_dlls".into(), Value::from(input.max_dlls));
            limits.insert("max_functions".into(), Value::from(input.max_functions));
            limits.insert("allowance".into(), Value::from(allowance));
            limits.insert(
                "limit".into(),
                Value::from(match limit {
                    PeImportLimit::Dlls => "dlls",
                    PeImportLimit::Functions => "functions",
                    PeImportLimit::RetainedText => "retained_text",
                }),
            );
            let recovery = match limit {
                PeImportLimit::Dlls => ResourceConstraintRecovery::non_retryable(
                    if input.max_dlls >= MAX_INSPECT_PE_IMPORT_DLLS {
                        format!(
                            "The image exceeds the {MAX_INSPECT_PE_IMPORT_DLLS}-entry import-descriptor ceiling this operation accepts; select a smaller artifact."
                        )
                    } else {
                        format!(
                            "Raise max_dlls above {} or select a smaller artifact; the limit is the caller-selected DLL budget.",
                            input.max_dlls
                        )
                    },
                ),
                PeImportLimit::Functions => ResourceConstraintRecovery::non_retryable(
                    if input.max_functions >= MAX_INSPECT_PE_IMPORT_FUNCTIONS {
                        format!(
                            "The image exceeds the {MAX_INSPECT_PE_IMPORT_FUNCTIONS}-entry imported-function ceiling this operation accepts; select a smaller artifact."
                        )
                    } else {
                        format!(
                            "Raise max_functions above {} or select a smaller artifact; the limit is the caller-selected function budget.",
                            input.max_functions
                        )
                    },
                ),
                PeImportLimit::RetainedText => {
                    ResourceConstraintRecovery::fixed(FixedAllowance::new(
                        format!(
                            "The {MAX_INSPECT_PE_IMPORT_RETAINED_TEXT_BYTES}-byte PE import retained-text allowance (this release has no runtime override; max_file_bytes, max_dlls and max_functions do not raise it)"
                        ),
                        FixedAllowanceKind::Bytes,
                    ))
                }
            };
            ResourceConstraintError::new(OPERATION, ResourceKind::Capacity, message, Some(limits))
                .with_recovery(recovery)
                .into()
        }
    }
}

fn file_size_failure(message: String, input: &InspectPeImportsInput) -> AnalysisError {
    let remediation = if input.max_file_bytes >= MAX_INSPECT_PE_IMPORT_FILE_BYTES {
        format!(
            "The image exceeds the {MAX_INSPECT_PE_IMPORT_FILE_BYTES}-byte input ceiling this operation accepts; select a smaller artifact."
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
