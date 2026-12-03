//! Stable-read provider for PE and ELF export inventories.
//!
//! Upstream reference: `upstream:src/native/exports/NativeExportsProvider.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{
    AnalysisError, FixedAllowance, FixedAllowanceKind, ResourceConstraintError,
    ResourceConstraintRecovery, ResourceKind,
};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::native_exports::{
    InspectNativeExportsInput, MAX_INSPECT_NATIVE_EXPORTS_FILE_BYTES,
    MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES, MAX_NATIVE_EXPORT_ROWS, NativeExports,
};
use rea_domain::providers::{NATIVE_EXPORTS_PROVIDER, ProviderIdentity};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use crate::artifact_read::{ReadSubject, invalid_format, read_failure};
use crate::elf::ElfExportsFailure;
use crate::pe::{PeExportsFailure, PeExportsLimitBoundary};

const OPERATION: &str = "inspect_native_exports";

/// Portable export-table reader over one bounded, identity-checked regular file.
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeExportsProvider;

impl NativeExportsProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = NATIVE_EXPORTS_PROVIDER;

    /// Read `input.path` once and decode its PE or ELF export inventory.
    ///
    /// # Errors
    /// Returns an analysis error if the read is refused, the image cannot be
    /// decoded within parser limits, or inspection is cancelled.
    pub fn inspect(
        &self,
        input: &InspectNativeExportsInput,
        signal: &CancellationSignal,
    ) -> Result<NativeExports, AnalysisError> {
        let subject = ReadSubject {
            operation: OPERATION,
            noun: "Selected PE or ELF image",
            path: &input.path,
        };
        let snapshot = read_stable_artifact(Path::new(&input.path), input.max_file_bytes, signal)
            .map_err(|failure| {
            read_failure(failure, &subject, |message| {
                file_size_failure(message, input)
            })
        })?;
        check_cancellation(signal)?;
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

        let report = if snapshot.bytes.starts_with(b"MZ") {
            crate::pe::parse_pe_exports(&snapshot.bytes, artifact, signal)
                .map_err(|failure| pe_parse_failure(failure, input))
        } else if snapshot.bytes.starts_with(b"\x7fELF") {
            crate::elf::parse_elf_exports(&snapshot.bytes, artifact, signal)
                .map_err(|failure| elf_parse_failure(failure, input))
        } else {
            Err(AnalysisError::unsupported_target(
                OPERATION,
                input.path.clone(),
                "File is not PE or ELF",
            ))
        }?;
        check_cancellation(signal)?;
        Ok(report)
    }
}

fn selected_artifact_message(path: &str, message: &str) -> String {
    format!("Selected artifact {path}: {message}")
}

fn check_cancellation(signal: &CancellationSignal) -> Result<(), AnalysisError> {
    if signal.is_cancelled() {
        return Err(AnalysisError::cancelled(OPERATION));
    }
    Ok(())
}

fn pe_parse_failure(failure: PeExportsFailure, input: &InspectNativeExportsInput) -> AnalysisError {
    let message = failure.to_string();
    match failure {
        PeExportsFailure::Malformed(_)
        | PeExportsFailure::Unmapped(_)
        | PeExportsFailure::Ambiguous(_) => invalid_format(
            OPERATION,
            selected_artifact_message(&input.path, &message),
            None,
        ),
        PeExportsFailure::Unsupported(_) => {
            AnalysisError::unsupported_target(OPERATION, input.path.clone(), message)
        }
        PeExportsFailure::Limit { boundary, .. } => {
            pe_limit_failure(boundary, selected_artifact_message(&input.path, &message))
        }
        PeExportsFailure::Cancelled => AnalysisError::cancelled(OPERATION),
    }
}

fn pe_limit_failure(boundary: PeExportsLimitBoundary, message: String) -> AnalysisError {
    let (resource, recovery, maximum) = match boundary {
        PeExportsLimitBoundary::Rows => (
            ResourceKind::Capacity,
            ResourceConstraintRecovery::fixed(FixedAllowance::new(
                "The native export inventory allowance",
                FixedAllowanceKind::Count,
            )),
            Some(MAX_NATIVE_EXPORT_ROWS),
        ),
        PeExportsLimitBoundary::RetainedText => (
            ResourceKind::Capacity,
            ResourceConstraintRecovery::fixed(FixedAllowance::new(
                "The native export inventory allowance",
                FixedAllowanceKind::Count,
            )),
            Some(MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES),
        ),
        PeExportsLimitBoundary::Allocation => (
            ResourceKind::Memory,
            ResourceConstraintRecovery::non_retryable(
                "Select a smaller artifact or inspect on a host with more available memory.",
            ),
            None,
        ),
    };
    limit_refusal(resource, recovery, maximum, message)
}

fn elf_parse_failure(
    failure: ElfExportsFailure,
    input: &InspectNativeExportsInput,
) -> AnalysisError {
    match failure {
        ElfExportsFailure::Malformed(message) => invalid_format(
            OPERATION,
            selected_artifact_message(&input.path, &message),
            None,
        ),
        ElfExportsFailure::Limit(message) => {
            elf_limit_failure(selected_artifact_message(&input.path, &message))
        }
        ElfExportsFailure::Cancelled => AnalysisError::cancelled(OPERATION),
    }
}

// ELF reports limits as text, not typed boundaries, so the refusal keeps the
// parser's message and carries no guessed boundary or allowance.
fn elf_limit_failure(message: String) -> AnalysisError {
    ResourceConstraintError::new(OPERATION, ResourceKind::Capacity, message, None)
        .with_recovery(ResourceConstraintRecovery::fixed(FixedAllowance::new(
            "The native export inventory allowance",
            FixedAllowanceKind::Count,
        )))
        .into()
}

fn limit_refusal(
    resource: ResourceKind,
    recovery: ResourceConstraintRecovery,
    maximum: Option<usize>,
    message: String,
) -> AnalysisError {
    let limits = maximum.map(|maximum| {
        let mut limits = Map::new();
        limits.insert("boundary".into(), Value::from("structure"));
        limits.insert("maximum".into(), Value::from(maximum));
        limits
    });
    ResourceConstraintError::new(OPERATION, resource, message, limits)
        .with_recovery(recovery)
        .into()
}

fn file_size_failure(message: String, input: &InspectNativeExportsInput) -> AnalysisError {
    let remediation = if input.max_file_bytes >= MAX_INSPECT_NATIVE_EXPORTS_FILE_BYTES {
        format!(
            "The image exceeds the {MAX_INSPECT_NATIVE_EXPORTS_FILE_BYTES}-byte input ceiling this operation accepts. This release has no runtime override. Select a smaller artifact."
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
