//! Stable-read provider for Apple .ips crash reports.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{
    AnalysisError, FixedAllowance, FixedAllowanceKind, ResourceConstraintError,
    ResourceConstraintRecovery, ResourceKind,
};
use rea_domain::native::apple_ips::*;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::providers::{APPLE_IPS_PROVIDER, ProviderIdentity};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use super::parser::{AppleIpsFailure, parse_apple_ips};
use crate::artifact_read::{ReadSubject, invalid_format, read_failure};

const OPERATION: &str = "inspect_apple_ips";

/// Portable .ips reader over one bounded, identity-checked regular file.
#[derive(Debug, Clone, Copy, Default)]
pub struct AppleIpsProvider;

impl AppleIpsProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = APPLE_IPS_PROVIDER;

    /// Read the selected report once and decode its crash facts.
    pub fn inspect(
        &self,
        input: &InspectAppleIpsInput,
        signal: &CancellationSignal,
    ) -> Result<AppleIps, AnalysisError> {
        let subject = ReadSubject {
            operation: OPERATION,
            noun: "Selected Apple IPS report",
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
        parse_apple_ips(&snapshot.bytes, artifact, input)
            .map_err(|failure| parse_failure(failure, input))
    }
}

fn parse_failure(failure: AppleIpsFailure, input: &InspectAppleIpsInput) -> AnalysisError {
    let message = failure.to_string();
    match failure {
        AppleIpsFailure::Malformed(_) => invalid_format(
            OPERATION,
            format!("Selected artifact {}: {message}", input.path),
            None,
        ),
        AppleIpsFailure::Unsupported(_) => {
            AnalysisError::unsupported_target(OPERATION, input.path.clone(), message)
        }
        AppleIpsFailure::Limit {
            boundary, maximum, ..
        } => {
            let (resource, remediation) = match boundary {
                "threads" => (
                    ResourceKind::Capacity,
                    selected_recovery(
                        "max_threads",
                        input.max_threads,
                        MAX_INSPECT_APPLE_IPS_THREADS,
                        "entries",
                    ),
                ),
                "frames" => (
                    ResourceKind::Capacity,
                    selected_recovery(
                        "max_frames",
                        input.max_frames,
                        MAX_INSPECT_APPLE_IPS_FRAMES,
                        "entries",
                    ),
                ),
                "images" => (
                    ResourceKind::Capacity,
                    selected_recovery(
                        "max_images",
                        input.max_images,
                        MAX_INSPECT_APPLE_IPS_IMAGES,
                        "entries",
                    ),
                ),
                "registers" => (
                    ResourceKind::Capacity,
                    selected_recovery(
                        "max_registers",
                        input.max_registers,
                        MAX_INSPECT_APPLE_IPS_REGISTERS,
                        "entries",
                    ),
                ),
                "integer_text" => (
                    ResourceKind::Capacity,
                    selected_recovery(
                        "max_integer_text_bytes",
                        input.max_integer_text_bytes,
                        MAX_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES,
                        "UTF-16 bytes",
                    ),
                ),
                _ => {
                    let name = match boundary {
                        "termination_reasons" => {
                            format!("The IPS termination reasons allowance of {maximum}")
                        }
                        "unlisted_keys" => format!("The IPS unlisted keys allowance of {maximum}"),
                        _ => format!("The IPS nesting allowance of {maximum}"),
                    };
                    return ResourceConstraintError::new(
                        OPERATION,
                        ResourceKind::Capacity,
                        message,
                        Some(limit_map(boundary, maximum)),
                    )
                    .with_recovery(ResourceConstraintRecovery::fixed(FixedAllowance::new(
                        name,
                        FixedAllowanceKind::Parser,
                    )))
                    .into();
                }
            };
            ResourceConstraintError::new(
                OPERATION,
                resource,
                message,
                Some(limit_map(boundary, maximum)),
            )
            .with_recovery(ResourceConstraintRecovery::non_retryable(remediation))
            .into()
        }
    }
}

fn selected_recovery(argument: &str, selected: u64, maximum: u64, unit: &str) -> String {
    if selected >= maximum {
        format!(
            "This release has no override above the {maximum} {unit} ceiling; select a smaller report."
        )
    } else if argument == "max_integer_text_bytes" {
        format!(
            "Raise {argument} on the next call, up to {maximum} {unit}, or select a smaller report; no restart is required. The default is {DEFAULT_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES} UTF-16 bytes. Conservative reservation precedes numeric conversion and address expansion; max_file_bytes and row budgets do not raise it."
        )
    } else {
        format!(
            "Raise {argument} on the next call, up to {maximum} {unit}, or select a smaller report; no restart is required."
        )
    }
}

fn limit_map(boundary: &str, maximum: u64) -> Map<String, Value> {
    let mut limits = Map::new();
    limits.insert("boundary".into(), Value::String(boundary.into()));
    limits.insert("maximum".into(), Value::from(maximum));
    limits
}

fn file_size_failure(message: String, input: &InspectAppleIpsInput) -> AnalysisError {
    let remediation = if input.max_file_bytes >= MAX_INSPECT_APPLE_IPS_FILE_BYTES {
        format!(
            "The report exceeds the {}-byte input ceiling this operation accepts. This release has no runtime override. Select a smaller artifact.",
            MAX_INSPECT_APPLE_IPS_FILE_BYTES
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
