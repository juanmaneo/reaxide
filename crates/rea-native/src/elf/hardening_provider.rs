//! The `inspect_binary_hardening` provider: one stable read, then format dispatch.
//!
//! Upstream reference: `upstream:src/native/hardening/BinaryHardeningProvider.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{
    AnalysisError, FixedAllowance, FixedAllowanceKind, ResourceConstraintError,
    ResourceConstraintRecovery, ResourceKind,
};
use rea_domain::native::binary_hardening::{
    BINARY_HARDENING_LIMITATIONS, BinaryHardening, BinaryHardeningFormat,
    InspectBinaryHardeningInput, MAX_INSPECT_BINARY_HARDENING_FILE_BYTES,
};
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::providers::{BINARY_HARDENING_PROVIDER, ProviderIdentity};
use rea_filesystem::read_stable_artifact;
use serde_json::{Map, Value};

use super::image::STRUCTURE_BYTES;
use super::{ElfHardeningFailure, parse_elf_hardening};
use crate::artifact_read::{ReadSubject, invalid_format, read_failure};
use crate::macho_hardening::{MachOHardeningFailure, parse_macho_hardening};
use crate::pe::{PeHardeningFailure, parse_pe_hardening};

const OPERATION: &str = "inspect_binary_hardening";
const STRUCTURE_ALLOWANCE: &str = "The binary hardening structural allowance";

/// Portable provider over one bounded, identity-checked regular file.
///
/// ELF, PE, and Mach-O images are parsed locally.
#[derive(Debug, Clone, Copy, Default)]
pub struct BinaryHardeningProvider;

impl BinaryHardeningProvider {
    /// This provider's Evidence identity.
    pub const IDENTITY: ProviderIdentity = BINARY_HARDENING_PROVIDER;

    /// Read `input.path` once and decode its hardening properties.
    pub fn inspect(
        &self,
        input: &InspectBinaryHardeningInput,
        signal: &CancellationSignal,
    ) -> Result<BinaryHardening, AnalysisError> {
        let subject = ReadSubject {
            operation: OPERATION,
            noun: "Selected image",
            path: &input.path,
        };
        let snapshot = read_stable_artifact(Path::new(&input.path), input.max_file_bytes, signal)
            .map_err(|failure| {
            read_failure(failure, &subject, |message| {
                file_size_failure(message, input)
            })
        })?;
        let byte_count = u32::try_from(snapshot.bytes.len()).map_err(|_| {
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
            bytes: byte_count,
        };

        let (format, images) = if snapshot.bytes.starts_with(b"\x7fELF") {
            (
                BinaryHardeningFormat::Elf,
                vec![parse_elf_hardening(&snapshot.bytes, signal).map_err(parse_failure)?],
            )
        } else if snapshot.bytes.starts_with(b"MZ") {
            (
                BinaryHardeningFormat::Pe,
                vec![
                    parse_pe_hardening(&snapshot.bytes, signal)
                        .map_err(|failure| parse_pe_failure(failure, &input.path))?,
                ],
            )
        } else if is_macho(&snapshot.bytes) {
            (
                BinaryHardeningFormat::MachO,
                parse_macho_hardening(&snapshot.bytes, signal)
                    .map_err(|failure| parse_macho_failure(failure, &input.path))?,
            )
        } else {
            return Err(AnalysisError::unsupported_target(
                OPERATION,
                input.path.clone(),
                "File is not ELF, PE, or Mach-O",
            ));
        };
        Ok(BinaryHardening {
            artifact,
            format,
            images,
            limitations: BINARY_HARDENING_LIMITATIONS
                .iter()
                .map(|limitation| (*limitation).to_owned())
                .collect(),
        })
    }
}

fn is_macho(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(..4),
        Some(
            b"\xfe\xed\xfa\xce"
                | b"\xce\xfa\xed\xfe"
                | b"\xfe\xed\xfa\xcf"
                | b"\xcf\xfa\xed\xfe"
                | b"\xca\xfe\xba\xbe"
                | b"\xbe\xba\xfe\xca"
                | b"\xca\xfe\xba\xbf"
                | b"\xbf\xba\xfe\xca"
        )
    )
}

fn parse_macho_failure(failure: MachOHardeningFailure, path: &str) -> AnalysisError {
    match failure {
        MachOHardeningFailure::Malformed(message) => invalid_format(OPERATION, message, None),
        MachOHardeningFailure::Unsupported(message) => {
            AnalysisError::unsupported_target(OPERATION, path.to_owned(), message)
        }
        MachOHardeningFailure::Cancelled => AnalysisError::cancelled(OPERATION),
    }
}

fn parse_pe_failure(failure: PeHardeningFailure, path: &str) -> AnalysisError {
    match failure {
        PeHardeningFailure::Malformed(message) => invalid_format(OPERATION, message, None),
        PeHardeningFailure::Unsupported(message) => {
            AnalysisError::unsupported_target(OPERATION, path.to_owned(), message)
        }
        PeHardeningFailure::Unmapped(message) | PeHardeningFailure::Ambiguous(message) => {
            invalid_format(OPERATION, message, None)
        }
        PeHardeningFailure::Cancelled => AnalysisError::cancelled(OPERATION),
    }
}

fn parse_failure(failure: ElfHardeningFailure) -> AnalysisError {
    match failure {
        ElfHardeningFailure::Malformed(message) => invalid_format(OPERATION, message, None),
        ElfHardeningFailure::Cancelled => AnalysisError::cancelled(OPERATION),
        ElfHardeningFailure::Structure(message) => {
            let mut limits = Map::new();
            limits.insert("boundary".into(), "structure".into());
            limits.insert("maximum_bytes".into(), Value::from(STRUCTURE_BYTES));
            ResourceConstraintError::new(OPERATION, ResourceKind::Memory, message, Some(limits))
                .with_recovery(ResourceConstraintRecovery::fixed(FixedAllowance::new(
                    STRUCTURE_ALLOWANCE,
                    FixedAllowanceKind::Parser,
                )))
                .into()
        }
    }
}

fn file_size_failure(message: String, input: &InspectBinaryHardeningInput) -> AnalysisError {
    let mut limits = Map::new();
    limits.insert("max_file_bytes".into(), Value::from(input.max_file_bytes));
    let remediation = if input.max_file_bytes >= MAX_INSPECT_BINARY_HARDENING_FILE_BYTES {
        format!(
            "The image exceeds the {MAX_INSPECT_BINARY_HARDENING_FILE_BYTES}-byte input ceiling this operation accepts. This release has no runtime override. Select a smaller artifact."
        )
    } else {
        format!(
            "Raise max_file_bytes above {} bytes or select a smaller artifact; the limit is the caller-selected input read budget.",
            input.max_file_bytes
        )
    };
    ResourceConstraintError::new(OPERATION, ResourceKind::FileSize, message, Some(limits))
        .with_recovery(ResourceConstraintRecovery::non_retryable(remediation))
        .into()
}
