//! `inspect_kernel_module`: caller validation, output checks, and Evidence
//! provenance shared by the CLI and MCP adapters.
//!
//! Upstream reference:
//! `upstream:src/application/binaryDiagnostics/KernelModuleService.ts` and
//! `KernelModulePort.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    BinaryArchitecture, Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::native::elf::{ElfFileRange, ElfObjectTypeName};
use rea_domain::native::kernel_module::{
    InspectKernelModuleInput, KERNEL_MODULE_VERSION_ENTRY_BYTES, KernelModule,
    KernelModuleApplicability, KernelModuleCoverageStatus, KernelModuleEntryStatus,
    KernelModuleModinfo, KernelModuleSectionStatus, KernelModuleSizedSection,
    KernelModuleVersionLayout, KernelModuleVersions, KernelSymbolCrc, MAX_KERNEL_MODULE_RAW_BYTES,
    MAX_KERNEL_MODULE_SECTION_NAME_BYTES, MODULE_SIGNATURE_INFO_BYTES, MODULE_SIGNATURE_MAGIC,
    MODULE_SIGNATURE_PKCS7_ID_TYPE, ModuleSignature, ModuleSignatureStatus, SignatureReason,
    SizedSectionStatus,
};
use rea_domain::providers::ProviderIdentity;
use rea_native::elf::KernelModuleProvider;
use serde_json::Value;

use crate::evidence::{checked_machine_architecture, complete_provider_evidence};

/// Public operation name.
pub const OPERATION: &str = "inspect_kernel_module";

const MALFORMED_OUTPUT: &str =
    "Kernel module provider returned malformed output or changed artifact identity.";

/// Stable read and kernel-module metadata decoding, independent of a
/// disassembler session.
pub trait KernelModulePort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Decode the kernel-module metadata of the admitted input.
    fn inspect(
        &self,
        input: &InspectKernelModuleInput,
        signal: &CancellationSignal,
    ) -> Result<KernelModule, AnalysisError>;
}

impl KernelModulePort for KernelModuleProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }

    fn inspect(
        &self,
        input: &InspectKernelModuleInput,
        signal: &CancellationSignal,
    ) -> Result<KernelModule, AnalysisError> {
        KernelModuleProvider::inspect(self, input, signal)
    }
}

/// The `inspect_kernel_module` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct KernelModuleService<P = KernelModuleProvider> {
    provider: P,
}

impl<P: KernelModulePort> KernelModuleService<P> {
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
        let input = InspectKernelModuleInput::parse(raw)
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
    report: &KernelModule,
    input: &InspectKernelModuleInput,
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
    let architecture = match report.machine {
        Some(machine) => checked_machine_architecture(
            machine,
            BinaryArchitecture::from_elf_machine,
            OPERATION,
            MALFORMED_OUTPUT,
        )?,
        None => None,
    };
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: if report.applicability == KernelModuleApplicability::Unsupported {
            SubjectFormat::File
        } else {
            SubjectFormat::Elf
        },
        architecture,
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

/// Every reported file range, in the upstream Evidence location order.
fn ranges(report: &KernelModule) -> Vec<ElfFileRange> {
    let modinfo_section = report.modinfo.as_ref();
    let version_section = report.versions.as_ref();
    let signature_section = report.signature.as_ref();
    modinfo_section
        .and_then(|section| section.location)
        .into_iter()
        .chain(
            modinfo_section
                .into_iter()
                .flat_map(|section| section.entries.iter().map(|entry| entry.location)),
        )
        .chain(version_section.and_then(|section| section.location))
        .chain(
            version_section
                .into_iter()
                .flat_map(|section| section.entries.iter().map(|entry| entry.location)),
        )
        .chain(
            report
                .this_module
                .as_ref()
                .and_then(|section| section.location),
        )
        .chain(
            report
                .init_text
                .as_ref()
                .and_then(|section| section.location),
        )
        .chain(
            report
                .exit_text
                .as_ref()
                .and_then(|section| section.location),
        )
        .chain(
            report
                .ksymtab
                .iter()
                .flat_map(|ksymtab| ksymtab.sections.iter().map(|section| section.location)),
        )
        .chain(signature_section.and_then(|signature_record| signature_record.magic))
        .chain(signature_section.and_then(|signature_record| {
            signature_record
                .info
                .as_ref()
                .map(|info_record| info_record.location)
        }))
        .chain(signature_section.and_then(|signature_record| {
            signature_record
                .pkcs7
                .as_ref()
                .map(|pkcs7_record| pkcs7_record.location)
        }))
        .collect()
}

/// Section reasons appear exactly on closed sections, and absent or unknown
/// sections carry no stored facts.
fn u32_matches_usize(reported: u32, expected: usize) -> bool {
    match usize::try_from(reported) {
        Ok(reported_value) => reported_value == expected,
        Err(_) => false,
    }
}

fn section_consistent(
    status: KernelModuleSectionStatus,
    has_reason: bool,
    has_location: bool,
    has_sha256: bool,
    entries: usize,
) -> bool {
    use KernelModuleSectionStatus::{Absent, Malformed, Present, Unknown, Unsupported};
    let closed_ok = match status {
        Malformed | Unsupported => has_reason && entries == 0,
        Present | Absent | Unknown => !has_reason,
    };
    let stored_ok = match status {
        Absent | Unknown => !has_location && !has_sha256 && entries == 0,
        Present => has_location && has_sha256,
        Malformed | Unsupported => true,
    };
    closed_ok && stored_ok
}

fn modinfo_consistent(modinfo: &KernelModuleModinfo) -> bool {
    section_consistent(
        modinfo.status,
        modinfo.reason.is_some(),
        modinfo.location.is_some(),
        modinfo.sha256.is_some(),
        modinfo.entries.len(),
    ) && modinfo.entries.iter().enumerate().all(|(index, entry)| {
        let raw_ok = match usize::try_from(entry.location.bytes) {
            Ok(byte_count) => match &entry.raw_hex {
                Some(raw) => byte_count <= MAX_KERNEL_MODULE_RAW_BYTES && raw.0.len() == byte_count,
                None => byte_count > MAX_KERNEL_MODULE_RAW_BYTES,
            },
            Err(_) => false,
        };
        let status_ok = match entry.status {
            KernelModuleEntryStatus::Observed => {
                entry.reason.is_none() && entry.key.is_some() && entry.value.is_some()
            }
            KernelModuleEntryStatus::Malformed => entry.reason.is_some(),
        };
        u32_matches_usize(entry.index, index) && raw_ok && status_ok
    })
}

fn versions_consistent(versions: &KernelModuleVersions) -> bool {
    let Some(layout) = versions.layout else {
        return false;
    };
    versions.entry_bytes.is_some()
        && section_consistent(
            versions.status,
            versions.reason.is_some(),
            versions.location.is_some(),
            versions.sha256.is_some(),
            versions.entries.len(),
        )
        && versions.entries.iter().enumerate().all(|(index, entry)| {
            let width_ok = matches!(
                (layout, entry.crc_hex),
                (
                    KernelModuleVersionLayout::Elf64UnsignedLongName56,
                    KernelSymbolCrc::Elf64(_)
                ) | (
                    KernelModuleVersionLayout::Elf32UnsignedLongName60,
                    KernelSymbolCrc::Elf32(_)
                )
            );
            let status_ok = match entry.status {
                KernelModuleEntryStatus::Observed => entry.reason.is_none() && entry.name.is_some(),
                KernelModuleEntryStatus::Malformed => {
                    entry.reason.is_some() && entry.name.is_none()
                }
            };
            u32_matches_usize(entry.index, index)
                && width_ok
                && entry.location.bytes == KERNEL_MODULE_VERSION_ENTRY_BYTES
                && status_ok
        })
}

fn signature_consistent(signature: &ModuleSignature) -> bool {
    let magic_range = signature.magic;
    let signature_info = signature.info.as_ref();
    let pkcs7_record = signature.pkcs7.as_ref();
    match signature.status {
        ModuleSignatureStatus::Absent => {
            signature.reason.is_none()
                && magic_range.is_none()
                && signature_info.is_none()
                && pkcs7_record.is_none()
        }
        ModuleSignatureStatus::Present => {
            let (None, Some(present_magic), Some(present_info), Some(present_pkcs7)) =
                (signature.reason, magic_range, signature_info, pkcs7_record)
            else {
                return false;
            };
            let info_end =
                u64::from(present_info.location.offset) + u64::from(present_info.location.bytes);
            let pkcs7_end =
                u64::from(present_pkcs7.location.offset) + u64::from(present_pkcs7.location.bytes);
            present_info.id_type == MODULE_SIGNATURE_PKCS7_ID_TYPE
                && present_info.algo == 0
                && present_info.hash == 0
                && present_info.signer_len == 0
                && present_info.key_id_len == 0
                && present_info.pad == [0; 3]
                && present_info.sig_len == present_pkcs7.location.bytes
                && pkcs7_end == u64::from(present_info.location.offset)
                && u64::from(present_magic.offset) == info_end
                && u32_matches_usize(present_magic.bytes, MODULE_SIGNATURE_MAGIC.len())
                && present_info.location.bytes == MODULE_SIGNATURE_INFO_BYTES
                && present_info.sig_len < present_info.location.offset
        }
        ModuleSignatureStatus::Malformed | ModuleSignatureStatus::Unsupported => {
            let Some(malformed_reason) = signature.reason else {
                return false;
            };
            if magic_range.is_none() || pkcs7_record.is_some() {
                return false;
            }
            match (signature.status, malformed_reason) {
                (ModuleSignatureStatus::Unsupported, unsupported_reason) => {
                    unsupported_reason == SignatureReason::SignatureIdTypeNotPkcs7
                        && signature_info.is_some()
                }
                (_, SignatureReason::SignatureTrailerTruncated) => signature_info.is_none(),
                _ => signature_info.is_some(),
            }
        }
    }
}

fn sized_consistent(section: &KernelModuleSizedSection) -> bool {
    match (section.status, section.location) {
        (SizedSectionStatus::Absent | SizedSectionStatus::Unknown, _) => {
            section.location.is_none() && section.bytes.is_none() && section.compressed.is_none()
        }
        (SizedSectionStatus::Present, None) => section.bytes.is_none(),
        (SizedSectionStatus::Present, Some(location)) => {
            section.bytes == Some(location.bytes) && section.compressed.is_some()
        }
    }
}

fn metadata_absent(report: &KernelModule) -> bool {
    report.modinfo.is_none()
        && report.versions.is_none()
        && report.this_module.is_none()
        && report.ksymtab.is_none()
        && report.init_text.is_none()
        && report.exit_text.is_none()
        && report.signature.is_none()
}

/// Counts, ranges, and per-applicability shapes stay within the admitted
/// budgets and artifact.
fn valid_report(report: &KernelModule, input: &InspectKernelModuleInput) -> bool {
    let artifact_bytes = report.artifact.bytes;
    let inside = |range: &ElfFileRange| {
        range.bytes <= artifact_bytes && range.offset <= artifact_bytes - range.bytes
    };
    let coverage = report.coverage;
    if u64::from(artifact_bytes) > input.max_file_bytes
        || u64::from(coverage.examined_entries) > input.max_entries
        || !ranges(report).iter().all(inside)
    {
        return false;
    }
    let elf_facts = (
        report.format,
        report.byte_order,
        report.machine,
        report.object_type,
        report.type_name,
    );
    if report.applicability == KernelModuleApplicability::Unsupported {
        return coverage.status == KernelModuleCoverageStatus::Unsupported
            && coverage.examined_entries == 0
            && report.compression.is_some()
            && report.next_probe.is_some()
            && elf_facts == (None, None, None, None, None)
            && metadata_absent(report);
    }
    let (Some(_), Some(_), Some(_), Some(object_type), Some(type_name)) = elf_facts else {
        return false;
    };
    if type_name != ElfObjectTypeName::from_e_type(object_type)
        || report.compression.is_some()
        || report.next_probe.is_some()
    {
        return false;
    }
    if report.applicability == KernelModuleApplicability::NotApplicable {
        return coverage.status == KernelModuleCoverageStatus::NotApplicable
            && coverage.examined_entries == 0
            && object_type != 1
            && metadata_absent(report);
    }
    let (
        KernelModuleCoverageStatus::Complete,
        Some(modinfo),
        Some(versions),
        Some(_),
        Some(ksymtab),
        Some(init_text),
        Some(exit_text),
        Some(signature),
    ) = (
        coverage.status,
        &report.modinfo,
        &report.versions,
        &report.this_module,
        &report.ksymtab,
        &report.init_text,
        &report.exit_text,
        &report.signature,
    )
    else {
        return false;
    };
    let examined = modinfo.entries.len() + versions.entries.len() + ksymtab.sections.len();
    u32_matches_usize(coverage.examined_entries, examined)
        && ksymtab.sections.iter().all(|section| {
            let name_ok = section.name.as_ref().is_none_or(|name| {
                (1..=MAX_KERNEL_MODULE_SECTION_NAME_BYTES).contains(&name.chars().count())
            });
            name_ok && section.name.is_none() == section.reason.is_some()
        })
        && object_type == 1
        && modinfo_consistent(modinfo)
        && versions_consistent(versions)
        && signature_consistent(signature)
        && sized_consistent(init_text)
        && sized_consistent(exit_text)
}
