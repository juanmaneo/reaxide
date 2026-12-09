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
    BinaryHardeningState, ELF_HARDENING_PROPERTIES, ImageBits, InspectBinaryHardeningInput,
    MACHO_HARDENING_PROPERTIES, PE_HARDENING_PROPERTIES, macho_architecture_name,
};
use rea_domain::native::elf::ElfByteOrder;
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

    observation.locations = std::iter::once(EvidenceLocation::ArtifactPath {
        path: report.artifact.path.clone(),
    })
    .chain(report.images.iter().flat_map(|image| {
        let located =
            |start, bytes| file_offset_range(start, bytes, u64::from(report.artifact.bytes));
        let slice = image
            .slice
            .as_ref()
            .and_then(|slice| located(slice.file_offset, slice.size));
        slice
            .into_iter()
            .chain(image.rows.iter().filter_map(move |row| {
                row.location
                    .and_then(|range| located(u64::from(range.offset), u64::from(range.bytes)))
            }))
    }))
    .collect();
    if report.images.iter().any(|image| {
        image
            .rows
            .iter()
            .any(|row| row.confidence == BinaryHardeningConfidence::Derived)
    }) {
        observation.confidence = Confidence::Derived;
    }
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: match report.format {
            BinaryHardeningFormat::Elf => SubjectFormat::Elf,
            BinaryHardeningFormat::Pe => SubjectFormat::Pe,
            BinaryHardeningFormat::MachO
                if report.images.iter().any(|image| image.slice.is_some()) =>
            {
                SubjectFormat::MachOUniversal
            }
            BinaryHardeningFormat::MachO => SubjectFormat::MachO,
        },
        architecture: report
            .images
            .first()
            .filter(|_| report.images.len() == 1)
            .and_then(|image| image.architecture),
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

/// Keep invalid declared slice ranges in the report, but never cite them as Evidence.
fn file_offset_range(start: u64, bytes: u64, artifact_bytes: u64) -> Option<EvidenceLocation> {
    let end = start.checked_add(bytes)?;
    (end > start && end <= artifact_bytes && end <= rea_domain::json::MAX_SAFE_INTEGER)
        .then_some(EvidenceLocation::FileOffsetRange { start, end })
}

/// Validate provider results before they become Evidence.
fn valid_report(report: &BinaryHardening, input: &InspectBinaryHardeningInput) -> bool {
    let artifact_bytes = u64::from(report.artifact.bytes);
    if report.artifact.path != input.path
        || artifact_bytes > input.max_file_bytes
        || report
            .limitations
            .iter()
            .map(String::as_str)
            .ne(BINARY_HARDENING_LIMITATIONS)
        || report.images.is_empty()
    {
        return false;
    }
    let inside = |range: &rea_domain::native::elf::ElfFileRange| {
        range.bytes > 0
            && u64::from(range.offset) <= artifact_bytes
            && u64::from(range.bytes) <= artifact_bytes - u64::from(range.offset)
    };
    match report.format {
        BinaryHardeningFormat::Elf | BinaryHardeningFormat::Pe => {
            report.images.len() == 1 && valid_single_image(report.format, &report.images[0], inside)
        }
        BinaryHardeningFormat::MachO => valid_macho_images(&report.images, artifact_bytes, inside),
    }
}

fn valid_single_image(
    format: BinaryHardeningFormat,
    image: &rea_domain::native::binary_hardening::BinaryHardeningImage,
    inside: impl Fn(&rea_domain::native::elf::ElfFileRange) -> bool,
) -> bool {
    let Some(reported_machine) = image.machine else {
        return false;
    };
    let machine_number = match u16::try_from(reported_machine) {
        Ok(machine_number) => machine_number,
        Err(_) => return false,
    };
    let (expected_architecture, properties, format_metadata_valid) = match format {
        BinaryHardeningFormat::Elf => (
            BinaryArchitecture::from_elf_machine(machine_number),
            &ELF_HARDENING_PROPERTIES[..],
            image.byte_order.is_some(),
        ),
        BinaryHardeningFormat::Pe => {
            let architecture = BinaryArchitecture::from_pe_machine(machine_number);
            let expected_bits =
                architecture.and_then(|candidate_architecture| match candidate_architecture {
                    BinaryArchitecture::X86 | BinaryArchitecture::Arm => Some(ImageBits::Bits32),
                    BinaryArchitecture::X86_64 | BinaryArchitecture::Arm64 => {
                        Some(ImageBits::Bits64)
                    }
                    _ => None,
                });
            if expected_bits.is_some_and(|bits| image.bits != Some(bits)) {
                return false;
            }
            (
                architecture,
                &PE_HARDENING_PROPERTIES[..],
                image.byte_order == Some(ElfByteOrder::Little),
            )
        }
        BinaryHardeningFormat::MachO => return false,
    };
    image.format == format
        && image.status == BinaryHardeningImageStatus::Parsed
        && image.reason.is_none()
        && image.architecture == expected_architecture
        && image
            .bits
            .is_some_and(|bits| matches!(bits, ImageBits::Bits32 | ImageBits::Bits64))
        && format_metadata_valid
        && image.slice.is_none()
        && image.rows.len() == properties.len()
        && image
            .rows
            .iter()
            .zip(properties.iter().copied())
            .all(|(row, property)| {
                row.property == property
                    && !row.basis.is_empty()
                    && row.next_probe.is_none()
                    && row.location.as_ref().is_none_or(&inside)
            })
}

fn valid_macho_images(
    images: &[rea_domain::native::binary_hardening::BinaryHardeningImage],
    artifact_bytes: u64,
    inside: impl Fn(&rea_domain::native::elf::ElfFileRange) -> bool + Copy,
) -> bool {
    let thin = images.iter().all(|image| image.slice.is_none());
    if thin {
        return images.len() == 1 && valid_macho_image(&images[0], artifact_bytes, inside, true);
    }
    if images.iter().any(|image| image.slice.is_none()) {
        return false;
    }
    let mut parsed_ranges = Vec::new();
    for (index, image) in images.iter().enumerate() {
        let Some(slice) = image.slice.as_ref() else {
            return false;
        };
        let Ok(expected_index) = u32::try_from(index) else {
            return false;
        };
        if slice.index != expected_index
            || slice.architecture != macho_architecture_name(slice.cpu_type, slice.cpu_subtype)
            || image.machine != Some(slice.cpu_type)
            || !valid_macho_image(image, artifact_bytes, inside, false)
        {
            return false;
        }
        if image.status == BinaryHardeningImageStatus::Parsed {
            if slice.size == 0
                || slice.file_offset > artifact_bytes
                || slice.size > artifact_bytes.saturating_sub(slice.file_offset)
            {
                return false;
            }
            parsed_ranges.push((slice.file_offset, slice.size));
        }
    }
    parsed_ranges.sort_unstable_by_key(|range| range.0);
    !parsed_ranges
        .windows(2)
        .any(|pair| pair[1].0 < pair[0].0.saturating_add(pair[0].1))
}

fn valid_macho_image(
    image: &rea_domain::native::binary_hardening::BinaryHardeningImage,
    artifact_bytes: u64,
    inside: impl Fn(&rea_domain::native::elf::ElfFileRange) -> bool,
    thin: bool,
) -> bool {
    if image.format != BinaryHardeningFormat::MachO {
        return false;
    }
    match image.status {
        BinaryHardeningImageStatus::Parsed => {
            let Some(machine) = image.machine else {
                return false;
            };
            let slice_identity_valid = image
                .slice
                .as_ref()
                .is_none_or(|slice| slice.cpu_type == machine);
            let slice_is_in_range = image.slice.as_ref().is_none_or(|slice| {
                slice.file_offset <= artifact_bytes
                    && slice.size <= artifact_bytes.saturating_sub(slice.file_offset)
            });
            image.reason.is_none()
                && image.architecture == BinaryArchitecture::from_macho_cpu_type(machine)
                && image.bits.is_some()
                && image.byte_order == Some(ElfByteOrder::Little)
                && slice_identity_valid
                && slice_is_in_range
                && image.rows.len() == MACHO_HARDENING_PROPERTIES.len()
                && image
                    .rows
                    .iter()
                    .zip(MACHO_HARDENING_PROPERTIES)
                    .all(|(row, property)| {
                        row.property == property
                            && !row.basis.is_empty()
                            && if row.property == BinaryHardeningProperty::HardenedRuntime {
                                row.state == BinaryHardeningState::Unknown
                                    && row.next_probe.as_deref() == Some("inspect_signature")
                            } else {
                                row.next_probe.is_none()
                            }
                            && row.location.as_ref().is_none_or(&inside)
                    })
                && (thin == image.slice.is_none())
        }
        BinaryHardeningImageStatus::Malformed | BinaryHardeningImageStatus::Unknown => {
            let has_reason = image
                .reason
                .as_ref()
                .is_some_and(|reason| !reason.is_empty());
            let no_rows = image.rows.is_empty();
            let no_bitness = image.bits.is_none();
            let metadata_valid =
                image.byte_order.is_none() || image.byte_order == Some(ElfByteOrder::Little);
            !thin && has_reason && no_rows && no_bitness && metadata_valid
        }
    }
}
