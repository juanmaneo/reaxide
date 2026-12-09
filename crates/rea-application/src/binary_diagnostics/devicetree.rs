//! `inspect_devicetree`: strict input, output validation, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/DevicetreeService.ts`.

use std::collections::HashSet;
use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget, SubjectFormat,
};
use rea_domain::firmware::devicetree::{
    DEVICETREE_PROPERTY_PREVIEW_BYTES, Devicetree, DevicetreeConfidence, InspectDevicetreeInput,
};

use rea_domain::providers::ProviderIdentity;
use rea_native::devicetree::DevicetreeProvider;
use serde_json::Value;

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_devicetree";

const MALFORMED_OUTPUT: &str =
    "Devicetree provider returned malformed output or changed artifact identity.";

/// Stable-read and FDT decoding, independent of a disassembler session.
pub trait DevicetreePort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Decode the admitted FDT v16/v17 input.
    ///
    /// # Errors
    ///
    /// Returns a typed failure for unsupported input, read errors, cancellation,
    /// malformed FDT structure, or exhausted resource budgets.
    fn inspect(
        &self,
        input: &InspectDevicetreeInput,
        signal: &CancellationSignal,
    ) -> Result<Devicetree, AnalysisError>;
}

impl DevicetreePort for DevicetreeProvider {
    fn identity(&self) -> ProviderIdentity {
        Self::IDENTITY
    }

    fn inspect(
        &self,
        input: &InspectDevicetreeInput,
        signal: &CancellationSignal,
    ) -> Result<Devicetree, AnalysisError> {
        DevicetreeProvider::inspect(self, input, signal)
    }
}

/// The `inspect_devicetree` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct DevicetreeService<P = DevicetreeProvider> {
    provider: P,
}

impl<P: DevicetreePort> DevicetreeService<P> {
    /// Create a service over `provider`.
    #[must_use]
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Validate caller arguments, run the provider, and record Evidence.
    ///
    /// # Errors
    ///
    /// Returns typed input, provider, output, Evidence-integrity, and
    /// cancellation errors.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectDevicetreeInput::parse(raw)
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
    report: &Devicetree,
    input: &InspectDevicetreeInput,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let parameters_value = serde_json::to_value(input)
        .map_err(|_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
    let Value::Object(parameters) = parameters_value else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report)
        .map_err(|_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report.limitations.clone();
    observation.locations = vec![EvidenceLocation::ArtifactPath {
        path: report.artifact.path.clone(),
    }];
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: SubjectFormat::File,
        architecture: None,
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

fn valid_report(report: &Devicetree, input: &InspectDevicetreeInput) -> bool {
    let total = report.header.totalsize;
    let Ok(total_nodes) = u64::try_from(report.nodes.len()) else {
        return false;
    };
    if u64::from(report.artifact.bytes) > input.max_file_bytes
        || total_nodes > input.max_nodes
        || u64::from(report.coverage.examined_properties) > input.max_properties
        || report.header.magic != 0xd00d_feed
        || !matches!(report.header.version, 16 | 17)
        || report.header.last_comp_version > report.header.version
        || report.header.last_comp_version > 17
        || total > report.artifact.bytes
        || report.summary.confidence != DevicetreeConfidence::Derived
    {
        return false;
    }

    let Ok(reported_node_count) = usize::try_from(report.coverage.examined_nodes) else {
        return false;
    };
    if reported_node_count != report.nodes.len() {
        return false;
    }

    let mut paths = HashSet::new();
    let mut property_count = 0_u64;
    for node in &report.nodes {
        if node.offset >= total || paths.contains(node.path.as_str()) {
            return false;
        }
        if node
            .parent
            .as_ref()
            .is_some_and(|parent| !paths.contains(parent.as_str()))
        {
            return false;
        }
        paths.insert(node.path.as_str());
        let root = node.parent.is_none();
        if (root && node.path != "/") || (!root && node.path == "/") {
            return false;
        }
        for property in &node.properties {
            if property.bytes > total || property.offset > total - property.bytes {
                return false;
            }
            let Ok(property_bytes) = usize::try_from(property.bytes) else {
                return false;
            };
            let preview_bytes = property_bytes.min(DEVICETREE_PROPERTY_PREVIEW_BYTES);
            if property.hex.len() != preview_bytes.saturating_mul(2)
                || property.truncated != (property_bytes > DEVICETREE_PROPERTY_PREVIEW_BYTES)
                || !property
                    .hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
                || property.derived.confidence != DevicetreeConfidence::Derived
            {
                return false;
            }
            let Some(next_count) = property_count.checked_add(1) else {
                return false;
            };
            property_count = next_count;
        }
    }

    if property_count != u64::from(report.coverage.examined_properties) {
        return false;
    }

    if report
        .reservations
        .iter()
        .any(|reservation| total < 16 || reservation.offset > total - 16)
    {
        return false;
    }
    report.references.iter().all(|reference| {
        paths.contains(reference.source.as_str())
            && reference.confidence == DevicetreeConfidence::Derived
    })
}
