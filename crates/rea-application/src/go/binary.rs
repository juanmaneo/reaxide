//! `inspect_go_binary`: caller validation, metadata checks, and Evidence provenance.
//!
//! Upstream reference: `upstream:src/application/go/GoBinaryService.ts`.

use std::path::Path;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, InputIssue, InputIssueReason};
use rea_domain::evidence::{
    Confidence, Evidence, EvidenceLocation, EvidenceObservation, EvidenceSubjectTarget,
};
use rea_domain::go_binary::{
    GoBinary, GoBinaryArchitecture, InspectGoBinaryInput, binary_architecture, subject_format,
    validate_go_binary_report,
};
use rea_domain::go_binary_view::{
    GoBinaryPageRequest, GoBinaryViewRequest, GoDependencyField, GoSettingField,
    project_go_binary_view,
};
use rea_domain::json::{MAX_SAFE_INTEGER, canonical_digest};
use rea_domain::providers::{ANALYSIS_VIEW_PROVIDER, GO_BINARY_PROVIDER, ProviderIdentity};
use rea_native::GoBinaryProvider;

use serde_json::{Map, Value, json};

use crate::evidence::complete_provider_evidence;

/// Public operation name.
pub const OPERATION: &str = "inspect_go_binary";

const MALFORMED_OUTPUT: &str = "Go build-information reader returned malformed metadata or changed the selected artifact identity.";

/// Stable local artifact reader for Go build information.
pub trait GoBinaryPort {
    /// The provider's Evidence identity.
    fn identity(&self) -> ProviderIdentity;

    /// Inspect the admitted artifact without executing it.
    fn inspect(
        &self,
        input: &InspectGoBinaryInput,
        signal: &CancellationSignal,
    ) -> Result<GoBinary, AnalysisError>;
}

impl GoBinaryPort for GoBinaryProvider {
    fn identity(&self) -> ProviderIdentity {
        GO_BINARY_PROVIDER
    }

    fn inspect(
        &self,
        input: &InspectGoBinaryInput,
        signal: &CancellationSignal,
    ) -> Result<GoBinary, AnalysisError> {
        GoBinaryProvider::inspect(self, input, signal)
    }
}

const VIEW_OPERATION: &str = "inspect_analysis_view";

/// Complete Go parent evidence and its linked summary.
#[derive(Debug, Clone, PartialEq)]
pub struct RetainedGoBinarySummary {
    /// Complete evidence for subsequent projections.
    pub parent: Evidence,
    /// Summary linked to the parent.
    pub view: Evidence,
}

fn view_error(field: &str) -> AnalysisError {
    AnalysisError::input(
        VIEW_OPERATION,
        [InputIssue::new(
            ["view", field],
            InputIssueReason::InvalidValue,
        )],
    )
}

fn integer(value: &Value, field: &str, minimum: u64) -> Result<usize, AnalysisError> {
    let number = value
        .as_u64()
        .filter(|number| *number >= minimum && *number <= MAX_SAFE_INTEGER)
        .ok_or_else(|| view_error(field))?;
    usize::try_from(number).map_err(|_| view_error(field))
}

fn array<T>(
    object: &Map<String, Value>,
    field: &str,
    parse: impl Fn(&Value) -> Result<T, AnalysisError>,
) -> Result<Option<Vec<T>>, AnalysisError> {
    match object.get(field) {
        None => Ok(None),
        Some(value) => value
            .as_array()
            .ok_or_else(|| view_error(field))?
            .iter()
            .map(parse)
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
    }
}

fn parse_view(raw: &Value) -> Result<GoBinaryViewRequest, AnalysisError> {
    let object = raw.as_object().ok_or_else(|| view_error("kind"))?;
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| view_error("kind"))?;
    if kind == "summary" {
        if object.len() != 1 {
            return Err(view_error("kind"));
        }
        return Ok(GoBinaryViewRequest::Summary);
    }
    if kind != "go" {
        return Err(view_error("kind"));
    }
    let collection = object
        .get("collection")
        .and_then(Value::as_str)
        .ok_or_else(|| view_error("collection"))?;
    let filter = match collection {
        "dependencies" => "paths",
        "settings" => "keys",
        _ => return Err(view_error("collection")),
    };
    for key in object.keys() {
        if ![
            "kind",
            "collection",
            "offset",
            "limit",
            "indices",
            "fields",
            filter,
        ]
        .contains(&key.as_str())
        {
            return Err(view_error(key));
        }
    }
    let offset = match object.get("offset") {
        Some(value) => integer(value, "offset", 0)?,
        None => 0,
    };
    let limit = match object.get("limit") {
        Some(value) => integer(value, "limit", 1)?,
        None => 64,
    };
    let indices = array(object, "indices", |value| integer(value, "indices", 0))?;
    let filters = array(object, filter, |value| {
        value
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| view_error(filter))
    })?;
    match collection {
        "dependencies" => {
            let fields = array(object, "fields", |value| match value.as_str() {
                Some("path") => Ok(GoDependencyField::Path),
                Some("version") => Ok(GoDependencyField::Version),
                Some("sum") => Ok(GoDependencyField::Sum),
                Some("replacement") => Ok(GoDependencyField::Replacement),
                _ => Err(view_error("fields")),
            })?;
            Ok(GoBinaryViewRequest::Dependencies {
                page: GoBinaryPageRequest {
                    offset,
                    limit,
                    indices,
                    fields,
                },
                paths: filters,
            })
        }
        _ => {
            let fields = array(object, "fields", |value| match value.as_str() {
                Some("key") => Ok(GoSettingField::Key),
                Some("value") => Ok(GoSettingField::Value),
                _ => Err(view_error("fields")),
            })?;
            Ok(GoBinaryViewRequest::Settings {
                page: GoBinaryPageRequest {
                    offset,
                    limit,
                    indices,
                    fields,
                },
                keys: filters,
            })
        }
    }
}

/// Project retained Go evidence without reopening the artifact.
///
/// # Errors
/// Returns an error for cancellation, invalid input or parent, or evidence creation.
pub fn project_view(
    parent: &Evidence,
    raw_view: &Value,
    signal: &CancellationSignal,
) -> Result<Evidence, AnalysisError> {
    if signal.is_cancelled() {
        return Err(AnalysisError::cancelled(VIEW_OPERATION));
    }
    let request = parse_view(raw_view)?;
    let mut projection = project_go_binary_view(parent, &request)?;
    let digest = canonical_digest(&projection).to_string();
    let result = projection
        .as_object_mut()
        .ok_or_else(|| AnalysisError::evidence_integrity("Go projection is not an object."))?;
    let view = result
        .get("view")
        .cloned()
        .ok_or_else(|| AnalysisError::evidence_integrity("Go projection has no selector."))?;
    let limitations: Vec<String> =
        serde_json::from_value(result.get("limitations").cloned().ok_or_else(|| {
            AnalysisError::evidence_integrity("Go projection has no limitations.")
        })?)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))?;
    result.insert("view_digest".to_owned(), json!(digest));
    let subject = parent
        .subject
        .as_ref()
        .ok_or_else(|| AnalysisError::evidence_integrity("Go parent has no artifact subject."))?;
    let target = EvidenceSubjectTarget {
        path: subject.local_path.clone(),
        sha256: subject.digest.sha256,
        format: subject.format,
        architecture: subject.architecture,
    };
    let parameters = Map::from_iter([
        (
            "parent_evidence_id".to_owned(),
            json!(parent.evidence_id.to_string()),
        ),
        ("view".to_owned(), view),
    ]);
    let mut observation = EvidenceObservation::new(VIEW_OPERATION, parameters, projection);
    observation.predicate_type = Some("rea.analysis-view".to_owned());
    observation.confidence = match parent.confidence {
        Confidence::Inferred => Confidence::Inferred,
        Confidence::Observed | Confidence::Derived => Confidence::Derived,
    };
    observation.authority = parent.authority;
    observation.environment = parent.environment.clone();
    observation.limitations = limitations;
    observation.locations = vec![EvidenceLocation::ArtifactPath {
        path: subject.local_path.clone(),
    }];
    observation.evidence_links.push(parent.evidence_id);
    let evidence = Evidence::create(
        Some(&target),
        &ANALYSIS_VIEW_PROVIDER.to_evidence_provider(),
        observation,
    )
    .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))?;
    complete_provider_evidence(evidence, signal)
}

/// Summarize retained Go evidence, retaining the parent on failure.
///
/// # Errors
/// Returns projection or cancellation errors with the parent as a partial observation.
pub fn summarize_retained(
    parent: Evidence,
    signal: &CancellationSignal,
) -> Result<RetainedGoBinarySummary, AnalysisError> {
    match project_view(&parent, &json!({"kind": "summary"}), signal) {
        Ok(view) => Ok(RetainedGoBinarySummary { parent, view }),
        Err(mut error) => match serde_json::to_value(&parent) {
            Ok(parent_observation) => {
                let observation = match error.partial_observation() {
                    Some(view) => json!({"parent": parent_observation, "view": view}),
                    None => parent_observation,
                };
                Err(error.with_partial_observation(observation))
            }
            Err(source) => {
                error.retain_secondary_failure(
                    AnalysisError::evidence_integrity(format!(
                        "Go parent could not be serialized: {source}"
                    )),
                    None,
                );
                Err(error)
            }
        },
    }
}

/// The `inspect_go_binary` workflow over one provider.
#[derive(Debug, Clone, Default)]
pub struct GoBinaryService<P = GoBinaryProvider> {
    provider: P,
}

impl<P: GoBinaryPort> GoBinaryService<P> {
    /// A service over `provider`.
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Inspect once and return the parent and its linked summary.
    ///
    /// # Errors
    /// Returns inspection, projection, evidence, or cancellation errors.
    pub fn inspect_summary(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<RetainedGoBinarySummary, AnalysisError> {
        let parent = self.inspect(raw, signal)?;
        summarize_retained(parent, signal)
    }

    /// Validate raw caller arguments, inspect the artifact, and record Evidence.
    pub fn inspect(
        &self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(OPERATION));
        }
        let input = InspectGoBinaryInput::parse(raw)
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
    report: &GoBinary,
    input: &InspectGoBinaryInput,
    provider: ProviderIdentity,
) -> Result<Evidence, AnalysisError> {
    let malformed = |_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT);
    let Value::Object(parameters) = serde_json::to_value(input).map_err(malformed)? else {
        return Err(AnalysisError::output(OPERATION, MALFORMED_OUTPUT));
    };
    let result = serde_json::to_value(report).map_err(malformed)?;
    let mut observation = EvidenceObservation::new(OPERATION, parameters, result);
    observation.limitations = report.limitations.clone();
    let mut locations = vec![EvidenceLocation::ArtifactPath {
        path: report.artifact.path.clone(),
    }];
    if let Some(info) = report.build_info.as_ref() {
        let start = u64::try_from(info.header_offset)
            .map_err(|_| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
        let end = start
            .checked_add(32)
            .ok_or_else(|| AnalysisError::output(OPERATION, MALFORMED_OUTPUT))?;
        locations.push(EvidenceLocation::FileOffsetRange { start, end });
    }
    observation.locations = locations;
    let target = EvidenceSubjectTarget {
        path: report.artifact.path.clone(),
        sha256: report.artifact.sha256,
        format: subject_format(report.format, report.selected_slice.is_some()),
        architecture: binary_architecture(&report.architecture),
    };
    Evidence::create(Some(&target), &provider.to_evidence_provider(), observation)
        .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
}

fn valid_report(report: &GoBinary, input: &InspectGoBinaryInput) -> bool {
    report.artifact.path == input.path
        && validate_go_binary_report(report)
        && match (&report.selected_slice, input.architecture) {
            (None, None) => true,
            (Some(slice), Some(architecture)) => {
                slice.cpu_type == macho_cpu_type(architecture)
                    && report.architecture == macho_go_architecture(architecture)
                    && report.bits == macho_bits(architecture)
            }
            _ => false,
        }
}

fn macho_go_architecture(architecture: GoBinaryArchitecture) -> &'static str {
    match architecture {
        GoBinaryArchitecture::X86 => "386",
        GoBinaryArchitecture::X86_64 => "amd64",
        GoBinaryArchitecture::Arm => "arm",
        GoBinaryArchitecture::Arm64 => "arm64",
    }
}

fn macho_bits(architecture: GoBinaryArchitecture) -> u8 {
    match architecture {
        GoBinaryArchitecture::X86 | GoBinaryArchitecture::Arm => 32,
        GoBinaryArchitecture::X86_64 | GoBinaryArchitecture::Arm64 => 64,
    }
}

fn macho_cpu_type(architecture: GoBinaryArchitecture) -> u32 {
    match architecture {
        GoBinaryArchitecture::X86 => 7,
        GoBinaryArchitecture::X86_64 => 0x0100_0007,
        GoBinaryArchitecture::Arm => 12,
        GoBinaryArchitecture::Arm64 => 0x0100_000c,
    }
}
