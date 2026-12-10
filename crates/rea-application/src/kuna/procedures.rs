//! Bounded Kuna procedure inventories and provider-neutral search.

use std::collections::HashSet;
use std::io::{self, Cursor, Read};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rea_config::KunaSettings;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::error::{
    AnalysisError, ArtifactOperationReason, InputIssue, InputIssueReason, ResourceKind,
};
use rea_domain::evidence::{
    Evidence, EvidenceObservation, EvidenceProvider, EvidenceSubjectTarget, SubjectFormat,
};
use rea_domain::input::InputObject;
use rea_domain::json::MAX_SAFE_INTEGER;
use rea_process::run_bounded_command;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::evidence::complete_provider_evidence;

use super::artifact::stage_stable_input;
use super::command::{nonzero_exit, process_failure};

/// Public operation and Evidence predicate name for a complete procedure listing.
pub const LIST_PROCEDURES_OPERATION: &str = "list_procedures";
/// Public operation and Evidence predicate name for procedure search.
pub const SEARCH_PROCEDURES_OPERATION: &str = "search_procedures";
/// Maximum buffered output accepted from `kuna functions --json`.
pub const MAX_FUNCTION_INVENTORY_OUTPUT_BYTES: usize = 128 * 1024 * 1024;

const PROVIDER_ID: &str = "kuna";
const PROVIDER_NAME: &str = "Kuna (caller-supplied local executable)";
const CANCELLATION_CHECK_INTERVAL: usize = 256;

/// Shared application workflow for Kuna procedure inventory and search.
#[derive(Debug, Clone)]
pub struct KunaProcedureService {
    settings: KunaSettings,
    cached_inventory: Option<CachedProcedureInventory>,
}

impl KunaProcedureService {
    /// Create a procedure service from already admitted local Kuna settings.
    pub fn new(settings: KunaSettings) -> Self {
        Self {
            settings,
            cached_inventory: None,
        }
    }

    /// List Kuna's complete bounded callable inventory, using primary names only.
    ///
    /// # Errors
    /// Returns input, artifact, provider, timeout, resource, output, or Evidence errors.
    pub fn list(
        &mut self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(LIST_PROCEDURES_OPERATION));
        }
        let input = ListProceduresInput::parse(raw)
            .map_err(|issues| AnalysisError::input(LIST_PROCEDURES_OPERATION, issues))?;
        let source_path = Path::new(&input.path);
        if !source_path.is_absolute() {
            return Err(AnalysisError::input(
                LIST_PROCEDURES_OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidValue)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }
        let mut parameters = Map::new();
        parameters.insert("path".into(), input.path.clone().into());
        self.run_query(
            input.path,
            LIST_PROCEDURES_OPERATION,
            parameters,
            None,
            signal,
        )
    }

    /// Search Kuna's complete bounded callable inventory with literal or regex matching.
    ///
    /// Aliases match alongside primary names; each selected entry remains one
    /// row under its primary name and reports only the aliases that matched.
    ///
    /// # Errors
    /// Returns input, artifact, provider, timeout, resource, output, or Evidence errors.
    pub fn search(
        &mut self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(SEARCH_PROCEDURES_OPERATION));
        }
        let input = SearchProceduresInput::parse(raw)
            .map_err(|issues| AnalysisError::input(SEARCH_PROCEDURES_OPERATION, issues))?;
        let source_path = Path::new(&input.path);
        if !source_path.is_absolute() {
            return Err(AnalysisError::input(
                SEARCH_PROCEDURES_OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidValue)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }
        let matcher = build_matcher(
            SEARCH_PROCEDURES_OPERATION,
            &input.pattern,
            input.mode,
            input.case_sensitive,
        )?;
        let mut parameters = Map::new();
        parameters.insert("path".into(), input.path.clone().into());
        parameters.insert("pattern".into(), input.pattern.into());
        parameters.insert("mode".into(), input.mode.as_str().into());
        parameters.insert("case_sensitive".into(), input.case_sensitive.into());
        self.run_query(
            input.path,
            SEARCH_PROCEDURES_OPERATION,
            parameters,
            Some(&matcher),
            signal,
        )
    }

    fn run_query(
        &mut self,
        path: String,
        operation: &'static str,
        parameters: Map<String, Value>,
        matcher: Option<&Regex>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        let inventory = self.inventory(&path, operation, signal)?;
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(operation));
        }
        let mut selected_rows = Vec::new();
        for (index, function) in inventory.functions.iter().enumerate() {
            if index % CANCELLATION_CHECK_INTERVAL == 0 && signal.is_cancelled() {
                return Err(AnalysisError::cancelled(operation));
            }
            let Some(row) = procedure_result_row(function, matcher, operation, signal)? else {
                continue;
            };
            selected_rows.try_reserve(1).map_err(|error| {
                AnalysisError::resource_constraint(
                    operation,
                    ResourceKind::Memory,
                    format!("Could not retain more Kuna procedure rows: {error}"),
                    None,
                )
            })?;
            selected_rows.push(row);
        }
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(operation));
        }
        let normalized_result = serde_json::to_value(selected_rows)
            .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))?;
        let observation = EvidenceObservation::new(operation, parameters, normalized_result);
        let target = EvidenceSubjectTarget {
            path,
            sha256: inventory.input_sha256,
            format: SubjectFormat::File,
            architecture: None,
        };
        let provider = EvidenceProvider {
            id: PROVIDER_ID.to_owned(),
            name: PROVIDER_NAME.to_owned(),
            version: None,
        };
        let evidence = Evidence::create(Some(&target), &provider, observation)
            .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))?;
        complete_provider_evidence(evidence, signal)
    }

    fn inventory(
        &mut self,
        source_path: &str,
        operation: &'static str,
        signal: &CancellationSignal,
    ) -> Result<Arc<KunaProcedureInventory>, AnalysisError> {
        let staged_input = stage_stable_input(Path::new(source_path), operation, signal)?;
        if let Some(cached_inventory) = self.cached_inventory.as_ref()
            && cached_inventory.path == source_path
            && cached_inventory.input_sha256 == staged_input.sha256
        {
            return Ok(Arc::clone(&cached_inventory.inventory));
        }
        self.cached_inventory = None;
        let staged_path = match staged_input.file.path().to_str() {
            Some(path_text) => path_text.to_owned(),
            None => {
                return Err(AnalysisError::artifact_operation(
                    operation,
                    ArtifactOperationReason::Io,
                    Some("the private Kuna input snapshot path is not valid UTF-8".to_owned()),
                ));
            }
        };
        let mut command = Command::new(&self.settings.command);
        command.arg("functions").arg(&staged_path).arg("--json");
        let output = match run_bounded_command(
            &mut command,
            signal,
            Duration::from_millis(self.settings.project_timeout_ms),
            MAX_FUNCTION_INVENTORY_OUTPUT_BYTES,
        ) {
            Ok(output) => output,
            Err(failure) => {
                let output_limit_message = format!(
                    "Kuna function inventory exceeded the retained {MAX_FUNCTION_INVENTORY_OUTPUT_BYTES}-byte output limit."
                );
                return Err(process_failure(
                    *failure,
                    staged_input.file,
                    operation,
                    self.settings.project_timeout_ms,
                    output_limit_message,
                ));
            }
        };
        if !output
            .status
            .as_ref()
            .is_some_and(std::process::ExitStatus::success)
        {
            return Err(nonzero_exit(output, operation));
        }
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(operation));
        }
        let stdout_bytes = u64::try_from(output.stdout.len()).map_err(|error| {
            AnalysisError::output(
                operation,
                format!("Kuna function inventory output length is not representable: {error}"),
            )
        })?;
        if stdout_bytes != output.stdout_bytes {
            return Err(AnalysisError::output(
                operation,
                "Kuna function inventory output did not match its observed byte count.",
            ));
        }
        let functions = parse_inventory(&output.stdout, operation, signal)?;
        let inventory = Arc::new(KunaProcedureInventory {
            functions,
            input_sha256: staged_input.sha256,
        });
        self.cached_inventory = Some(CachedProcedureInventory {
            path: source_path.to_owned(),
            input_sha256: inventory.input_sha256,
            inventory: Arc::clone(&inventory),
        });
        Ok(inventory)
    }
}

#[derive(Debug)]
struct ListProceduresInput {
    path: String,
}

impl ListProceduresInput {
    fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path_value = object.local_path("path");
        object.finish()?;
        match path_value {
            Some(path_text) => Ok(Self { path: path_text }),
            None => Err(Vec::new()),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum SearchMode {
    Literal,
    Regex,
}

impl SearchMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Literal => "literal",
            Self::Regex => "regex",
        }
    }
}

#[derive(Debug)]
struct SearchProceduresInput {
    path: String,
    pattern: String,
    mode: SearchMode,
    case_sensitive: bool,
}

impl SearchProceduresInput {
    fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path_value = object.local_path("path");
        let pattern_value = match object.optional_string("pattern") {
            None => None,
            Some(None) => {
                object.push_issue(InputIssue::new(
                    ["pattern"],
                    InputIssueReason::MissingArgument,
                ));
                None
            }
            Some(Some(pattern)) if pattern.is_empty() => {
                object.push_issue(InputIssue::new(["pattern"], InputIssueReason::OutOfRange));
                None
            }
            Some(Some(pattern)) => Some(pattern),
        };
        let mode = match object.optional_string("mode") {
            None | Some(None) => SearchMode::Literal,
            Some(Some(mode)) if mode == "literal" => SearchMode::Literal,
            Some(Some(mode)) if mode == "regex" => SearchMode::Regex,
            Some(Some(_)) => {
                object.push_issue(
                    InputIssue::new(["mode"], InputIssueReason::InvalidValue)
                        .with_expected("literal | regex"),
                );
                SearchMode::Literal
            }
        };
        let case_sensitive = match object.optional_boolean("case_sensitive") {
            Some(Some(value)) => value,
            Some(None) | None => false,
        };
        object.finish()?;
        match (path_value, pattern_value) {
            (Some(path_text), Some(pattern_text)) => Ok(Self {
                path: path_text,
                pattern: pattern_text,
                mode,
                case_sensitive,
            }),
            _ => Err(Vec::new()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct KunaFunctionInventoryDocument {
    functions: Vec<KunaFunctionRow>,
    #[serde(default)]
    count: Option<u64>,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct KunaFunctionRow {
    name: String,
    #[serde(default)]
    address: Option<u64>,
    address_hex: String,
    aliases: Vec<String>,
    size: u64,
}

#[derive(Debug, Clone)]
struct KunaFunction {
    name: String,
    address: String,
    aliases: Vec<String>,
}

#[derive(Debug)]
struct KunaProcedureInventory {
    functions: Vec<KunaFunction>,
    input_sha256: Sha256Digest,
}

#[derive(Debug, Clone)]
struct CachedProcedureInventory {
    path: String,
    input_sha256: Sha256Digest,
    inventory: Arc<KunaProcedureInventory>,
}

#[derive(Debug, Serialize)]
struct ProcedureResultRow {
    address: String,
    value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_aliases: Option<Vec<String>>,
}

fn parse_inventory(
    bytes: &[u8],
    operation: &'static str,
    signal: &CancellationSignal,
) -> Result<Vec<KunaFunction>, AnalysisError> {
    let document =
        match serde_json::from_reader::<_, KunaFunctionInventoryDocument>(CancellableReader {
            reader: Cursor::new(bytes),
            signal,
        }) {
            Ok(document) => document,
            Err(_error) if signal.is_cancelled() => {
                return Err(AnalysisError::cancelled(operation));
            }
            Err(error) => {
                return Err(AnalysisError::output(
                    operation,
                    format!("Kuna function inventory is invalid: {error}"),
                ));
            }
        };
    if signal.is_cancelled() {
        return Err(AnalysisError::cancelled(operation));
    }
    let KunaFunctionInventoryDocument {
        functions,
        count,
        total,
    } = document;
    let actual_count = u64::try_from(functions.len()).map_err(|error| {
        AnalysisError::output(
            operation,
            format!("Kuna function inventory row count is not representable: {error}"),
        )
    })?;
    if actual_count > MAX_SAFE_INTEGER {
        return Err(AnalysisError::output(
            operation,
            "Kuna function inventory count exceeds the safe JSON integer range.",
        ));
    }
    for reported_count in [count, total].into_iter().flatten() {
        if reported_count > MAX_SAFE_INTEGER {
            return Err(AnalysisError::output(
                operation,
                "Kuna function inventory count exceeds the safe JSON integer range.",
            ));
        }
        if reported_count != actual_count {
            return Err(AnalysisError::output(
                operation,
                "Kuna function inventory count disagrees with its rows.",
            ));
        }
    }
    let mut parsed_functions = Vec::new();
    parsed_functions
        .try_reserve_exact(functions.len())
        .map_err(|error| {
            AnalysisError::resource_constraint(
                operation,
                ResourceKind::Memory,
                format!("Could not retain Kuna function inventory rows: {error}"),
                None,
            )
        })?;
    for (index, row) in functions.into_iter().enumerate() {
        if index % CANCELLATION_CHECK_INTERVAL == 0 && signal.is_cancelled() {
            return Err(AnalysisError::cancelled(operation));
        }
        let address_value = parse_address_hex(&row.address_hex).ok_or_else(|| {
            AnalysisError::output(
                operation,
                "Kuna function inventory contains an invalid hexadecimal address.",
            )
        })?;
        if row.address.is_some_and(|address| address != address_value) {
            return Err(AnalysisError::output(
                operation,
                "Kuna function address disagrees with its hexadecimal identity.",
            ));
        }
        if row.size > MAX_SAFE_INTEGER {
            return Err(AnalysisError::output(
                operation,
                "Kuna function size exceeds the safe JSON integer range.",
            ));
        }
        parsed_functions.push(KunaFunction {
            name: row.name,
            address: row.address_hex,
            aliases: row.aliases,
        });
    }
    if signal.is_cancelled() {
        return Err(AnalysisError::cancelled(operation));
    }
    Ok(parsed_functions)
}

fn parse_address_hex(address: &str) -> Option<u64> {
    let digits = address.strip_prefix("0x")?;
    if digits.is_empty()
        || !digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let address = digits.bytes().try_fold(0_u64, |value, byte| {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'f' => u64::from(byte - b'a' + 10),
            _ => return None,
        };
        value.checked_mul(16)?.checked_add(digit)
    })?;
    Some(address)
}

fn procedure_result_row(
    function: &KunaFunction,
    matcher: Option<&Regex>,
    operation: &'static str,
    signal: &CancellationSignal,
) -> Result<Option<ProcedureResultRow>, AnalysisError> {
    let Some(search_matcher) = matcher else {
        return Ok(Some(ProcedureResultRow {
            address: function.address.clone(),
            value: function.name.clone(),
            matched_aliases: None,
        }));
    };
    if signal.is_cancelled() {
        return Err(AnalysisError::cancelled(operation));
    }
    let mut seen_aliases = HashSet::new();
    seen_aliases
        .try_reserve(function.aliases.len())
        .map_err(|error| {
            AnalysisError::resource_constraint(
                operation,
                ResourceKind::Memory,
                format!("Could not inspect Kuna procedure aliases: {error}"),
                None,
            )
        })?;
    let mut matched_aliases = Vec::new();
    for (index, alias) in function.aliases.iter().enumerate() {
        if index % CANCELLATION_CHECK_INTERVAL == 0 && signal.is_cancelled() {
            return Err(AnalysisError::cancelled(operation));
        }
        if alias == &function.name || !seen_aliases.insert(alias.as_str()) {
            continue;
        }
        if search_matcher.is_match(alias) {
            matched_aliases.try_reserve(1).map_err(|error| {
                AnalysisError::resource_constraint(
                    operation,
                    ResourceKind::Memory,
                    format!("Could not retain Kuna procedure aliases: {error}"),
                    None,
                )
            })?;
            matched_aliases.push(alias.clone());
        }
    }
    if signal.is_cancelled() {
        return Err(AnalysisError::cancelled(operation));
    }
    let primary_name_matches = search_matcher.is_match(&function.name);
    if !matched_aliases.is_empty() {
        Ok(Some(ProcedureResultRow {
            address: function.address.clone(),
            value: function.name.clone(),
            matched_aliases: Some(matched_aliases),
        }))
    } else if primary_name_matches {
        Ok(Some(ProcedureResultRow {
            address: function.address.clone(),
            value: function.name.clone(),
            matched_aliases: None,
        }))
    } else {
        Ok(None)
    }
}

fn build_matcher(
    operation: &'static str,
    pattern: &str,
    mode: SearchMode,
    case_sensitive: bool,
) -> Result<Regex, AnalysisError> {
    let expression = match mode {
        SearchMode::Literal => regex::escape(pattern),
        SearchMode::Regex => pattern.to_owned(),
    };
    let mut builder = RegexBuilder::new(&expression);
    builder.case_insensitive(!case_sensitive);
    builder.build().map_err(|error| {
        AnalysisError::input(
            operation,
            [
                InputIssue::new(["pattern"], InputIssueReason::InvalidFormat)
                    .with_expected("valid regex")
                    .with_message(format!("The search pattern is not a valid regex: {error}")),
            ],
        )
    })
}

struct CancellableReader<'a, R> {
    reader: R,
    signal: &'a CancellationSignal,
}

impl<R: Read> Read for CancellableReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.signal.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Kuna function inventory parsing was cancelled",
            ));
        }
        self.reader.read(buffer)
    }
}
