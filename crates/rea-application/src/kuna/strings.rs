//! Bounded Kuna string inventories and provider-neutral search.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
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
    Evidence, EvidenceLocation, EvidenceObservation, EvidenceProvider, EvidenceSubjectTarget,
    SubjectFormat,
};
use rea_domain::input::InputObject;
use rea_domain::json::MAX_SAFE_INTEGER;
use rea_domain::native::native_strings::{
    NativeString, NativeStringEncodingStatus, NativeStringFacts, NativeStringTermination,
};
use rea_process::run_bounded_command_with_stdout;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::NamedTempFile;

use crate::evidence::complete_provider_evidence;

use super::artifact::stage_stable_input;
use super::command::{nonzero_exit, process_failure};

/// Public operation and Evidence predicate name for a complete string listing.
pub const LIST_STRINGS_OPERATION: &str = "list_strings";
/// Public operation and Evidence predicate name for string search.
pub const SEARCH_STRINGS_OPERATION: &str = "search_strings";

const PROVIDER_ID: &str = "kuna";
const PROVIDER_NAME: &str = "Kuna (caller-supplied local executable)";
const MINIMUM_STRING_LENGTH: u64 = 5;
const MAX_SCAN_OUTPUT_BYTES: usize = 256 * 1024 * 1024;
const MAX_DIAGNOSTIC_BYTES: usize = 8 * 1024 * 1024;
const MAX_SCAN_STDOUT_DIAGNOSTIC_BYTES: usize = MAX_DIAGNOSTIC_BYTES / 2;
const MAX_SCAN_STDERR_DIAGNOSTIC_BYTES: usize =
    MAX_DIAGNOSTIC_BYTES - MAX_SCAN_STDOUT_DIAGNOSTIC_BYTES;
const MAX_RETAINED_INVENTORY_BYTES: usize = 256 * 1024 * 1024;
const RETAINED_ROW_OVERHEAD_BYTES: usize = 256;
const STRING_SCAN_LIMITATION: &str = "Kuna scans mapped printable sequences of at least five characters, including unterminated fragments; string references are not computed.";
const STRING_ABSENCE_LIMITATION: &str =
    "An empty Kuna string inventory does not prove that text is absent from the artifact.";

/// Shared application workflow for Kuna string inventory and search.
#[derive(Debug, Clone)]
pub struct KunaStringService {
    settings: KunaSettings,
    cached_inventory: Option<CachedStringInventory>,
}

impl KunaStringService {
    /// Create a string service from already admitted local Kuna settings.
    pub fn new(settings: KunaSettings) -> Self {
        Self {
            settings,
            cached_inventory: None,
        }
    }

    /// List Kuna's complete bounded string inventory, optionally at one address.
    ///
    /// # Errors
    /// Returns input, artifact, provider, timeout, resource, or Evidence errors.
    pub fn list(
        &mut self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(LIST_STRINGS_OPERATION));
        }
        let input = ListStringsInput::parse(raw)
            .map_err(|issues| AnalysisError::input(LIST_STRINGS_OPERATION, issues))?;
        let source_path = Path::new(&input.path);
        if !source_path.is_absolute() {
            return Err(AnalysisError::input(
                LIST_STRINGS_OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidValue)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }
        let mut parameters = Map::new();
        parameters.insert("path".into(), input.path.clone().into());
        if let Some(address_text) = input.address_text {
            parameters.insert("address".into(), address_text.into());
        }
        let selection = match input.address {
            Some(address) => StringSelection::Address(format!("0x{address:x}")),
            None => StringSelection::All,
        };
        self.run_query(
            input.path,
            LIST_STRINGS_OPERATION,
            parameters,
            selection,
            signal,
        )
    }

    /// Search Kuna's complete bounded string inventory with literal or regex matching.
    ///
    /// # Errors
    /// Returns input, artifact, provider, timeout, resource, or Evidence errors.
    pub fn search(
        &mut self,
        raw: Option<&Value>,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(SEARCH_STRINGS_OPERATION));
        }
        let input = SearchStringsInput::parse(raw)
            .map_err(|issues| AnalysisError::input(SEARCH_STRINGS_OPERATION, issues))?;
        let source_path = Path::new(&input.path);
        if !source_path.is_absolute() {
            return Err(AnalysisError::input(
                SEARCH_STRINGS_OPERATION,
                [InputIssue::new(["path"], InputIssueReason::InvalidValue)
                    .with_message("Expected an absolute filesystem path on this host.")],
            ));
        }
        let matcher = build_matcher(&input.pattern, input.mode, input.case_sensitive)?;
        let mut parameters = Map::new();
        parameters.insert("path".into(), input.path.clone().into());
        parameters.insert("pattern".into(), input.pattern.into());
        parameters.insert("mode".into(), input.mode.as_str().into());
        parameters.insert("case_sensitive".into(), input.case_sensitive.into());
        self.run_query(
            input.path,
            SEARCH_STRINGS_OPERATION,
            parameters,
            StringSelection::Search(matcher),
            signal,
        )
    }

    fn run_query(
        &mut self,
        path: String,
        operation: &'static str,
        parameters: Map<String, Value>,
        selection: StringSelection,
        signal: &CancellationSignal,
    ) -> Result<Evidence, AnalysisError> {
        let inventory = self.scan(&path, operation, signal)?;
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(operation));
        }
        let address_location = match &selection {
            StringSelection::Address(address) => Some(address.clone()),
            StringSelection::All | StringSelection::Search(_) => None,
        };
        let selected_items: Vec<NativeString> = inventory
            .items
            .iter()
            .filter(|item| selection.matches(item))
            .cloned()
            .collect();
        let selected_count = u64::try_from(selected_items.len()).map_err(|error| {
            AnalysisError::output(
                operation,
                format!("Kuna string selection count is not representable: {error}"),
            )
        })?;
        let normalized_result = serde_json::to_value(selected_items)
            .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))?;
        let mut observation = EvidenceObservation::new(operation, parameters, normalized_result);
        observation.raw_result = Some(json!({
            "strings": {
                "kind": "kuna-string-inventory",
                "sha256": inventory.sha256.to_string(),
                "bytes": inventory.bytes,
                "scanned": inventory.scanned.as_str(),
                "encoding": "all",
                "min_length": MINIMUM_STRING_LENGTH,
                "termination": "any",
                "xrefs": false,
                "inventory_count": inventory.count,
                "selected_count": selected_count,
            },
        }));
        observation.limitations = vec![
            STRING_SCAN_LIMITATION.to_owned(),
            STRING_ABSENCE_LIMITATION.to_owned(),
        ];
        observation
            .locations
            .push(EvidenceLocation::ArtifactPath { path: path.clone() });
        if let Some(address) = address_location {
            observation
                .locations
                .push(EvidenceLocation::Address { address });
        }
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

    fn scan(
        &mut self,
        source_path: &str,
        operation: &str,
        signal: &CancellationSignal,
    ) -> Result<Arc<KunaStringInventory>, AnalysisError> {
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
        let mut output_file = NamedTempFile::new().map_err(|error| {
            AnalysisError::artifact_operation(
                operation,
                ArtifactOperationReason::Io,
                Some(format!(
                    "could not create a private Kuna output snapshot: {error}"
                )),
            )
        })?;
        let output_sink = output_file.as_file().try_clone().map_err(|error| {
            AnalysisError::artifact_operation(
                operation,
                ArtifactOperationReason::Io,
                Some(format!(
                    "could not open the private Kuna output snapshot: {error}"
                )),
            )
        })?;
        let mut command = Command::new(&self.settings.command);
        command
            .arg("strings")
            .arg(&staged_path)
            .arg("--json")
            .arg("--encoding")
            .arg("all")
            .arg("--min-length")
            .arg(MINIMUM_STRING_LENGTH.to_string())
            .arg("--termination")
            .arg("any")
            .arg("--no-xrefs");
        let command_output = match run_bounded_command_with_stdout(
            &mut command,
            signal,
            Duration::from_millis(self.settings.project_timeout_ms),
            MAX_SCAN_OUTPUT_BYTES,
            MAX_SCAN_STDERR_DIAGNOSTIC_BYTES,
            output_sink,
        ) {
            Ok(output) => output,
            Err(failure) => {
                let output_limit_message = format!(
                    "Kuna string scan exceeded the retained {MAX_SCAN_OUTPUT_BYTES}-byte stdout limit."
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
        if !command_output
            .status
            .as_ref()
            .is_some_and(|status| status.success())
        {
            let mut failed_output = command_output;
            let preview =
                read_stdout_preview(&mut output_file, failed_output.stdout_bytes, operation)?;
            let preview_bytes = u64::try_from(preview.len()).map_err(|error| {
                AnalysisError::output(
                    operation,
                    format!("Kuna's retained stdout preview length is not representable: {error}"),
                )
            })?;
            failed_output.exceeded_limit |= failed_output.stdout_bytes > preview_bytes;
            failed_output.stdout = preview;
            return Err(nonzero_exit(failed_output, operation));
        }
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(operation));
        }
        let file_length = output_file
            .as_file()
            .metadata()
            .map_err(|error| {
                AnalysisError::artifact_operation(
                    operation,
                    ArtifactOperationReason::Io,
                    Some(format!(
                        "could not inspect the private Kuna output snapshot: {error}"
                    )),
                )
            })?
            .len();
        if file_length != command_output.stdout_bytes {
            return Err(AnalysisError::output(
                operation,
                "Kuna's string scan output did not match its observed byte count.",
            ));
        }
        let output_sha256 = hash_output(&mut output_file, operation, signal)?;
        let parsed_inventory =
            parse_inventory(output_file.as_file_mut(), &staged_path, operation, signal)?;
        let inventory = Arc::new(KunaStringInventory {
            items: parsed_inventory.items,
            sha256: output_sha256,
            bytes: command_output.stdout_bytes,
            scanned: parsed_inventory.scanned,
            count: parsed_inventory.count,
            input_sha256: staged_input.sha256,
        });
        self.cached_inventory = Some(CachedStringInventory {
            path: source_path.to_owned(),
            input_sha256: staged_input.sha256,
            inventory: Arc::clone(&inventory),
        });
        Ok(inventory)
    }
}

#[derive(Debug)]
struct ListStringsInput {
    path: String,
    address_text: Option<String>,
    address: Option<u64>,
}

impl ListStringsInput {
    fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path_value = object.local_path("path");
        let address_value = match object.optional_string("address") {
            None => None,
            Some(None) => None,
            Some(Some(address_text)) => match normalize_address(&address_text) {
                Some(address) => Some((address_text, address)),
                None => {
                    object.push_issue(
                        InputIssue::new(["address"], InputIssueReason::InvalidFormat)
                            .with_expected("hexadecimal u64 address")
                            .with_message(
                                "Use a 0x-prefixed hexadecimal address that fits in 64 bits.",
                            ),
                    );
                    None
                }
            },
        };
        object.finish()?;
        match (path_value, address_value) {
            (Some(path_text), Some((address_text, address))) => Ok(Self {
                path: path_text,
                address_text: Some(address_text),
                address: Some(address),
            }),
            (Some(path_text), None) => Ok(Self {
                path: path_text,
                address_text: None,
                address: None,
            }),
            (None, _) => Err(Vec::new()),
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
struct SearchStringsInput {
    path: String,
    pattern: String,
    mode: SearchMode,
    case_sensitive: bool,
}

impl SearchStringsInput {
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
            Some(Some(pattern_text)) if pattern_text.is_empty() => {
                object.push_issue(InputIssue::new(["pattern"], InputIssueReason::OutOfRange));
                None
            }
            Some(Some(pattern_text)) => Some(pattern_text),
        };
        let mode = match object.optional_string("mode") {
            None | Some(None) => SearchMode::Literal,
            Some(Some(mode_text)) if mode_text == "literal" => SearchMode::Literal,
            Some(Some(mode_text)) if mode_text == "regex" => SearchMode::Regex,
            Some(Some(_invalid_mode)) => {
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

#[derive(Debug)]
enum StringSelection {
    All,
    Address(String),
    Search(Regex),
}

impl StringSelection {
    fn matches(&self, item: &NativeString) -> bool {
        match self {
            Self::All => true,
            Self::Address(address) => item.address == *address,
            Self::Search(regex) => regex.is_match(&item.value),
        }
    }
}

fn normalize_address(value: &str) -> Option<u64> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let significant_digits = digits.trim_start_matches('0');
    let canonical_digits = if significant_digits.is_empty() {
        "0"
    } else {
        significant_digits
    };
    if canonical_digits.len() > 16 {
        return None;
    }
    let address = canonical_digits.bytes().try_fold(0_u64, |value, byte| {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'f' => u64::from(byte - b'a' + 10),
            b'A'..=b'F' => u64::from(byte - b'A' + 10),
            _ => return None,
        };
        value.checked_mul(16)?.checked_add(digit)
    })?;
    Some(address)
}

fn build_matcher(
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
            SEARCH_STRINGS_OPERATION,
            [
                InputIssue::new(["pattern"], InputIssueReason::InvalidFormat)
                    .with_expected("valid regex")
                    .with_message(format!("The search pattern is not a valid regex: {error}")),
            ],
        )
    })
}

#[derive(Debug, Clone)]
struct CachedStringInventory {
    path: String,
    input_sha256: Sha256Digest,
    inventory: Arc<KunaStringInventory>,
}

#[derive(Debug)]
struct KunaStringInventory {
    items: Vec<NativeString>,
    sha256: Sha256Digest,
    bytes: u64,
    scanned: ScanScope,
    count: u64,
    input_sha256: Sha256Digest,
}

#[derive(Debug)]
struct ParsedStringInventory {
    items: Vec<NativeString>,
    scanned: ScanScope,
    count: u64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ScanScope {
    Sections,
    Segments,
}

impl ScanScope {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Sections => "sections",
            Self::Segments => "segments",
        }
    }
}

#[derive(Debug, Deserialize)]
struct KunaStringDocument {
    binary: String,
    encoding: String,
    min_length: u64,
    filter: Value,
    section: NullableString,
    termination: String,
    scanned: ScanScope,
    xrefs: bool,
    count: u64,
    strings: Vec<KunaStringRow>,
}

#[derive(Debug, Deserialize)]
struct KunaStringRow {
    address: u64,
    address_hex: String,
    text: String,
    length: u64,
    byte_length: u64,
    nul_terminated: bool,
    encoding: StringEncoding,
    section: NullableString,
    xrefs_count: u64,
    functions: Vec<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
enum StringEncoding {
    Ascii,
    Utf16,
    Utf8,
}

impl StringEncoding {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16 => "utf16",
            Self::Utf8 => "utf8",
        }
    }
}

#[derive(Debug)]
enum NullableString {
    Null,
    Text,
}

impl<'de> Deserialize<'de> for NullableString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct NullableStringVisitor;

        impl<'de> Visitor<'de> for NullableStringVisitor {
            type Value = NullableString;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string or null")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(NullableString::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(NullableString::Null)
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                String::deserialize(deserializer).map(|_text| NullableString::Text)
            }
        }

        deserializer.deserialize_option(NullableStringVisitor)
    }
}

fn parse_inventory(
    output_file: &mut File,
    expected_input: &str,
    operation: &str,
    signal: &CancellationSignal,
) -> Result<ParsedStringInventory, AnalysisError> {
    output_file.seek(SeekFrom::Start(0)).map_err(|error| {
        AnalysisError::artifact_operation(
            operation,
            ArtifactOperationReason::Io,
            Some(format!(
                "could not rewind the private Kuna output snapshot: {error}"
            )),
        )
    })?;
    let buffered = BufReader::new(output_file);
    let cancellable = CancellableReader {
        reader: buffered,
        signal,
    };
    let document = match serde_json::from_reader::<_, KunaStringDocument>(cancellable) {
        Ok(document) => document,
        Err(_error) if signal.is_cancelled() => return Err(AnalysisError::cancelled(operation)),
        Err(error) if error.classify() == serde_json::error::Category::Io => {
            return Err(AnalysisError::artifact_operation(
                operation,
                ArtifactOperationReason::Io,
                Some(format!(
                    "could not read the private Kuna output snapshot: {error}"
                )),
            ));
        }
        Err(error) => {
            return Err(AnalysisError::output(
                operation,
                format!("Kuna's string scan output is invalid: {error}"),
            ));
        }
    };
    if signal.is_cancelled() {
        return Err(AnalysisError::cancelled(operation));
    }
    let KunaStringDocument {
        binary,
        encoding,
        min_length,
        filter,
        section,
        termination,
        scanned,
        xrefs,
        count,
        strings,
    } = document;
    if binary != expected_input {
        return Err(AnalysisError::output(
            operation,
            "Kuna's string inventory names a different input.",
        ));
    }
    if !filter.is_null()
        || encoding != "all"
        || min_length != MINIMUM_STRING_LENGTH
        || !matches!(section, NullableString::Null)
        || termination != "any"
        || xrefs
    {
        return Err(AnalysisError::output(
            operation,
            "Kuna's string inventory does not describe the requested complete scan.",
        ));
    }
    if count > MAX_SAFE_INTEGER {
        return Err(AnalysisError::output(
            operation,
            "Kuna's string inventory count exceeds the safe JSON integer range.",
        ));
    }
    let actual_count = u64::try_from(strings.len()).map_err(|error| {
        AnalysisError::output(
            operation,
            format!("Kuna string row count is not representable: {error}"),
        )
    })?;
    if count != actual_count {
        return Err(AnalysisError::output(
            operation,
            "Kuna's string inventory count disagrees with its rows.",
        ));
    }
    let mut retained_bytes = 0_usize;
    let mut items = Vec::new();
    for row in strings {
        let item = validate_row(row, operation, &mut retained_bytes)?;
        items.try_reserve(1).map_err(|error| {
            AnalysisError::resource_constraint(
                operation,
                ResourceKind::Memory,
                format!("Could not retain more Kuna string rows: {error}"),
                None,
            )
        })?;
        items.push(item);
    }
    items.sort_by(|left, right| {
        compare_addresses(&left.address, &right.address)
            .then_with(|| left.string.encoding.cmp(&right.string.encoding))
    });
    for pair in items.windows(2) {
        if pair[0].address == pair[1].address && pair[0].string.encoding == pair[1].string.encoding
        {
            return Err(AnalysisError::output(
                operation,
                "Kuna's string inventory repeats an address and encoding identity.",
            ));
        }
    }

    Ok(ParsedStringInventory {
        items,
        scanned,
        count,
    })
}

fn validate_row(
    row: KunaStringRow,
    operation: &str,
    retained_bytes: &mut usize,
) -> Result<NativeString, AnalysisError> {
    let KunaStringRow {
        address,
        address_hex,
        text,
        length,
        byte_length,
        nul_terminated,
        encoding,
        section: _section,
        xrefs_count,
        functions,
    } = row;
    let canonical_address = format!("0x{address:x}");
    if address_hex != canonical_address {
        return Err(AnalysisError::output(
            operation,
            "Kuna string address disagrees with its hexadecimal identity.",
        ));
    }
    if xrefs_count != 0 || !functions.is_empty() {
        return Err(AnalysisError::output(
            operation,
            "Kuna returned string references despite the no-xrefs scan request.",
        ));
    }

    if text.contains('\0') {
        return Err(AnalysisError::output(
            operation,
            "Kuna string text contains an embedded NUL character.",
        ));
    }
    let character_count = u64::try_from(text.chars().count()).map_err(|error| {
        AnalysisError::output(
            operation,
            format!("Kuna string character count is not representable: {error}"),
        )
    })?;
    if character_count < MINIMUM_STRING_LENGTH || length != character_count {
        return Err(AnalysisError::output(
            operation,
            "Kuna string length contradicts its decoded text.",
        ));
    }
    if length > MAX_SAFE_INTEGER || byte_length > MAX_SAFE_INTEGER {
        return Err(AnalysisError::output(
            operation,
            "Kuna string lengths exceed the safe JSON integer range.",
        ));
    }
    let expected_byte_length = encoded_byte_length(&text, encoding, nul_terminated, operation)?;
    if byte_length != expected_byte_length {
        return Err(AnalysisError::output(
            operation,
            "Kuna string byte length or termination contradicts its encoded text.",
        ));
    }
    let row_charge = text
        .len()
        .checked_add(RETAINED_ROW_OVERHEAD_BYTES)
        .ok_or_else(|| {
            AnalysisError::resource_constraint(
                operation,
                ResourceKind::Memory,
                "Kuna string retention accounting overflowed.",
                None,
            )
        })?;
    let projected_bytes = retained_bytes.checked_add(row_charge).ok_or_else(|| {
        AnalysisError::resource_constraint(
            operation,
            ResourceKind::Memory,
            "Kuna string retention accounting overflowed.",
            None,
        )
    })?;
    if projected_bytes > MAX_RETAINED_INVENTORY_BYTES {
        return Err(AnalysisError::resource_constraint(
            operation,
            ResourceKind::Memory,
            format!(
                "Kuna string inventory exceeded the retained {}-byte safety budget.",
                MAX_RETAINED_INVENTORY_BYTES
            ),
            None,
        ));
    }
    *retained_bytes = projected_bytes;
    Ok(NativeString {
        address: canonical_address,
        value: text,
        string: NativeStringFacts {
            encoding: encoding.as_str().to_owned(),
            encoding_status: Some(NativeStringEncodingStatus::Observed),
            termination: if nul_terminated {
                NativeStringTermination::PresentOrNotRequired
            } else {
                NativeStringTermination::Missing
            },
            byte_length,
        },
    })
}

fn encoded_byte_length(
    text: &str,
    encoding: StringEncoding,
    nul_terminated: bool,
    operation: &str,
) -> Result<u64, AnalysisError> {
    let text_bytes = match encoding {
        StringEncoding::Ascii => {
            if !text.is_ascii() {
                return Err(AnalysisError::output(
                    operation,
                    "Kuna marked non-ASCII text as ASCII.",
                ));
            }
            u64::try_from(text.len()).map_err(|error| {
                AnalysisError::output(
                    operation,
                    format!("Kuna ASCII byte length is not representable: {error}"),
                )
            })?
        }
        StringEncoding::Utf8 => u64::try_from(text.len()).map_err(|error| {
            AnalysisError::output(
                operation,
                format!("Kuna UTF-8 byte length is not representable: {error}"),
            )
        })?,
        StringEncoding::Utf16 => {
            if text.chars().any(|character| u32::from(character) > 0xff) {
                return Err(AnalysisError::output(
                    operation,
                    "Kuna marked text outside its supported byte range as UTF-16.",
                ));
            }
            let code_units = u64::try_from(text.encode_utf16().count()).map_err(|error| {
                AnalysisError::output(
                    operation,
                    format!("Kuna UTF-16 unit count is not representable: {error}"),
                )
            })?;
            code_units.checked_mul(2).ok_or_else(|| {
                AnalysisError::output(operation, "Kuna UTF-16 byte length overflowed.")
            })?
        }
    };
    let terminator_bytes = if nul_terminated {
        match encoding {
            StringEncoding::Utf16 => 2,
            StringEncoding::Ascii | StringEncoding::Utf8 => 1,
        }
    } else {
        0
    };
    text_bytes.checked_add(terminator_bytes).ok_or_else(|| {
        AnalysisError::output(operation, "Kuna encoded string byte length overflowed.")
    })
}

fn compare_addresses(left: &str, right: &str) -> std::cmp::Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn read_stdout_preview(
    output_file: &mut NamedTempFile,
    output_bytes: u64,
    operation: &str,
) -> Result<Vec<u8>, AnalysisError> {
    output_file
        .as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(|error| {
            AnalysisError::artifact_operation(
                operation,
                ArtifactOperationReason::Io,
                Some(format!(
                    "could not rewind the private Kuna output snapshot: {error}"
                )),
            )
        })?;
    let preview_limit = u64::try_from(MAX_SCAN_STDOUT_DIAGNOSTIC_BYTES).map_err(|error| {
        AnalysisError::output(
            operation,
            format!("Kuna's stdout preview limit is not representable: {error}"),
        )
    })?;
    let preview_capacity = usize::try_from(output_bytes.min(preview_limit)).map_err(|error| {
        AnalysisError::output(
            operation,
            format!("Kuna's stdout preview length is not representable: {error}"),
        )
    })?;
    let mut preview = Vec::new();
    preview
        .try_reserve_exact(preview_capacity)
        .map_err(|error| {
            AnalysisError::resource_constraint(
                operation,
                ResourceKind::Memory,
                format!("Could not retain Kuna stdout diagnostics: {error}"),
                None,
            )
        })?;
    output_file
        .as_file_mut()
        .take(preview_limit)
        .read_to_end(&mut preview)
        .map_err(|error| {
            AnalysisError::artifact_operation(
                operation,
                ArtifactOperationReason::Io,
                Some(format!(
                    "could not read the private Kuna output snapshot: {error}"
                )),
            )
        })?;
    Ok(preview)
}

fn hash_output(
    output_file: &mut NamedTempFile,
    operation: &str,
    signal: &CancellationSignal,
) -> Result<Sha256Digest, AnalysisError> {
    output_file
        .as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(|error| {
            AnalysisError::artifact_operation(
                operation,
                ArtifactOperationReason::Io,
                Some(format!(
                    "could not rewind the private Kuna output snapshot: {error}"
                )),
            )
        })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 32 * 1024];
    loop {
        if signal.is_cancelled() {
            return Err(AnalysisError::cancelled(operation));
        }
        match output_file.as_file_mut().read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => hasher.update(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(AnalysisError::artifact_operation(
                    operation,
                    ArtifactOperationReason::Io,
                    Some(format!(
                        "could not hash the private Kuna output snapshot: {error}"
                    )),
                ));
            }
        }
    }
    Ok(Sha256Digest::finish(hasher))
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
                "Kuna string scan parsing was cancelled",
            ));
        }
        self.reader.read(buffer)
    }
}
