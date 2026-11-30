//! The tool catalog and the shared Evidence workflows behind each tool.
//!
//! Upstream reference: `upstream:src/contracts/native/binaryDiagnosticsToolContracts.ts`
//! for descriptions and input members, `upstream:src/contracts/toolEffects.ts`
//! for annotations and the target-content marker, and
//! `upstream:src/server/ToolResultDelivery.ts` for result shapes.

use rea_application::binary_diagnostics::{
    elf_notes::ElfNotesService, hardening::BinaryHardeningService,
    kernel_module::KernelModuleService,
};
use rea_application::go::binary::GoBinaryService;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::error::{AnalysisError, CallerLifetime};
use rea_domain::evidence::Evidence;
use rea_domain::json::{JsonLayout, to_json_string};
use rea_domain::native::binary_hardening::{
    DEFAULT_INSPECT_BINARY_HARDENING_FILE_BYTES, MAX_INSPECT_BINARY_HARDENING_FILE_BYTES,
};
use rea_domain::native::elf_notes::{
    DEFAULT_INSPECT_ELF_NOTE_ENTRIES, DEFAULT_INSPECT_ELF_NOTE_FILE_BYTES,
    MAX_INSPECT_ELF_NOTE_ENTRIES, MAX_INSPECT_ELF_NOTE_FILE_BYTES,
};
use rea_domain::native::kernel_module::{
    DEFAULT_INSPECT_KERNEL_MODULE_ENTRIES, DEFAULT_INSPECT_KERNEL_MODULE_FILE_BYTES,
    MAX_INSPECT_KERNEL_MODULE_ENTRIES, MAX_INSPECT_KERNEL_MODULE_FILE_BYTES,
};
use rea_native::GoBinaryProvider;
use rea_native::elf::{BinaryHardeningProvider, ElfNotesProvider, KernelModuleProvider};
use serde_json::{Value, json};

use crate::protocol::RpcError;

/// An advertised integer member and the range its workflow admits.
struct Budget {
    minimum: u64,
    maximum: u64,
    default: u64,
    description: &'static str,
}

/// One advertised tool. Each `run` is the shared workflow the CLI also runs.
struct Tool {
    name: &'static str,
    description: &'static str,
    path_description: &'static str,
    file_bytes: Option<Budget>,
    entries: Option<Budget>,
    architecture: bool,
    run: fn(Option<&Value>, &CancellationSignal) -> Result<Evidence, AnalysisError>,
}

const FILE_BYTES_DESCRIPTION: &str = "Maximum stable artifact bytes to read (default 64 MiB)";

const TOOLS: [Tool; 4] = [
    Tool {
        name: "inspect_elf_notes",
        description: "Inspect one explicit local ELF32/ELF64 image's PT_NOTE program headers and SHT_NOTE sections without executing it or opening a disassembler. Returns note-table file ranges, owners, types, descriptor SHA-256 and hex previews, plus GNU build-id, ABI-tag and gold-version fields and Linux CORE process, mapping, signal, and auxv notes when those descriptors match. A missing table is observed absence of those declarations, not proof the image never carried notes in another container. Reads a stable regular file; malformed ELF headers, truncated notes and exhausted budgets return no partial success. Portable on supported Node hosts; no debug package or catalog is required.",
        path_description: "Absolute filesystem path to an ELF image",
        file_bytes: Some(Budget {
            minimum: 64,
            maximum: MAX_INSPECT_ELF_NOTE_FILE_BYTES,
            default: DEFAULT_INSPECT_ELF_NOTE_FILE_BYTES,
            description: FILE_BYTES_DESCRIPTION,
        }),
        entries: Some(Budget {
            minimum: 1,
            maximum: MAX_INSPECT_ELF_NOTE_ENTRIES,
            default: DEFAULT_INSPECT_ELF_NOTE_ENTRIES,
            description: "Maximum note entries to examine across every table; exceeding the budget fails without partial success",
        }),
        architecture: false,
        run: run_elf_notes,
    },
    Tool {
        name: "inspect_kernel_module",
        description: "Inspect one explicit local ELF32/ELF64 ET_REL Linux kernel module without executing it or opening a disassembler. Returns ordered .modinfo key/value entries (duplicates preserved), __versions symbol CRCs, presence of .gnu.linkonce.this_module and __ksymtab sections, observed .init.text and .exit.text sizes, and an appended module signature trailer with its module_signature fields plus a PKCS#7 byte range and SHA-256. Does not execute the module, decode struct module, or validate certificates. A missing section is observed absence when section names are known, not proof the module never carried that metadata. Other ELF types are not applicable. gzip, xz, and zstd containers are unsupported and name external_decompression as the next probe; neither this tool nor extract_artifact decodes those codecs, so decompress with an external utility and inspect the result. Reads a stable regular file; malformed ELF headers and exhausted entry budgets return no partial success. Portable on supported Node hosts.",
        path_description: "Absolute filesystem path to an ELF kernel module or a compressed .ko container",
        file_bytes: Some(Budget {
            minimum: 64,
            maximum: MAX_INSPECT_KERNEL_MODULE_FILE_BYTES,
            default: DEFAULT_INSPECT_KERNEL_MODULE_FILE_BYTES,
            description: FILE_BYTES_DESCRIPTION,
        }),
        entries: Some(Budget {
            minimum: 1,
            maximum: MAX_INSPECT_KERNEL_MODULE_ENTRIES,
            default: DEFAULT_INSPECT_KERNEL_MODULE_ENTRIES,
            description: "Maximum .modinfo and __versions entries plus file-backed __ksymtab* sections to examine; exceeding the budget fails without partial success",
        }),
        architecture: false,
        run: run_kernel_module,
    },
    Tool {
        name: "inspect_binary_hardening",
        description: "Inspect one explicit local ELF32/ELF64 or PE32/PE32+ image without executing it or opening a disassembler. ELF results include ordered PIE, NX, RELRO, stack-protector, FORTIFY_SOURCE, CET, AArch64 BTI/PAC, RPATH, RUNPATH and section-table observations; PE results include DllCharacteristics, GuardFlags, certificate-directory and debug-directory observations. Rows include byte ranges and artifact SHA-256 Evidence. A missing import is not proof that protection is absent, and an undefined import does not establish complete coverage. Reads a stable regular file; malformed structures and exhausted structural limits return no partial success. Mach-O hardening is not yet ported.",
        path_description: "Absolute filesystem path to an ELF or PE image",
        file_bytes: Some(Budget {
            minimum: 64,
            maximum: MAX_INSPECT_BINARY_HARDENING_FILE_BYTES,
            default: DEFAULT_INSPECT_BINARY_HARDENING_FILE_BYTES,
            description: FILE_BYTES_DESCRIPTION,
        }),
        entries: None,
        architecture: false,
        run: run_binary_hardening,
    },
    Tool {
        name: "inspect_go_binary",
        description: "Inspect embedded Go compiler, module and build settings in one explicit local ELF, PE, thin Mach-O or caller-selected universal Mach-O slice. Reads stable bytes without installing Go, opening a disassembler, executing the target, writing temporary files or accessing the network. Preserves the original artifact identity and file-relative build-info ranges; absent metadata does not establish that the image is not Go.",
        path_description: "Absolute filesystem path to a Go executable or library",
        file_bytes: None,
        entries: None,
        architecture: true,
        run: run_go_binary,
    },
];

fn run_elf_notes(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
) -> Result<Evidence, AnalysisError> {
    ElfNotesService::new(ElfNotesProvider).inspect(arguments, signal)
}

fn run_kernel_module(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
) -> Result<Evidence, AnalysisError> {
    KernelModuleService::new(KernelModuleProvider).inspect(arguments, signal)
}

fn run_binary_hardening(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
) -> Result<Evidence, AnalysisError> {
    BinaryHardeningService::new(BinaryHardeningProvider).inspect(arguments, signal)
}

fn run_go_binary(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
) -> Result<Evidence, AnalysisError> {
    GoBinaryService::new(GoBinaryProvider).inspect(arguments, signal)
}

/// The `tools/list` entries, in catalog order.
pub fn catalog() -> Vec<Value> {
    TOOLS
        .iter()
        .map(|tool| {
            json!({
                "name": tool.name,
                "title": title(tool.name),
                "description": tool.description,
                "inputSchema": input_schema(tool),
                "annotations": annotations(),
            })
        })
        .collect()
}

/// Run the tool named by `tools/call` parameters. A workflow failure is a
/// successful JSON-RPC result with `isError`; only malformed parameters are
/// JSON-RPC errors.
pub fn call(params: Option<&Value>) -> Result<Value, RpcError> {
    let params = params
        .and_then(Value::as_object)
        .ok_or_else(|| RpcError::InvalidParams("tools/call requires an object".to_owned()))?;
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::InvalidParams("tools/call requires a string name".to_owned()))?;
    let tool = TOOLS
        .iter()
        .find(|tool| tool.name == name)
        .ok_or_else(|| RpcError::InvalidParams(format!("unknown tool: {name}")))?;
    let signal = CancellationSignal::new();
    let outcome = (tool.run)(params.get("arguments"), &signal).and_then(|evidence| {
        serde_json::to_value(&evidence)
            .map_err(|error| AnalysisError::evidence_integrity(error.to_string()))
    });
    Ok(match outcome {
        Ok(evidence) => tool_result(evidence, false),
        Err(error) => tool_result(
            json!({"error": error.project(CallerLifetime::Continuing).to_value()}),
            true,
        ),
    })
}

/// Inspect tools return target-derived text on success and on failure, so every
/// result carries upstream's untrusted-content marker.
fn tool_result(structured: Value, is_error: bool) -> Value {
    let text = to_json_string(&structured, JsonLayout::Compact);
    let mut result = json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
    });
    if is_error {
        result["isError"] = json!(true);
    }
    result["_meta"] = json!({
        "provenance": {"untrusted_content": true, "source": "analysis_target"},
    });
    result
}

fn input_schema(tool: &Tool) -> Value {
    let mut properties = serde_json::Map::new();
    properties.insert(
        "path".into(),
        json!({
            "type": "string",
            "minLength": 1,
            "pattern": "^[^\\x00]*$",
            "description": tool.path_description,
        }),
    );
    if let Some(file_bytes) = &tool.file_bytes {
        properties.insert("max_file_bytes".into(), budget_schema(file_bytes));
    }
    if tool.architecture {
        properties.insert(
            "architecture".into(),
            json!({
                "type": "string",
                "enum": ["x86", "x86_64", "arm", "arm64"],
                "description": "CPU family of the slice to read from a universal Mach-O; required for universal files and rejected for every other image",
            }),
        );
    }
    if let Some(entries) = &tool.entries {
        properties.insert("max_entries".into(), budget_schema(entries));
    }
    json!({
        "type": "object",
        "properties": properties,
        "required": ["path"],
        "additionalProperties": false,
    })
}

fn budget_schema(budget: &Budget) -> Value {
    json!({
        "type": "integer",
        "minimum": budget.minimum,
        "maximum": budget.maximum,
        "default": budget.default,
        "description": budget.description,
    })
}

/// Derived from the effects of Evidence tools: they record session state, do not
/// touch the target, and are repeatable.
fn annotations() -> Value {
    json!({
        "readOnlyHint": false,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false,
    })
}

/// Upstream's title rule: each underscore-separated word capitalized.
fn title(name: &str) -> String {
    name.split('_')
        .map(|word| {
            let mut characters = word.chars();
            characters
                .next()
                .map(|first| first.to_uppercase().chain(characters).collect::<String>())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" ")
}
