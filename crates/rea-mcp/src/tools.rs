//! The tool catalog and the shared Evidence workflows behind each tool.
//!
//! Upstream reference: `upstream:src/contracts/native/binaryDiagnosticsToolContracts.ts`
//! and `upstream:src/contracts/erlang/beamToolContracts.ts` for descriptions and
//! input members, `upstream:src/contracts/toolEffects.ts` for annotations and the
//! target-content marker, and `upstream:src/server/ToolResultDelivery.ts` for
//! result shapes.

use std::borrow::Cow;
use std::collections::HashMap;

use rea_application::binary_diagnostics::{
    apple_ips::AppleIpsService,
    byte_entropy::{
        ByteEntropyService, OPERATION as BYTE_ENTROPY_OPERATION, RetainedByteEntropySummary,
    },
    devicetree::DevicetreeService,
    electron_fuses::ElectronFuseService,
    elf_notes::ElfNotesService,
    hardening::BinaryHardeningService,
    kernel_module::KernelModuleService,
    native_exports::{
        NativeExportsService, OPERATION as NATIVE_EXPORTS_OPERATION, RetainedNativeExportsSummary,
        project_view as project_native_exports_view,
    },
    pe_certificates::PeCertificatesService,
    pe_imports::PeImportsService,
    pe_load_config::PeLoadConfigService,
    pe_resources::PeResourcesService,
};
use rea_application::erlang::beam::{
    BeamService, OPERATION as BEAM_OPERATION, RetainedBeamSummary,
    project_view as project_beam_view,
};
use rea_application::go::binary::{
    GoBinaryService, OPERATION as GO_BINARY_OPERATION, RetainedGoBinarySummary,
    project_view as project_go_view,
};
use rea_application::kuna::procedures::KunaProcedureService;
use rea_application::kuna::strings::KunaStringService;
use rea_application::rust::binary::RustBinaryService;
use rea_config::kuna_settings_from_environment;
use rea_domain::cancellation::CancellationSignal;
use rea_domain::erlang::beam::{
    DEFAULT_INSPECT_ERLANG_BEAM_ATOMS, DEFAULT_INSPECT_ERLANG_BEAM_CHUNKS,
    DEFAULT_INSPECT_ERLANG_BEAM_FILE_BYTES, MAX_INSPECT_ERLANG_BEAM_ATOMS,
    MAX_INSPECT_ERLANG_BEAM_CHUNKS, MAX_INSPECT_ERLANG_BEAM_FILE_BYTES,
    MIN_INSPECT_ERLANG_BEAM_ATOMS, MIN_INSPECT_ERLANG_BEAM_CHUNKS,
    MIN_INSPECT_ERLANG_BEAM_FILE_BYTES,
};
use rea_domain::erlang_beam_view::ErlangBeamView;
use rea_domain::error::{
    AnalysisError, CallerLifetime, ConfigurationSettingIssue as AnalysisConfigurationSettingIssue,
    InputIssue, InputIssueReason, ResourceKind,
};
use rea_domain::evidence::{Evidence, EvidenceId};
use rea_domain::firmware::devicetree::{
    DEFAULT_INSPECT_DEVICETREE_DEPTH, DEFAULT_INSPECT_DEVICETREE_FILE_BYTES,
    DEFAULT_INSPECT_DEVICETREE_NODES, DEFAULT_INSPECT_DEVICETREE_PROPERTIES,
    MAX_INSPECT_DEVICETREE_DEPTH, MAX_INSPECT_DEVICETREE_FILE_BYTES, MAX_INSPECT_DEVICETREE_NODES,
    MAX_INSPECT_DEVICETREE_PROPERTIES,
};
use rea_domain::json::{JsonLayout, MAX_SAFE_INTEGER, to_json_string};
use rea_domain::native::apple_ips::{
    DEFAULT_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES, MAX_INSPECT_APPLE_IPS_FILE_BYTES,
    MAX_INSPECT_APPLE_IPS_FRAMES, MAX_INSPECT_APPLE_IPS_IMAGES,
    MAX_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES, MAX_INSPECT_APPLE_IPS_REGISTERS,
    MAX_INSPECT_APPLE_IPS_THREADS,
};
use rea_domain::native::binary_hardening::{
    DEFAULT_INSPECT_BINARY_HARDENING_FILE_BYTES, MAX_INSPECT_BINARY_HARDENING_FILE_BYTES,
};
use rea_domain::native::byte_entropy::{
    DEFAULT_BYTE_ENTROPY_BLOCK_SIZE, MAX_BYTE_ENTROPY_BLOCK_SIZE, MIN_BYTE_ENTROPY_BLOCK_SIZE,
};
use rea_domain::native::elf_notes::{
    DEFAULT_INSPECT_ELF_NOTE_ENTRIES, DEFAULT_INSPECT_ELF_NOTE_FILE_BYTES,
    MAX_INSPECT_ELF_NOTE_ENTRIES, MAX_INSPECT_ELF_NOTE_FILE_BYTES,
};
use rea_domain::native::kernel_module::{
    DEFAULT_INSPECT_KERNEL_MODULE_ENTRIES, DEFAULT_INSPECT_KERNEL_MODULE_FILE_BYTES,
    MAX_INSPECT_KERNEL_MODULE_ENTRIES, MAX_INSPECT_KERNEL_MODULE_FILE_BYTES,
};
use rea_domain::native::native_exports::{
    DEFAULT_INSPECT_NATIVE_EXPORTS_FILE_BYTES, MAX_INSPECT_NATIVE_EXPORTS_FILE_BYTES,
};
use rea_domain::native::pe_certificates::{
    DEFAULT_INSPECT_PE_CERTIFICATE_ENTRIES, DEFAULT_INSPECT_PE_CERTIFICATE_FILE_BYTES,
    MAX_INSPECT_PE_CERTIFICATE_ENTRIES, MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES,
};
use rea_domain::native::pe_imports::{
    DEFAULT_INSPECT_PE_IMPORT_DLLS, DEFAULT_INSPECT_PE_IMPORT_FILE_BYTES,
    DEFAULT_INSPECT_PE_IMPORT_FUNCTIONS, MAX_INSPECT_PE_IMPORT_DLLS,
    MAX_INSPECT_PE_IMPORT_FILE_BYTES, MAX_INSPECT_PE_IMPORT_FUNCTIONS,
    MIN_INSPECT_PE_IMPORT_FILE_BYTES,
};
use rea_domain::native::pe_load_config::{
    DEFAULT_INSPECT_PE_LOAD_CONFIG_CALLBACKS, DEFAULT_INSPECT_PE_LOAD_CONFIG_FILE_BYTES,
    MAX_INSPECT_PE_LOAD_CONFIG_CALLBACKS, MAX_INSPECT_PE_LOAD_CONFIG_FILE_BYTES,
};
use rea_domain::native::pe_resources::{
    DEFAULT_INSPECT_PE_DIRECTORY_ENTRIES, DEFAULT_INSPECT_PE_FILE_BYTES,
    MAX_INSPECT_PE_DIRECTORY_ENTRIES, MAX_INSPECT_PE_FILE_BYTES,
};
use rea_domain::native_exports_view::NativeExportsView;
use rea_native::ElectronFuseProvider;
use rea_native::GoBinaryProvider;
use rea_native::NativeExportsProvider;
use rea_native::RustBinaryProvider;
use rea_native::apple_ips::AppleIpsProvider;
use rea_native::byte_entropy::ByteEntropyProvider;
use rea_native::devicetree::DevicetreeProvider;
use rea_native::elf::{BinaryHardeningProvider, ElfNotesProvider, KernelModuleProvider};
use rea_native::erlang::BeamProvider;
use rea_native::pe::{
    PeCertificatesProvider, PeImportsProvider, PeLoadConfigProvider, PeResourcesProvider,
};
use serde_json::{Map, Value, json};

use crate::protocol::RpcError;

/// An advertised integer member and the range its workflow admits.
struct IntegerMember {
    minimum: u64,
    maximum: u64,
    /// `None` for a member the caller may omit without a default value.
    default: Option<u64>,
    description: &'static str,
}

/// One advertised tool. Each `run` is the shared workflow the CLI also runs.
struct Tool {
    name: &'static str,
    description: &'static str,
    path_description: &'static str,
    /// Integer members in catalog order, keyed by their JSON name.
    integers: &'static [(&'static str, IntegerMember)],
    architecture: bool,
    run: fn(
        Option<&Value>,
        &CancellationSignal,
        &mut ToolSession,
    ) -> Result<Evidence, AnalysisError>,
}

struct RetainedByteEntropyEvidence {
    parent: Evidence,
    view: Evidence,
}

/// State retained across the requests handled by one MCP stdio session.
#[derive(Default)]
pub(crate) struct ToolSession {
    byte_entropy_evidence: HashMap<EvidenceId, RetainedByteEntropyEvidence>,
    native_exports_evidence: HashMap<EvidenceId, Evidence>,
    beam_evidence: HashMap<EvidenceId, Evidence>,
    go_evidence: HashMap<EvidenceId, Evidence>,
    kuna_procedures: Option<KunaProcedureService>,
    kuna_strings: Option<KunaStringService>,
}

impl ToolSession {
    fn ensure_byte_entropy_capacity(&self) -> Result<(), AnalysisError> {
        check_capacity(
            &self.byte_entropy_evidence,
            None,
            BYTE_ENTROPY_OPERATION,
            "byte-entropy",
        )
    }

    fn ensure_go_capacity(&self) -> Result<(), AnalysisError> {
        check_capacity(&self.go_evidence, None, GO_BINARY_OPERATION, "Go")
    }

    fn retain_go(&mut self, retained: RetainedGoBinarySummary) -> Result<Evidence, AnalysisError> {
        let evidence_id = retained.parent.evidence_id;
        check_capacity(
            &self.go_evidence,
            Some(evidence_id),
            GO_BINARY_OPERATION,
            "Go",
        )?;
        self.go_evidence.insert(evidence_id, retained.parent);
        Ok(retained.view)
    }

    fn ensure_beam_capacity(&self) -> Result<(), AnalysisError> {
        check_capacity(&self.beam_evidence, None, BEAM_OPERATION, "BEAM")
    }

    fn retain_beam(&mut self, retained: RetainedBeamSummary) -> Result<Evidence, AnalysisError> {
        let evidence_id = retained.parent.evidence_id;
        check_capacity(
            &self.beam_evidence,
            Some(evidence_id),
            BEAM_OPERATION,
            "BEAM",
        )?;
        self.beam_evidence.insert(evidence_id, retained.parent);
        Ok(retained.view)
    }

    fn ensure_native_exports_capacity(&self) -> Result<(), AnalysisError> {
        check_capacity(
            &self.native_exports_evidence,
            None,
            NATIVE_EXPORTS_OPERATION,
            "native-exports",
        )
    }

    fn retain_native_exports(
        &mut self,
        retained: RetainedNativeExportsSummary,
    ) -> Result<Evidence, AnalysisError> {
        let evidence_id = retained.parent.evidence_id;
        check_capacity(
            &self.native_exports_evidence,
            Some(evidence_id),
            NATIVE_EXPORTS_OPERATION,
            "native-exports",
        )?;
        self.native_exports_evidence
            .insert(evidence_id, retained.parent);
        Ok(retained.view)
    }

    fn retain_byte_entropy(
        &mut self,
        retained: RetainedByteEntropySummary,
    ) -> Result<Evidence, AnalysisError> {
        let evidence_id = retained.parent.evidence_id;
        check_capacity(
            &self.byte_entropy_evidence,
            Some(evidence_id),
            BYTE_ENTROPY_OPERATION,
            "byte-entropy",
        )?;
        let view = retained.view.clone();
        self.byte_entropy_evidence.insert(
            evidence_id,
            RetainedByteEntropyEvidence {
                parent: retained.parent,
                view: retained.view,
            },
        );
        Ok(view)
    }

    fn kuna_procedure_service(&mut self) -> Result<&mut KunaProcedureService, AnalysisError> {
        if self.kuna_procedures.is_none() {
            let settings = kuna_settings_from_environment().map_err(kuna_configuration_error)?;
            self.kuna_procedures = Some(KunaProcedureService::new(settings));
        }
        self.kuna_procedures.as_mut().ok_or_else(|| {
            AnalysisError::evidence_integrity("Kuna procedure service initialization failed.")
        })
    }

    fn kuna_string_service(&mut self) -> Result<&mut KunaStringService, AnalysisError> {
        if self.kuna_strings.is_none() {
            let settings = kuna_settings_from_environment().map_err(kuna_configuration_error)?;
            self.kuna_strings = Some(KunaStringService::new(settings));
        }
        self.kuna_strings.as_mut().ok_or_else(|| {
            AnalysisError::evidence_integrity("Kuna string service initialization failed.")
        })
    }
}

fn kuna_configuration_error(error: rea_config::ConfigurationError) -> AnalysisError {
    let settings = error
        .settings
        .into_iter()
        .map(|issue| AnalysisConfigurationSettingIssue {
            setting: issue.setting,
            constraint: issue.constraint,
        });
    AnalysisError::configuration(error.message, settings)
}

const FILE_BYTES_DESCRIPTION: &str = "Maximum stable artifact bytes to read (default 64 MiB)";
const MAX_RETAINED_PARENTS: usize = 8;

/// Refuse a new distinct parent once the session retains `MAX_RETAINED_PARENTS` of this family.
fn check_capacity<T>(
    retained: &HashMap<EvidenceId, T>,
    evidence_id: Option<EvidenceId>,
    operation: &str,
    label: &str,
) -> Result<(), AnalysisError> {
    let known = evidence_id.is_some_and(|id| retained.contains_key(&id));
    if known || retained.len() < MAX_RETAINED_PARENTS {
        return Ok(());
    }
    Err(AnalysisError::resource_constraint(
        operation,
        ResourceKind::Capacity,
        format!(
            "The MCP session already retains {MAX_RETAINED_PARENTS} {label} parent reports. Start a new session or request complete detail."
        ),
        None,
    ))
}

const TOOLS: [Tool; 20] = [
    Tool {
        name: "inspect_elf_notes",
        description: "Inspect one explicit local ELF32/ELF64 image's PT_NOTE program headers and SHT_NOTE sections without executing it or opening a disassembler. Returns note-table file ranges, owners, types, descriptor SHA-256 and hex previews, plus GNU build-id, ABI-tag and gold-version fields and Linux CORE process, mapping, signal, and auxv notes when those descriptors match. A missing table is observed absence of those declarations, not proof the image never carried notes in another container. Reads a stable regular file; malformed ELF headers, truncated notes and exhausted budgets return no partial success. Portable on supported Node hosts; no debug package or catalog is required.",
        path_description: "Absolute filesystem path to an ELF image",
        integers: &[
            (
                "max_file_bytes",
                IntegerMember {
                    minimum: 64,
                    maximum: MAX_INSPECT_ELF_NOTE_FILE_BYTES,
                    default: Some(DEFAULT_INSPECT_ELF_NOTE_FILE_BYTES),
                    description: FILE_BYTES_DESCRIPTION,
                },
            ),
            (
                "max_entries",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_ELF_NOTE_ENTRIES,
                    default: Some(DEFAULT_INSPECT_ELF_NOTE_ENTRIES),
                    description: "Maximum note entries to examine across every table; exceeding the budget fails without partial success",
                },
            ),
        ],
        architecture: false,
        run: run_elf_notes,
    },
    Tool {
        name: "inspect_apple_ips",
        description: "Inspect one explicit local Apple .ips crash report without executing a target, launching atos, or opening a disassembler. Parses the first-line metadata object and, when bug_type is the string 309, the crash body: process identity, exception and termination facts, threads, usedImages, lossless integer registers, and deterministic classification from documented SIGKILL, EXC_GUARD, pointer-authentication and dyld strings. Other bug_type values, including 288 stackshots, return no crash result. A missing or truncated body fails without partial success. Opened Mach-O and dSYM UUID joins remain unobserved. Portable on supported Rust hosts; no Xcode or pwntools required.",
        path_description: "Absolute filesystem path to an Apple .ips crash report",
        integers: &[
            (
                "max_file_bytes",
                IntegerMember {
                    minimum: 2,
                    maximum: MAX_INSPECT_APPLE_IPS_FILE_BYTES,
                    default: Some(1_048_576),
                    description: "Maximum stable artifact bytes to read (default 1 MiB)",
                },
            ),
            (
                "max_threads",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_APPLE_IPS_THREADS,
                    default: Some(256),
                    description: "Maximum threads to examine; exceeding the budget fails without partial success",
                },
            ),
            (
                "max_frames",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_APPLE_IPS_FRAMES,
                    default: Some(8192),
                    description: "Maximum frames across every thread; exceeding the budget fails without partial success",
                },
            ),
            (
                "max_images",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_APPLE_IPS_IMAGES,
                    default: Some(1024),
                    description: "Maximum usedImages rows to examine; exceeding the budget fails without partial success",
                },
            ),
            (
                "max_registers",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_APPLE_IPS_REGISTERS,
                    default: Some(16_384),
                    description: "Maximum threadState register slots across every thread; exceeding the budget fails without partial success",
                },
            ),
            (
                "max_integer_text_bytes",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES,
                    default: Some(DEFAULT_INSPECT_APPLE_IPS_INTEGER_TEXT_BYTES),
                    description: "Maximum retained integer text in UTF-16 bytes (default 8 MiB)",
                },
            ),
        ],
        architecture: false,
        run: run_apple_ips,
    },
    Tool {
        name: "inspect_kernel_module",
        description: "Inspect one explicit local ELF32/ELF64 ET_REL Linux kernel module without executing it or opening a disassembler. Returns ordered .modinfo key/value entries (duplicates preserved), __versions symbol CRCs, presence of .gnu.linkonce.this_module and __ksymtab sections, observed .init.text and .exit.text sizes, and an appended module signature trailer with its module_signature fields plus a PKCS#7 byte range and SHA-256. Does not execute the module, decode struct module, or validate certificates. A missing section is observed absence when section names are known, not proof the module never carried that metadata. Other ELF types are not applicable. gzip, xz, and zstd containers are unsupported and name external_decompression as the next probe; neither this tool nor extract_artifact decodes those codecs, so decompress with an external utility and inspect the result. Reads a stable regular file; malformed ELF headers and exhausted entry budgets return no partial success. Portable on supported Node hosts.",
        path_description: "Absolute filesystem path to an ELF kernel module or a compressed .ko container",
        integers: &[
            (
                "max_file_bytes",
                IntegerMember {
                    minimum: 64,
                    maximum: MAX_INSPECT_KERNEL_MODULE_FILE_BYTES,
                    default: Some(DEFAULT_INSPECT_KERNEL_MODULE_FILE_BYTES),
                    description: FILE_BYTES_DESCRIPTION,
                },
            ),
            (
                "max_entries",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_KERNEL_MODULE_ENTRIES,
                    default: Some(DEFAULT_INSPECT_KERNEL_MODULE_ENTRIES),
                    description: "Maximum .modinfo and __versions entries plus file-backed __ksymtab* sections to examine; exceeding the budget fails without partial success",
                },
            ),
        ],
        architecture: false,
        run: run_kernel_module,
    },
    Tool {
        name: "inspect_binary_hardening",
        description: "Inspect one explicit local ELF32/ELF64 or PE32/PE32+ image without executing it or opening a disassembler. ELF results include ordered PIE, NX, RELRO, stack-protector, FORTIFY_SOURCE, CET, AArch64 BTI/PAC, RPATH, RUNPATH and section-table observations; PE results include DllCharacteristics, GuardFlags, certificate-directory and debug-directory observations. Rows include byte ranges and artifact SHA-256 Evidence. A missing import is not proof that protection is absent, and an undefined import does not establish complete coverage. Reads a stable regular file; malformed structures and exhausted structural limits return no partial success. Mach-O hardening is not yet ported.",
        path_description: "Absolute filesystem path to an ELF or PE image",
        integers: &[(
            "max_file_bytes",
            IntegerMember {
                minimum: 64,
                maximum: MAX_INSPECT_BINARY_HARDENING_FILE_BYTES,
                default: Some(DEFAULT_INSPECT_BINARY_HARDENING_FILE_BYTES),
                description: FILE_BYTES_DESCRIPTION,
            },
        )],
        architecture: false,
        run: run_binary_hardening,
    },
    Tool {
        name: "inspect_byte_entropy",
        description: "Inspect Shannon byte entropy for one explicit local file offline, without execution, extraction or external tools. Complete detail returns file-wide SHA-256 and entropy, fixed-block entropy for an optional offset/length window, and adjacent high (>=7.2) and low (<=1.0) runs with exact file offsets. Summary detail returns the ten longest runs and retains the complete parent Evidence for same-session inspect_analysis_view calls. The session retains at most eight distinct byte-entropy parents. Block size is a power of two from 256 to 65536 (default 4096); the selected window is limited to 32,768 blocks. Entropy cannot distinguish compression from encryption. The entire file is read even for a window.",
        path_description: "Absolute filesystem path to the file",
        integers: &[
            (
                "block_size",
                IntegerMember {
                    minimum: MIN_BYTE_ENTROPY_BLOCK_SIZE,
                    maximum: MAX_BYTE_ENTROPY_BLOCK_SIZE,
                    default: Some(DEFAULT_BYTE_ENTROPY_BLOCK_SIZE),
                    description: "Bytes per block within the selected window; must be a power of two",
                },
            ),
            (
                "offset",
                IntegerMember {
                    minimum: 0,
                    maximum: MAX_SAFE_INTEGER,
                    default: Some(0),
                    description: "First byte of the selected window",
                },
            ),
            (
                "length",
                IntegerMember {
                    minimum: 0,
                    maximum: MAX_SAFE_INTEGER,
                    default: None,
                    description: "Bytes in the selected window; omit to read through the end of the file",
                },
            ),
        ],
        architecture: false,
        run: run_byte_entropy,
    },
    Tool {
        name: "inspect_analysis_view",
        description: "Project a view of Evidence retained during this MCP session by inspect_byte_entropy, inspect_native_exports, inspect_erlang_beam or inspect_go_binary with detail: summary. Go sources support summary and paged dependencies or settings with exact paths or keys, indices and fields; runtime dependency coverage remains unknown. Byte-entropy sources support the summary view. Native-exports sources support the summary view and paged exports or issues views selected by offset, limit, indices, and for exports also names and fields; no-match pages do not prove absence when coverage is incomplete. BEAM sources also support paged atoms, exports, imports, lambdas and chunks selected by names, indices and fields; imports additionally support modules. Other analysis-view source and selector families remain unavailable.",
        path_description: "",
        integers: &[],
        architecture: false,
        run: run_analysis_view,
    },
    Tool {
        name: "inspect_erlang_beam",
        description: "Inspect one explicit local Erlang BEAM IFF container without executing bytecode or installing Erlang. Returns form/chunk byte ranges and payload SHA-256, atoms, export/import/lambda tables with resolved atom names, and the Code header. Complete detail returns all rows; summary detail retains the complete parent for same-session summary and BEAM table views, with an optional initial view selector. The session retains at most eight BEAM parents. Reads a stable regular file; malformed or truncated input and exhausted parser budgets return no partial success. No BEAM emulator is required.",
        path_description: "Absolute filesystem path to a BEAM file",
        integers: &[
            (
                "max_file_bytes",
                IntegerMember {
                    minimum: MIN_INSPECT_ERLANG_BEAM_FILE_BYTES,
                    maximum: MAX_INSPECT_ERLANG_BEAM_FILE_BYTES,
                    default: Some(DEFAULT_INSPECT_ERLANG_BEAM_FILE_BYTES),
                    description: FILE_BYTES_DESCRIPTION,
                },
            ),
            (
                "max_chunks",
                IntegerMember {
                    minimum: MIN_INSPECT_ERLANG_BEAM_CHUNKS,
                    maximum: MAX_INSPECT_ERLANG_BEAM_CHUNKS,
                    default: Some(DEFAULT_INSPECT_ERLANG_BEAM_CHUNKS),
                    description: "Maximum IFF chunks to examine; exceeding the budget fails without partial success",
                },
            ),
            (
                "max_atoms",
                IntegerMember {
                    minimum: MIN_INSPECT_ERLANG_BEAM_ATOMS,
                    maximum: MAX_INSPECT_ERLANG_BEAM_ATOMS,
                    default: Some(DEFAULT_INSPECT_ERLANG_BEAM_ATOMS),
                    description: "Maximum atom-table entries to decode; exceeding the budget fails without partial success",
                },
            ),
        ],
        architecture: false,
        run: run_erlang_beam,
    },
    Tool {
        name: "inspect_pe_imports",
        description: "Inspect one explicit local PE32/PE32+ image's IMAGE_DIRECTORY_ENTRY_IMPORT and delay-load tables without executing it or opening a disassembler. Returns DLL names, named and ordinal functions, ILT/IAT RVAs, delay-load descriptors, and the pefile import hash of the standard import table, withheld with a reason when that table is partial or pefile would hash a different row sequence. A missing import directory is observed absence of that table, not proof the image never imported APIs through another table or overlay. Bound snapshots, loaded IAT contents and export-forward resolution remain unobserved. Reads a stable regular file; malformed PE headers and exhausted DLL or function budgets return no partial success. Unreadable names or thunks and descriptors missing a required table are reported as partial coverage with issues. Complete output only; summary detail is not available.",
        path_description: "Absolute filesystem path to a PE32/PE32+ image",
        integers: &[
            (
                "max_file_bytes",
                IntegerMember {
                    minimum: MIN_INSPECT_PE_IMPORT_FILE_BYTES,
                    maximum: MAX_INSPECT_PE_IMPORT_FILE_BYTES,
                    default: Some(DEFAULT_INSPECT_PE_IMPORT_FILE_BYTES),
                    description: FILE_BYTES_DESCRIPTION,
                },
            ),
            (
                "max_dlls",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_PE_IMPORT_DLLS,
                    default: Some(DEFAULT_INSPECT_PE_IMPORT_DLLS),
                    description: "Maximum import and delay-load descriptors to examine; exceeding the budget fails without partial success",
                },
            ),
            (
                "max_functions",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_PE_IMPORT_FUNCTIONS,
                    default: Some(DEFAULT_INSPECT_PE_IMPORT_FUNCTIONS),
                    description: "Maximum imported functions to examine across every table; exceeding the budget fails without partial success",
                },
            ),
        ],
        architecture: false,
        run: run_pe_imports,
    },
    Tool {
        name: "inspect_pe_load_config",
        description: "Inspect one explicit local PE32/PE32+ image's TLS callbacks and sized load configuration without executing it or opening a disassembler. Returns callback VA/RVA/file offsets and sections, security cookie, SafeSEH for PE32, CFG flags and table pointers/counts, EH continuation and XFG fields. GuardFlags-derived mitigation claims are labeled inferred, not verified observations. Missing TLS or load-config directories are reported as null. Reads a stable regular file; malformed structures and exhausted callback budgets fail without partial success. Complete output only; summary detail and retained views are not available.",
        path_description: "Absolute filesystem path to a PE32/PE32+ image",
        integers: &[
            (
                "max_file_bytes",
                IntegerMember {
                    minimum: 64,
                    maximum: MAX_INSPECT_PE_LOAD_CONFIG_FILE_BYTES,
                    default: Some(DEFAULT_INSPECT_PE_LOAD_CONFIG_FILE_BYTES),
                    description: FILE_BYTES_DESCRIPTION,
                },
            ),
            (
                "max_callbacks",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_PE_LOAD_CONFIG_CALLBACKS,
                    default: Some(DEFAULT_INSPECT_PE_LOAD_CONFIG_CALLBACKS),
                    description: "Maximum non-null TLS callbacks to examine; exceeding the budget fails without partial success",
                },
            ),
        ],
        architecture: false,
        run: run_pe_load_config,
    },
    Tool {
        name: "inspect_pe_resources",
        description: "Inspect one explicit local PE32/PE32+ image's complete bounded type/name/language resource tree without executing it or opening a disassembler. Returns numeric IDs versus original UTF-16 names, directory identity paths including empty branches, directory/data-entry file locations, payload RVA/file ranges, complete SHA-256 hashes and static RT_GROUP_ICON image-resource candidates. Language fallback, image decoding and actual shell/window loading remain unobserved. Reads a stable regular file; malformed or ambiguous mappings, non-identical overlapping ranges and exhausted budgets return no partial success. Complete output only.",
        path_description: "Absolute filesystem path to a PE32/PE32+ image",
        integers: &[
            (
                "max_file_bytes",
                IntegerMember {
                    minimum: 64,
                    maximum: MAX_INSPECT_PE_FILE_BYTES,
                    default: Some(DEFAULT_INSPECT_PE_FILE_BYTES),
                    description: FILE_BYTES_DESCRIPTION,
                },
            ),
            (
                "max_entries",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_PE_DIRECTORY_ENTRIES,
                    default: Some(DEFAULT_INSPECT_PE_DIRECTORY_ENTRIES),
                    description: "Maximum resource directory entries to examine; exceeding the budget fails without partial success",
                },
            ),
        ],
        architecture: false,
        run: run_pe_resources,
    },
    Tool {
        name: "inspect_pe_certificates",
        description: "Inspect one explicit local PE32/PE32+ image's IMAGE_DIRECTORY_ENTRY_SECURITY table without executing it, verifying signatures or opening a disassembler. Returns WIN_CERTIFICATE file ranges, types and payload SHA-256, plus structurally decoded PKCS#7 signedData digest algorithms, embedded X.509 serial/issuer/subject/validity fields and signer identifiers, including a subject key identifier, when type 2 is present. A missing directory is observed absence of that table, not proof the image is unsigned in every catalog or overlay sense. Authenticode digest coverage, chain validity and timestamp trust remain unobserved. Reads a stable regular file; malformed PE headers, truncated WIN_CERTIFICATE entries, X.509 certificates missing subjectPublicKeyInfo or signatureValue, and non-signedData PKCS#7 return no partial success. Complete output only.",
        path_description: "Absolute filesystem path to a PE32/PE32+ image",
        integers: &[
            (
                "max_file_bytes",
                IntegerMember {
                    minimum: 64,
                    maximum: MAX_INSPECT_PE_CERTIFICATE_FILE_BYTES,
                    default: Some(DEFAULT_INSPECT_PE_CERTIFICATE_FILE_BYTES),
                    description: FILE_BYTES_DESCRIPTION,
                },
            ),
            (
                "max_entries",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_PE_CERTIFICATE_ENTRIES,
                    default: Some(DEFAULT_INSPECT_PE_CERTIFICATE_ENTRIES),
                    description: "Maximum WIN_CERTIFICATE entries to examine; exceeding the budget fails without partial success",
                },
            ),
        ],
        architecture: false,
        run: run_pe_certificates,
    },
    Tool {
        name: "inspect_native_exports",
        description: "Inspect one explicit local PE or ELF image's export table without executing it or opening an engine. Returns PE names, ordinals, addresses and forwarders or ELF defined dynamic symbols and versions. Coverage can be partial or unsupported; an empty complete inventory means no exports were declared. Mach-O exports use inspect_macho. Complete detail returns all rows inline. Summary detail returns counts and coverage and retains the complete parent Evidence for same-session inspect_analysis_view summary or native-exports pages. The session retains at most eight distinct native-exports parents.",
        path_description: "Absolute filesystem path to a PE or ELF image",
        integers: &[(
            "max_file_bytes",
            IntegerMember {
                minimum: 64,
                maximum: MAX_INSPECT_NATIVE_EXPORTS_FILE_BYTES,
                default: Some(DEFAULT_INSPECT_NATIVE_EXPORTS_FILE_BYTES),
                description: "Maximum stable artifact bytes to read (default 256 MiB)",
            },
        )],
        architecture: false,
        run: run_native_exports,
    },
    Tool {
        name: "inspect_electron_fuses",
        description: "Inspect one explicit local Electron executable, Electron Framework binary, or macOS .app bundle without executing or modifying it. Returns the complete SHA-256, file-absolute sentinel offsets, per-slice fuse bytes, version-1 implications, and limitations. Reads at most 1 GiB using 256 KiB search windows and retains at most 32 sentinels per slice. Windows path semantics are unsupported.",
        path_description: "Absolute filesystem path to an Electron executable, Electron Framework binary, or macOS .app bundle",
        integers: &[],
        architecture: false,
        run: run_electron_fuses,
    },
    Tool {
        name: "inspect_go_binary",
        description: "Inspect embedded Go compiler, module and build settings in one explicit local ELF, PE, thin Mach-O or caller-selected universal Mach-O slice. Reads stable bytes without installing Go, opening a disassembler, executing the target, writing temporary files or accessing the network. Preserves the original artifact identity and file-relative build-info ranges; absent metadata does not establish that the image is not Go. Summary detail retains the complete parent for same-session summary and Go dependency or setting pages; at most eight Go parents are retained.",
        path_description: "Absolute filesystem path to a Go executable or library",
        integers: &[],
        architecture: true,
        run: run_go_binary,
    },
    Tool {
        name: "inspect_rust_binary",
        description: "Inspect cargo-auditable dependency metadata and inferred rustc commit paths in one explicit local ELF, PE, thin Mach-O or caller-selected universal Mach-O slice. Reads a stable artifact without executing it, opening a disassembler, writing temporary files or accessing the network. Returns the original artifact identity and file-relative metadata ranges; a missing dependency section is not proof that the binary has no dependencies. This adapter currently accepts path and architecture only.",
        path_description: "Absolute filesystem path to a Rust executable or library",
        integers: &[],
        architecture: true,
        run: run_rust_binary,
    },
    Tool {
        name: "inspect_devicetree",
        description: "Inspect one explicit local flattened devicetree blob (FDT v16/v17) without executing it or using external tools. Returns the validated header, memory reservations, flat node/property tree with bounded raw hex, derived standard strings and cells, parent-sized reg tuples, aliases, and selected single-cell phandle references with unresolved targets. Binding-specific arrays, overlays and runtime hardware remain unknown. Malformed structure or exhausted named budgets returns no partial success. Complete output only.",
        path_description: "Absolute filesystem path to a flattened FDT v16/v17 blob",
        integers: &[
            (
                "max_file_bytes",
                IntegerMember {
                    minimum: 40,
                    maximum: MAX_INSPECT_DEVICETREE_FILE_BYTES,
                    default: Some(DEFAULT_INSPECT_DEVICETREE_FILE_BYTES),
                    description: "Maximum stable artifact bytes to read (default 4 MiB)",
                },
            ),
            (
                "max_nodes",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_DEVICETREE_NODES,
                    default: Some(DEFAULT_INSPECT_DEVICETREE_NODES),
                    description: "Maximum FDT nodes to examine; exceeding the budget fails without partial success",
                },
            ),
            (
                "max_properties",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_DEVICETREE_PROPERTIES,
                    default: Some(DEFAULT_INSPECT_DEVICETREE_PROPERTIES),
                    description: "Maximum FDT properties and memory reservations to examine; exceeding the budget fails without partial success",
                },
            ),
            (
                "max_depth",
                IntegerMember {
                    minimum: 1,
                    maximum: MAX_INSPECT_DEVICETREE_DEPTH,
                    default: Some(DEFAULT_INSPECT_DEVICETREE_DEPTH),
                    description: "Maximum nested FDT nodes; exceeding the budget fails without partial success",
                },
            ),
        ],
        architecture: false,
        run: run_devicetree,
    },
    Tool {
        name: "list_strings",
        description: "List Kuna's complete bounded string inventory for one explicit local binary. Scans all encodings at a minimum length of five, including unterminated strings, without computing references. Optional address selects one exact hexadecimal u64 address. The inventory is cached for the MCP session while the stable input digest remains unchanged; an empty inventory does not prove that text is absent.",
        path_description: "Absolute filesystem path to a binary analyzed by the caller-supplied Kuna executable",
        integers: &[],
        architecture: false,
        run: run_list_strings,
    },
    Tool {
        name: "search_strings",
        description: "Search Kuna's complete bounded string inventory with literal or Unicode regex matching. Literal matching is the default; matching is case-insensitive unless case_sensitive is true. The inventory is cached for the MCP session while the stable input digest remains unchanged. Regexes use Rust's bounded-time regex engine.",
        path_description: "Absolute filesystem path to a binary analyzed by the caller-supplied Kuna executable",
        integers: &[],
        architecture: false,
        run: run_search_strings,
    },
    Tool {
        name: "list_procedures",
        description: "List Kuna's complete bounded callable inventory from `kuna functions --json`. Each row keeps the reported address and primary name; aliases are used for procedure search and are not emitted as separate entries. Imports remain included. The inventory is cached for the MCP session while the stable input digest remains unchanged.",
        path_description: "Absolute filesystem path to a binary analyzed by the caller-supplied Kuna executable",
        integers: &[],
        architecture: false,
        run: run_list_procedures,
    },
    Tool {
        name: "search_procedures",
        description: "Search Kuna's complete bounded callable inventory by primary name or alias using literal matching by default or Unicode regex when requested. Matching is case-insensitive unless case_sensitive is true. Each entry appears once under its primary name; matched_aliases lists matching secondary names. The inventory is cached for the MCP session while the stable input digest remains unchanged.",
        path_description: "Absolute filesystem path to a binary analyzed by the caller-supplied Kuna executable",
        integers: &[],
        architecture: false,
        run: run_search_procedures,
    },
];

fn run_elf_notes(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    ElfNotesService::new(ElfNotesProvider).inspect(arguments, signal)
}

fn run_devicetree(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    DevicetreeService::new(DevicetreeProvider).inspect(arguments, signal)
}

fn run_apple_ips(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    AppleIpsService::new(AppleIpsProvider).inspect(arguments, signal)
}

fn run_kernel_module(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    KernelModuleService::new(KernelModuleProvider).inspect(arguments, signal)
}

fn run_binary_hardening(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    BinaryHardeningService::new(BinaryHardeningProvider).inspect(arguments, signal)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Detail {
    Complete,
    Summary,
}

fn detail(arguments: Option<&Value>, operation: &str) -> Result<Detail, AnalysisError> {
    let Some(object) = arguments.and_then(Value::as_object) else {
        return Ok(Detail::Complete);
    };
    let Some(selection) = object.get("detail") else {
        return Ok(Detail::Complete);
    };
    match selection.as_str() {
        Some("complete") => Ok(Detail::Complete),
        Some("summary") => Ok(Detail::Summary),
        Some(_) => Err(detail_input_error(
            operation,
            InputIssueReason::InvalidValue,
        )),
        None => Err(detail_input_error(operation, InputIssueReason::InvalidType)),
    }
}

fn detail_input_error(operation: &str, reason: InputIssueReason) -> AnalysisError {
    AnalysisError::input(
        operation,
        [InputIssue::new(["detail"], reason).with_expected(json!(["complete", "summary"]))],
    )
}

fn without_detail(arguments: Option<&Value>) -> Option<Cow<'_, Value>> {
    match arguments {
        Some(Value::Object(object)) if object.contains_key("detail") => {
            let mut filtered = Map::new();
            for (name, value) in object {
                if name != "detail" {
                    filtered.insert(name.clone(), value.clone());
                }
            }
            Some(Cow::Owned(Value::Object(filtered)))
        }
        Some(value) => Some(Cow::Borrowed(value)),
        None => None,
    }
}

fn run_byte_entropy(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    let detail_mode = detail(arguments, BYTE_ENTROPY_OPERATION)?;
    let analysis_arguments = without_detail(arguments);
    match detail_mode {
        Detail::Complete => ByteEntropyService::new(ByteEntropyProvider)
            .inspect(analysis_arguments.as_deref(), signal),
        Detail::Summary => {
            session.ensure_byte_entropy_capacity()?;
            let summary = ByteEntropyService::new(ByteEntropyProvider)
                .inspect_summary(analysis_arguments.as_deref(), signal)?;
            session.retain_byte_entropy(summary)
        }
    }
}

fn run_analysis_view(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    let Some(Value::Object(object)) = arguments else {
        return Err(view_input_error(
            &["source"],
            InputIssueReason::InvalidType,
            None,
        ));
    };
    if let Some(unexpected) = object
        .keys()
        .find(|name| !matches!(name.as_str(), "source" | "view"))
    {
        return Err(view_input_error(
            &[unexpected.as_str()],
            InputIssueReason::UnknownArgument,
            None,
        ));
    }
    let Some(source_value) = object.get("source") else {
        return Err(view_input_error(
            &["source"],
            InputIssueReason::MissingArgument,
            None,
        ));
    };
    let Some(source) = source_value.as_object() else {
        return Err(view_input_error(
            &["source"],
            InputIssueReason::InvalidType,
            None,
        ));
    };
    if let Some(unexpected) = source
        .keys()
        .find(|name| !matches!(name.as_str(), "kind" | "evidence_id"))
    {
        return Err(view_input_error(
            &["source", unexpected.as_str()],
            InputIssueReason::UnknownArgument,
            None,
        ));
    }
    let Some(source_kind_value) = source.get("kind") else {
        return Err(view_input_error(
            &["source", "kind"],
            InputIssueReason::MissingArgument,
            None,
        ));
    };
    let Some(source_kind) = source_kind_value.as_str() else {
        return Err(view_input_error(
            &["source", "kind"],
            InputIssueReason::InvalidType,
            Some(json!("retained-evidence")),
        ));
    };
    if source_kind != "retained-evidence" {
        return Err(view_input_error(
            &["source", "kind"],
            InputIssueReason::InvalidValue,
            Some(json!("retained-evidence")),
        ));
    }
    let Some(evidence_id_value) = source.get("evidence_id") else {
        return Err(view_input_error(
            &["source", "evidence_id"],
            InputIssueReason::MissingArgument,
            None,
        ));
    };
    let Some(evidence_id_text) = evidence_id_value.as_str() else {
        return Err(view_input_error(
            &["source", "evidence_id"],
            InputIssueReason::InvalidType,
            Some(json!("ev_<64 lowercase hex>")),
        ));
    };
    let evidence_id = evidence_id_text.parse::<EvidenceId>().map_err(|_| {
        view_input_error(
            &["source", "evidence_id"],
            InputIssueReason::InvalidFormat,
            Some(json!("ev_<64 lowercase hex>")),
        )
    })?;
    let Some(view_value) = object.get("view") else {
        return Err(view_input_error(
            &["view"],
            InputIssueReason::MissingArgument,
            None,
        ));
    };
    if let Some(parent) = session.go_evidence.get(&evidence_id) {
        return project_go_view(parent, view_value, signal);
    }
    if let Some(parent) = session.beam_evidence.get(&evidence_id) {
        return project_beam_view(parent, view_value, signal);
    }
    if let Some(parent) = session.native_exports_evidence.get(&evidence_id) {
        return project_native_exports_view(parent, view_value, signal);
    }
    let Some(view) = view_value.as_object() else {
        return Err(view_input_error(
            &["view"],
            InputIssueReason::InvalidType,
            None,
        ));
    };
    if let Some(unexpected) = view.keys().find(|name| name.as_str() != "kind") {
        return Err(view_input_error(
            &["view", unexpected.as_str()],
            InputIssueReason::UnknownArgument,
            None,
        ));
    }
    let Some(view_kind_value) = view.get("kind") else {
        return Err(view_input_error(
            &["view", "kind"],
            InputIssueReason::MissingArgument,
            None,
        ));
    };
    let Some(view_kind) = view_kind_value.as_str() else {
        return Err(view_input_error(
            &["view", "kind"],
            InputIssueReason::InvalidType,
            Some(json!("summary")),
        ));
    };
    if view_kind != "summary" {
        return Err(view_input_error(
            &["view", "kind"],
            InputIssueReason::InvalidValue,
            Some(json!("summary")),
        ));
    }

    let Some(retained) = session.byte_entropy_evidence.get(&evidence_id) else {
        return Err(AnalysisError::input(
            "inspect_analysis_view",
            [InputIssue::new(["source", "evidence_id"], InputIssueReason::InvalidValue)
                .with_message("No supported parent Evidence with this identifier is retained in this MCP session.")],
        ));
    };
    if retained.parent.evidence_id != evidence_id
        || retained.parent.operation != "inspect_byte_entropy"
        || retained.view.operation != "inspect_analysis_view"
        || !retained.view.evidence_links.contains(&evidence_id)
    {
        return Err(AnalysisError::evidence_integrity(
            "Retained byte-entropy view does not match its parent Evidence.",
        ));
    }
    Ok(retained.view.clone())
}

fn view_input_error(
    path: &[&str],
    reason: InputIssueReason,
    expected: Option<Value>,
) -> AnalysisError {
    let base_issue = InputIssue::new(path.iter().copied(), reason);
    let issue = match expected {
        Some(expected_value) => base_issue.with_expected(expected_value),
        None => base_issue,
    };
    AnalysisError::input("inspect_analysis_view", [issue])
}

fn run_erlang_beam(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    let detail_mode = detail(arguments, BEAM_OPERATION)?;
    let service = BeamService::new(BeamProvider);
    match detail_mode {
        Detail::Complete => service.inspect(without_detail(arguments).as_deref(), signal),
        Detail::Summary => {
            let selected_view = arguments.and_then(|value| value.get("view"));
            if let Some(view) = selected_view {
                ErlangBeamView::parse(view)?;
                if view.get("kind") != Some(&json!("beam")) {
                    return Err(AnalysisError::input(
                        BEAM_OPERATION,
                        [
                            InputIssue::new(["view", "kind"], InputIssueReason::InvalidValue)
                                .with_expected(json!("beam")),
                        ],
                    ));
                }
            }
            let analysis_arguments = match arguments {
                Some(Value::Object(object)) if object.contains_key("view") => {
                    let mut filtered = object.clone();
                    filtered.remove("view");
                    filtered.remove("detail");
                    Some(Cow::Owned(Value::Object(filtered)))
                }
                _ => without_detail(arguments),
            };
            session.ensure_beam_capacity()?;
            let summary = service.inspect_summary(analysis_arguments.as_deref(), signal)?;
            let projection = match selected_view {
                Some(view) => Some(project_beam_view(&summary.parent, view, signal)),
                None => None,
            };
            let default_view = session.retain_beam(summary)?;
            match projection {
                Some(result) => result,
                None => Ok(default_view),
            }
        }
    }
}

fn run_pe_imports(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    PeImportsService::new(PeImportsProvider).inspect(arguments, signal)
}

fn run_pe_load_config(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    PeLoadConfigService::new(PeLoadConfigProvider).inspect(arguments, signal)
}

fn run_pe_resources(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    PeResourcesService::new(PeResourcesProvider).inspect(arguments, signal)
}

fn run_pe_certificates(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    PeCertificatesService::new(PeCertificatesProvider).inspect(arguments, signal)
}

fn run_native_exports(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    let detail_mode = detail(arguments, NATIVE_EXPORTS_OPERATION)?;
    let analysis_arguments = without_detail(arguments);
    let service = NativeExportsService::new(NativeExportsProvider);
    match detail_mode {
        Detail::Complete => service.inspect(analysis_arguments.as_deref(), signal),
        Detail::Summary => {
            session.ensure_native_exports_capacity()?;
            let summary = service.inspect_summary(analysis_arguments.as_deref(), signal)?;
            session.retain_native_exports(summary)
        }
    }
}

fn run_electron_fuses(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    ElectronFuseService::new(ElectronFuseProvider).inspect(arguments, signal)
}

fn run_go_binary(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    let detail_mode = detail(arguments, GO_BINARY_OPERATION)?;
    let analysis_arguments = without_detail(arguments);
    let service = GoBinaryService::new(GoBinaryProvider);
    match detail_mode {
        Detail::Complete => service.inspect(analysis_arguments.as_deref(), signal),
        Detail::Summary => {
            session.ensure_go_capacity()?;
            let summary = service.inspect_summary(analysis_arguments.as_deref(), signal)?;
            session.retain_go(summary)
        }
    }
}

fn run_rust_binary(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    _session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    RustBinaryService::new(RustBinaryProvider).inspect(arguments, signal)
}

fn run_list_strings(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    session.kuna_string_service()?.list(arguments, signal)
}

fn run_search_strings(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    session.kuna_string_service()?.search(arguments, signal)
}

fn run_list_procedures(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    session.kuna_procedure_service()?.list(arguments, signal)
}

fn run_search_procedures(
    arguments: Option<&Value>,
    signal: &CancellationSignal,
    session: &mut ToolSession,
) -> Result<Evidence, AnalysisError> {
    session.kuna_procedure_service()?.search(arguments, signal)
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
pub fn call(raw_params: Option<&Value>, session: &mut ToolSession) -> Result<Value, RpcError> {
    let params = raw_params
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
    let outcome = (tool.run)(params.get("arguments"), &signal, session).and_then(|evidence| {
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

fn analysis_view_schema() -> Value {
    let mut schema = NativeExportsView::schema();
    if let Some(variants) = schema.get_mut("anyOf").and_then(Value::as_array_mut) {
        for (collection, filter, fields) in [
            (
                "dependencies",
                "paths",
                &["path", "version", "sum", "replacement"][..],
            ),
            ("settings", "keys", &["key", "value"][..]),
        ] {
            let mut properties = json!({
                "kind": {"type": "string", "const": "go"},
                "collection": {"type": "string", "const": collection},
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INTEGER, "default": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_SAFE_INTEGER, "default": 64},
                "indices": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INTEGER}},
                "fields": {"type": "array", "items": {"type": "string", "enum": fields}}
            });
            properties[filter] = json!({"type": "array", "items": {"type": "string"}});
            variants.push(json!({"type": "object", "properties": properties, "required": ["kind", "collection"], "additionalProperties": false}));
        }
        for (collection, fields) in [
            ("atoms", &["index", "name"][..]),
            ("exports", &["function_index", "function", "arity", "label"]),
            (
                "imports",
                &[
                    "module_index",
                    "module",
                    "function_index",
                    "function",
                    "arity",
                ],
            ),
            (
                "lambdas",
                &[
                    "function_index",
                    "function",
                    "arity",
                    "label",
                    "index",
                    "free_vars",
                    "old_unique",
                ],
            ),
            ("chunks", &["index", "name", "location", "payload"]),
        ] {
            let mut properties = json!({
                "kind": {"type": "string", "const": "beam"},
                "collection": {"type": "string", "const": collection},
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INTEGER, "default": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_SAFE_INTEGER, "default": 64},
                "indices": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INTEGER}},
                "names": {"type": "array", "items": {"type": "string"}},
                "fields": {"type": "array", "items": {"type": "string", "enum": fields}}
            });
            if collection == "imports" {
                properties["modules"] = json!({"type": "array", "items": {"type": "string"}});
            }
            variants.push(json!({"type": "object", "properties": properties, "required": ["kind", "collection"], "additionalProperties": false}));
        }
    }
    schema
}

fn input_schema(tool: &Tool) -> Value {
    if tool.name == "inspect_analysis_view" {
        return json!({
            "type": "object",
            "properties": {
                "source": {
                    "type": "object",
                    "properties": {
                        "kind": {"type": "string", "enum": ["retained-evidence"]},
                        "evidence_id": {
                            "type": "string",
                            "pattern": "^ev_[0-9a-f]{64}$",
                            "description": "Byte-entropy, native-exports, BEAM or Go parent Evidence ID retained in this MCP session",
                        },
                    },
                    "required": ["kind", "evidence_id"],
                    "additionalProperties": false,
                },
                "view": analysis_view_schema(),
            },
            "required": ["source", "view"],
            "additionalProperties": false,
        });
    }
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
    for (name, member) in tool.integers {
        properties.insert((*name).into(), integer_schema(member));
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
    if tool.name == "inspect_byte_entropy" {
        properties.insert(
            "detail".into(),
            json!({
                "type": "string",
                "enum": ["complete", "summary"],
                "default": "complete",
                "description": "Complete returns all Evidence inline; summary retains the complete parent in this session and returns its ten longest classified runs",
            }),
        );
    }
    if matches!(
        tool.name,
        "inspect_native_exports" | "inspect_erlang_beam" | "inspect_go_binary"
    ) {
        properties.insert(
            "detail".into(),
            json!({
                "type": "string",
                "enum": ["complete", "summary"],
                "default": "complete",
                "description": "Complete returns all Evidence inline; summary retains the complete parent in this session for inspect_analysis_view pages",
            }),
        );
    }
    if tool.name == "inspect_erlang_beam" {
        let mut beam_schema = analysis_view_schema();
        if let Some(variants) = beam_schema.get_mut("anyOf").and_then(Value::as_array_mut) {
            variants.retain(|variant| variant["properties"]["kind"]["const"] == "beam");
        }
        properties.insert("view".into(), beam_schema);
    }
    let mut required = vec!["path"];
    match tool.name {
        "list_strings" => {
            properties.insert(
                "address".into(),
                json!({
                    "type": "string",
                    "pattern": "^0[xX]0*[0-9a-fA-F]{1,16}$",
                    "description": "Optional exact hexadecimal u64 string address",
                }),
            );
        }
        "search_strings" | "search_procedures" => {
            properties.insert(
                "pattern".into(),
                json!({
                    "type": "string",
                    "minLength": 1,
                    "description": "Literal text or regex pattern to search for",
                }),
            );
            properties.insert(
                "mode".into(),
                json!({
                    "type": "string",
                    "enum": ["literal", "regex"],
                    "default": "literal",
                    "description": "Interpret the pattern as literal text or regex",
                }),
            );
            properties.insert(
                "case_sensitive".into(),
                json!({
                    "type": "boolean",
                    "default": false,
                    "description": "Whether to match case",
                }),
            );
            required.push("pattern");
        }
        _ => {}
    }
    let mut schema = json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    });
    if tool.name == "inspect_erlang_beam" {
        // Upstream admits an initial view only with an explicit summary detail.
        schema["allOf"] = json!([{
            "if": {"required": ["view"]},
            "then": {"properties": {"detail": {"const": "summary"}}, "required": ["detail"]},
        }]);
    }
    schema
}

fn integer_schema(member: &IntegerMember) -> Value {
    let mut schema = json!({
        "type": "integer",
        "minimum": member.minimum,
        "maximum": member.maximum,
        "description": member.description,
    });
    if let Some(default) = member.default {
        schema["default"] = json!(default);
    }
    schema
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
            match characters.next() {
                Some(first) => first.to_uppercase().chain(characters).collect::<String>(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}
