//! Erlang BEAM IFF result contract and `inspect_erlang_beam` input.
//!
//! Struct fields are declared in the upstream zod shape order so serialized
//! JSON members match upstream output member order. Nullable members are
//! `Option` values that serialize as `null`; none are omitted.
//!
//! Upstream reference: `upstream:src/domain/erlang/beam.ts`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::digest::Sha256Digest;
use crate::error::InputIssue;
use crate::input::InputObject;
use crate::native::elf::{ElfFileRange, InspectedArtifact};

/// Hard ceiling on the caller-selected input read budget (512 MiB).
pub const MAX_INSPECT_ERLANG_BEAM_FILE_BYTES: u64 = 536_870_912;
/// Smallest accepted `max_file_bytes`.
pub const MIN_INSPECT_ERLANG_BEAM_FILE_BYTES: u64 = 16;
/// Default `max_file_bytes` (64 MiB).
pub const DEFAULT_INSPECT_ERLANG_BEAM_FILE_BYTES: u64 = 67_108_864;
/// Hard ceiling on IFF chunks in one BEAM form.
pub const MAX_INSPECT_ERLANG_BEAM_CHUNKS: u64 = 256;
/// Smallest accepted `max_chunks`.
pub const MIN_INSPECT_ERLANG_BEAM_CHUNKS: u64 = 1;
/// Default `max_chunks`.
pub const DEFAULT_INSPECT_ERLANG_BEAM_CHUNKS: u64 = 64;
/// Hard ceiling on decoded atom-table entries.
pub const MAX_INSPECT_ERLANG_BEAM_ATOMS: u64 = 65_536;
/// Smallest accepted `max_atoms`.
pub const MIN_INSPECT_ERLANG_BEAM_ATOMS: u64 = 1;
/// Default `max_atoms`.
pub const DEFAULT_INSPECT_ERLANG_BEAM_ATOMS: u64 = 4096;
/// Hard ceiling on export, import, and lambda rows combined.
pub const MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS: u64 = 65_536;

/// Caller input for `inspect_erlang_beam`.
///
/// [`InspectErlangBeamInput::parse`] is the only admission from raw caller
/// arguments; it applies the upstream defaults, ranges, and strictness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectErlangBeamInput {
    /// Absolute filesystem path to a BEAM file.
    pub path: String,
    /// Maximum stable artifact bytes to read.
    pub max_file_bytes: u64,
    /// Maximum IFF chunks to examine; exceeding the budget fails without
    /// partial success.
    pub max_chunks: u64,
    /// Maximum atom-table entries to decode; exceeding the budget fails
    /// without partial success.
    pub max_atoms: u64,
}

impl InspectErlangBeamInput {
    /// Input for `path` with the upstream default budgets.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            max_file_bytes: DEFAULT_INSPECT_ERLANG_BEAM_FILE_BYTES,
            max_chunks: DEFAULT_INSPECT_ERLANG_BEAM_CHUNKS,
            max_atoms: DEFAULT_INSPECT_ERLANG_BEAM_ATOMS,
        }
    }

    /// Admit raw caller arguments (`inspectErlangBeamInputSchema`); `None`
    /// means no arguments were supplied.
    pub fn parse(raw: Option<&Value>) -> Result<Self, Vec<InputIssue>> {
        let mut object = InputObject::new(raw)?;
        let path = object.local_path("path");
        let max_file_bytes = object.integer(
            "max_file_bytes",
            MIN_INSPECT_ERLANG_BEAM_FILE_BYTES,
            MAX_INSPECT_ERLANG_BEAM_FILE_BYTES,
            DEFAULT_INSPECT_ERLANG_BEAM_FILE_BYTES,
        );
        let max_chunks = object.integer(
            "max_chunks",
            MIN_INSPECT_ERLANG_BEAM_CHUNKS,
            MAX_INSPECT_ERLANG_BEAM_CHUNKS,
            DEFAULT_INSPECT_ERLANG_BEAM_CHUNKS,
        );
        let max_atoms = object.integer(
            "max_atoms",
            MIN_INSPECT_ERLANG_BEAM_ATOMS,
            MAX_INSPECT_ERLANG_BEAM_ATOMS,
            DEFAULT_INSPECT_ERLANG_BEAM_ATOMS,
        );
        object.finish()?;
        match (path, max_file_bytes, max_chunks, max_atoms) {
            (
                Some(admitted_path),
                Some(admitted_max_file_bytes),
                Some(admitted_max_chunks),
                Some(admitted_max_atoms),
            ) => Ok(Self {
                path: admitted_path,
                max_file_bytes: admitted_max_file_bytes,
                max_chunks: admitted_max_chunks,
                max_atoms: admitted_max_atoms,
            }),
            // `finish` reports an issue for every member that produced `None`.
            _ => Err(Vec::new()),
        }
    }
}

/// Which decoded atom table the atom facts come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BeamAtomEncoding {
    /// The historical `Atom` chunk: one-byte names, each byte a Latin-1 code point.
    Latin1,
    /// The `AtU8` chunk: UTF-8 names.
    Utf8,
}

/// Completeness of the decoded form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BeamCoverageStatus {
    /// Every chunk header was examined and every selected table decoded.
    Complete,
}

/// One IFF chunk header and its payload identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeamChunk {
    /// Position in the form, counting every occurrence of a name.
    pub index: u32,
    /// Four-byte chunk name (Latin-1 decoded).
    pub name: String,
    /// Header and payload plus alignment padding.
    pub location: ElfFileRange,
    /// The payload bytes.
    pub payload: BeamChunkPayload,
}

/// The payload of one chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeamChunkPayload {
    /// Payload bytes without alignment padding.
    pub location: ElfFileRange,
    /// Payload length in bytes.
    pub bytes: u32,
    /// SHA-256 of the payload bytes.
    pub sha256: Sha256Digest,
}

/// One decoded atom-table entry; index 1 is the module name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeamAtom {
    /// One-based atom index.
    pub index: u32,
    /// Atom name in the selected encoding.
    pub name: String,
}

/// One row of the export table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeamExport {
    /// Atom index of the function name.
    pub function_index: u32,
    /// The decoded function name, when the atom index resolves.
    pub function: Option<String>,
    /// Function arity.
    pub arity: u32,
    /// Entry label.
    pub label: u32,
}

/// One row of the import table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeamImport {
    /// Atom index of the module name.
    pub module_index: u32,
    /// The decoded module name, when the atom index resolves.
    pub module: Option<String>,
    /// Atom index of the function name.
    pub function_index: u32,
    /// The decoded function name, when the atom index resolves.
    pub function: Option<String>,
    /// Function arity.
    pub arity: u32,
}

/// One row of the lambda (`FunT`) table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeamLambda {
    /// Atom index of the function name.
    pub function_index: u32,
    /// The decoded function name, when the atom index resolves.
    pub function: Option<String>,
    /// Function arity.
    pub arity: u32,
    /// Entry label.
    pub label: u32,
    /// Lambda index within the module.
    pub index: u32,
    /// Number of free variables.
    pub free_vars: u32,
    /// Old unique identifier.
    pub old_unique: u32,
}

/// The header of the `Code` chunk. Instructions are located, not decoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeamCode {
    /// Instruction-set identifier from the header.
    pub instruction_set: u32,
    /// Highest opcode number from the header.
    pub opcode_max: u32,
    /// Label count from the header.
    pub labels: u32,
    /// Function count from the header.
    pub functions: u32,
    /// Header bytes beyond the fixed 16-byte fields.
    pub extra_header_bytes: u32,
    /// The instruction stream, as a file range.
    pub instructions: ElfFileRange,
}

/// Coverage of the examined form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeamCoverage {
    /// Always complete when a report is returned.
    pub status: BeamCoverageStatus,
    /// Number of chunk headers examined.
    pub examined_chunks: u32,
    /// Number of decoded atoms.
    pub atoms: u32,
}

/// Complete bounded inspection of one Erlang BEAM IFF container.
///
/// Upstream reference: `upstream:src/domain/erlang/beam.ts` (`erlangBeamSchema`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErlangBeam {
    /// The inspected artifact.
    pub artifact: InspectedArtifact,
    /// The declared `FOR1` form, from file offset zero.
    pub form: BeamForm,
    /// Every chunk in file order, including repeated names.
    pub chunks: Vec<BeamChunk>,
    /// Decoded atom table, when present.
    pub atoms: Option<Vec<BeamAtom>>,
    /// Encoding of the selected atom table, when present.
    pub atom_encoding: Option<BeamAtomEncoding>,
    /// Export table, when present.
    pub exports: Option<Vec<BeamExport>>,
    /// Import table, when present.
    pub imports: Option<Vec<BeamImport>>,
    /// Lambda table, when present and nonempty.
    pub lambdas: Option<Vec<BeamLambda>>,
    /// Code header, when present.
    pub code: Option<BeamCode>,
    /// The module name: atom index 1, when decoded.
    pub module: Option<String>,
    /// Coverage of the examined form.
    pub coverage: BeamCoverage,
    /// Scope limitations of this report.
    pub limitations: Vec<String>,
}

/// The declared `FOR1` form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeamForm {
    /// The form's file range, from offset zero.
    pub location: ElfFileRange,
    /// The form size declared in the `FOR1` header.
    pub size: u32,
}
