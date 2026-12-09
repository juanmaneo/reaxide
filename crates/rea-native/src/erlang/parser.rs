//! Erlang BEAM IFF parser: one `FOR1`/`BEAM` form into bounded chunk and
//! table facts.
//!
//! Upstream reference: `upstream:src/erlang/BeamParser.ts`.

use std::collections::HashMap;

use rea_domain::digest::Sha256Digest;
use rea_domain::erlang::beam::{
    BeamAtom, BeamAtomEncoding, BeamChunk, BeamChunkPayload, BeamCode, BeamCoverage,
    BeamCoverageStatus, BeamExport, BeamForm, BeamImport, BeamLambda, ErlangBeam,
    InspectErlangBeamInput, MAX_INSPECT_ERLANG_BEAM_FILE_BYTES, MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS,
};
use rea_domain::native::elf::{ElfFileRange, InspectedArtifact};

use crate::elf::latin1;

const LIMITATIONS: [&str; 2] = [
    "This workflow does not execute BEAM bytecode, inflate LitT literals, or decode Attr/CInf external-term payloads.",
    "Atom names are structural table entries; they do not authenticate the originating compiler or module checksum.",
];

/// OTP's `unpack_varint` accepts only values that fit a signed 64-bit word.
const COMPACT_VALUE_MAX: u64 = u64::MAX >> 1;

/// Why BEAM inspection failed without a partial result.
///
/// Messages are byte-identical to upstream text.
///
/// Upstream reference: `upstream:src/erlang/BeamParser.ts` and the
/// classification in `upstream:src/erlang/BeamProvider.ts`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErlangBeamFailure {
    /// The bytes are not a well-formed BEAM container (invalid input).
    #[error("{message}")]
    Malformed {
        /// Upstream failure text.
        message: String,
    },
    /// The artifact exceeds the operation's input ceiling.
    #[error("{message}")]
    FileSize {
        /// Failure text.
        message: String,
    },
    /// The caller-selected `max_atoms` budget is exhausted.
    #[error("BEAM atom table exceeds the {maximum}-atom budget.")]
    AtomBudget {
        /// The caller-selected `max_atoms`.
        maximum: u64,
    },
    /// The caller-selected `max_chunks` budget is exhausted.
    #[error("BEAM form exceeds the {maximum}-chunk budget.")]
    ChunkBudget {
        /// The caller-selected `max_chunks`.
        maximum: u64,
    },
    /// The export, import, and lambda tables declare more rows than the
    /// fixed ceiling admits.
    #[error("BEAM tables exceed the {maximum}-row budget.")]
    RowBudget {
        /// The fixed row ceiling.
        maximum: u64,
    },
}

type Parsed<T> = Result<T, ErlangBeamFailure>;

/// The payload selected for one chunk name; the last occurrence wins, as in
/// OTP's loader.
struct Selected<'a> {
    payload: &'a [u8],
    header: usize,
}

type Payloads<'a> = HashMap<[u8; 4], Selected<'a>>;

/// Decode one `FOR1`/`BEAM` IFF container into bounded chunk and table facts.
///
/// `bytes` must already be admitted by the stable-read budget; the parser
/// refuses anything above the 512 MiB input ceiling so that every offset fits
/// the `u32` file ranges of the result.
pub fn parse_erlang_beam(
    bytes: &[u8],
    artifact: InspectedArtifact,
    input: &InspectErlangBeamInput,
) -> Result<ErlangBeam, ErlangBeamFailure> {
    if !u64::try_from(bytes.len()).is_ok_and(|length| length <= MAX_INSPECT_ERLANG_BEAM_FILE_BYTES)
    {
        return Err(ErlangBeamFailure::FileSize {
            message: format!(
                "Selected artifact exceeds {MAX_INSPECT_ERLANG_BEAM_FILE_BYTES} bytes: {}",
                artifact.path
            ),
        });
    }
    range(bytes, 0, 12)?;
    if range(bytes, 0, 4)? != b"FOR1" {
        return Err(malformed("Expected a FOR1 IFF container."));
    }
    let form_size = u32_at(bytes, 4)?;
    if form_size < 4 {
        return Err(malformed("BEAM form size is shorter than the BEAM tag."));
    }
    let form_length = usize::try_from(form_size)
        .map_err(|_| malformed("BEAM form size exceeds the addressable file range."))?;
    range(bytes, 8, form_length)?;
    if range(bytes, 8, 4)? != b"BEAM" {
        return Err(malformed("Expected a BEAM form type."));
    }
    let form_end = 8usize
        .checked_add(form_length)
        .ok_or_else(|| malformed("BEAM form range overflows the addressable file range."))?;

    let mut chunks = Vec::new();
    let mut payloads: Payloads<'_> = HashMap::new();
    let mut at = 12;
    while at < form_end {
        if form_end - at < 8 {
            return Err(malformed("BEAM chunk header is truncated."));
        }
        let chunk_count =
            u64::try_from(chunks.len()).map_err(|_| ErlangBeamFailure::ChunkBudget {
                maximum: input.max_chunks,
            })?;
        if chunk_count >= input.max_chunks {
            return Err(ErlangBeamFailure::ChunkBudget {
                maximum: input.max_chunks,
            });
        }
        let name = array::<4>(bytes, at)?;
        let size = u32_at(bytes, at + 4)?;
        let payload_offset = at + 8;
        let payload_length = usize::try_from(size)
            .map_err(|_| malformed("BEAM chunk size exceeds the addressable file range."))?;
        let payload = range(bytes, payload_offset, payload_length)?;
        let padding = usize::try_from((4 - size % 4) % 4)
            .map_err(|_| malformed("BEAM chunk padding exceeds the addressable file range."))?;
        let padded = payload_offset
            .checked_add(payload_length)
            .and_then(|payload_end| payload_end.checked_add(padding))
            .ok_or_else(|| malformed("BEAM chunk range overflows the addressable file range."))?;
        if padded > form_end {
            return Err(malformed("BEAM chunk padding exceeds the form."));
        }
        chunks.push(BeamChunk {
            index: u32_of(chunks.len())?,
            name: latin1(&name),
            location: ElfFileRange {
                offset: u32_of(at)?,
                bytes: u32_of(padded - at)?,
            },
            payload: BeamChunkPayload {
                location: ElfFileRange {
                    offset: u32_of(payload_offset)?,
                    bytes: size,
                },
                bytes: size,
                sha256: Sha256Digest::of(payload),
            },
        });
        payloads.insert(
            name,
            Selected {
                payload,
                header: at,
            },
        );
        at = padded;
    }

    let utf8_atoms = payloads.get(b"AtU8");
    let legacy_atoms = payloads.get(b"Atom");
    // Historical OTP selects Atom when AtU8 has no payload. Without a legacy
    // table, a present empty AtU8 still fails its required count header.
    let use_utf8 =
        utf8_atoms.is_some_and(|chunk| !chunk.payload.is_empty() || legacy_atoms.is_none());
    let atom_source = if use_utf8 {
        utf8_atoms.map(|chunk| (chunk, BeamAtomEncoding::Utf8))
    } else {
        legacy_atoms.map(|chunk| (chunk, BeamAtomEncoding::Latin1))
    };
    let (atoms, atom_encoding) = match atom_source {
        Some((chunk, encoding)) => (
            Some(parse_atoms(chunk.payload, input.max_atoms, encoding)?),
            Some(encoding),
        ),
        None => (None, None),
    };

    // Rows are budgeted from each table's declared count before any table is
    // decoded, so a huge declared count is refused as a budget, not parsed.
    let declared_rows = declared_row_count(&payloads, b"ExpT")?
        + declared_row_count(&payloads, b"ImpT")?
        + declared_row_count(&payloads, b"FunT")?;
    if declared_rows > MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS {
        return Err(ErlangBeamFailure::RowBudget {
            maximum: MAX_INSPECT_ERLANG_BEAM_TABLE_ROWS,
        });
    }

    let atom_names = atoms.as_deref();
    let exports = payloads
        .get(b"ExpT")
        .map(|selected| export_rows(selected.payload, atom_names))
        .transpose()?;
    let imports = payloads
        .get(b"ImpT")
        .map(|selected| import_rows(selected.payload, atom_names))
        .transpose()?;
    // OTP skips the optional lambda parser for a zero-byte selected chunk.
    // A four-byte zero count remains a decoded, explicitly empty table.
    let lambdas = match payloads.get(b"FunT") {
        Some(selected) if !selected.payload.is_empty() => {
            Some(lambda_rows(selected.payload, atom_names)?)
        }
        _ => None,
    };
    let code = payloads
        .get(b"Code")
        .map(|selected| parse_code(selected.payload, selected.header))
        .transpose()?;

    let module = atoms
        .as_ref()
        .and_then(|atom_table| atom_table.first())
        .map(|atom| atom.name.clone());
    let examined_chunks = u32_of(chunks.len())?;
    let examined_atoms = match atoms.as_ref() {
        Some(decoded_atoms) => u32_of(decoded_atoms.len())?,
        None => 0,
    };
    Ok(ErlangBeam {
        artifact,
        form: BeamForm {
            location: ElfFileRange {
                offset: 0,
                bytes: u32_of(form_end)?,
            },
            size: form_size,
        },
        chunks,
        atoms,
        atom_encoding,
        exports,
        imports,
        lambdas,
        code,
        module,
        coverage: BeamCoverage {
            status: BeamCoverageStatus::Complete,
            examined_chunks,
            atoms: examined_atoms,
        },
        limitations: LIMITATIONS.iter().map(|&text| text.to_owned()).collect(),
    })
}

/// The `length` bytes at `offset`, when they lie inside `bytes`.
fn range(bytes: &[u8], offset: usize, length: usize) -> Parsed<&[u8]> {
    offset
        .checked_add(length)
        .and_then(|end| bytes.get(offset..end))
        .ok_or_else(|| {
            malformed(format!(
                "BEAM range {offset} + {length} leaves the artifact."
            ))
        })
}

fn array<const N: usize>(bytes: &[u8], offset: usize) -> Parsed<[u8; N]> {
    range(bytes, offset, N)?
        .try_into()
        .map_err(|_| malformed(format!("BEAM range {offset} + {N} leaves the artifact.")))
}

fn u32_at(bytes: &[u8], offset: usize) -> Parsed<u32> {
    Ok(u32::from_be_bytes(array(bytes, offset)?))
}

/// Converts a file offset, length, or count. Callers bound these by the
/// 512 MiB input ceiling or the 256-chunk ceiling, so the value always fits.
fn u32_of(value: usize) -> Parsed<u32> {
    u32::try_from(value).map_err(|error| {
        malformed(format!(
            "BEAM result value {value} exceeds the 32-bit range: {error}"
        ))
    })
}

fn malformed(message: impl Into<String>) -> ErlangBeamFailure {
    ErlangBeamFailure::Malformed {
        message: message.into(),
    }
}

fn atom_table_truncated() -> ErlangBeamFailure {
    malformed("BEAM atom table is truncated.")
}

fn atom_byte(payload: &[u8], at: usize) -> Parsed<u8> {
    payload.get(at).copied().ok_or_else(atom_table_truncated)
}

/// Reads an atom length: one byte, or OTP 28+ compact `u` tag when compact.
/// Returns the length and the offset of the name.
fn atom_length(payload: &[u8], at: usize, compact: bool) -> Parsed<(usize, usize)> {
    let first = atom_byte(payload, at)?;
    if !compact {
        return Ok((usize::from(first), at + 1));
    }
    let (value, next) = compact_unsigned(payload, at)?;
    let remaining = payload.len().saturating_sub(next);
    let length = usize::try_from(value).map_err(|_| atom_table_truncated())?;
    if length > remaining {
        return Err(atom_table_truncated());
    }
    Ok((length, next))
}

/// Decodes OTP's compact unsigned `u` tag: the value and the offset after it.
fn compact_unsigned(payload: &[u8], at: usize) -> Parsed<(u64, usize)> {
    let first = atom_byte(payload, at)?;
    if first & 0x07 != 0 {
        return Err(malformed("BEAM atom length is not a u tag."));
    }
    if first & 0x08 == 0 {
        return Ok((u64::from(first >> 4), at + 1));
    }
    if first & 0x10 == 0 {
        let second = atom_byte(payload, at + 1)?;
        return Ok((((u64::from(first >> 5)) << 8) | u64::from(second), at + 2));
    }
    // OTP's size-of-size form always produces at least a 9-byte integer, and
    // no unsigned atom length fits in that form.
    let byte_count_code = first >> 5;
    if byte_count_code == 7 {
        return Err(malformed("BEAM atom length encoding overflows."));
    }
    let byte_count = usize::from(byte_count_code) + 2;
    let value = read_compact_bytes(payload, at + 1, byte_count)?;
    Ok((value, at + 1 + byte_count))
}

fn read_compact_bytes(payload: &[u8], at: usize, count: usize) -> Parsed<u64> {
    let bytes = payload
        .get(at..at + count)
        .ok_or_else(atom_table_truncated)?;
    let mut value = 0_u64;
    for &byte in bytes {
        let byte_value = u64::from(byte);
        if value > (COMPACT_VALUE_MAX - byte_value) >> 8 {
            return Err(malformed("BEAM atom length encoding overflows."));
        }
        value = (value << 8) | byte_value;
    }
    Ok(value)
}

fn parse_atoms(
    payload: &[u8],
    max_atoms: u64,
    encoding: BeamAtomEncoding,
) -> Parsed<Vec<BeamAtom>> {
    if payload.len() < 4 {
        return Err(atom_table_truncated());
    }
    // Only AtU8 supports OTP 28+'s negated count and compact name lengths.
    // Historical Atom uses an unsigned count and single-byte lengths.
    let (declared, compact) = match encoding {
        BeamAtomEncoding::Utf8 => {
            let declared = i32::from_be_bytes(array(payload, 0)?);
            (declared.unsigned_abs(), declared < 0)
        }
        BeamAtomEncoding::Latin1 => (u32_at(payload, 0)?, false),
    };
    // Every entry needs at least one length byte, regardless of the layout.
    // Reject an impossible table before treating its count as a budget refusal.
    let entries = payload.len() - 4;
    if !usize::try_from(declared).is_ok_and(|count| count <= entries) {
        return Err(atom_table_truncated());
    }
    if u64::from(declared) > max_atoms {
        return Err(ErlangBeamFailure::AtomBudget { maximum: max_atoms });
    }
    let mut atoms = Vec::new();
    let mut at = 4;
    for index in 1..=declared {
        let (length, name_at) = atom_length(payload, at, compact)?;
        let name_bytes = range(payload, name_at, length)?;
        let name = match encoding {
            BeamAtomEncoding::Utf8 => std::str::from_utf8(name_bytes)
                .map_err(|_| malformed("BEAM atom name is not valid UTF-8."))?
                .to_owned(),
            BeamAtomEncoding::Latin1 => latin1(name_bytes),
        };
        atoms.push(BeamAtom { index, name });
        at = name_at + length;
    }
    Ok(atoms)
}

/// The declared row count of one table, or zero when the table is absent or
/// too short to carry a count.
fn declared_row_count(payloads: &Payloads<'_>, name: &[u8; 4]) -> Parsed<u64> {
    match payloads.get(name) {
        Some(selected) if selected.payload.len() >= 4 => {
            Ok(u64::from(u32_at(selected.payload, 0)?))
        }
        _ => Ok(0),
    }
}

/// Reads `WIDTH`-field rows after a four-byte count.
fn parse_rows<const WIDTH: usize>(payload: &[u8], label: &str) -> Parsed<Vec<[u32; WIDTH]>> {
    let truncated = || malformed(format!("BEAM {label} table is truncated."));
    if payload.len() < 4 {
        return Err(truncated());
    }
    let count = u32_at(payload, 0)?;
    let width = u64::try_from(WIDTH).map_err(|_| truncated())?;
    let need = u64::from(count)
        .checked_mul(width)
        .and_then(|row_bytes| row_bytes.checked_mul(4))
        .and_then(|row_bytes| row_bytes.checked_add(4))
        .ok_or_else(truncated)?;
    let payload_length = u64::try_from(payload.len()).map_err(|_| truncated())?;
    if payload_length < need {
        return Err(truncated());
    }
    (0..count)
        .map(|index| -> Parsed<[u32; WIDTH]> {
            let row_index = usize::try_from(index).map_err(|_| truncated())?;
            let start = row_index
                .checked_mul(WIDTH)
                .and_then(|row_offset| row_offset.checked_mul(4))
                .and_then(|row_offset| row_offset.checked_add(4))
                .ok_or_else(truncated)?;
            let mut row = [0; WIDTH];
            for (field, value) in row.iter_mut().enumerate() {
                *value = u32_at(payload, start + field * 4)?;
            }
            Ok(row)
        })
        .collect()
}

/// The atom at one-based `index`, when the atom table decoded and the index
/// resolves. Index zero is the unresolved sentinel.
fn atom_at(atoms: Option<&[BeamAtom]>, index: u32) -> Option<String> {
    let zero_based_index = index.checked_sub(1)?;
    let position = match usize::try_from(zero_based_index) {
        Ok(position) => position,
        Err(_) => return None,
    };
    atoms?.get(position).map(|atom| atom.name.clone())
}

fn export_rows(payload: &[u8], atoms: Option<&[BeamAtom]>) -> Parsed<Vec<BeamExport>> {
    Ok(parse_rows::<3>(payload, "export")?
        .into_iter()
        .map(|[function_index, arity, label]| BeamExport {
            function_index,
            function: atom_at(atoms, function_index),
            arity,
            label,
        })
        .collect())
}

fn import_rows(payload: &[u8], atoms: Option<&[BeamAtom]>) -> Parsed<Vec<BeamImport>> {
    Ok(parse_rows::<3>(payload, "import")?
        .into_iter()
        .map(|[module_index, function_index, arity]| BeamImport {
            module_index,
            module: atom_at(atoms, module_index),
            function_index,
            function: atom_at(atoms, function_index),
            arity,
        })
        .collect())
}

fn lambda_rows(payload: &[u8], atoms: Option<&[BeamAtom]>) -> Parsed<Vec<BeamLambda>> {
    Ok(parse_rows::<6>(payload, "lambda")?
        .into_iter()
        .map(
            |[function_index, arity, label, index, free_vars, old_unique]| BeamLambda {
                function_index,
                function: atom_at(atoms, function_index),
                arity,
                label,
                index,
                free_vars,
                old_unique,
            },
        )
        .collect())
}

/// Reads the `Code` chunk header. Instructions are located, not decoded.
fn parse_code(payload: &[u8], chunk_header: usize) -> Parsed<BeamCode> {
    if payload.len() < 20 {
        return Err(malformed("BEAM Code chunk is truncated."));
    }
    let info_size = u32_at(payload, 0)?;
    if info_size < 16 {
        return Err(malformed("BEAM Code header size is invalid."));
    }
    let info_size_bytes = usize::try_from(info_size)
        .map_err(|_| malformed("BEAM Code header size exceeds the addressable file range."))?;
    if info_size_bytes > payload.len() - 4 {
        return Err(malformed("BEAM Code header size is invalid."));
    }
    let instructions_offset = 4usize
        .checked_add(info_size_bytes)
        .ok_or_else(|| malformed("BEAM Code header range overflows the addressable file range."))?;
    Ok(BeamCode {
        instruction_set: u32_at(payload, 4)?,
        opcode_max: u32_at(payload, 8)?,
        labels: u32_at(payload, 12)?,
        functions: u32_at(payload, 16)?,
        extra_header_bytes: info_size - 16,
        instructions: ElfFileRange {
            offset: u32_of(chunk_header + 8 + instructions_offset)?,
            bytes: u32_of(payload.len() - instructions_offset)?,
        },
    })
}
