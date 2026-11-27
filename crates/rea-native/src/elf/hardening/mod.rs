//! ELF executable hardening observations, ported from upstream REA.
//!
//! Upstream reference: `upstream:src/native/hardening/ElfHardening.ts`.

mod dynamic;
mod features;
mod hash;
mod mapping;
mod rows;
mod symbols;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::evidence::BinaryArchitecture;
use rea_domain::native::binary_hardening::{
    BinaryHardeningImage, BinaryHardeningImageStatus, BinaryHardeningProperty,
    ELF_HARDENING_PROPERTIES, ImageBits, MAX_BINARY_HARDENING_TABLE_ENTRIES,
};
use rea_domain::native::elf::ElfByteOrder;

use super::header::ElfClass;
use super::image::{
    ElfImageFailure, ProgramRecord, admit_declared_ranges, admit_load_sizes, read_elf_directory,
};
use dynamic::read_dynamic;
use features::read_feature_notes;
use rows::{linked_row, nx_row, path_row, pie_row, relro_row, stripped_row, symbol_row};
use symbols::{SymbolScan, read_symbols};

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PT_GNU_PROPERTY: u32 = 0x6474_e553;
const MAX_TABLE_ENTRIES: u64 = MAX_BINARY_HARDENING_TABLE_ENTRIES;

/// Why ELF hardening inspection failed without a partial image.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ElfHardeningFailure {
    /// The bytes violate the ELF format or a declaration this parser consumes.
    #[error("{0}")]
    Malformed(String),
    /// A fixed structural allowance was exhausted.
    #[error("{0}")]
    Structure(String),
    /// The caller cancelled the inspection while parsing.
    #[error("inspection was cancelled")]
    Cancelled,
}

impl ElfHardeningFailure {
    fn malformed(message: impl Into<String>) -> Self {
        Self::Malformed(message.into())
    }

    fn from_image(failure: ElfImageFailure) -> Self {
        match failure {
            ElfImageFailure::Malformed(message) => Self::Malformed(message),
            ElfImageFailure::Structure(message) => Self::Structure(message),
        }
    }
}

/// Read one ELF image's hardening properties without executing it.
///
/// The parser expects an ELF image; format dispatch and bounded stable reads
/// belong to the provider adapter. The signal is checked at the same
/// high-level and long-walk boundaries as upstream.
pub fn parse_elf_hardening(
    bytes: &[u8],
    signal: &CancellationSignal,
) -> Result<BinaryHardeningImage, ElfHardeningFailure> {
    ensure_active(signal)?;
    let directory = read_elf_directory(bytes).map_err(ElfHardeningFailure::from_image)?;
    // Hardening reads only selected payloads, but the upstream directory
    // contract admits every non-empty declared program/section range first.
    admit_declared_ranges(bytes, &directory).map_err(ElfHardeningFailure::from_image)?;
    let class = directory.class;
    let header_width = u64::from(class.program_header_bytes());
    let property_alignment = class.word_bytes() as u64;

    let programs: Vec<&ProgramRecord> = directory
        .programs
        .iter()
        .filter(|record| relevant_program(record.header.program_type))
        .collect();
    let loads: Vec<&ProgramRecord> = programs
        .iter()
        .copied()
        .filter(|record| record.header.program_type == PT_LOAD)
        .collect();
    for load in &loads {
        admit_load_sizes(&load.header, class).map_err(ElfHardeningFailure::from_image)?;
    }

    let interp = unique_program(&programs, PT_INTERP, "PT_INTERP")?;
    if let Some(record) = interp {
        features::admit_interp(bytes, record)?;
    }
    let stack = unique_program(&programs, PT_GNU_STACK, "PT_GNU_STACK")?;
    let relro = unique_program(&programs, PT_GNU_RELRO, "PT_GNU_RELRO")?;
    let property_program = unique_program(&programs, PT_GNU_PROPERTY, "PT_GNU_PROPERTY")?;
    let dynamic_programs: Vec<&ProgramRecord> = programs
        .iter()
        .copied()
        .filter(|record| record.header.program_type == PT_DYNAMIC)
        .collect();
    if dynamic_programs.len() > 1 {
        return Err(ElfHardeningFailure::malformed(
            "ELF image has more than one PT_DYNAMIC",
        ));
    }
    let dynamic = dynamic_programs
        .first()
        .map(|record| read_dynamic(bytes, record, class, directory.endian, &loads))
        .transpose()?;

    let symbols = match read_symbols(
        bytes,
        &directory.sections,
        dynamic.as_ref(),
        directory.endian,
        class,
        &loads,
        signal,
    ) {
        Ok(symbols) => symbols,
        // An import table over the structural entry budget only makes its
        // import rows unresolved; it must not drop independent observations.
        Err(ElfHardeningFailure::Structure(reason)) => SymbolScan::unresolved(reason),
        Err(failure) => return Err(failure),
    };
    ensure_active(signal)?;
    let features = read_feature_notes(
        bytes,
        &directory.sections,
        property_program,
        programs
            .iter()
            .copied()
            .filter(|record| record.header.program_type == PT_NOTE)
            .collect(),
        directory.endian,
        property_alignment,
        signal,
    )?;

    let mut rows = Vec::with_capacity(ELF_HARDENING_PROPERTIES.len());
    rows.push(pie_row(
        directory.object_type,
        interp,
        dynamic.as_ref(),
        header_width,
        directory.programs.len(),
    )?);
    rows.push(linked_row(
        BinaryHardeningProperty::Nx,
        directory.object_type,
        directory.programs.len(),
        || nx_row(stack, directory.machine, class),
    )?);
    rows.push(linked_row(
        BinaryHardeningProperty::Relro,
        directory.object_type,
        directory.programs.len(),
        || relro_row(relro, dynamic.as_ref(), header_width),
    )?);
    rows.push(symbol_row(
        BinaryHardeningProperty::StackProtector,
        &symbols,
        is_stack_protector,
        "No __stack_chk_fail symbol was found in the dynamic symbol table. A static or stripped image can omit that import while still using a stack protector.",
        "The dynamic symbol table is absent, so stack protector use is unknown.",
    )?);
    rows.push(symbol_row(
        BinaryHardeningProperty::Fortify,
        &symbols,
        is_fortify,
        "No fortify symbol was found in the dynamic symbol table. A static or stripped image can omit those imports while still using FORTIFY.",
        "The dynamic symbol table is absent, so FORTIFY use is unknown.",
    )?);
    rows.push(features::feature_row(
        BinaryHardeningProperty::CetIbtShstk,
        directory.machine == 3 || directory.machine == 62,
        0xc000_0002,
        "CET IBT and SHSTK",
        &features,
    ));
    rows.push(features::feature_row(
        BinaryHardeningProperty::AarchBtiPac,
        directory.machine == 183,
        0xc000_0000,
        "AArch64 BTI and PAC",
        &features,
    ));
    rows.push(linked_row(
        BinaryHardeningProperty::Rpath,
        directory.object_type,
        directory.programs.len(),
        || path_row(BinaryHardeningProperty::Rpath, "DT_RPATH", dynamic.as_ref()),
    )?);
    rows.push(linked_row(
        BinaryHardeningProperty::Runpath,
        directory.object_type,
        directory.programs.len(),
        || {
            path_row(
                BinaryHardeningProperty::Runpath,
                "DT_RUNPATH",
                dynamic.as_ref(),
            )
        },
    )?);
    rows.push(stripped_row(&directory.sections, class)?);
    if rows
        .iter()
        .map(|row| row.property)
        .ne(ELF_HARDENING_PROPERTIES)
    {
        return Err(ElfHardeningFailure::malformed(
            "ELF hardening rows are incomplete",
        ));
    }

    Ok(BinaryHardeningImage {
        format: rea_domain::native::binary_hardening::BinaryHardeningFormat::Elf,
        status: BinaryHardeningImageStatus::Parsed,
        reason: None,
        architecture: BinaryArchitecture::from_elf_machine(directory.machine),
        bits: Some(match class {
            ElfClass::Elf32 => ImageBits::Bits32,
            ElfClass::Elf64 => ImageBits::Bits64,
        }),
        byte_order: Some(if directory.endian.little {
            ElfByteOrder::Little
        } else {
            ElfByteOrder::Big
        }),
        machine: Some(u32::from(directory.machine)),
        slice: None,
        rows,
    })
}

fn ensure_active(signal: &CancellationSignal) -> Result<(), ElfHardeningFailure> {
    if signal.is_cancelled() {
        Err(ElfHardeningFailure::Cancelled)
    } else {
        Ok(())
    }
}

fn relevant_program(program_type: u32) -> bool {
    matches!(
        program_type,
        PT_LOAD | PT_DYNAMIC | PT_INTERP | PT_NOTE | PT_GNU_STACK | PT_GNU_RELRO | PT_GNU_PROPERTY
    )
}

fn unique_program<'a>(
    programs: &[&'a ProgramRecord],
    program_type: u32,
    label: &str,
) -> Result<Option<&'a ProgramRecord>, ElfHardeningFailure> {
    let mut found = programs
        .iter()
        .copied()
        .filter(|record| record.header.program_type == program_type);
    let first = found.next();
    if found.next().is_some() {
        return Err(ElfHardeningFailure::malformed(format!(
            "ELF image has more than one {label}"
        )));
    }
    Ok(first)
}

fn is_stack_protector(name: &str) -> bool {
    matches!(name, "__stack_chk_fail" | "__stack_chk_fail_local")
}

fn is_fortify(name: &str) -> bool {
    name == "__fortify_fail" || (name.starts_with("__") && name.ends_with("_chk"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_rejects_cancelled_work_before_reading() {
        let signal = CancellationSignal::new();
        signal.cancel();
        assert_eq!(
            parse_elf_hardening(b"\x7fELF", &signal),
            Err(ElfHardeningFailure::Cancelled)
        );
    }
}
