//! ELF hardening row projections.

use rea_domain::native::binary_hardening::{
    BinaryHardeningConfidence, BinaryHardeningProperty, BinaryHardeningRow, BinaryHardeningState,
};
use rea_domain::native::elf::ElfFileRange;

use super::super::header::ElfClass;
use super::super::image::{ProgramRecord, SectionRecord};
use super::super::section_names::{StringTableEntry, observe_string_table_entry};
use super::dynamic::{
    DynamicTable, df_1_now, df_1_pie, df_bind_now, dt_bind_now, dt_flags_1, dt_rpath, dt_runpath,
};
use super::symbols::{SymbolName, SymbolScan};
use super::{ET_DYN, ET_EXEC, ElfHardeningFailure};

const SHT_SYMTAB: u32 = 2;
const PF_X: u32 = 1;

const MAX_SYMBOL_NAME_BYTES: usize = 65_536;

/// An ELF image's linked-image row, or a row that is unknown because the image
/// declares no program headers this inspection reads.
pub(super) fn linked_row(
    property: BinaryHardeningProperty,
    object_type: u16,
    program_count: usize,
    build: impl FnOnce() -> Result<BinaryHardeningRow, ElfHardeningFailure>,
) -> Result<BinaryHardeningRow, ElfHardeningFailure> {
    if object_type != ET_EXEC && object_type != ET_DYN {
        return row(
            property,
            BinaryHardeningState::NotApplicable,
            BinaryHardeningConfidence::Observed,
            format!(
                "e_type {} is neither ET_EXEC nor ET_DYN, so this linked-image property does not apply.",
                object_type
            ),
            Some(file_range(16, 2)?),
            None,
        );
    }
    if program_count == 0 {
        return unread_programs_row(property);
    }
    build()
}

pub(super) fn unread_programs_row(
    property: BinaryHardeningProperty,
) -> Result<BinaryHardeningRow, ElfHardeningFailure> {
    row(
        property,
        BinaryHardeningState::Unknown,
        BinaryHardeningConfidence::Observed,
        "The image declares no program headers this inspection reads.".to_owned(),
        None,
        Some("Missing program headers do not establish that this property is absent.".to_owned()),
    )
}

pub(super) fn pie_row(
    object_type: u16,
    interp: Option<&ProgramRecord>,
    dynamic: Option<&DynamicTable<'_>>,
    header_width: u64,
    program_count: usize,
) -> Result<BinaryHardeningRow, ElfHardeningFailure> {
    let pie_flag = dynamic.and_then(|table| table.entry(dt_flags_1()));
    let pie = pie_flag.is_some_and(|entry| entry.value & df_1_pie() != 0);
    if object_type == ET_EXEC {
        return row(
            BinaryHardeningProperty::Pie,
            BinaryHardeningState::Disabled,
            BinaryHardeningConfidence::Observed,
            "e_type is ET_EXEC.".to_owned(),
            Some(file_range(16, 2)?),
            None,
        );
    }
    if object_type == ET_DYN && (interp.is_some() || pie) {
        let (basis, location) = if pie {
            (
                "e_type is ET_DYN and DF_1_PIE is set.",
                pie_flag.map(|entry| file_range(entry.offset, entry.bytes)),
            )
        } else if let Some(interp) = interp {
            (
                "e_type is ET_DYN and PT_INTERP is present.",
                Some(file_range(interp.header_offset, header_width)),
            )
        } else {
            ("e_type is ET_DYN and PT_INTERP is present.", None)
        };
        return row(
            BinaryHardeningProperty::Pie,
            BinaryHardeningState::Enabled,
            BinaryHardeningConfidence::Derived,
            basis.to_owned(),
            location.transpose()?,
            None,
        );
    }
    if object_type == ET_DYN && program_count == 0 {
        return unread_programs_row(BinaryHardeningProperty::Pie);
    }
    if object_type == ET_DYN {
        return row(
            BinaryHardeningProperty::Pie,
            BinaryHardeningState::NotApplicable,
            BinaryHardeningConfidence::Observed,
            "e_type is ET_DYN without PT_INTERP or DF_1_PIE, so this is a shared object rather than a PIE executable.".to_owned(),
            Some(file_range(16, 2)?),
            None,
        );
    }
    row(
        BinaryHardeningProperty::Pie,
        BinaryHardeningState::NotApplicable,
        BinaryHardeningConfidence::Observed,
        format!("e_type {object_type} is neither ET_EXEC nor ET_DYN."),
        Some(file_range(16, 2)?),
        None,
    )
}

pub(super) fn nx_row(
    stack: Option<&ProgramRecord>,
    machine: u16,
    class: ElfClass,
) -> Result<BinaryHardeningRow, ElfHardeningFailure> {
    let Some(stack) = stack else {
        let note = match machine {
            3 | 20 | 40 => {
                "PT_GNU_STACK is absent. Linux treats that as read-implies-exec on this architecture, so the usual default is an executable stack. This inspection does not apply that default."
            }
            21 | 62 | 183 | 243 => {
                "PT_GNU_STACK is absent. The usual Linux default for this architecture is a non-executable stack. This inspection does not apply that default."
            }
            _ => "PT_GNU_STACK is absent. This inspection does not apply an architecture default.",
        };
        return row(
            BinaryHardeningProperty::Nx,
            BinaryHardeningState::Unknown,
            BinaryHardeningConfidence::Observed,
            "PT_GNU_STACK is absent.".to_owned(),
            None,
            Some(note.to_owned()),
        );
    };
    let executable = stack.header.flags & PF_X != 0;
    let field_offset = stack
        .header_offset
        .checked_add(if class.is_wide() { 4 } else { 24 })
        .ok_or_else(|| {
            ElfHardeningFailure::malformed("ELF offset or size exceeds exact host precision")
        })?;
    row(
        BinaryHardeningProperty::Nx,
        if executable {
            BinaryHardeningState::Disabled
        } else {
            BinaryHardeningState::Enabled
        },
        BinaryHardeningConfidence::Observed,
        if executable {
            "PT_GNU_STACK p_flags includes PF_X."
        } else {
            "PT_GNU_STACK p_flags does not include PF_X."
        }
        .to_owned(),
        Some(file_range(field_offset, 4)?),
        None,
    )
}

pub(super) fn relro_row(
    relro: Option<&ProgramRecord>,
    dynamic: Option<&DynamicTable<'_>>,
    header_width: u64,
) -> Result<BinaryHardeningRow, ElfHardeningFailure> {
    let Some(relro) = relro else {
        return row(
            BinaryHardeningProperty::Relro,
            BinaryHardeningState::Disabled,
            BinaryHardeningConfidence::Observed,
            "PT_GNU_RELRO is absent.".to_owned(),
            None,
            None,
        );
    };
    let bind_now = dynamic.is_some_and(|table| {
        table.has(dt_bind_now())
            || table.flags & df_bind_now() != 0
            || table.flags1 & df_1_now() != 0
    });
    row(
        BinaryHardeningProperty::Relro,
        if bind_now {
            BinaryHardeningState::Enabled
        } else {
            BinaryHardeningState::Partial
        },
        BinaryHardeningConfidence::Derived,
        if bind_now {
            "PT_GNU_RELRO is present and BIND_NOW is set."
        } else {
            "PT_GNU_RELRO is present and BIND_NOW is not set."
        }
        .to_owned(),
        Some(file_range(relro.header_offset, header_width)?),
        None,
    )
}

pub(super) fn symbol_row(
    property: BinaryHardeningProperty,
    symbols: &SymbolScan,
    matches: impl Fn(&str) -> bool,
    missing: &str,
    absent: &str,
) -> Result<BinaryHardeningRow, ElfHardeningFailure> {
    let names = match symbols {
        SymbolScan::Absent => &[][..],
        SymbolScan::Scanned { names } | SymbolScan::Unresolved { names, .. } => names,
    };
    if let Some(found) = names.iter().find(|symbol| matches(&symbol.name)) {
        return found_symbol_row(property, found);
    }
    let reason = match symbols {
        SymbolScan::Unresolved { reason, .. } => reason.as_str(),
        SymbolScan::Absent => absent,
        SymbolScan::Scanned { .. } => missing,
    };
    row(
        property,
        BinaryHardeningState::Unknown,
        BinaryHardeningConfidence::Observed,
        reason.to_owned(),
        None,
        Some(reason.to_owned()),
    )
}

fn found_symbol_row(
    property: BinaryHardeningProperty,
    found: &SymbolName,
) -> Result<BinaryHardeningRow, ElfHardeningFailure> {
    row(
        property,
        BinaryHardeningState::Enabled,
        BinaryHardeningConfidence::Observed,
        format!("Undefined dynamic symbol {} is present.", found.name),
        Some(file_range(
            found.offset,
            u64::try_from(found.bytes).map_err(|_| {
                ElfHardeningFailure::malformed("ELF offset or size exceeds exact host precision")
            })?,
        )?),
        None,
    )
}

pub(super) fn path_row(
    property: BinaryHardeningProperty,
    tag: &str,
    dynamic: Option<&DynamicTable<'_>>,
) -> Result<BinaryHardeningRow, ElfHardeningFailure> {
    let dynamic_tag = match tag {
        "DT_RPATH" => dt_rpath(),
        "DT_RUNPATH" => dt_runpath(),
        _ => {
            return Err(ElfHardeningFailure::malformed(
                "unknown ELF dynamic path tag",
            ));
        }
    };
    let Some(dynamic) = dynamic else {
        return row(
            property,
            BinaryHardeningState::Disabled,
            BinaryHardeningConfidence::Observed,
            format!("{tag} is absent."),
            None,
            None,
        );
    };
    let Some(entry) = dynamic.entry(dynamic_tag) else {
        return row(
            property,
            BinaryHardeningState::Disabled,
            BinaryHardeningConfidence::Observed,
            format!("{tag} is absent."),
            None,
            None,
        );
    };
    let Some(strings) = dynamic.strings else {
        return Err(ElfHardeningFailure::malformed(format!(
            "{tag} is present without a dynamic string table"
        )));
    };
    let string_offset = usize::try_from(entry.value).map_err(|_| {
        ElfHardeningFailure::malformed(format!("{tag} exceeds exact host precision"))
    })?;
    let observed = observe_string_table_entry(strings, string_offset, MAX_SYMBOL_NAME_BYTES);
    match observed {
        StringTableEntry::Outside => Err(ElfHardeningFailure::malformed(format!(
            "{tag} string offset is outside the dynamic string table"
        ))),
        StringTableEntry::Truncated { .. } => {
            let reason = format!(
                "{tag} is present, but its string is not a terminated name within the symbol-name budget."
            );
            row(
                property,
                BinaryHardeningState::Unknown,
                BinaryHardeningConfidence::Observed,
                reason,
                None,
                Some(format!(
                    "{tag} string has no NUL within the string table or the {MAX_SYMBOL_NAME_BYTES}-byte name budget."
                )),
            )
        }
        StringTableEntry::Terminated(text) => row(
            property,
            BinaryHardeningState::Enabled,
            BinaryHardeningConfidence::Observed,
            format!("{tag} is present."),
            Some(file_range(entry.offset, entry.bytes)?),
            Some(if text.is_empty() {
                format!("{tag} value is an empty string.")
            } else {
                super::super::descriptors::latin1(text)
            }),
        ),
    }
}

pub(super) fn stripped_row(
    sections: &[SectionRecord],
    class: ElfClass,
) -> Result<BinaryHardeningRow, ElfHardeningFailure> {
    if sections.is_empty() {
        return row(
            BinaryHardeningProperty::Stripped,
            BinaryHardeningState::Unknown,
            BinaryHardeningConfidence::Observed,
            "Section headers are absent, so SHT_SYMTAB presence is unknown.".to_owned(),
            None,
            Some(
                "A missing section header table does not establish that the image was stripped."
                    .to_owned(),
            ),
        );
    }
    let symtab = sections
        .iter()
        .find(|section| section.header.section_type == SHT_SYMTAB);
    let Some(symtab) = symtab else {
        return row(
            BinaryHardeningProperty::Stripped,
            BinaryHardeningState::Enabled,
            BinaryHardeningConfidence::Observed,
            "Section headers are present and none has type SHT_SYMTAB.".to_owned(),
            None,
            None,
        );
    };
    row(
        BinaryHardeningProperty::Stripped,
        BinaryHardeningState::Disabled,
        BinaryHardeningConfidence::Observed,
        "A section header has type SHT_SYMTAB.".to_owned(),
        Some(file_range(
            symtab.header_offset,
            u64::from(class.section_header_bytes()),
        )?),
        None,
    )
}

fn row(
    property: BinaryHardeningProperty,
    state: BinaryHardeningState,
    confidence: BinaryHardeningConfidence,
    basis: String,
    location: Option<ElfFileRange>,
    note: Option<String>,
) -> Result<BinaryHardeningRow, ElfHardeningFailure> {
    Ok(BinaryHardeningRow {
        property,
        state,
        confidence,
        basis,
        location,
        note,
        next_probe: None,
    })
}

fn file_range(offset: u64, bytes: u64) -> Result<ElfFileRange, ElfHardeningFailure> {
    Ok(ElfFileRange {
        offset: u32::try_from(offset).map_err(|_| {
            ElfHardeningFailure::malformed("ELF offset or size exceeds exact host precision")
        })?,
        bytes: u32::try_from(bytes).map_err(|_| {
            ElfHardeningFailure::malformed("ELF offset or size exceeds exact host precision")
        })?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::header::ElfProgramHeader;

    fn program(flags: u32) -> ProgramRecord {
        ProgramRecord {
            header: ElfProgramHeader {
                program_type: 0x6474_e551,
                flags,
                offset: 0,
                virtual_address: 0,
                file_size: 0,
                memory_size: 0,
                alignment: 0,
            },
            header_offset: 64,
        }
    }

    #[test]
    fn nx_row_uses_the_class_specific_program_flag_location() {
        let row = nx_row(Some(&program(0)), 62, ElfClass::Elf64)
            .expect("location fits the public file range");
        assert_eq!(row.state, BinaryHardeningState::Enabled);
        assert_eq!(
            row.location,
            Some(ElfFileRange {
                offset: 68,
                bytes: 4
            })
        );
    }

    #[test]
    fn absent_stack_segment_stays_unknown_instead_of_applying_linux_default() {
        let row = nx_row(None, 62, ElfClass::Elf64).expect("row has no source range");
        assert_eq!(row.state, BinaryHardeningState::Unknown);
        assert_eq!(
            row.note.as_deref(),
            Some(
                "PT_GNU_STACK is absent. The usual Linux default for this architecture is a non-executable stack. This inspection does not apply that default."
            )
        );
    }
}
