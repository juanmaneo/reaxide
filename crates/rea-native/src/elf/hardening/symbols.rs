//! Dynamic-symbol import resolution for ELF hardening observations.

use rea_domain::cancellation::CancellationSignal;
use rea_domain::native::binary_hardening::{
    MAX_BINARY_HARDENING_SYMBOL_NAME_BYTES, MAX_BINARY_HARDENING_SYMBOL_SCAN_BYTES,
    MAX_BINARY_HARDENING_TABLE_ENTRIES,
};

use super::super::descriptors::latin1;
use super::super::header::{ElfClass, Endian, read_elf_symbol};
use super::super::image::{ProgramRecord, SectionRecord};
use super::super::section_names::{StringTableEntry, observe_string_table_entry};
use super::ElfHardeningFailure;
use super::dynamic::{DynamicTable, dt_gnu_hash, dt_strsz, dt_strtab, dt_syment, dt_symtab};
use super::hash::symbol_count;
use super::mapping::map_virtual_address;

const SHT_DYNSYM: u32 = 11;
const STB_LOCAL: u8 = 0;
const SHN_UNDEF: u16 = 0;
const CHECKPOINT_STEPS: usize = 4096;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// One resolved undefined, non-local dynamic symbol name and its source bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SymbolName {
    pub(super) name: String,
    pub(super) offset: u64,
    pub(super) bytes: usize,
}

/// Import-scan result. Unresolved scans retain names read before the limitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SymbolScan {
    Absent,
    Scanned {
        names: Vec<SymbolName>,
    },
    Unresolved {
        reason: String,
        names: Vec<SymbolName>,
    },
}

impl SymbolScan {
    pub(super) fn unresolved(reason: impl Into<String>) -> Self {
        Self::Unresolved {
            reason: reason.into(),
            names: Vec::new(),
        }
    }
}

/// Read names only from the loader-declared dynamic symbol and string tables.
pub(super) fn read_symbols(
    bytes: &[u8],
    sections: &[SectionRecord],
    dynamic: Option<&DynamicTable<'_>>,
    endian: Endian,
    class: ElfClass,
    loads: &[&ProgramRecord],
    signal: &CancellationSignal,
) -> Result<SymbolScan, ElfHardeningFailure> {
    ensure_active(signal)?;

    let mut dynsyms = sections
        .iter()
        .filter(|section| section.header.section_type == SHT_DYNSYM);
    let section = dynsyms.next();
    if dynsyms.next().is_some() {
        return Err(ElfHardeningFailure::malformed(
            "ELF image has more than one SHT_DYNSYM",
        ));
    }

    let Some(dynamic_table) = dynamic else {
        return Ok(match section {
            None => SymbolScan::Absent,
            Some(_) => SymbolScan::unresolved(
                "An SHT_DYNSYM section exists, but no DT_SYMTAB declares it, so its names are not established as imports.",
            ),
        });
    };
    let Some(symtab) = dynamic_table.entry(dt_symtab()) else {
        return Ok(match section {
            None => SymbolScan::Absent,
            Some(_) => SymbolScan::unresolved(
                "An SHT_DYNSYM section exists, but no DT_SYMTAB declares it, so its names are not established as imports.",
            ),
        });
    };

    let width = class.symbol_bytes();
    let width_u64 = u64::try_from(width).map_err(|_| {
        ElfHardeningFailure::malformed("ELF symbol width exceeds exact host precision")
    })?;
    if dynamic_table
        .entry(dt_syment())
        .is_some_and(|entry| entry.value != width_u64)
    {
        return Err(ElfHardeningFailure::malformed(
            "ELF DT_SYMENT does not match the ELF class symbol width",
        ));
    }
    let (Some(strings), Some(string_file_offset)) =
        (dynamic_table.strings, dynamic_table.string_file_offset)
    else {
        return Err(ElfHardeningFailure::malformed(
            "ELF DT_SYMTAB is present without a dynamic string table",
        ));
    };

    let count_candidate = match symbol_count(
        bytes,
        dynamic_table,
        endian,
        class.word_bytes(),
        loads,
        signal,
    )? {
        Some(count) => Some(count),
        None => {
            agreeing_section_count(sections, section, dynamic_table, symtab.value, width, loads)?
        }
    };
    let Some(symbol_count) = count_candidate else {
        return Ok(SymbolScan::unresolved(
            if dynamic_table.has(dt_gnu_hash()) {
                "DT_GNU_HASH has no hashed symbols and no agreeing SHT_DYNSYM section gives the count, so the dynamic symbol table could not be read."
            } else {
                "Neither DT_HASH nor DT_GNU_HASH is present and no agreeing SHT_DYNSYM section gives the count, so the dynamic symbol table could not be read."
            },
        ));
    };
    admit_count(symbol_count, "ELF dynamic symbol table")?;

    let table_size = symbol_count.checked_mul(width_u64).ok_or_else(|| {
        ElfHardeningFailure::malformed("ELF dynamic symbol table extends outside the file")
    })?;
    let mapping = map_virtual_address(loads, symtab.value, table_size)?;
    let end = mapping
        .offset
        .checked_add(usize::try_from(table_size).map_err(|_| {
            ElfHardeningFailure::malformed("ELF dynamic symbol table extends outside the file")
        })?)
        .ok_or_else(|| {
            ElfHardeningFailure::malformed("ELF dynamic symbol table extends outside the file")
        })?;
    let table = bytes.get(mapping.offset..end).ok_or_else(|| {
        ElfHardeningFailure::malformed("ELF dynamic symbol table extends outside the file")
    })?;
    let host_count = usize::try_from(symbol_count).map_err(|_| {
        ElfHardeningFailure::malformed("ELF dynamic symbol table exceeds exact host precision")
    })?;

    read_symbol_names(
        SymbolTable {
            bytes: table,
            count: host_count,
            width,
            endian,
        },
        strings,
        string_file_offset,
        class,
        signal,
    )
}

/// Use SHT_DYNSYM only when its linked string table and bytes agree with PT_DYNAMIC.
fn agreeing_section_count(
    sections: &[SectionRecord],
    dynsym: Option<&SectionRecord>,
    dynamic: &DynamicTable<'_>,
    symtab_address: u64,
    width: usize,
    loads: &[&ProgramRecord],
) -> Result<Option<u64>, ElfHardeningFailure> {
    let Some(dynsym_section) = dynsym else {
        return Ok(None);
    };
    let strings_index = match usize::try_from(dynsym_section.header.link) {
        Ok(index) => index,
        Err(_) => return Ok(None),
    };
    let Some(strings) = sections.get(strings_index) else {
        return Ok(None);
    };
    let Some(string_address) = dynamic.entry(dt_strtab()).map(|entry| entry.value) else {
        return Ok(None);
    };
    let Some(string_size) = dynamic.entry(dt_strsz()).map(|entry| entry.value) else {
        return Ok(None);
    };
    let Some(string_file_offset) = dynamic.string_file_offset else {
        return Ok(None);
    };
    if dynsym_section.header.address != symtab_address
        || strings.header.address != string_address
        || strings.header.size != string_size
        || strings.header.offset != string_file_offset
    {
        return Ok(None);
    }

    let entry_size = if dynsym_section.header.entry_size == 0 {
        u64::try_from(width).map_err(|_| {
            ElfHardeningFailure::malformed("ELF symbol width exceeds exact host precision")
        })?
    } else {
        dynsym_section.header.entry_size
    };
    let width_u64 = u64::try_from(width).map_err(|_| {
        ElfHardeningFailure::malformed("ELF symbol width exceeds exact host precision")
    })?;
    if entry_size != width_u64 {
        return Err(ElfHardeningFailure::malformed(
            "ELF SHT_DYNSYM entry size does not match the ELF class",
        ));
    }
    let size = exact(dynsym_section.header.size, "SHT_DYNSYM size")?;
    if !size.is_multiple_of(width) {
        return Err(ElfHardeningFailure::malformed(
            "ELF SHT_DYNSYM size is not a whole number of symbols",
        ));
    }
    let count = u64::try_from(size / width).map_err(|_| {
        ElfHardeningFailure::malformed("SHT_DYNSYM size exceeds exact host precision")
    })?;
    admit_count(count, "ELF dynamic symbol table")?;

    let mapping = map_virtual_address(loads, symtab_address, dynsym_section.header.size)?;
    let section_offset = exact(dynsym_section.header.offset, "SHT_DYNSYM offset")?;
    if mapping.offset != section_offset {
        return Ok(None);
    }
    Ok(Some(count))
}

struct SymbolTable<'a> {
    bytes: &'a [u8],
    count: usize,
    width: usize,
    endian: Endian,
}

fn read_symbol_names(
    table: SymbolTable<'_>,
    strings: &[u8],
    string_file_offset: u64,
    class: ElfClass,
    signal: &CancellationSignal,
) -> Result<SymbolScan, ElfHardeningFailure> {
    let mut names = Vec::new();
    let mut scanned = 0_u64;
    let mut unterminated = false;

    for index in 0..table.count {
        if index.is_multiple_of(CHECKPOINT_STEPS) {
            ensure_active(signal)?;
        }
        let start = index.checked_mul(table.width).ok_or_else(|| {
            ElfHardeningFailure::malformed("ELF dynamic symbol table extends outside the file")
        })?;
        let end = start.checked_add(table.width).ok_or_else(|| {
            ElfHardeningFailure::malformed("ELF dynamic symbol table extends outside the file")
        })?;
        let record = table.bytes.get(start..end).ok_or_else(|| {
            ElfHardeningFailure::malformed("ELF dynamic symbol table extends outside the file")
        })?;
        let symbol =
            read_elf_symbol(record, class, table.endian).map_err(ElfHardeningFailure::malformed)?;
        if symbol.name_offset == 0
            || symbol.section_index != SHN_UNDEF
            || symbol.info >> 4 == STB_LOCAL
        {
            continue;
        }

        let name_offset = usize::try_from(symbol.name_offset).map_err(|_| {
            ElfHardeningFailure::malformed(
                "ELF dynamic symbol name offset is outside the string table",
            )
        })?;
        let observed = observe_string_table_entry(
            strings,
            name_offset,
            MAX_BINARY_HARDENING_SYMBOL_NAME_BYTES,
        );
        let examined_bytes = u64::try_from(observed.examined_bytes()).map_err(|_| {
            ElfHardeningFailure::malformed(
                "ELF symbol-name scan length exceeds exact host precision",
            )
        })?;
        scanned = scanned.checked_add(examined_bytes).ok_or_else(|| {
            ElfHardeningFailure::malformed("ELF symbol-name scan length overflows")
        })?;
        if scanned > MAX_BINARY_HARDENING_SYMBOL_SCAN_BYTES {
            return Ok(SymbolScan::Unresolved {
                reason: format!(
                    "ELF symbol name scans examined more than the {MAX_BINARY_HARDENING_SYMBOL_SCAN_BYTES}-byte structural budget, so this import sign is unknown."
                ),
                names,
            });
        }
        let name = match observed {
            StringTableEntry::Outside => {
                return Err(ElfHardeningFailure::malformed(
                    "ELF dynamic symbol name offset is outside the string table",
                ));
            }
            StringTableEntry::Truncated { .. } => {
                unterminated = true;
                continue;
            }
            StringTableEntry::Terminated(name) => name,
        };
        let offset = string_file_offset
            .checked_add(u64::from(symbol.name_offset))
            .ok_or_else(|| {
                ElfHardeningFailure::malformed(
                    "ELF dynamic symbol name offset exceeds exact host precision",
                )
            })?;
        let name_bytes = name.len();
        names.push(SymbolName {
            name: latin1(name),
            offset,
            bytes: name_bytes,
        });
    }

    if unterminated {
        Ok(SymbolScan::Unresolved {
            reason: format!(
                "An undefined dynamic symbol name has no NUL within the string table or the {MAX_BINARY_HARDENING_SYMBOL_NAME_BYTES}-byte name budget, so this import sign is unknown."
            ),
            names,
        })
    } else {
        Ok(SymbolScan::Scanned { names })
    }
}

fn exact(value: u64, label: &str) -> Result<usize, ElfHardeningFailure> {
    if value > MAX_SAFE_INTEGER {
        return Err(ElfHardeningFailure::malformed(format!(
            "{label} exceeds exact host precision"
        )));
    }
    usize::try_from(value).map_err(|_| {
        ElfHardeningFailure::malformed(format!("{label} exceeds exact host precision"))
    })
}

fn admit_count(count: u64, label: &str) -> Result<(), ElfHardeningFailure> {
    if count > MAX_BINARY_HARDENING_TABLE_ENTRIES {
        return Err(ElfHardeningFailure::Structure(format!(
            "{label} has {count} entries, above the {MAX_BINARY_HARDENING_TABLE_ENTRIES}-entry structural budget. This release has no runtime override."
        )));
    }
    Ok(())
}

fn ensure_active(signal: &CancellationSignal) -> Result<(), ElfHardeningFailure> {
    if signal.is_cancelled() {
        Err(ElfHardeningFailure::Cancelled)
    } else {
        Ok(())
    }
}
