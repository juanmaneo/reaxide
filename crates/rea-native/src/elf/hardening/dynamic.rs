//! PT_DYNAMIC decoding and the tags used by hardening observations.

use std::collections::HashMap;

use super::super::header::{ElfClass, Endian, read_elf_dynamic_entry};
use super::super::image::ProgramRecord;
use super::mapping::map_virtual_address;
use super::{ElfHardeningFailure, MAX_TABLE_ENTRIES};

const DT_NULL: i64 = 0;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;
const DT_FLAGS: i64 = 30;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
const DT_FLAGS_1: i64 = 0x6fff_fffb;
const DT_BIND_NOW: i64 = 24;

const SINGULAR_TAGS: [i64; 11] = [
    DT_HASH,
    DT_STRTAB,
    DT_SYMTAB,
    DT_STRSZ,
    DT_SYMENT,
    DT_RPATH,
    DT_RUNPATH,
    DT_FLAGS,
    DT_GNU_HASH,
    DT_FLAGS_1,
    DT_BIND_NOW,
];

/// One singular dynamic entry and the bytes that declared it.
#[derive(Debug, Clone, Copy)]
pub(super) struct DynamicEntry {
    pub(super) value: u64,
    pub(super) offset: u64,
    pub(super) bytes: u64,
}

/// Dynamic facts needed by ELF hardening rows.
#[derive(Debug)]
pub(super) struct DynamicTable<'a> {
    pub(super) flags: u64,
    pub(super) flags1: u64,
    pub(super) entries: HashMap<i64, DynamicEntry>,
    pub(super) strings: Option<&'a [u8]>,
    pub(super) string_file_offset: Option<u64>,
}

impl DynamicTable<'_> {
    pub(super) fn entry(&self, tag: i64) -> Option<&DynamicEntry> {
        self.entries.get(&tag)
    }

    pub(super) fn has(&self, tag: i64) -> bool {
        self.entries.contains_key(&tag)
    }
}

/// Decode the one admitted PT_DYNAMIC table, including its mapped string table.
pub(super) fn read_dynamic<'a>(
    bytes: &'a [u8],
    program: &ProgramRecord,
    class: ElfClass,
    endian: Endian,
    loads: &[&ProgramRecord],
) -> Result<DynamicTable<'a>, ElfHardeningFailure> {
    let offset = exact(u128::from(program.header.offset), "PT_DYNAMIC offset")?;
    let size = exact(u128::from(program.header.file_size), "PT_DYNAMIC size")?;
    let width = class.dynamic_entry_bytes();
    let width_u64 = u64::try_from(width).map_err(|_| {
        ElfHardeningFailure::malformed("ELF dynamic entry width exceeds exact host precision")
    })?;
    if !size.is_multiple_of(width) {
        return Err(ElfHardeningFailure::malformed(
            "ELF PT_DYNAMIC size is not a whole number of entries",
        ));
    }
    let count = size / width;
    let count_u64 = u64::try_from(count).map_err(|_| {
        ElfHardeningFailure::malformed("ELF dynamic table exceeds exact host precision")
    })?;
    if count_u64 > MAX_TABLE_ENTRIES {
        return Err(structure_failure(count_u64, "ELF dynamic table"));
    }
    if offset > bytes.len() || size > bytes.len() - offset {
        return Err(ElfHardeningFailure::malformed(
            "ELF PT_DYNAMIC extends outside the file",
        ));
    }
    let end = offset
        .checked_add(size)
        .ok_or_else(|| ElfHardeningFailure::malformed("ELF PT_DYNAMIC extends outside the file"))?;
    let table = bytes
        .get(offset..end)
        .ok_or_else(|| ElfHardeningFailure::malformed("ELF PT_DYNAMIC extends outside the file"))?;

    let mut entries = HashMap::new();
    let mut terminated = false;
    for (index, record) in table.chunks_exact(width).enumerate() {
        let parsed = read_elf_dynamic_entry(record, class, endian)
            .map_err(ElfHardeningFailure::malformed)?;
        if parsed.tag == DT_NULL {
            terminated = true;
            break;
        }
        if !SINGULAR_TAGS.contains(&parsed.tag) {
            continue;
        }
        if entries.contains_key(&parsed.tag) {
            return Err(ElfHardeningFailure::malformed(format!(
                "ELF dynamic tag {} is duplicated",
                parsed.tag
            )));
        }
        let relative = index.checked_mul(width).ok_or_else(|| {
            ElfHardeningFailure::malformed("PT_DYNAMIC offset exceeds exact host precision")
        })?;
        let entry_offset_usize = offset.checked_add(relative).ok_or_else(|| {
            ElfHardeningFailure::malformed("PT_DYNAMIC offset exceeds exact host precision")
        })?;
        let entry_offset = u64::try_from(entry_offset_usize).map_err(|_| {
            ElfHardeningFailure::malformed("PT_DYNAMIC offset exceeds exact host precision")
        })?;
        entries.insert(
            parsed.tag,
            DynamicEntry {
                value: parsed.value,
                offset: entry_offset,
                bytes: width_u64,
            },
        );
    }
    if !terminated {
        return Err(ElfHardeningFailure::malformed(
            "ELF dynamic table has no DT_NULL terminator",
        ));
    }

    let strtab_entry = entries.get(&DT_STRTAB);
    let strsz_entry = entries.get(&DT_STRSZ);
    if strtab_entry.is_some() != strsz_entry.is_some() {
        return Err(ElfHardeningFailure::malformed(
            "ELF dynamic string table is missing DT_STRTAB or DT_STRSZ",
        ));
    }
    let (strings, string_file_offset) = match (strtab_entry, strsz_entry) {
        (Some(strtab), Some(strsz)) => {
            let string_size = exact(u128::from(strsz.value), "DT_STRSZ")?;
            let mapping = map_virtual_address(loads, strtab.value, strsz.value)?;
            if mapping.offset > bytes.len() || string_size > bytes.len() - mapping.offset {
                return Err(ElfHardeningFailure::malformed(
                    "ELF dynamic string table extends outside the file",
                ));
            }
            let string_end = mapping.offset.checked_add(string_size).ok_or_else(|| {
                ElfHardeningFailure::malformed("ELF dynamic string table extends outside the file")
            })?;
            let strings = bytes.get(mapping.offset..string_end).ok_or_else(|| {
                ElfHardeningFailure::malformed("ELF dynamic string table extends outside the file")
            })?;
            let file_offset = u64::try_from(mapping.offset).map_err(|_| {
                ElfHardeningFailure::malformed(
                    "ELF dynamic string table offset exceeds exact host precision",
                )
            })?;
            (Some(strings), Some(file_offset))
        }
        _ => (None, None),
    };
    Ok(DynamicTable {
        flags: entries.get(&DT_FLAGS).map_or(0, |entry| entry.value),
        flags1: entries.get(&DT_FLAGS_1).map_or(0, |entry| entry.value),
        entries,
        strings,
        string_file_offset,
    })
}

pub(super) const fn dt_hash() -> i64 {
    DT_HASH
}

pub(super) const fn dt_gnu_hash() -> i64 {
    DT_GNU_HASH
}

pub(super) const fn dt_strtab() -> i64 {
    DT_STRTAB
}

pub(super) const fn dt_strsz() -> i64 {
    DT_STRSZ
}

pub(super) const fn dt_symtab() -> i64 {
    DT_SYMTAB
}

pub(super) const fn dt_syment() -> i64 {
    DT_SYMENT
}

pub(super) const fn dt_rpath() -> i64 {
    DT_RPATH
}

pub(super) const fn dt_runpath() -> i64 {
    DT_RUNPATH
}

pub(super) const fn dt_bind_now() -> i64 {
    DT_BIND_NOW
}

pub(super) const fn dt_flags_1() -> i64 {
    DT_FLAGS_1
}

pub(super) const fn df_bind_now() -> u64 {
    0x8
}

pub(super) const fn df_1_now() -> u64 {
    0x1
}

pub(super) const fn df_1_pie() -> u64 {
    0x0800_0000
}

fn exact(value: u128, label: &str) -> Result<usize, ElfHardeningFailure> {
    if value > (1_u128 << 53) - 1 {
        return Err(ElfHardeningFailure::malformed(format!(
            "{label} exceeds exact host precision"
        )));
    }
    usize::try_from(value).map_err(|_| {
        ElfHardeningFailure::malformed(format!("{label} exceeds exact host precision"))
    })
}

fn structure_failure(count: u64, label: &str) -> ElfHardeningFailure {
    ElfHardeningFailure::Structure(format!(
        "{label} has {count} entries, above the {MAX_TABLE_ENTRIES}-entry structural budget. This release has no runtime override."
    ))
}
