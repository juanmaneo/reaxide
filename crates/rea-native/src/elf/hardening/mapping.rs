//! ELF virtual-address mapping shared by dynamic tables and hash readers.

use super::super::image::ProgramRecord;
use super::ElfHardeningFailure;

const PT_LOAD: u32 = 1;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// A file-backed virtual-address mapping and the safe extent of its translation.
#[derive(Debug, Clone, Copy)]
pub(super) struct FileMapping {
    pub(super) offset: usize,
    pub(super) backed: u64,
    pub(super) available: u64,
}

/// Map `va..va + size` through exactly one distinct PT_LOAD translation.
pub(super) fn map_virtual_address(
    loads: &[&ProgramRecord],
    va: u64,
    size: u64,
) -> Result<FileMapping, ElfHardeningFailure> {
    let mut matches = Vec::new();
    for load in loads {
        let header = &load.header;
        if header.program_type != PT_LOAD {
            continue;
        }
        let start = u128::from(header.virtual_address);
        let end = start + u128::from(header.memory_size);
        if u128::from(va) < start || u128::from(va) >= end {
            continue;
        }
        let delta = u128::from(va) - start;
        if delta >= u128::from(header.file_size)
            || u128::from(size) > u128::from(header.file_size) - delta
        {
            return Err(ElfHardeningFailure::malformed(
                "ELF virtual address range is not file-backed in its PT_LOAD",
            ));
        }
        let offset = exact(u128::from(header.offset) + delta, "ELF virtual address")?;
        let delta_file_size = u64::try_from(delta).map_err(|_| {
            ElfHardeningFailure::malformed(
                "ELF virtual address delta exceeds file-backed precision",
            )
        })?;
        let backed = header
            .file_size
            .checked_sub(delta_file_size)
            .ok_or_else(|| {
                ElfHardeningFailure::malformed("ELF virtual address delta exceeds file-backed size")
            })?;
        matches.push((*load, offset, backed));
    }

    let Some((owner, offset, backed)) = matches.first().copied() else {
        return Err(ElfHardeningFailure::malformed(
            "ELF virtual address does not map through exactly one PT_LOAD",
        ));
    };
    if matches
        .iter()
        .any(|(_, other_offset, _)| *other_offset != offset)
    {
        return Err(ElfHardeningFailure::malformed(
            "ELF virtual address does not map through exactly one PT_LOAD",
        ));
    }

    // Matching address-to-file translations name the same bytes. A different
    // translation, or a zero-filled tail, limits how far that interpretation
    // remains unique.
    let translation = i128::from(owner.header.offset) - i128::from(owner.header.virtual_address);
    let mut available = backed;
    for load in loads {
        if std::ptr::eq(*load, owner) || load.header.memory_size == 0 {
            continue;
        }
        let other = &load.header;
        let equivalent =
            i128::from(other.offset) - i128::from(other.virtual_address) == translation;
        if equivalent && other.memory_size <= other.file_size {
            continue;
        }
        let boundary = if equivalent {
            u128::from(other.virtual_address) + u128::from(other.file_size)
        } else {
            u128::from(other.virtual_address)
        };
        if boundary > u128::from(va) {
            let distance = boundary - u128::from(va);
            if distance < u128::from(available) {
                available = u64::try_from(distance).map_err(|_| {
                    ElfHardeningFailure::malformed(
                        "ELF PT_LOAD boundary distance exceeds exact host precision",
                    )
                })?;
            }
        }
    }
    if size > available {
        return Err(ElfHardeningFailure::malformed(
            "ELF virtual address range crosses another PT_LOAD mapping",
        ));
    }
    Ok(FileMapping {
        offset,
        backed,
        available,
    })
}

fn exact(value: u128, label: &str) -> Result<usize, ElfHardeningFailure> {
    if value > u128::from(MAX_SAFE_INTEGER) {
        return Err(ElfHardeningFailure::malformed(format!(
            "{label} exceeds exact host precision"
        )));
    }
    usize::try_from(value).map_err(|_| {
        ElfHardeningFailure::malformed(format!("{label} exceeds exact host precision"))
    })
}
