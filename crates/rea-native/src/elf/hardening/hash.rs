//! DT_HASH and DT_GNU_HASH symbol-count admission.

use rea_domain::cancellation::CancellationSignal;

use super::super::header::Endian;
use super::super::image::ProgramRecord;
use super::dynamic::{DynamicTable, dt_gnu_hash, dt_hash};
use super::mapping::{FileMapping, map_virtual_address};
use super::{ElfHardeningFailure, MAX_TABLE_ENTRIES};

const CHECKPOINT_STEPS: u64 = 4096;

/// Read the dynamic symbol count from the available ELF hash tables.
pub(super) fn symbol_count(
    bytes: &[u8],
    dynamic: &DynamicTable<'_>,
    endian: Endian,
    class_word_bytes: usize,
    loads: &[&ProgramRecord],
    signal: &CancellationSignal,
) -> Result<Option<u64>, ElfHardeningFailure> {
    let classic = match dynamic.entry(dt_hash()) {
        Some(entry) => {
            let read = hash_words(bytes, entry.value, endian, loads)?;
            Some(read_elf_hash_symbol_count(&read)?)
        }
        None => None,
    };
    let gnu = match dynamic.entry(dt_gnu_hash()) {
        Some(entry) => {
            let read = hash_words(bytes, entry.value, endian, loads)?;
            read_elf_gnu_hash_symbol_count(&read, class_word_bytes, signal)?
        }
        None => None,
    };
    if let (Some(classic_count), Some(gnu_count)) = (classic, gnu)
        && classic_count != gnu_count
    {
        return Err(ElfHardeningFailure::malformed(
            "ELF DT_HASH and DT_GNU_HASH report different symbol counts",
        ));
    }
    Ok(classic.or(gnu))
}

fn read_elf_hash_symbol_count(
    read: &impl Fn(u64) -> Result<u32, String>,
) -> Result<u64, ElfHardeningFailure> {
    let buckets = read(0)
        .map_err(|reason| ElfHardeningFailure::malformed(format!("DT_HASH header {reason}")))?;
    let count_word = read(4)
        .map_err(|reason| ElfHardeningFailure::malformed(format!("DT_HASH header {reason}")))?;
    let count = u64::from(count_word);
    if count > MAX_TABLE_ENTRIES {
        return Err(structure_failure(count, "ELF DT_HASH symbol table"));
    }
    let words = u64::from(buckets) + count;
    let final_word = 8_u64
        .checked_add(words.checked_mul(4).ok_or_else(|| {
            ElfHardeningFailure::malformed("DT_HASH table extends outside the file")
        })?)
        .and_then(|end| end.checked_sub(4))
        .ok_or_else(|| ElfHardeningFailure::malformed("DT_HASH table extends outside the file"))?;
    read(final_word)
        .map_err(|reason| ElfHardeningFailure::malformed(format!("DT_HASH table {reason}")))?;
    Ok(count)
}

fn read_elf_gnu_hash_symbol_count(
    read: &impl Fn(u64) -> Result<u32, String>,
    word_bytes: usize,
    signal: &CancellationSignal,
) -> Result<Option<u64>, ElfHardeningFailure> {
    let mut header = [0_u32; 4];
    for (index, offset) in [0_u64, 4, 8, 12].into_iter().enumerate() {
        header[index] = read(offset).map_err(|reason| {
            ElfHardeningFailure::malformed(format!("DT_GNU_HASH header {reason}"))
        })?;
    }
    let buckets = u64::from(header[0]);
    let first_symbol = u64::from(header[1]);
    let bloom_words = u64::from(header[2]);
    for (count, label) in [
        (buckets, "ELF DT_GNU_HASH bucket table"),
        (bloom_words, "ELF DT_GNU_HASH bloom filter"),
        (first_symbol, "ELF DT_GNU_HASH symbol index"),
    ] {
        if count > MAX_TABLE_ENTRIES {
            return Err(structure_failure(count, label));
        }
    }
    if buckets == 0 || bloom_words == 0 {
        return Err(ElfHardeningFailure::malformed(
            "DT_GNU_HASH buckets are malformed",
        ));
    }
    let word_bytes_u64 = u64::try_from(word_bytes).map_err(|_| {
        ElfHardeningFailure::malformed("DT_GNU_HASH word width exceeds exact host precision")
    })?;
    let bloom_bytes = bloom_words.checked_mul(word_bytes_u64).ok_or_else(|| {
        ElfHardeningFailure::malformed("DT_GNU_HASH bloom filter extends outside the file")
    })?;
    let buckets_at = 16_u64.checked_add(bloom_bytes).ok_or_else(|| {
        ElfHardeningFailure::malformed("DT_GNU_HASH buckets extend outside the file")
    })?;
    let prefix_bytes = buckets_at.checked_add(buckets * 4).ok_or_else(|| {
        ElfHardeningFailure::malformed("DT_GNU_HASH buckets extend outside the file")
    })?;
    let last_bucket_at = prefix_bytes.checked_sub(4).ok_or_else(|| {
        ElfHardeningFailure::malformed("DT_GNU_HASH buckets extend outside the file")
    })?;
    read(last_bucket_at).map_err(|reason| {
        ElfHardeningFailure::malformed(format!("DT_GNU_HASH buckets {reason}"))
    })?;

    let mut last = 0_u64;
    for index in 0..buckets {
        if index % CHECKPOINT_STEPS == 0 {
            ensure_active(signal)?;
        }
        let offset = buckets_at + index * 4;
        let value = read(offset).map_err(|reason| {
            ElfHardeningFailure::malformed(format!("DT_GNU_HASH buckets {reason}"))
        })?;
        if value != 0 && u64::from(value) < first_symbol {
            return Err(ElfHardeningFailure::malformed(
                "DT_GNU_HASH bucket precedes its first symbol",
            ));
        }
        last = last.max(u64::from(value));
    }
    if last == 0 {
        return Ok(None);
    }

    let mut index = last;
    loop {
        let count = index + 1;
        if count > MAX_TABLE_ENTRIES {
            return Err(structure_failure(count, "ELF DT_GNU_HASH symbol table"));
        }
        if (index - last).is_multiple_of(CHECKPOINT_STEPS) {
            ensure_active(signal)?;
        }
        let offset = prefix_bytes + (index - first_symbol) * 4;
        let chain = read(offset).map_err(|reason| {
            ElfHardeningFailure::malformed(format!("DT_GNU_HASH chain {reason}"))
        })?;
        if chain & 1 != 0 {
            return Ok(Some(count));
        }
        index += 1;
    }
}

fn hash_words<'a>(
    bytes: &'a [u8],
    virtual_address: u64,
    endian: Endian,
    loads: &[&ProgramRecord],
) -> Result<impl Fn(u64) -> Result<u32, String> + 'a, ElfHardeningFailure> {
    let mapping = map_virtual_address(loads, virtual_address, 4)?;
    Ok(move |relative| read_hash_word(bytes, mapping, endian, relative))
}

fn read_hash_word(
    bytes: &[u8],
    mapping: FileMapping,
    endian: Endian,
    relative: u64,
) -> Result<u32, String> {
    let end = relative
        .checked_add(4)
        .ok_or_else(|| "extends outside the file".to_owned())?;
    if end > mapping.backed {
        return Err("is not file-backed in its PT_LOAD".to_owned());
    }
    if end > mapping.available {
        return Err("crosses another PT_LOAD mapping".to_owned());
    }
    let relative_offset =
        usize::try_from(relative).map_err(|_| "extends outside the file".to_owned())?;
    let at = mapping
        .offset
        .checked_add(relative_offset)
        .ok_or_else(|| "extends outside the file".to_owned())?;
    let word = bytes
        .get(at..at.saturating_add(4))
        .and_then(|slice| slice.first_chunk::<4>())
        .ok_or_else(|| "extends outside the file".to_owned())?;
    Ok(if endian.little {
        u32::from_le_bytes(*word)
    } else {
        u32::from_be_bytes(*word)
    })
}

fn ensure_active(signal: &CancellationSignal) -> Result<(), ElfHardeningFailure> {
    if signal.is_cancelled() {
        Err(ElfHardeningFailure::Cancelled)
    } else {
        Ok(())
    }
}

fn structure_failure(count: u64, label: &str) -> ElfHardeningFailure {
    ElfHardeningFailure::Structure(format!(
        "{label} has {count} entries, above the {MAX_TABLE_ENTRIES}-entry structural budget. This release has no runtime override."
    ))
}
