//! pefile 2024.8.26 import-hash compatibility checks.

use md5::{Digest, Md5};
use rea_domain::native::pe_imports::{PeImportDll, PeImportFunction, PeImportHash};

use super::ordinal_names::ordinal_name;

const MAX_NAME_BYTES: usize = 0x200;
const MAX_IMPORT_SYMBOLS: usize = 0x2000;
const MAX_REPEATED_ADDRESSES: usize = 15;
const MAX_ADDRESS_SPREAD: u128 = 1 << 27;

pub(super) struct ImphashFacts {
    pub(super) standard_issues: usize,
    pub(super) mapping_compatibility: bool,
    pub(super) truncated_descriptor: Option<usize>,
    pub(super) bits: u8,
    pub(super) directory_rva: u32,
    pub(super) file_bytes: usize,
}

pub(super) fn calculate(imports: &[PeImportDll], facts: ImphashFacts) -> PeImportHash {
    if facts.standard_issues > 0 {
        return withheld(format!(
            "The standard import table is incomplete ({} issue(s)); a hash of the retained rows would not be this image's import hash.",
            facts.standard_issues
        ));
    }
    if imports.is_empty() {
        return withheld("IMAGE_DIRECTORY_ENTRY_IMPORT is absent or empty.".to_owned());
    }
    if let Some(index) = facts.truncated_descriptor {
        return withheld(format!(
            "Standard import descriptor {index} lies past pefile's {MAX_IMPORT_SYMBOLS}-thunk import symbol cap, so pefile hashes only a prefix of the table."
        ));
    }
    if !facts.mapping_compatibility {
        return withheld("Byte mapping compatibility with pefile is not established for the standard import table or its names.".to_owned());
    }
    let mut parts = Vec::new();
    for dll in imports {
        if let Some(reason) = table_divergence(dll, &facts) {
            return withheld(reason);
        }
        let Some(dll_name) = dll.name.as_deref() else {
            return withheld(format!(
                "Standard import descriptor {} DLL name is unreadable; pefile's name selection cannot be matched.",
                dll.index
            ));
        };
        let library = strip_extension(dll_name);
        let ordinal_dll_name = dll_name.to_ascii_lowercase();
        for function in &dll.functions {
            let function_name = match function.name.as_deref() {
                Some(name) => name.to_owned(),
                None => {
                    let Some(ordinal) = function.ordinal else {
                        return withheld(format!(
                            "Standard import descriptor {} contains a function with neither a name nor an ordinal.",
                            dll.index
                        ));
                    };
                    match ordinal_name(&ordinal_dll_name, ordinal) {
                        Some(name) => name.to_owned(),
                        None => format!("ord{ordinal}"),
                    }
                }
            };
            parts.push(format!("{library}.{}", function_name.to_lowercase()));
        }
    }
    let input = parts.join(",");
    let digest = Md5::digest(input.as_bytes());
    PeImportHash {
        algorithm: "pefile".to_owned(),
        md5: Some(digest.iter().map(|byte| format!("{byte:02x}")).collect()),
        reason: None,
    }
}

fn withheld(reason: String) -> PeImportHash {
    PeImportHash {
        algorithm: "pefile".to_owned(),
        md5: None,
        reason: Some(reason),
    }
}

fn table_divergence(dll: &PeImportDll, facts: &ImphashFacts) -> Option<String> {
    let label = format!("Standard import descriptor {}", dll.index);
    let name = dll.name.as_deref()?;
    if name.len() >= MAX_NAME_BYTES {
        return Some(format!(
            "{label} DLL name reaches pefile's 512-byte read limit; pefile can hash a truncated name or replace an invalid prefix with *invalid*."
        ));
    }
    if !valid_dll_name(name) {
        return Some(format!(
            "{label} DLL name contains characters pefile replaces with *invalid*."
        ));
    }
    if dll.functions.is_empty() {
        return Some(format!(
            "{label} lists no functions; pefile then falls back to the import address table or drops the descriptor."
        ));
    }
    let width = u64::from(facts.bits / 8);
    let next = i128::from(facts.directory_rva) + (i128::from(dll.index) + 1) * 20;
    let oft = i128::from(dll.original_first_thunk_rva);
    let ft = i128::from(dll.first_thunk_rva);
    let max_length = if next > oft || next > ft {
        (next - oft).max(next - ft)
    } else {
        let file_bytes = match u64::try_from(facts.file_bytes) {
            Ok(file_bytes) => i128::from(file_bytes),
            Err(_) => {
                return Some(format!(
                    "{label} file size exceeds the integer range used for pefile compatibility."
                ));
            }
        };
        file_bytes - i128::from(dll.location.offset)
    };
    let table_rva = if dll.original_first_thunk_rva == 0 {
        u128::from(dll.first_thunk_rva)
    } else {
        u128::from(dll.original_first_thunk_rva)
    };
    let mut named = Vec::new();
    for (index, row) in dll.functions.iter().enumerate() {
        let relative_index = match i128::try_from(index) {
            Ok(relative_index) => relative_index,
            Err(_) => {
                return Some(format!(
                    "{label} lookup table index exceeds pefile's descriptor-relative range."
                ));
            }
        };
        let relative_bytes = match relative_index.checked_mul(i128::from(width)) {
            Some(relative_bytes) => relative_bytes,
            None => {
                return Some(format!("{label} lookup table offset overflows."));
            }
        };
        if relative_bytes >= max_length {
            return Some(format!(
                "{label} lookup table runs past pefile's descriptor-relative bound."
            ));
        }
        let thunk = match u128::from_str_radix(&row.thunk_hex, 16) {
            Ok(thunk) => thunk,
            Err(_) => {
                return Some(format!(
                    "{label} contains a malformed normalized thunk value; its import hash cannot be established."
                ));
            }
        };
        let address_index = match u128::try_from(index) {
            Ok(address_index) => address_index,
            Err(_) => {
                return Some(format!(
                    "{label} lookup table index exceeds the addressable range."
                ));
            }
        };
        let entry_offset = match address_index.checked_mul(u128::from(width)) {
            Some(entry_offset) => entry_offset,
            None => {
                return Some(format!("{label} lookup table offset overflows."));
            }
        };
        let entry_rva = match table_rva.checked_add(entry_offset) {
            Some(entry_rva) => entry_rva,
            None => return Some(format!("{label} lookup table RVA overflows.")),
        };
        if let Some(reason) = row_divergence(row, thunk, table_rva, entry_rva) {
            return Some(format!("{label} {reason}"));
        }
        if row.ordinal.is_none() {
            named.push(thunk);
        }
    }
    address_divergence(&named).map(|reason| format!("{label} {reason}"))
}

fn row_divergence(
    row: &PeImportFunction,
    thunk: u128,
    table_rva: u128,
    entry_rva: u128,
) -> Option<String> {
    if (table_rva..=entry_rva).contains(&thunk) {
        return Some(
            "has a thunk that points into its own lookup table; pefile truncates there.".to_owned(),
        );
    }
    if row.ordinal.is_some() {
        if (thunk & 0x7fff_ffff) > 0xffff {
            return Some("has an ordinal thunk whose low 31-bit payload exceeds 16 bits; pefile discards the table.".to_owned());
        }
        return (row.ordinal == Some(0))
            .then(|| "imports ordinal 0, which pefile omits.".to_owned());
    }
    let name = row.name.as_deref()?;
    if name.len() >= MAX_NAME_BYTES {
        return Some("has a function name reaching pefile's 512-byte read limit; pefile can hash a truncated name or omit an invalid prefix.".to_owned());
    }
    (!valid_function_name(name)).then(|| {
        "has a function name with characters pefile treats as invalid and omits.".to_owned()
    })
}

fn address_divergence(addresses: &[u128]) -> Option<String> {
    let mut low = Vec::new();
    let mut high = Vec::new();
    let mut repeated = 0usize;
    for address in addresses {
        let values = if *address >= (1u128 << 32) {
            &mut high
        } else {
            &mut low
        };
        if values.contains(address) {
            repeated += 1;
        }
        values.push(*address);
    }
    if repeated >= MAX_REPEATED_ADDRESSES {
        return Some(format!(
            "repeats hint/name addresses {repeated} times; pefile discards such tables."
        ));
    }
    for values in [&low, &high] {
        let Some(minimum) = values.iter().min() else {
            continue;
        };
        let Some(maximum) = values.iter().max() else {
            continue;
        };
        if maximum - minimum > MAX_ADDRESS_SPREAD {
            return Some(
                "hint/name addresses spread beyond 128 MiB; pefile discards such tables."
                    .to_owned(),
            );
        }
    }
    None
}

fn strip_extension(name: &str) -> String {
    let lower = name.to_lowercase();
    match [".dll", ".sys", ".ocx"]
        .iter()
        .find_map(|extension| lower.strip_suffix(extension))
    {
        Some(stem) => stem.to_owned(),
        None => lower,
    }
}

fn valid_dll_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~+,.;=[]:/\\".contains(&byte)
        })
}

fn valid_function_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._?@$()<>".contains(&byte))
}
