//! Small valid PE32 and PE32+ images for hardening-provider tests.

const PE32_MAGIC: u16 = 0x10b;
const PE32_PLUS_MAGIC: u16 = 0x20b;

/// Build a PE fixture with one file-backed section and a load-config directory.
///
/// `bits` selects PE32+ when it is `64` and PE32 otherwise. `guard_flags`, when
/// present, is written as the load-config `GuardFlags` field.
pub fn pe_hardening_fixture(
    bits: u8,
    dll_characteristics: u16,
    guard_flags: Option<u32>,
) -> Vec<u8> {
    let directory_offset = if bits == 64 { 112 } else { 96 };
    let optional_size = directory_offset + 16 * 8;
    let optional = 152usize;
    let table = optional + optional_size;
    let data_offset = 0x200usize;
    let data_size = 0x200usize;
    let mut bytes = vec![0; data_offset + data_size];
    bytes[0..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&128u32.to_le_bytes());
    bytes[128..132].copy_from_slice(b"PE\0\0");
    bytes[132..134].copy_from_slice(&(if bits == 64 { 0x8664u16 } else { 0x014c }).to_le_bytes());
    bytes[134..136].copy_from_slice(&1u16.to_le_bytes());
    let optional_size_field =
        u16::try_from(optional_size).expect("optional header size fits the PE size field");
    bytes[148..150].copy_from_slice(&optional_size_field.to_le_bytes());
    bytes[optional..optional + 2].copy_from_slice(
        &(if bits == 64 {
            PE32_PLUS_MAGIC
        } else {
            PE32_MAGIC
        })
        .to_le_bytes(),
    );
    if bits == 64 {
        bytes[optional + 24..optional + 32].copy_from_slice(&0x180000000u64.to_le_bytes());
    } else {
        bytes[optional + 28..optional + 32].copy_from_slice(&0x10000000u32.to_le_bytes());
    }
    bytes[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 70..optional + 72].copy_from_slice(&dll_characteristics.to_le_bytes());
    bytes[optional + directory_offset - 4..optional + directory_offset]
        .copy_from_slice(&16u32.to_le_bytes());
    let config_size = if bits == 64 { 320u32 } else { 192u32 };
    let directory = optional + directory_offset + 10 * 8;
    bytes[directory..directory + 4].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[directory + 4..directory + 8].copy_from_slice(&config_size.to_le_bytes());
    let section = table;
    bytes[section..section + 5].copy_from_slice(b".data");
    bytes[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    let data_offset_field = u32::try_from(data_offset).expect("section file offset fits u32");
    bytes[section + 20..section + 24].copy_from_slice(&data_offset_field.to_le_bytes());
    bytes[data_offset..data_offset + 4].copy_from_slice(&config_size.to_le_bytes());
    let guard_flags_offset = if bits == 64 { 144 } else { 88 };
    if let Some(selected_guard_flags) = guard_flags {
        bytes[data_offset + guard_flags_offset..data_offset + guard_flags_offset + 4]
            .copy_from_slice(&selected_guard_flags.to_le_bytes());
    }
    bytes
}
