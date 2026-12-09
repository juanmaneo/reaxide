//! Compact PE32 and PE32+ images carrying TLS and load-config directories.

const FILE_SIZE: usize = 0xa00;
const DATA_FILE: u32 = 0x400;
const TEXT_FILE: u32 = 0x800;
const BASE32: u32 = 0x1000_0000;
const BASE64: u64 = 0x1_8000_0000;

/// Build a compact PE32 or PE32+ image with `.data`, `.text`, TLS and load config.
///
/// `bits` selects PE32+ when it is `64` and PE32 otherwise.
pub fn image(bits: u8) -> Vec<u8> {
    let wide = bits == 64;
    let data_file = usize::try_from(DATA_FILE).expect("data section offset fits usize");
    let text_file = usize::try_from(TEXT_FILE).expect("text section offset fits usize");
    let mut bytes = vec![0; FILE_SIZE];
    put(&mut bytes, 0, b"MZ");
    put32(&mut bytes, 60, 128);
    put(&mut bytes, 128, b"PE\0\0");
    put16(&mut bytes, 132, if wide { 0x8664 } else { 0x014c });
    put16(&mut bytes, 134, 2);
    let opt_size: u16 = 112 + 16 * 8;
    put16(&mut bytes, 148, opt_size);
    let opt = 152;
    put16(&mut bytes, opt, if wide { 0x20b } else { 0x10b });
    if wide {
        put64(&mut bytes, opt + 24, BASE64);
    } else {
        put32(&mut bytes, opt + 28, BASE32);
    }
    put32(&mut bytes, opt + 32, 0x1000);
    put32(&mut bytes, opt + 36, 0x200);
    put32(&mut bytes, opt + 60, 0x400);
    let dir_at = opt + if wide { 112 } else { 96 };
    put32(&mut bytes, opt + if wide { 108 } else { 92 }, 16);
    let section = opt + usize::from(opt_size);
    section_header(
        &mut bytes, section, ".data", 0x400, 0x1000, 0x400, DATA_FILE,
    );
    section_header(
        &mut bytes,
        section + 40,
        ".text",
        0x200,
        0x2000,
        0x200,
        TEXT_FILE,
    );
    directory(&mut bytes, dir_at, 9, 0x1000, if wide { 40 } else { 24 });
    directory(&mut bytes, dir_at, 10, 0x1040, if wide { 320 } else { 192 });
    let base = if wide { BASE64 } else { u64::from(BASE32) };
    let width = if wide { 8 } else { 4 };
    let va = |rva: u32| base + u64::from(rva);
    let putptr = |image_bytes: &mut Vec<u8>, offset: usize, value: u64| {
        if wide {
            put64(image_bytes, offset, value);
        } else {
            let narrow = u32::try_from(value).expect("PE32 virtual address fits u32");
            put32(image_bytes, offset, narrow);
        }
    };
    putptr(&mut bytes, data_file, va(0x1280));
    putptr(&mut bytes, data_file + width, va(0x12a0));
    putptr(&mut bytes, data_file + width * 2, va(0x1300));
    putptr(&mut bytes, data_file + width * 3, va(0x1200));
    put32(&mut bytes, data_file + width * 4, 0x20);
    put32(&mut bytes, data_file + width * 4 + 4, 4 << 20);
    let config = data_file + 0x40;
    put32(&mut bytes, config, if wide { 320 } else { 192 });
    let (cookie_offset, flags_offset, seh_offset, seh_count_offset) = if wide {
        (88, 144, 96, 104)
    } else {
        (60, 88, 64, 68)
    };
    putptr(&mut bytes, config + cookie_offset, va(0x1310));
    put32(&mut bytes, config + flags_offset, 0x500);
    if !wide {
        let handler_table = u32::try_from(va(0x1320)).expect("PE32 virtual address fits u32");
        put32(&mut bytes, config + seh_offset, handler_table);
        put32(&mut bytes, config + seh_count_offset, 2);
    }
    let callbacks = data_file + 0x200;
    putptr(&mut bytes, callbacks, va(0x2000));
    putptr(&mut bytes, callbacks + width, va(0x2010));
    putptr(&mut bytes, callbacks + width * 2, va(0x9000));
    putptr(&mut bytes, callbacks + width * 3, 0);
    bytes[text_file] = 0xc3;
    bytes[text_file + 0x10] = 0xc3;
    bytes
}

fn section_header(
    bytes: &mut [u8],
    offset: usize,
    name: &str,
    vsize: u32,
    rva: u32,
    raw_size: u32,
    raw_offset: u32,
) {
    put(bytes, offset, name.as_bytes());
    put32(bytes, offset + 8, vsize);
    put32(bytes, offset + 12, rva);
    put32(bytes, offset + 16, raw_size);
    put32(bytes, offset + 20, raw_offset);
}

fn directory(bytes: &mut [u8], offset: usize, index: usize, rva: u32, size: u32) {
    put32(bytes, offset + index * 8, rva);
    put32(bytes, offset + index * 8 + 4, size);
}

fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    put(bytes, offset, &value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    put(bytes, offset, &value.to_le_bytes());
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    put(bytes, offset, &value.to_le_bytes());
}
