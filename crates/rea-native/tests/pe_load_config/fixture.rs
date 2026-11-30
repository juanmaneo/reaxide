#![allow(clippy::unwrap_used, clippy::expect_used)]

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_load_config::InspectPeLoadConfigInput;
use rea_native::pe::{PeLoadConfigFailure, parse_pe_load_config};

const FILE_SIZE: usize = 0xa00;
const DATA_FILE: usize = 0x400;
const TEXT_FILE: usize = 0x800;
const BASE32: u32 = 0x1000_0000;
const BASE64: u64 = 0x1_8000_0000;

/// Build a compact PE32 or PE32+ image with `.data`, `.text`, TLS and load config.
pub fn image(bits: u8) -> Vec<u8> {
    let wide = bits == 64;
    let mut bytes = vec![0; FILE_SIZE];
    put(&mut bytes, 0, b"MZ");
    put32(&mut bytes, 60, 128);
    put(&mut bytes, 128, b"PE\0\0");
    put16(&mut bytes, 132, if wide { 0x8664 } else { 0x014c });
    put16(&mut bytes, 134, 2);
    let opt_size = 112 + 16 * 8;
    put16(&mut bytes, 148, opt_size as u16);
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
    let section = opt + opt_size;
    section_header(
        &mut bytes,
        section,
        ".data",
        0x400,
        0x1000,
        0x400,
        DATA_FILE as u32,
    );
    section_header(
        &mut bytes,
        section + 40,
        ".text",
        0x200,
        0x2000,
        0x200,
        TEXT_FILE as u32,
    );
    directory(&mut bytes, dir_at, 9, 0x1000, if wide { 40 } else { 24 });
    directory(&mut bytes, dir_at, 10, 0x1040, if wide { 320 } else { 192 });
    let base = if wide { BASE64 } else { u64::from(BASE32) };
    let width = if wide { 8 } else { 4 };
    let va = |rva: u32| base + u64::from(rva);
    let putptr = |bytes: &mut Vec<u8>, offset: usize, value: u64| {
        if wide {
            put64(bytes, offset, value);
        } else {
            put32(bytes, offset, value as u32);
        }
    };
    putptr(&mut bytes, DATA_FILE, va(0x1280));
    putptr(&mut bytes, DATA_FILE + width, va(0x12a0));
    putptr(&mut bytes, DATA_FILE + width * 2, va(0x1300));
    putptr(&mut bytes, DATA_FILE + width * 3, va(0x1200));
    put32(&mut bytes, DATA_FILE + width * 4, 0x20);
    put32(&mut bytes, DATA_FILE + width * 4 + 4, 4 << 20);
    let config = DATA_FILE + 0x40;
    put32(&mut bytes, config, if wide { 320 } else { 192 });
    let (cookie_offset, flags_offset, seh_offset, seh_count_offset) = if wide {
        (88, 144, 96, 104)
    } else {
        (60, 88, 64, 68)
    };
    putptr(&mut bytes, config + cookie_offset, va(0x1310));
    put32(&mut bytes, config + flags_offset, 0x500);
    if !wide {
        put32(&mut bytes, config + seh_offset, va(0x1320) as u32);
        put32(&mut bytes, config + seh_count_offset, 2);
    }
    let callbacks = DATA_FILE + 0x200;
    putptr(&mut bytes, callbacks, va(0x2000));
    putptr(&mut bytes, callbacks + width, va(0x2010));
    putptr(&mut bytes, callbacks + width * 2, va(0x9000));
    putptr(&mut bytes, callbacks + width * 3, 0);
    bytes[TEXT_FILE] = 0xc3;
    bytes[TEXT_FILE + 0x10] = 0xc3;
    bytes
}

/// Parse one fixture with the same stable artifact identity used by parity tests.
pub fn parse(
    bytes: &[u8],
    max_callbacks: u64,
) -> Result<rea_domain::native::pe_load_config::PeLoadConfig, PeLoadConfigFailure> {
    let input = InspectPeLoadConfigInput {
        path: "/sample.exe".to_owned(),
        max_file_bytes: 1_000_000,
        max_callbacks,
    };
    parse_pe_load_config(
        bytes,
        InspectedArtifact {
            path: input.path.clone(),
            sha256: Sha256Digest::of(bytes),
            bytes: bytes.len() as u32,
        },
        &input,
        &CancellationSignal::new(),
    )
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
