//! Public-API parity tests for the bounded Mach-O hardening parser.

#![allow(clippy::expect_used, clippy::panic)]

use rea_domain::cancellation::CancellationSignal;
use rea_domain::native::binary_hardening::{
    BinaryHardeningImageStatus, BinaryHardeningProperty, BinaryHardeningState,
    MACHO_HARDENING_PROPERTIES,
};
use rea_native::macho_hardening::{MachOHardeningFailure, parse_macho_hardening};

const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const MH_EXECUTE: u32 = 2;
const MH_DYLIB: u32 = 6;
const MH_BUNDLE: u32 = 8;
const MH_PIE: u32 = 0x0020_0000;
const MH_NO_HEAP_EXECUTION: u32 = 0x0100_0000;
const LC_SEGMENT_64: u32 = 0x19;
const LC_SYMTAB: u32 = 0x2;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;

#[derive(Default)]
struct MachOptions {
    file_type: Option<u32>,
    flags: Option<u32>,
    cpu_type: Option<u32>,
    cpu_subtype: Option<u32>,
    encryption: Option<bool>,
    duplicate_encryption: bool,
    restrict_segment: bool,
    stack_canary: bool,
    invalid_symbol_after_canary: bool,
    invalid_segment_range: bool,
    invalid_section_range: bool,
}

fn macho(options: MachOptions) -> Vec<u8> {
    let mut segment = vec![
        0;
        if options.invalid_section_range {
            152
        } else {
            72
        }
    ];
    let segment_size = u32::try_from(segment.len()).expect("synthetic segment size fits u32");
    put_u32(&mut segment, 0, LC_SEGMENT_64);
    put_u32(&mut segment, 4, segment_size);
    if options.restrict_segment {
        segment[8..18].copy_from_slice(b"__RESTRICT");
    } else {
        segment[8..18].copy_from_slice(b"__TEXT\0\0\0\0");
    }
    if options.invalid_segment_range {
        put_u64(&mut segment, 32, 1);
        put_u64(&mut segment, 40, 0xffff);
        put_u64(&mut segment, 48, 1);
    }
    if options.invalid_section_range {
        put_u32(&mut segment, 64, 1);
        let section = 72;
        put_u64(&mut segment, section + 40, 1);
        put_u32(&mut segment, section + 48, 0xffff);
        put_u32(&mut segment, section + 64, 0);
    }

    let mut commands = vec![segment];
    let mut symbols = Vec::new();
    let mut strings = Vec::new();
    if options.stack_canary {
        strings.extend_from_slice(b"\0___stack_chk_fail\0");
        symbols.resize(
            if options.invalid_symbol_after_canary {
                32
            } else {
                16
            },
            0,
        );
        put_u32(&mut symbols, 0, 1);
        symbols[4] = 0x01; // N_UNDF | N_EXT
        if options.invalid_symbol_after_canary {
            put_u32(&mut symbols, 16, 0xffff);
            symbols[20] = 0x01;
        }
        let command = vec![0; 24];
        commands.push(command);
    }
    let encryption_count = match options.encryption {
        None => 0,
        Some(_) if options.duplicate_encryption => 2,
        Some(_) => 1,
    };
    for _ in 0..encryption_count {
        let mut command = vec![0; 24];
        put_u32(&mut command, 0, LC_ENCRYPTION_INFO_64);
        put_u32(&mut command, 4, 24);
        put_u32(
            &mut command,
            16,
            u32::from(options.encryption.unwrap_or(false)),
        );
        commands.push(command);
    }
    let command_bytes: usize = commands.iter().map(Vec::len).sum();
    let header_size = 32;
    let mut next_data = header_size + command_bytes;
    next_data += (8 - next_data % 8) % 8;
    let symbol_offset = next_data;
    next_data += symbols.len();
    let string_offset = next_data;
    next_data += strings.len();
    let mut bytes = vec![0; next_data];
    bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    put_u32(&mut bytes, 4, options.cpu_type.unwrap_or(CPU_TYPE_ARM64));
    put_u32(&mut bytes, 8, options.cpu_subtype.unwrap_or(0));
    put_u32(&mut bytes, 12, options.file_type.unwrap_or(MH_EXECUTE));
    put_u32(
        &mut bytes,
        16,
        u32::try_from(commands.len()).expect("synthetic load-command count fits u32"),
    );
    put_u32(
        &mut bytes,
        20,
        u32::try_from(command_bytes).expect("synthetic load-command bytes fit u32"),
    );
    put_u32(
        &mut bytes,
        24,
        options.flags.unwrap_or(MH_PIE | MH_NO_HEAP_EXECUTION),
    );

    let mut command_at = header_size;
    for mut command in commands {
        if command.len() == 24 && command.get(..4) == Some(&[0; 4]) {
            put_u32(&mut command, 0, LC_SYMTAB);
            put_u32(&mut command, 4, 24);
            put_u32(
                &mut command,
                8,
                u32::try_from(symbol_offset).expect("synthetic symbol offset fits u32"),
            );
            put_u32(
                &mut command,
                12,
                u32::try_from(symbols.len() / 16).expect("synthetic symbol count fits u32"),
            );
            put_u32(
                &mut command,
                16,
                u32::try_from(string_offset).expect("synthetic string offset fits u32"),
            );
            put_u32(
                &mut command,
                20,
                u32::try_from(strings.len()).expect("synthetic string table size fits u32"),
            );
        }
        let end = command_at + command.len();
        bytes[command_at..end].copy_from_slice(&command);
        command_at = end;
    }
    bytes[symbol_offset..symbol_offset + symbols.len()].copy_from_slice(&symbols);
    bytes[string_offset..string_offset + strings.len()].copy_from_slice(&strings);
    bytes
}

fn big_endian_macho() -> Vec<u8> {
    let mut bytes = vec![0; 32];
    bytes[..4].copy_from_slice(&[0xfe, 0xed, 0xfa, 0xcf]);
    bytes
}

fn fat(slices: &[(&[u8], u32)]) -> Vec<u8> {
    fat_with_endian(slices, false)
}

fn fat_with_endian(slices: &[(&[u8], u32)], little_endian: bool) -> Vec<u8> {
    let table_end = 8 + slices.len() * 20;
    let total_size = table_end + slices.iter().map(|(bytes, _)| bytes.len()).sum::<usize>();
    let mut bytes = vec![0; total_size];
    bytes[..4].copy_from_slice(if little_endian {
        &[0xbe, 0xba, 0xfe, 0xca]
    } else {
        &[0xca, 0xfe, 0xba, 0xbe]
    });
    put_u32_ordered(
        &mut bytes,
        4,
        u32::try_from(slices.len()).expect("synthetic slice count fits u32"),
        little_endian,
    );
    let mut offset = table_end;
    for (index, (slice, table_cpu_type)) in slices.iter().enumerate() {
        let entry = 8 + index * 20;
        put_u32_ordered(&mut bytes, entry, *table_cpu_type, little_endian);
        put_u32_ordered(&mut bytes, entry + 4, 0, little_endian);
        put_u32_ordered(
            &mut bytes,
            entry + 8,
            u32::try_from(offset).expect("synthetic slice offset fits u32"),
            little_endian,
        );
        put_u32_ordered(
            &mut bytes,
            entry + 12,
            u32::try_from(slice.len()).expect("synthetic slice size fits u32"),
            little_endian,
        );
        put_u32_ordered(&mut bytes, entry + 16, 0, little_endian);
        bytes[offset..offset + slice.len()].copy_from_slice(slice);
        offset += slice.len();
    }
    bytes
}

fn fat_with_hidden_arm64(declared: &[u8], hidden: &[u8], hidden_size: Option<u32>) -> Vec<u8> {
    const TABLE_END: usize = 28;
    const DECLARED_OFFSET: usize = 64;
    const HIDDEN_OFFSET: usize = 256;
    let total_size = HIDDEN_OFFSET + hidden.len();
    let mut bytes = vec![0; total_size];
    bytes[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    put_u32_be(&mut bytes, 4, 1);
    put_u32_be(&mut bytes, 8, 12);
    put_u32_be(&mut bytes, 12, 0);
    put_u32_be(
        &mut bytes,
        16,
        u32::try_from(DECLARED_OFFSET).expect("synthetic declared-slice offset fits u32"),
    );
    put_u32_be(
        &mut bytes,
        20,
        u32::try_from(declared.len()).expect("synthetic declared-slice size fits u32"),
    );
    put_u32_be(&mut bytes, 24, 0);
    put_u32_be(&mut bytes, TABLE_END, CPU_TYPE_ARM64);
    put_u32_be(&mut bytes, TABLE_END + 4, 0);
    put_u32_be(
        &mut bytes,
        TABLE_END + 8,
        u32::try_from(HIDDEN_OFFSET).expect("synthetic hidden-slice offset fits u32"),
    );
    put_u32_be(
        &mut bytes,
        TABLE_END + 12,
        hidden_size.unwrap_or_else(|| {
            u32::try_from(hidden.len()).expect("synthetic hidden-slice size fits u32")
        }),
    );
    put_u32_be(&mut bytes, TABLE_END + 16, 0);
    bytes[DECLARED_OFFSET..DECLARED_OFFSET + declared.len()].copy_from_slice(declared);
    bytes[HIDDEN_OFFSET..].copy_from_slice(hidden);
    bytes
}

fn put_u32_ordered(bytes: &mut [u8], offset: usize, value: u32, little_endian: bool) {
    let raw = if little_endian {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    };
    bytes[offset..offset + 4].copy_from_slice(&raw);
}

fn state(
    image: &rea_domain::native::binary_hardening::BinaryHardeningImage,
    property: BinaryHardeningProperty,
) -> BinaryHardeningState {
    image
        .rows
        .iter()
        .find(|row| row.property == property)
        .expect("fixture should produce the requested hardening row")
        .state
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u32_be(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn thin_macho_rows_keep_public_order_and_restrict_segment_evidence() {
    let bytes = macho(MachOptions {
        restrict_segment: true,
        ..MachOptions::default()
    });
    let images = parse_macho_hardening(&bytes, &CancellationSignal::new())
        .expect("thin Mach-O fixture with __RESTRICT segment parses");
    let image = &images[0];
    assert_eq!(
        image.status,
        BinaryHardeningImageStatus::Parsed,
        "a valid thin Mach-O produces a parsed image",
    );
    assert_eq!(
        image
            .rows
            .iter()
            .map(|row| row.property)
            .collect::<Vec<_>>(),
        MACHO_HARDENING_PROPERTIES,
        "hardening rows follow the public Mach-O property order",
    );
    assert_eq!(
        state(image, BinaryHardeningProperty::Pie),
        BinaryHardeningState::Enabled,
        "MH_PIE marks an executable as position-independent",
    );
    assert_eq!(
        state(image, BinaryHardeningProperty::NoHeapExecution),
        BinaryHardeningState::Enabled,
        "MH_NO_HEAP_EXECUTION enables the no-heap-execution row",
    );
    assert_eq!(
        state(image, BinaryHardeningProperty::RestrictSegment),
        BinaryHardeningState::Enabled,
        "a segment named __RESTRICT enables the restrict-segment row",
    );
    let hardened_runtime = image
        .rows
        .iter()
        .find(|row| row.property == BinaryHardeningProperty::HardenedRuntime)
        .expect("parsed Mach-O includes the hardened-runtime row");
    assert_eq!(
        hardened_runtime.next_probe.as_deref(),
        Some("inspect_signature"),
        "hardened-runtime inspection remains delegated to signature inspection",
    );
    assert_eq!(
        image.slice, None,
        "thin images do not receive fat-slice identity"
    );
}

#[test]
fn cancellation_is_observed_before_macho_parsing() {
    let signal = CancellationSignal::new();
    signal.cancel();
    let failure = parse_macho_hardening(&macho(MachOptions::default()), &signal)
        .expect_err("pre-cancelled Mach-O hardening inspection stops before parsing");
    assert_eq!(
        failure,
        MachOHardeningFailure::Cancelled,
        "pre-cancelled parsing returns the typed cancellation failure",
    );
}

#[test]
fn pie_depends_on_macho_file_type() {
    let signal = CancellationSignal::new();
    let executable = parse_macho_hardening(&macho(MachOptions::default()), &signal)
        .expect("default thin Mach-O fixture parses");
    assert_eq!(
        state(&executable[0], BinaryHardeningProperty::Pie),
        BinaryHardeningState::Enabled
    );

    let no_pie = parse_macho_hardening(
        &macho(MachOptions {
            flags: Some(MH_NO_HEAP_EXECUTION),
            ..MachOptions::default()
        }),
        &signal,
    )
    .expect("thin Mach-O fixture without MH_PIE parses");
    assert_eq!(
        state(&no_pie[0], BinaryHardeningProperty::Pie),
        BinaryHardeningState::Disabled
    );

    for file_type in [MH_DYLIB, MH_BUNDLE, 0xfeed] {
        let image = parse_macho_hardening(
            &macho(MachOptions {
                file_type: Some(file_type),
                ..MachOptions::default()
            }),
            &signal,
        )
        .expect("supported thin Mach-O file-type fixture parses");
        assert_eq!(
            state(&image[0], BinaryHardeningProperty::Pie),
            BinaryHardeningState::NotApplicable
        );
    }
}

#[test]
fn encryption_commands_report_cryptid_and_duplicates_as_unknown() {
    let signal = CancellationSignal::new();
    for (cryptid, expected) in [
        (None, BinaryHardeningState::Disabled),
        (Some(false), BinaryHardeningState::Disabled),
        (Some(true), BinaryHardeningState::Enabled),
    ] {
        let image = parse_macho_hardening(
            &macho(MachOptions {
                encryption: cryptid,
                ..MachOptions::default()
            }),
            &signal,
        )
        .expect("Mach-O encryption fixture parses");
        assert_eq!(
            state(&image[0], BinaryHardeningProperty::Encrypted),
            expected
        );
    }

    let duplicate = parse_macho_hardening(
        &macho(MachOptions {
            encryption: Some(true),
            duplicate_encryption: true,
            ..MachOptions::default()
        }),
        &signal,
    )
    .expect("duplicate-encryption Mach-O fixture produces a parsed image");
    assert_eq!(duplicate[0].status, BinaryHardeningImageStatus::Parsed);
    assert_eq!(
        state(&duplicate[0], BinaryHardeningProperty::Encrypted),
        BinaryHardeningState::Unknown
    );
    let encrypted_row = duplicate[0]
        .rows
        .iter()
        .find(|row| row.property == BinaryHardeningProperty::Encrypted)
        .expect("parsed duplicate-encryption image includes its encrypted row");
    assert!(
        encrypted_row
            .note
            .as_deref()
            .expect("duplicate encryption records include an explanatory note")
            .contains("2 encryption load commands"),
        "duplicate encryption note reports the command count",
    );
}

#[test]
fn validates_symbol_offsets_even_after_finding_a_canary_import() {
    let result = parse_macho_hardening(
        &macho(MachOptions {
            stack_canary: true,
            invalid_symbol_after_canary: true,
            ..MachOptions::default()
        }),
        &CancellationSignal::new(),
    );
    assert!(matches!(result, Err(MachOHardeningFailure::Malformed(_))));
}

#[test]
fn fat_slices_isolate_big_endian_identity_and_malformed_siblings() {
    let good = macho(MachOptions::default());
    let big_endian = big_endian_macho();
    let mismatched = macho(MachOptions {
        cpu_type: Some(CPU_TYPE_X86_64),
        ..MachOptions::default()
    });
    let mut malformed = macho(MachOptions::default());
    put_u32(&mut malformed, 20, 4);
    let bytes = fat(&[
        (&good, CPU_TYPE_ARM64),
        (&big_endian, CPU_TYPE_ARM64),
        (&mismatched, CPU_TYPE_ARM64),
        (&malformed, CPU_TYPE_ARM64),
    ]);

    let images = parse_macho_hardening(&bytes, &CancellationSignal::new())
        .expect("fat Mach-O fixture returns one report per declared slice");
    assert_eq!(
        images.len(),
        4,
        "all four fat architecture entries are retained"
    );
    assert_eq!(images[0].status, BinaryHardeningImageStatus::Parsed);
    assert_eq!(
        images[0]
            .slice
            .as_ref()
            .expect("parsed fat slice retains its identity")
            .index,
        0,
        "first parsed architecture retains table index zero",
    );
    assert_eq!(images[1].status, BinaryHardeningImageStatus::Unknown);
    assert!(images[1].rows.is_empty());
    assert_eq!(images[1].byte_order, None);
    assert_eq!(images[2].status, BinaryHardeningImageStatus::Malformed);
    assert!(images[2].rows.is_empty());
    assert_eq!(images[2].machine, Some(CPU_TYPE_ARM64));
    assert_eq!(
        images[2].architecture,
        rea_domain::evidence::BinaryArchitecture::from_macho_cpu_type(CPU_TYPE_X86_64)
    );
    assert!(
        images[2]
            .reason
            .as_deref()
            .expect("identity mismatch includes a per-slice reason")
            .contains("CPU type/subtype disagrees"),
        "mismatched fat architecture identity is reported",
    );
    assert_eq!(images[3].status, BinaryHardeningImageStatus::Malformed);
    assert!(images[3].rows.is_empty());
    assert_eq!(
        state(&images[0], BinaryHardeningProperty::Pie),
        BinaryHardeningState::Enabled
    );

    assert!(matches!(
        parse_macho_hardening(&big_endian, &CancellationSignal::new()),
        Err(MachOHardeningFailure::Unsupported(_))
    ));
}

#[test]
fn rejects_out_of_file_segment_and_section_payload_ranges() {
    for options in [
        MachOptions {
            invalid_segment_range: true,
            ..MachOptions::default()
        },
        MachOptions {
            invalid_section_range: true,
            ..MachOptions::default()
        },
    ] {
        assert!(matches!(
            parse_macho_hardening(&macho(options), &CancellationSignal::new()),
            Err(MachOHardeningFailure::Malformed(_))
        ));
    }
}

#[test]
fn big_endian_fat_slices_are_unknown_with_the_slice_specific_reason() {
    let big_endian = big_endian_macho();
    let bytes = fat_with_endian(&[(&big_endian, 0)], true);
    let single_slice_images = parse_macho_hardening(&bytes, &CancellationSignal::new())
        .expect("one big-endian fat slice returns an unknown image report");
    assert_eq!(single_slice_images.len(), 1);
    assert_eq!(
        single_slice_images[0].status,
        BinaryHardeningImageStatus::Unknown
    );
    assert_eq!(
        single_slice_images[0].reason.as_deref(),
        Some("big-endian Mach-O slices are not supported")
    );

    let all_big_endian = fat_with_endian(&[(&big_endian, 0), (&big_endian, 0)], true);
    let multiple_slice_images = parse_macho_hardening(&all_big_endian, &CancellationSignal::new())
        .expect("multiple big-endian fat slices each return an unknown report");
    assert!(multiple_slice_images.iter().all(|image| {
        image.status == BinaryHardeningImageStatus::Unknown
            && image.reason.as_deref() == Some("big-endian Mach-O slices are not supported")
    }));
}

#[test]
fn reads_only_the_hidden_arm64_fat32_row_and_keeps_its_range_failure_per_image() {
    let declared = macho(MachOptions {
        cpu_type: Some(12),
        ..MachOptions::default()
    });
    let hidden = macho(MachOptions::default());
    let bytes = fat_with_hidden_arm64(&declared, &hidden, None);
    let parsed_images = parse_macho_hardening(&bytes, &CancellationSignal::new())
        .expect("hidden Arm64 architecture row returns an image report");
    assert_eq!(parsed_images.len(), 2);
    assert_eq!(parsed_images[1].status, BinaryHardeningImageStatus::Parsed);
    let hidden_record = parsed_images[1]
        .slice
        .as_ref()
        .expect("hidden parsed architecture retains its slice identity");
    assert_eq!(hidden_record.index, 1);
    assert_eq!(hidden_record.cpu_type, CPU_TYPE_ARM64);
    assert_eq!(hidden_record.architecture, "arm64");

    let invalid_hidden_size = u32::try_from(hidden.len())
        .expect("synthetic hidden-slice size fits u32")
        .checked_add(1)
        .expect("synthetic invalid hidden-slice size fits u32");
    let invalid_range_bytes = fat_with_hidden_arm64(&declared, &hidden, Some(invalid_hidden_size));
    let range_failure_images =
        parse_macho_hardening(&invalid_range_bytes, &CancellationSignal::new())
            .expect("invalid hidden architecture range remains isolated in its report");
    assert_eq!(range_failure_images.len(), 2);
    assert_eq!(
        range_failure_images[0].status,
        BinaryHardeningImageStatus::Parsed
    );
    assert_eq!(
        range_failure_images[1].status,
        BinaryHardeningImageStatus::Malformed
    );
    assert_eq!(
        range_failure_images[1].reason.as_deref(),
        Some("FAT architecture 1 slice range extends beyond the file")
    );
}

#[test]
fn fat64_does_not_admit_an_apple_hidden_row() {
    let declared = macho(MachOptions::default());
    let offset = 80usize;
    let mut bytes = vec![0; offset + declared.len()];
    bytes[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbf]);
    put_u32_be(&mut bytes, 4, 1);
    put_u32_be(&mut bytes, 8, CPU_TYPE_ARM64);
    put_u32_be(&mut bytes, 12, 0);
    bytes[16..24].copy_from_slice(
        &u64::try_from(offset)
            .expect("synthetic FAT64 slice offset fits u64")
            .to_be_bytes(),
    );
    bytes[24..32].copy_from_slice(
        &u64::try_from(declared.len())
            .expect("synthetic FAT64 slice size fits u64")
            .to_be_bytes(),
    );
    put_u32_be(&mut bytes, 32, 0);
    put_u32_be(&mut bytes, 40, CPU_TYPE_ARM64);
    put_u32_be(&mut bytes, 44, 0);
    put_u32_be(&mut bytes, 48, 256);
    put_u32_be(&mut bytes, 52, 128);
    bytes[offset..].copy_from_slice(&declared);

    let images = parse_macho_hardening(&bytes, &CancellationSignal::new())
        .expect("FAT64 fixture parses its one declared image");
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].status, BinaryHardeningImageStatus::Parsed);
}

#[test]
fn disambiguates_jvm_class_files_and_bounds_large_jvm_identity_checks() {
    let class_file = [
        0xca, 0xfe, 0xba, 0xbe, // magic
        0, 0, 0, 52, // minor and major versions
        0, 3, // constant-pool count
        1, 0, 1, b'A', // CONSTANT_Utf8
        7, 0, 1, // CONSTANT_Class
        0, 1, 0, 2, 0, 0, // flags, this_class, super_class
        0, 0, // interfaces
        0, 0, // fields
        0, 0, // methods
        0, 0, // attributes
    ];
    assert!(matches!(
        parse_macho_hardening(&class_file, &CancellationSignal::new()),
        Err(MachOHardeningFailure::Unsupported(reason))
            if reason == "File is not ELF, PE, or Mach-O"
    ));

    let malformed_class = [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0];
    assert!(matches!(
        parse_macho_hardening(&malformed_class, &CancellationSignal::new()),
        Err(MachOHardeningFailure::Malformed(reason))
            if reason == "FAT header declares no architectures"
    ));

    const JVM_IDENTITY_LIMIT: usize = 16 * 1024 * 1024;
    let mut large = vec![0; JVM_IDENTITY_LIMIT + 1];
    large[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    put_u32_be(&mut large, 4, 1);
    put_u32_be(&mut large, 8, 0x1234);
    put_u32_be(&mut large, 12, 0);
    put_u32_be(&mut large, 16, 28);
    let large_slice_size = u32::try_from(large.len())
        .expect("synthetic large FAT size fits u32")
        .checked_sub(28)
        .expect("synthetic large FAT has a header");
    put_u32_be(&mut large, 20, large_slice_size);
    put_u32_be(&mut large, 24, 0);
    assert!(matches!(
        parse_macho_hardening(&large, &CancellationSignal::new()),
        Err(MachOHardeningFailure::Unsupported(reason))
            if reason == "FAT/JVM identity is unresolved because the class identity scan exceeds the 16 MiB limit"
    ));
}

#[test]
fn enforces_load_command_budget_for_thin_and_fat_images() {
    const LOAD_COMMAND_LIMIT: u32 = 16 * 1024 * 1024;
    let mut thin = macho(MachOptions::default());
    put_u32(&mut thin, 20, LOAD_COMMAND_LIMIT + 1);
    assert!(matches!(
        parse_macho_hardening(&thin, &CancellationSignal::new()),
        Err(MachOHardeningFailure::Unsupported(reason))
            if reason == "load commands occupy 16777217 bytes, above the 16777216-byte limit"
    ));

    let bytes = fat(&[(&thin, CPU_TYPE_ARM64)]);
    let images = parse_macho_hardening(&bytes, &CancellationSignal::new())
        .expect("fat image with oversized load commands returns an image report");
    assert_eq!(images[0].status, BinaryHardeningImageStatus::Unknown);
    assert_eq!(
        images[0].reason.as_deref(),
        Some("load commands occupy 16777217 bytes, above the 16777216-byte limit")
    );
}

#[test]
fn preserves_unsigned_high_bit_macho_cpu_identity() {
    let cpu_type = 0xf000_0007;
    let cpu_subtype = 0xf000_0008;
    let image_bytes = macho(MachOptions {
        cpu_type: Some(cpu_type),
        cpu_subtype: Some(cpu_subtype),
        ..MachOptions::default()
    });
    let mut bytes = fat(&[(&image_bytes, cpu_type)]);
    put_u32_be(&mut bytes, 12, cpu_subtype);
    let images = parse_macho_hardening(&bytes, &CancellationSignal::new())
        .expect("unsigned CPU identity fixture returns a parsed image");
    let image = &images[0];
    assert_eq!(image.machine, Some(cpu_type));
    let value = serde_json::to_value(image).expect("hardening image serializes to JSON");
    assert_eq!(value["machine"].as_u64(), Some(u64::from(cpu_type)));
    assert_eq!(
        value["slice"]["cpu_type"].as_u64(),
        Some(u64::from(cpu_type))
    );
    assert_eq!(
        value["slice"]["cpu_subtype"].as_u64(),
        Some(u64::from(cpu_subtype))
    );
    assert_eq!(value["slice"]["architecture"], "cpu-f0000007");
}
