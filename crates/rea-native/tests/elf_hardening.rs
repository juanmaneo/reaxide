//! Public-API tests for ELF hardening rows, feature notes, and imports.

#![allow(clippy::expect_used, clippy::panic)]

use rea_domain::cancellation::CancellationSignal;
use rea_domain::native::binary_hardening::{
    BinaryHardeningProperty, BinaryHardeningRow, BinaryHardeningState,
};
use rea_domain::native::elf::ElfFileRange;
use rea_native::elf::{ElfHardeningFailure, parse_elf_hardening};
use rea_test_fixtures::elf_notes::elf_note_with;

const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_NOTE: u32 = 4;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_PROPERTY: u32 = 0x6474_e553;
const SHT_STRTAB: u32 = 3;
const SHT_NOTE: u32 = 7;
const SHT_DYNSYM: u32 = 11;
const SHF_COMPRESSED: u64 = 0x800;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
const VIRTUAL_BASE: u64 = 0x400000;
const ELF64_HEADER_BYTES: usize = 64;
const ELF64_PROGRAM_BYTES: usize = 56;
const ELF64_SECTION_BYTES: usize = 64;
const ELF64_SYMBOL_BYTES: usize = 24;

struct NoteSection {
    start: usize,
    size: usize,
    compressed: bool,
    alignment: u64,
}

struct NoteSetup {
    bytes: Vec<u8>,
    property_segment: bool,
    note_segment: bool,
    section: Option<NoteSection>,
}

struct SymbolSpec {
    name: &'static [u8],
    binding: u8,
    section_index: u16,
}

#[derive(Default)]
struct ElfOptions {
    stack_flags: Option<u32>,
    notes: Option<NoteSetup>,
    symbols: Vec<SymbolSpec>,
}

struct Fixture {
    bytes: Vec<u8>,
    note_offset: Option<usize>,
    stack_flags_offset: Option<usize>,
    symbol_name_offsets: Vec<usize>,
}

struct Program {
    program_type: u32,
    flags: u32,
    offset: u64,
    address: u64,
    file_size: u64,
    memory_size: u64,
    alignment: u64,
}

struct Section {
    section_type: u32,
    flags: u64,
    address: u64,
    offset: u64,
    size: u64,
    link: u32,
    alignment: u64,
    entry_size: u64,
}

fn append_u16(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn append_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn append_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn exact_u64(value: usize, label: &str) -> u64 {
    u64::try_from(value).expect(label)
}

fn virtual_address(offset: usize) -> u64 {
    VIRTUAL_BASE
        .checked_add(exact_u64(offset, "synthetic file offset"))
        .expect("synthetic virtual address does not overflow")
}

fn fixture(options: ElfOptions) -> Fixture {
    let has_dynamic_symbols = !options.symbols.is_empty();
    let mut programs = vec![Program {
        program_type: PT_LOAD,
        flags: 4,
        offset: 0,
        address: VIRTUAL_BASE,
        file_size: 0,
        memory_size: 0,
        alignment: 1,
    }];
    let stack_program_index = options.stack_flags.map(|flags| {
        let index = programs.len();
        programs.push(Program {
            program_type: PT_GNU_STACK,
            flags,
            offset: 0,
            address: 0,
            file_size: 0,
            memory_size: 0,
            alignment: 16,
        });
        index
    });

    let note_program_count = options.notes.as_ref().map_or(0, |setup| {
        usize::from(setup.property_segment) + usize::from(setup.note_segment)
    });
    let program_count = programs
        .len()
        .checked_add(usize::from(has_dynamic_symbols))
        .and_then(|count| count.checked_add(note_program_count))
        .expect("synthetic program-header count does not overflow");
    let program_header_bytes = program_count
        .checked_mul(ELF64_PROGRAM_BYTES)
        .expect("synthetic program-header size does not overflow");
    let header_and_program_bytes = ELF64_HEADER_BYTES
        .checked_add(program_header_bytes)
        .expect("synthetic ELF header table size does not overflow");
    let mut bytes = vec![0; header_and_program_bytes];
    let mut sections = Vec::new();
    let mut symbol_name_offsets = Vec::new();
    let mut note_offset = None;

    if has_dynamic_symbols {
        let mut strings = vec![0];
        let mut name_offsets = Vec::with_capacity(options.symbols.len());
        for symbol in &options.symbols {
            name_offsets.push(strings.len());
            strings.extend_from_slice(symbol.name);
            strings.push(0);
        }
        let strings_offset = bytes.len();
        bytes.extend_from_slice(&strings);
        let symbols_offset = bytes.len();
        let mut symbols = vec![0; ELF64_SYMBOL_BYTES];
        for (symbol, name_offset) in options.symbols.iter().zip(name_offsets) {
            append_u32(
                &mut symbols,
                u32::try_from(name_offset).expect("synthetic symbol name offset fits u32"),
            );
            symbols.push(symbol.binding << 4);
            symbols.push(0);
            append_u16(&mut symbols, symbol.section_index);
            append_u64(&mut symbols, 0);
            append_u64(&mut symbols, 0);
            symbol_name_offsets.push(strings_offset + name_offset);
        }
        bytes.extend_from_slice(&symbols);
        let symbols_size = symbols.len();
        let dynamic_table_offset = bytes.len();
        let dynamic_entries = [
            (5_i64, virtual_address(strings_offset)),
            (
                10_i64,
                exact_u64(strings.len(), "synthetic string-table size"),
            ),
            (6_i64, virtual_address(symbols_offset)),
            (
                11_i64,
                u64::try_from(ELF64_SYMBOL_BYTES).expect("symbol width fits u64"),
            ),
            (0_i64, 0_u64),
        ];
        for (tag, value) in dynamic_entries {
            bytes.extend_from_slice(&tag.to_le_bytes());
            append_u64(&mut bytes, value);
        }
        let dynamic_size = bytes.len() - dynamic_table_offset;

        sections.push(Section {
            section_type: SHT_STRTAB,
            flags: 0,
            address: virtual_address(strings_offset),
            offset: exact_u64(strings_offset, "string-table offset"),
            size: exact_u64(strings.len(), "string-table size"),
            link: 0,
            alignment: 1,
            entry_size: 0,
        });
        sections.push(Section {
            section_type: SHT_DYNSYM,
            flags: 0,
            address: virtual_address(symbols_offset),
            offset: exact_u64(symbols_offset, "dynamic-symbol table offset"),
            size: exact_u64(symbols_size, "dynamic-symbol table size"),
            link: 1,
            alignment: 8,
            entry_size: u64::try_from(ELF64_SYMBOL_BYTES).expect("symbol width fits u64"),
        });
        programs.push(Program {
            program_type: PT_DYNAMIC,
            flags: 6,
            offset: exact_u64(dynamic_table_offset, "dynamic-table offset"),
            address: virtual_address(dynamic_table_offset),
            file_size: exact_u64(dynamic_size, "dynamic-table size"),
            memory_size: exact_u64(dynamic_size, "dynamic-table size"),
            alignment: 8,
        });
    }

    if let Some(notes) = options.notes {
        let offset = bytes.len();
        note_offset = Some(offset);
        bytes.extend_from_slice(&notes.bytes);
        let note_size = exact_u64(notes.bytes.len(), "GNU note-table size");
        if notes.property_segment {
            programs.push(Program {
                program_type: PT_GNU_PROPERTY,
                flags: 4,
                offset: exact_u64(offset, "GNU property-table offset"),
                address: 0,
                file_size: note_size,
                memory_size: note_size,
                alignment: 8,
            });
        }
        if notes.note_segment {
            programs.push(Program {
                program_type: PT_NOTE,
                flags: 4,
                offset: exact_u64(offset, "note-table offset"),
                address: 0,
                file_size: note_size,
                memory_size: note_size,
                alignment: 8,
            });
        }
        if let Some(section) = notes.section {
            let section_offset = offset
                .checked_add(section.start)
                .expect("synthetic note-section offset does not overflow");
            sections.push(Section {
                section_type: SHT_NOTE,
                flags: if section.compressed {
                    SHF_COMPRESSED
                } else {
                    0
                },
                address: 0,
                offset: exact_u64(section_offset, "note-section offset"),
                size: exact_u64(section.size, "note-section size"),
                link: 0,
                alignment: section.alignment,
                entry_size: 0,
            });
        }
    }

    let section_offset = bytes.len();
    let section_count = sections
        .len()
        .checked_add(1)
        .expect("synthetic section count does not overflow");
    let null_section_end = section_offset
        .checked_add(ELF64_SECTION_BYTES)
        .expect("synthetic null section header end does not overflow");
    bytes.resize(null_section_end, 0);
    for section in &sections {
        append_u32(&mut bytes, 0);
        append_u32(&mut bytes, section.section_type);
        append_u64(&mut bytes, section.flags);
        append_u64(&mut bytes, section.address);
        append_u64(&mut bytes, section.offset);
        append_u64(&mut bytes, section.size);
        append_u32(&mut bytes, section.link);
        append_u32(&mut bytes, 0);
        append_u64(&mut bytes, section.alignment);
        append_u64(&mut bytes, section.entry_size);
    }
    let section_table_bytes = section_count
        .checked_mul(ELF64_SECTION_BYTES)
        .expect("synthetic section table size does not overflow");
    let section_table_end = section_offset
        .checked_add(section_table_bytes)
        .expect("synthetic section table end does not overflow");
    programs[0].file_size = exact_u64(section_table_end, "load segment file size");
    programs[0].memory_size = programs[0].file_size;

    let mut header = vec![0; ELF64_HEADER_BYTES];
    header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put_u16(&mut header, 16, ET_DYN);
    put_u16(&mut header, 18, EM_X86_64);
    put_u32(&mut header, 20, 1);
    put_u64(
        &mut header,
        32,
        exact_u64(ELF64_HEADER_BYTES, "program-header offset"),
    );
    put_u64(
        &mut header,
        40,
        exact_u64(section_offset, "section-header offset"),
    );
    put_u16(
        &mut header,
        52,
        u16::try_from(ELF64_HEADER_BYTES).expect("ELF header width fits u16"),
    );
    put_u16(
        &mut header,
        54,
        u16::try_from(ELF64_PROGRAM_BYTES).expect("program-header width fits u16"),
    );
    put_u16(
        &mut header,
        56,
        u16::try_from(programs.len()).expect("program-header count fits u16"),
    );
    put_u16(
        &mut header,
        58,
        u16::try_from(ELF64_SECTION_BYTES).expect("section-header width fits u16"),
    );
    put_u16(
        &mut header,
        60,
        u16::try_from(section_count).expect("section-header count fits u16"),
    );
    put_u16(&mut header, 62, 0);
    bytes[..ELF64_HEADER_BYTES].copy_from_slice(&header);

    let mut stack_flags_offset = None;
    for (index, program) in programs.iter().enumerate() {
        let offset = ELF64_HEADER_BYTES + index * ELF64_PROGRAM_BYTES;
        put_u32(&mut bytes, offset, program.program_type);
        put_u32(&mut bytes, offset + 4, program.flags);
        put_u64(&mut bytes, offset + 8, program.offset);
        put_u64(&mut bytes, offset + 16, program.address);
        put_u64(&mut bytes, offset + 24, program.address);
        put_u64(&mut bytes, offset + 32, program.file_size);
        put_u64(&mut bytes, offset + 40, program.memory_size);
        put_u64(&mut bytes, offset + 48, program.alignment);
        if Some(index) == stack_program_index {
            stack_flags_offset = Some(offset + 4);
        }
    }

    Fixture {
        bytes,
        note_offset,
        stack_flags_offset,
        symbol_name_offsets,
    }
}

fn property_notes(values: &[u32]) -> Vec<u8> {
    let mut descriptor = Vec::new();
    for value in values {
        append_u32(&mut descriptor, GNU_PROPERTY_X86_FEATURE_1_AND);
        append_u32(&mut descriptor, 4);
        append_u32(&mut descriptor, *value);
        append_u32(&mut descriptor, 0);
    }
    elf_note_with("GNU", 5, &descriptor, true, 8)
}

fn row_for(
    image: &rea_domain::native::binary_hardening::BinaryHardeningImage,
    property: BinaryHardeningProperty,
) -> &BinaryHardeningRow {
    image
        .rows
        .iter()
        .find(|row| row.property == property)
        .expect("parsed ELF image includes the requested hardening row")
}

fn parse(fixture: &Fixture) -> rea_domain::native::binary_hardening::BinaryHardeningImage {
    parse_elf_hardening(&fixture.bytes, &CancellationSignal::new())
        .expect("well-formed synthetic ELF hardening fixture parses")
}

#[test]
fn cancellation_is_observed_before_elf_parsing() {
    let signal = CancellationSignal::new();
    signal.cancel();
    let failure = parse_elf_hardening(b"\x7fELF", &signal)
        .expect_err("pre-cancelled ELF hardening inspection does not parse input bytes");
    assert_eq!(
        failure,
        ElfHardeningFailure::Cancelled,
        "pre-cancelled parsing returns the typed cancellation failure",
    );
}

#[test]
fn nx_row_locates_stack_flags_and_keeps_an_absent_stack_unknown() {
    let with_stack = fixture(ElfOptions {
        stack_flags: Some(0),
        ..ElfOptions::default()
    });
    let stack_report = parse(&with_stack);
    let stack_nx = row_for(&stack_report, BinaryHardeningProperty::Nx);
    assert_eq!(
        stack_nx.state,
        BinaryHardeningState::Enabled,
        "a PT_GNU_STACK header without PF_X establishes a non-executable stack",
    );
    assert_eq!(
        stack_nx.location,
        Some(ElfFileRange {
            offset: u32::try_from(with_stack.stack_flags_offset.expect("stack header exists"))
                .expect("stack flag location fits ELF evidence range"),
            bytes: 4,
        }),
        "NX evidence points at the ELF64 program-header p_flags field",
    );

    let without_stack = fixture(ElfOptions::default());
    let absent_stack_report = parse(&without_stack);
    let absent_stack_nx = row_for(&absent_stack_report, BinaryHardeningProperty::Nx);
    assert_eq!(
        absent_stack_nx.state,
        BinaryHardeningState::Unknown,
        "an absent PT_GNU_STACK does not apply an architecture default",
    );
    assert!(
        absent_stack_nx
            .note
            .as_deref()
            .expect("unknown absent-stack row explains the Linux default limitation")
            .contains("This inspection does not apply that default"),
        "the absent-stack note states that architecture defaults are not inferred",
    );
}

#[test]
fn conflicting_gnu_feature_words_are_unknown_at_the_first_word() {
    let notes = property_notes(&[1, 3]);
    let fixture = fixture(ElfOptions {
        notes: Some(NoteSetup {
            bytes: notes,
            property_segment: true,
            note_segment: false,
            section: None,
        }),
        ..ElfOptions::default()
    });
    let conflict_report = parse(&fixture);
    let conflict_feature = row_for(&conflict_report, BinaryHardeningProperty::CetIbtShstk);
    let note_offset = fixture.note_offset.expect("GNU property note is present");
    assert_eq!(
        conflict_feature.state,
        BinaryHardeningState::Unknown,
        "conflicting GNU feature records do not select either value",
    );
    assert_eq!(
        conflict_feature.location,
        Some(ElfFileRange {
            offset: u32::try_from(note_offset + 24)
                .expect("first GNU property word offset fits evidence range"),
            bytes: 4,
        }),
        "the conflict points at the first observed feature word",
    );
    assert!(
        conflict_feature.basis.contains("property notes disagree"),
        "the basis explains why the feature state is unknown",
    );
}

#[test]
fn compressed_note_tables_are_incomplete_and_exact_aliases_are_read_once() {
    let notes = property_notes(&[3]);
    let compressed = fixture(ElfOptions {
        notes: Some(NoteSetup {
            section: Some(NoteSection {
                start: 0,
                size: notes.len(),
                compressed: true,
                alignment: 8,
            }),
            bytes: notes.clone(),
            property_segment: false,
            note_segment: true,
        }),
        ..ElfOptions::default()
    });
    let compressed_report = parse(&compressed);
    let compressed_feature = row_for(&compressed_report, BinaryHardeningProperty::CetIbtShstk);
    assert_eq!(
        compressed_feature.state,
        BinaryHardeningState::Unknown,
        "compressed SHT_NOTE bytes are not reinterpreted through an overlapping PT_NOTE",
    );
    assert_eq!(
        compressed_feature.note.as_deref(),
        Some(
            "A compressed SHT_NOTE section may hold GNU property notes, and its descriptors were not read."
        ),
        "the unknown feature row retains the compressed-note limitation",
    );

    let aliases = fixture(ElfOptions {
        notes: Some(NoteSetup {
            section: Some(NoteSection {
                start: 0,
                size: notes.len(),
                compressed: false,
                alignment: 8,
            }),
            bytes: notes,
            property_segment: true,
            note_segment: true,
        }),
        ..ElfOptions::default()
    });
    let alias_report = parse(&aliases);
    let alias_feature = row_for(&alias_report, BinaryHardeningProperty::CetIbtShstk);
    assert_eq!(
        alias_feature.state,
        BinaryHardeningState::Enabled,
        "exact PT_GNU_PROPERTY, SHT_NOTE, and PT_NOTE aliases are parsed once",
    );
    assert_eq!(
        alias_feature.note, None,
        "exact aliases do not make GNU feature coverage incomplete",
    );
}

#[test]
fn overlapping_note_tables_make_gnu_feature_coverage_unknown() {
    let notes = property_notes(&[3]);
    let fixture = fixture(ElfOptions {
        notes: Some(NoteSetup {
            section: Some(NoteSection {
                start: 4,
                size: 12,
                compressed: false,
                alignment: 8,
            }),
            bytes: notes,
            property_segment: true,
            note_segment: false,
        }),
        ..ElfOptions::default()
    });
    let overlap_report = parse(&fixture);
    let overlap_feature = row_for(&overlap_report, BinaryHardeningProperty::CetIbtShstk);
    assert_eq!(
        overlap_feature.state,
        BinaryHardeningState::Unknown,
        "an overlapping note table with different boundaries cannot establish the feature word",
    );
    assert_eq!(
        overlap_feature.note.as_deref(),
        Some(
            "An ELF note table starts or ends inside another note table, so its notes may not be notes of the covering stream."
        ),
        "the unknown row preserves the overlapping-table boundary explanation",
    );
}

#[test]
fn identical_note_ranges_with_different_alignments_are_incomplete() {
    let notes = property_notes(&[3]);
    let fixture = fixture(ElfOptions {
        notes: Some(NoteSetup {
            section: Some(NoteSection {
                start: 0,
                size: notes.len(),
                compressed: false,
                alignment: 4,
            }),
            bytes: notes,
            property_segment: true,
            note_segment: false,
        }),
        ..ElfOptions::default()
    });
    let alignment_report = parse(&fixture);
    let alignment_feature = row_for(&alignment_report, BinaryHardeningProperty::CetIbtShstk);
    assert_eq!(
        alignment_feature.state,
        BinaryHardeningState::Unknown,
        "identical note bytes with different alignments may frame different notes",
    );
    assert_eq!(
        alignment_feature.note.as_deref(),
        Some(
            "ELF note tables name the same bytes with different note alignments, so they may frame different notes."
        ),
        "the feature row explains why differing note alignments are incomplete",
    );
}

#[test]
fn dynamic_symbol_scan_uses_only_undefined_non_local_imports() {
    let fixture = fixture(ElfOptions {
        symbols: vec![
            SymbolSpec {
                name: b"__stack_chk_fail",
                binding: 0,
                section_index: 0,
            },
            SymbolSpec {
                name: b"__stack_chk_fail",
                binding: 1,
                section_index: 1,
            },
            SymbolSpec {
                name: b"__stack_chk_fail",
                binding: 1,
                section_index: 0,
            },
        ],
        ..ElfOptions::default()
    });
    let import_report = parse(&fixture);
    let stack_protector = row_for(&import_report, BinaryHardeningProperty::StackProtector);
    assert_eq!(
        stack_protector.state,
        BinaryHardeningState::Enabled,
        "the loader-declared undefined non-local stack-check symbol establishes stack protection",
    );
    assert_eq!(
        stack_protector.location,
        Some(ElfFileRange {
            offset: u32::try_from(
                *fixture
                    .symbol_name_offsets
                    .last()
                    .expect("undefined global symbol name was added"),
            )
            .expect("dynamic string offset fits evidence range"),
            bytes: u32::try_from("__stack_chk_fail".len())
                .expect("dynamic symbol name length fits evidence range"),
        }),
        "the import evidence points at the accepted undefined global symbol name",
    );
}
