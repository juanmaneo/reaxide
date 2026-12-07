//! Public-API tests for ELF dynamic-symbol export parsing.

#![allow(clippy::expect_used, clippy::panic)]

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::native_exports::{
    ElfExport, ElfExportVersion, ElfVersionRecord, NativeExportIssue, NativeExports,
    NativeExportsCoverage, NativeExportsCoverageStatus,
};
use rea_native::elf::{ElfExportsFailure, parse_elf_exports};

const SHT_STRTAB: u32 = 3;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;
const PT_DYNAMIC: u32 = 2;

fn first_dynsym_offset(bytes: &[u8]) -> usize {
    let section_offset = usize::try_from(u64::from_le_bytes(
        bytes[40..48]
            .try_into()
            .expect("ELF64 e_shoff field has eight bytes"),
    ))
    .expect("synthetic section offset fits usize");
    let section_count = usize::from(u16::from_le_bytes(
        bytes[60..62]
            .try_into()
            .expect("ELF64 e_shnum field has two bytes"),
    ));
    for index in 0..section_count {
        let at = section_offset + index * 64;
        let section_type = u32::from_le_bytes(
            bytes[at + 4..at + 8]
                .try_into()
                .expect("section type has four bytes"),
        );
        if section_type == SHT_DYNSYM {
            return usize::try_from(u64::from_le_bytes(
                bytes[at + 24..at + 32]
                    .try_into()
                    .expect("ELF64 sh_offset has eight bytes"),
            ))
            .expect("synthetic dynsym offset fits usize");
        }
    }
    panic!("synthetic image contains SHT_DYNSYM");
}

#[derive(Clone)]
struct TestSymbol {
    name: Vec<u8>,
    binding: u8,
    symbol_type: u8,
    visibility: u8,
    section_index: u16,
    value: u64,
    size: u64,
    version: u16,
}

impl TestSymbol {
    fn named(name: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            binding: 1,
            symbol_type: 2,
            visibility: 0,
            section_index: 1,
            value: 0x1000,
            size: 8,
            version: 1,
        }
    }
}

#[derive(Clone)]
struct TestSection {
    section_type: u32,
    link: u32,
    info: u32,
    entry_size: u64,
    data: Vec<u8>,
}

struct TestImageOptions {
    symbols: Vec<TestSymbol>,
    include_versym: bool,
    versym_override: Option<Vec<u8>>,
    requirements: Vec<(u16, Vec<u8>)>,
    definitions: Vec<(u16, Vec<u8>)>,
    malformed_requirement_aux: bool,
    dynamic_segment: bool,
    sections_present: bool,
    include_dynsym: bool,
}

impl Default for TestImageOptions {
    fn default() -> Self {
        Self {
            symbols: Vec::new(),
            include_versym: false,
            versym_override: None,
            requirements: Vec::new(),
            definitions: Vec::new(),
            malformed_requirement_aux: false,
            dynamic_segment: false,
            sections_present: true,
            include_dynsym: true,
        }
    }
}

fn artifact(bytes: &[u8]) -> InspectedArtifact {
    InspectedArtifact {
        path: "/fixture/lib.so".to_owned(),
        sha256: Sha256Digest::of(bytes),
        bytes: u32::try_from(bytes.len()).expect("synthetic artifact byte count fits u32"),
    }
}

fn append_string(strings: &mut Vec<u8>, value: &[u8]) -> u32 {
    let offset = u32::try_from(strings.len()).expect("synthetic string table offset fits u32");
    strings.extend_from_slice(value);
    strings.push(0);
    offset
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

fn make_image(options: TestImageOptions) -> Vec<u8> {
    let mut strings = vec![0];
    let symbol_name_offsets: Vec<u32> = options
        .symbols
        .iter()
        .map(|symbol| append_string(&mut strings, &symbol.name))
        .collect();
    let requirement_offsets: Vec<u32> = options
        .requirements
        .iter()
        .map(|(_, name)| append_string(&mut strings, name))
        .collect();
    let definition_offsets: Vec<u32> = options
        .definitions
        .iter()
        .map(|(_, name)| append_string(&mut strings, name))
        .collect();

    let mut dynsym = vec![0; 24];
    for (symbol, name_offset) in options.symbols.iter().zip(symbol_name_offsets) {
        append_u32(&mut dynsym, name_offset);
        dynsym.push((symbol.binding << 4) | (symbol.symbol_type & 0x0f));
        dynsym.push(symbol.visibility);
        append_u16(&mut dynsym, symbol.section_index);
        append_u64(&mut dynsym, symbol.value);
        append_u64(&mut dynsym, symbol.size);
    }

    let mut sections = vec![TestSection {
        section_type: 0,
        link: 0,
        info: 0,
        entry_size: 0,
        data: Vec::new(),
    }];
    if options.sections_present {
        sections.push(TestSection {
            section_type: SHT_STRTAB,
            link: 0,
            info: 0,
            entry_size: 0,
            data: strings,
        });
        if options.include_dynsym {
            sections.push(TestSection {
                section_type: SHT_DYNSYM,
                link: 1,
                info: 0,
                entry_size: 24,
                data: dynsym,
            });
        }
        if options.include_versym {
            let mut versions = vec![0, 0];
            for symbol in &options.symbols {
                versions.extend_from_slice(&symbol.version.to_le_bytes());
            }
            sections.push(TestSection {
                section_type: SHT_GNU_VERSYM,
                link: 2,
                info: 0,
                entry_size: 2,
                data: options.versym_override.unwrap_or(versions),
            });
        }
        if !options.requirements.is_empty() {
            let mut requirements = Vec::new();
            for (index, (version_index, _)) in options.requirements.iter().enumerate() {
                append_u16(&mut requirements, 1);
                append_u16(&mut requirements, 1);
                append_u32(&mut requirements, 0);
                append_u32(&mut requirements, 16);
                append_u32(
                    &mut requirements,
                    if index + 1 < options.requirements.len() {
                        32
                    } else {
                        0
                    },
                );
                append_u32(&mut requirements, 0);
                append_u16(&mut requirements, 0);
                append_u16(&mut requirements, *version_index);
                append_u32(&mut requirements, requirement_offsets[index]);
                append_u32(&mut requirements, 0);
            }
            if options.malformed_requirement_aux {
                requirements[8..12].copy_from_slice(&31u32.to_le_bytes());
            }
            sections.push(TestSection {
                section_type: SHT_GNU_VERNEED,
                link: 1,
                info: u32::try_from(options.requirements.len())
                    .expect("synthetic version requirement count fits u32"),
                entry_size: 0,
                data: requirements,
            });
        }
        if !options.definitions.is_empty() {
            let mut definitions = Vec::new();
            for (index, (version_index, _)) in options.definitions.iter().enumerate() {
                append_u16(&mut definitions, 1);
                append_u16(&mut definitions, 0);
                append_u16(&mut definitions, *version_index);
                append_u16(&mut definitions, 1);
                append_u32(&mut definitions, 0);
                append_u32(&mut definitions, 20);
                append_u32(
                    &mut definitions,
                    if index + 1 < options.definitions.len() {
                        28
                    } else {
                        0
                    },
                );
                append_u32(&mut definitions, definition_offsets[index]);
                append_u32(&mut definitions, 0);
            }
            sections.push(TestSection {
                section_type: SHT_GNU_VERDEF,
                link: 1,
                info: u32::try_from(options.definitions.len())
                    .expect("synthetic version definition count fits u32"),
                entry_size: 0,
                data: definitions,
            });
        }
    }

    let program_count = usize::from(options.dynamic_segment);
    let mut bytes = vec![0; 64 + program_count * 56];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    if options.dynamic_segment {
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
    }

    if options.sections_present {
        let mut section_records = Vec::new();
        for section in &sections {
            let offset = if section.data.is_empty() {
                0u64
            } else {
                let offset = u64::try_from(bytes.len()).expect("synthetic section offset fits u64");
                bytes.extend_from_slice(&section.data);
                offset
            };
            section_records.push((
                section,
                offset,
                u64::try_from(section.data.len()).expect("synthetic section size fits u64"),
            ));
        }
        let section_offset =
            u64::try_from(bytes.len()).expect("synthetic section table offset fits u64");
        for (section, offset, size) in section_records {
            append_u32(&mut bytes, 0);
            append_u32(&mut bytes, section.section_type);
            append_u64(&mut bytes, 0);
            append_u64(&mut bytes, 0);
            append_u64(&mut bytes, offset);
            append_u64(&mut bytes, size);
            append_u32(&mut bytes, section.link);
            append_u32(&mut bytes, section.info);
            append_u64(&mut bytes, 1);
            append_u64(&mut bytes, section.entry_size);
        }
        bytes[40..48].copy_from_slice(&section_offset.to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[60..62].copy_from_slice(
            &u16::try_from(sections.len())
                .expect("synthetic section count fits u16")
                .to_le_bytes(),
        );
        bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    }
    bytes
}

fn parse(options: TestImageOptions) -> Result<NativeExports, ElfExportsFailure> {
    let bytes = make_image(options);
    parse_elf_exports(&bytes, artifact(&bytes), &CancellationSignal::new())
}

fn elf_result(
    result: NativeExports,
) -> (
    Vec<ElfExport>,
    NativeExportsCoverage,
    Vec<NativeExportIssue>,
) {
    match result {
        NativeExports::Elf {
            exports,
            coverage,
            issues,
            ..
        } => (exports, coverage, issues),
        NativeExports::Pe { .. } => panic!("parser returned PE exports"),
    }
}

#[test]
fn retains_defined_export_classes_and_exact_raw_name_bytes() {
    let symbols = vec![
        TestSymbol::named("global"),
        TestSymbol {
            binding: 2,
            symbol_type: 1,
            value: 0x1001,
            ..TestSymbol::named("weak")
        },
        TestSymbol {
            binding: 10,
            symbol_type: 10,
            visibility: 3,
            value: 0x1002,
            ..TestSymbol::named("unique_ifunc")
        },
        TestSymbol {
            name: vec![b'n', 0xff],
            value: 0x1003,
            ..TestSymbol::named(Vec::<u8>::new())
        },
        TestSymbol {
            visibility: 2,
            ..TestSymbol::named("hidden")
        },
        TestSymbol {
            section_index: 0,
            ..TestSymbol::named("undefined")
        },
        TestSymbol {
            binding: 0,
            ..TestSymbol::named("local")
        },
    ];
    let result = parse(TestImageOptions {
        symbols,
        ..TestImageOptions::default()
    })
    .expect("synthetic ELF export fixture parses");
    let (exports, coverage, issues) = elf_result(result);
    assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
    assert_eq!((coverage.examined_entries, coverage.exports), (7, 4));
    assert!(issues.is_empty());
    assert_eq!(exports[0].binding, "global");
    assert_eq!(exports[1].binding, "weak");
    assert_eq!(exports[1].symbol_type, "object");
    assert_eq!(exports[2].binding, "unique");
    assert_eq!(exports[2].visibility, "protected");
    assert_eq!(exports[2].symbol_type, "ifunc");
    assert_eq!(exports[3].name, "nÿ");
    assert_eq!(exports[3].name_bytes_base64.as_deref(), Some("bv8="));
    assert!(!exports[3].name_utf8_decodable);
}

#[test]
fn resolves_requirements_and_definitions_repeatedly_with_definition_precedence() {
    let mut first = TestSymbol::named("defined_twice");
    first.version = 2;
    let mut second = TestSymbol::named("defined_again");
    second.version = 2;
    let mut required = TestSymbol::named("required_hidden");
    required.version = 0x8003;
    let mut index_zero = TestSymbol::named("index_zero");
    index_zero.version = 0;
    let mut index_one = TestSymbol::named("index_one");
    index_one.version = 1;
    let (exports, coverage, issues) = elf_result(
        parse(TestImageOptions {
            symbols: vec![first, second, required, index_zero, index_one],
            include_versym: true,
            requirements: vec![(2, b"REQUIREMENT".to_vec()), (3, b"GLIBC_2.2.5".to_vec())],
            definitions: vec![(2, b"DEFINITION".to_vec())],
            ..TestImageOptions::default()
        })
        .expect("synthetic versioned ELF export fixture parses"),
    );
    assert_eq!(
        coverage.status,
        NativeExportsCoverageStatus::Complete,
        "well-formed version metadata keeps export coverage complete"
    );
    assert!(issues.is_empty());
    assert_eq!(
        exports[0].version.as_ref().and_then(version_name),
        Some("DEFINITION")
    );
    assert_eq!(
        exports[1].version.as_ref().and_then(version_name),
        Some("DEFINITION")
    );
    assert_eq!(
        exports[2].version.as_ref().and_then(version_name),
        Some("GLIBC_2.2.5")
    );
    assert!(matches!(
        exports[2].version.as_ref(),
        Some(ElfExportVersion::Record(ElfVersionRecord {
            hidden: true,
            ..
        }))
    ));
    assert!(exports[3].version.is_none());
    assert!(exports[4].version.is_none());
}

fn version_name(version: &ElfExportVersion) -> Option<&str> {
    match version {
        ElfExportVersion::Unknown(_) => None,
        ElfExportVersion::Record(record) => record.name.as_deref(),
    }
}

#[test]
fn malformed_symbol_version_table_keeps_exports_with_unknown_versions() {
    let mut first = TestSymbol::named("first");
    first.version = 2;
    let mut second = TestSymbol::named("second");
    second.version = 3;
    let (exports, coverage, issues) = elf_result(
        parse(TestImageOptions {
            symbols: vec![first, second],
            include_versym: true,
            versym_override: Some(vec![0, 0, 2, 0]),
            ..TestImageOptions::default()
        })
        .expect("malformed symbol-version fixture retains its export rows"),
    );
    assert_eq!(coverage.status, NativeExportsCoverageStatus::Partial);
    assert_eq!(
        coverage.reason.as_deref(),
        Some("1 export table issue(s) affect reported rows or metadata; see issues")
    );
    assert_eq!(exports.len(), 2);
    assert!(
        exports
            .iter()
            .all(|export| matches!(export.version.as_ref(), Some(ElfExportVersion::Unknown(_))))
    );
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].code, "version_unresolved");
}

#[test]
fn malformed_requirement_chain_is_partial_without_dropping_symbols() {
    let mut symbol = TestSymbol::named("still_exported");
    symbol.version = 2;
    let (exports, coverage, issues) = elf_result(
        parse(TestImageOptions {
            symbols: vec![symbol],
            include_versym: true,
            requirements: vec![(2, b"REQ".to_vec())],
            malformed_requirement_aux: true,
            ..TestImageOptions::default()
        })
        .expect("malformed version-requirement fixture retains its export row"),
    );
    assert_eq!(coverage.status, NativeExportsCoverageStatus::Partial);
    assert_eq!(exports.len(), 1);
    assert!(matches!(
        exports[0].version.as_ref(),
        Some(ElfExportVersion::Record(ElfVersionRecord {
            name: None,
            ..
        }))
    ));
    assert!(
        issues
            .iter()
            .any(|issue| issue.code == "version_unresolved")
    );
}

#[test]
fn reports_unsupported_dynamic_segment_cases() {
    for options in [
        TestImageOptions {
            sections_present: false,
            ..TestImageOptions::default()
        },
        TestImageOptions {
            dynamic_segment: true,
            include_dynsym: false,
            ..TestImageOptions::default()
        },
    ] {
        let expected_reason = if options.sections_present {
            "The ELF declares a dynamic segment but has no dynamic symbol section; enumerating dynamic symbols from the dynamic segment is not implemented"
        } else {
            "The ELF has no section headers; enumerating dynamic symbols from the dynamic segment is not implemented"
        };
        let (exports, coverage, issues) = elf_result(
            parse(options).expect("unsupported dynamic-symbol fixture returns a coverage report"),
        );
        assert!(
            exports.is_empty(),
            "unsupported dynamic-symbol enumeration returns no exports"
        );
        assert_eq!(
            coverage.status,
            NativeExportsCoverageStatus::Unsupported,
            "unsupported dynamic-symbol enumeration is reported as unsupported"
        );
        assert_eq!(
            coverage.reason.as_deref(),
            Some(expected_reason),
            "unsupported coverage explains which required symbol table is absent"
        );
        assert!(
            issues.is_empty(),
            "unsupported symbol enumeration is not a partial export parse"
        );
    }
}

#[test]
fn cancellation_is_observed_before_parsing() {
    let bytes = make_image(TestImageOptions::default());
    let signal = CancellationSignal::new();
    signal.cancel();
    assert_eq!(
        parse_elf_exports(&bytes, artifact(&bytes), &signal),
        Err(ElfExportsFailure::Cancelled)
    );
}

#[test]
fn refuses_a_nonzero_null_symbol_entry() {
    let mut bytes = make_image(TestImageOptions {
        symbols: vec![TestSymbol::named("export")],
        ..TestImageOptions::default()
    });
    let offset = first_dynsym_offset(&bytes);
    bytes[offset] = 1;
    assert!(matches!(
        parse_elf_exports(&bytes, artifact(&bytes), &CancellationSignal::new()),
        Err(ElfExportsFailure::Malformed(_))
    ));
}
