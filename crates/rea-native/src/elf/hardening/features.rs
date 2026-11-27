//! GNU property feature notes used by ELF hardening rows.
//!
//! Upstream reference: `readFeatureNotes`, overlap admission, and
//! `readGnuPropertyWords` in `upstream:src/native/hardening/ElfHardening.ts`
//! and `upstream:src/native/elf/ElfNoteParser.ts`.

use std::collections::HashMap;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::native::binary_hardening::{
    BinaryHardeningConfidence, BinaryHardeningProperty, BinaryHardeningRow, BinaryHardeningState,
};
use rea_domain::native::elf::ElfFileRange;
use rea_domain::native::elf_notes::MAX_INSPECT_ELF_NOTE_ENTRIES;

use super::super::ElfNotesFailure;
use super::super::budget::TextBudget;
use super::super::header::Endian;
use super::super::image::{ProgramRecord, SectionRecord};
use super::super::notes::{ElfReader, EntryBudget, ParsedNote, note_alignment, parse_note_stream};
use super::super::section_names::SHF_COMPRESSED;
use super::{ElfHardeningFailure, ensure_active};

const SHT_NOTE: u32 = 7;
const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const CANCELLATION_CHECKPOINT_STEPS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NoteTable {
    offset: u64,
    size: u64,
    alignment: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NoteSpan {
    offset: u64,
    size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoteOverlap {
    Uncovered,
    Cut,
    Framing,
}

/// The first source word is retained even when later notes disagree with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GnuPropertyWord {
    value: u32,
    offset: u64,
    conflict: bool,
}

pub(super) struct FeatureNotes {
    words: HashMap<u32, GnuPropertyWord>,
    searched: bool,
    incomplete: Option<String>,
}

pub(super) fn admit_interp(
    bytes: &[u8],
    program: &ProgramRecord,
) -> Result<(), ElfHardeningFailure> {
    let start =
        usize::try_from(exact(program.header.offset, "PT_INTERP range")?).map_err(|_| {
            ElfHardeningFailure::malformed("PT_INTERP range exceeds exact host precision")
        })?;
    let end = u128::from(program.header.offset) + u128::from(program.header.file_size);
    if end > u128::from(MAX_SAFE_INTEGER) {
        return Err(ElfHardeningFailure::malformed(
            "PT_INTERP range exceeds exact host precision",
        ));
    }
    let end = usize::try_from(end).map_err(|_| {
        ElfHardeningFailure::malformed("PT_INTERP range exceeds exact host precision")
    })?;
    if program.header.file_size < 2
        || bytes.get(start) == Some(&0)
        || end.checked_sub(1).and_then(|last| bytes.get(last)) != Some(&0)
    {
        return Err(ElfHardeningFailure::malformed(
            "ELF PT_INTERP is not a nonempty NUL-terminated path",
        ));
    }
    Ok(())
}

fn exact(value: u64, label: &str) -> Result<u64, ElfHardeningFailure> {
    if value > MAX_SAFE_INTEGER {
        return Err(ElfHardeningFailure::malformed(format!(
            "{label} exceeds exact host precision"
        )));
    }
    Ok(value)
}

fn note_table(
    bytes: &[u8],
    offset: u64,
    size: u64,
    alignment: u64,
    label: &str,
) -> Result<NoteTable, ElfHardeningFailure> {
    let offset = exact(offset, &format!("{label} offset"))?;
    let size = exact(size, &format!("{label} size"))?;
    let available = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if offset > available || size > available - offset {
        return Err(ElfHardeningFailure::malformed(format!(
            "ELF {label} extends outside the file"
        )));
    }
    Ok(NoteTable {
        offset,
        size,
        alignment,
    })
}

impl NoteTable {
    fn span(self) -> NoteSpan {
        NoteSpan {
            offset: self.offset,
            size: self.size,
        }
    }
}

fn by_offset(tables: &[NoteTable]) -> Vec<NoteTable> {
    let mut sorted: Vec<NoteTable> = tables
        .iter()
        .copied()
        .filter(|table| table.size > 0)
        .collect();
    sorted.sort_by_key(|table| table.offset);
    sorted
}

/// Build a merged interval index so each queried table uses a binary search.
fn overlap_index(spans: &[NoteSpan]) -> Vec<NoteSpan> {
    let mut sorted: Vec<NoteSpan> = spans.iter().copied().filter(|span| span.size > 0).collect();
    sorted.sort_by_key(|span| span.offset);
    let mut merged: Vec<NoteSpan> = Vec::with_capacity(sorted.len());
    for span in sorted {
        if let Some(previous) = merged.last_mut() {
            let previous_end = previous.offset + previous.size;
            let span_end = span.offset + span.size;
            if span.offset <= previous_end {
                previous.size = previous_end.max(span_end) - previous.offset;
                continue;
            }
        }
        merged.push(span);
    }
    merged
}

fn overlap(index: &[NoteSpan], span: NoteSpan) -> OverlapKind {
    if span.size == 0 {
        return OverlapKind::None;
    }
    let end = span.offset + span.size;
    let mut low = 0;
    let mut high = index.len();
    while low < high {
        let middle = (low + high) / 2;
        if index[middle].offset < end {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    let Some(previous) = low.checked_sub(1).and_then(|at| index.get(at)) else {
        return OverlapKind::None;
    };
    let previous_end = previous.offset + previous.size;
    if previous_end <= span.offset {
        OverlapKind::None
    } else if previous.offset <= span.offset && previous_end >= end {
        OverlapKind::Covered
    } else {
        OverlapKind::Partial
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverlapKind {
    None,
    Covered,
    Partial,
}

fn record_boundary(boundaries: &mut HashMap<u64, Option<u64>>, at: u64, alignment: u64) {
    let known = boundaries.get(&at).copied();
    boundaries.insert(
        at,
        match known {
            None => Some(alignment),
            Some(Some(known)) if known == alignment => Some(alignment),
            Some(_) => None,
        },
    );
}

fn alignment_changes(accepted: &[NoteTable]) -> Vec<u64> {
    let sorted = by_offset(accepted);
    let mut changes = Vec::new();
    let mut previous = None;
    for table in sorted {
        let alignment = note_alignment(table.alignment);
        if previous.is_some_and(|known| known != alignment) {
            changes.push(table.offset);
        }
        previous = Some(alignment);
    }
    changes
}

fn changes_inside(changes: &[u64], offset: u64, end: u64) -> bool {
    let mut low = 0;
    let mut high = changes.len();
    while low < high {
        let middle = (low + high) / 2;
        if changes[middle] <= offset {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    changes.get(low).copied().unwrap_or(end) < end
}

fn mark_unresolved(incomplete: &mut Option<String>, overlap: NoteOverlap) {
    if incomplete.is_some() {
        return;
    }
    *incomplete = Some(
        match overlap {
            NoteOverlap::Cut => "An ELF note table starts or ends inside another note table, so its notes may not be notes of the covering stream.",
            NoteOverlap::Framing => "ELF note tables name the same bytes with different note alignments, so they may frame different notes.",
            NoteOverlap::Uncovered => "Overlapping ELF note tables leave uncovered bytes whose note boundaries were not resolved.",
        }
        .to_owned(),
    );
}

/// Admit unique table streams in precedence order: property segment, note
/// sections, then note segments. A duplicate is an alias only when its
/// endpoints and effective alignments establish the same note framing.
fn admit_disjoint_tables(
    accepted: &[NoteTable],
    candidates: &[NoteTable],
    incomplete: &mut Option<String>,
) -> Vec<NoteTable> {
    let accepted_spans: Vec<NoteSpan> = accepted.iter().map(|table| table.span()).collect();
    let overlaps_accepted = overlap_index(&accepted_spans);
    let changes = alignment_changes(accepted);
    let mut admitted = accepted.to_vec();
    let mut starts = HashMap::new();
    let mut ends = HashMap::new();
    for table in accepted {
        let alignment = note_alignment(table.alignment);
        record_boundary(&mut starts, table.offset, alignment);
        record_boundary(&mut ends, table.offset + table.size, alignment);
    }

    let mut end = None;
    for candidate in by_offset(candidates) {
        let candidate_end = candidate.offset + candidate.size;
        let alignment = note_alignment(candidate.alignment);
        let candidate_span = candidate.span();
        let found_overlap = overlap(&overlaps_accepted, candidate_span);
        if found_overlap == OverlapKind::None
            && end.is_none_or(|previous_end| candidate.offset >= previous_end)
        {
            admitted.push(candidate);
            record_boundary(&mut starts, candidate.offset, alignment);
            record_boundary(&mut ends, candidate_end, alignment);
            end = Some(candidate_end);
            continue;
        }

        let covered = found_overlap == OverlapKind::Covered
            || (found_overlap == OverlapKind::None
                && end.is_some_and(|previous_end| candidate_end <= previous_end));
        if !covered {
            mark_unresolved(incomplete, NoteOverlap::Uncovered);
        } else if !starts.contains_key(&candidate.offset) || !ends.contains_key(&candidate_end) {
            mark_unresolved(incomplete, NoteOverlap::Cut);
        } else if starts.get(&candidate.offset).copied().flatten() != Some(alignment)
            || ends.get(&candidate_end).copied().flatten() != Some(alignment)
            || (found_overlap == OverlapKind::Covered
                && changes_inside(&changes, candidate.offset, candidate_end))
        {
            mark_unresolved(incomplete, NoteOverlap::Framing);
        }
    }
    admitted
}

pub(super) fn read_feature_notes(
    bytes: &[u8],
    sections: &[SectionRecord],
    property_program: Option<&ProgramRecord>,
    note_programs: Vec<&ProgramRecord>,
    endian: Endian,
    property_alignment: u64,
    signal: &CancellationSignal,
) -> Result<FeatureNotes, ElfHardeningFailure> {
    ensure_active(signal)?;
    let searched = !sections.is_empty() || property_program.is_some();
    let property_program_tables = match property_program {
        None => Vec::new(),
        Some(program) => vec![note_table(
            bytes,
            program.header.offset,
            program.header.file_size,
            program.header.alignment,
            "PT_GNU_PROPERTY",
        )?],
    };

    let mut property_sections = Vec::new();
    let mut other_spans = Vec::new();
    let mut incomplete = None;
    for section in sections {
        if section.header.section_type != SHT_NOTE || section.header.size == 0 {
            continue;
        }
        let compressed = section.header.flags & SHF_COMPRESSED != 0;
        if compressed {
            incomplete.get_or_insert_with(|| {
                "A compressed SHT_NOTE section may hold GNU property notes, and its descriptors were not read."
                    .to_owned()
            });
            if !section.file_backed {
                continue;
            }
            other_spans.push(NoteSpan {
                offset: exact(section.header.offset, "SHT_NOTE offset")?,
                size: exact(section.header.size, "SHT_NOTE size")?,
            });
            continue;
        }
        if !section.file_backed {
            return Err(ElfHardeningFailure::malformed(
                "ELF SHT_NOTE is not file-backed",
            ));
        }
        property_sections.push(note_table(
            bytes,
            section.header.offset,
            section.header.size,
            section.header.alignment,
            "SHT_NOTE",
        )?);
    }

    let property_spans: Vec<NoteSpan> = property_program_tables
        .iter()
        .chain(property_sections.iter())
        .map(|table| table.span())
        .collect();
    let overlaps_property = overlap_index(&property_spans);
    let overlaps_other = overlap_index(&other_spans);
    let mut program_tables = Vec::new();
    for program in note_programs {
        let span = NoteSpan {
            offset: exact(program.header.offset, "PT_NOTE offset")?,
            size: exact(program.header.file_size, "PT_NOTE size")?,
        };
        let property = overlap(&overlaps_property, span) != OverlapKind::None;
        if overlap(&overlaps_other, span) != OverlapKind::None && !property {
            continue;
        }
        program_tables.push(note_table(
            bytes,
            span.offset,
            span.size,
            program.header.alignment,
            "PT_NOTE",
        )?);
    }

    let tables = admit_disjoint_tables(
        &admit_disjoint_tables(
            &by_offset(&property_program_tables),
            &property_sections,
            &mut incomplete,
        ),
        &program_tables,
        &mut incomplete,
    );

    let reader = ElfReader { bytes, endian };
    let mut entry_budget = EntryBudget {
        max_entries: MAX_INSPECT_ELF_NOTE_ENTRIES,
        examined: 0,
    };
    let text_limit = u64::try_from(bytes.len()).map_err(|_| {
        ElfHardeningFailure::malformed("ELF offset or size exceeds exact host precision")
    })?;
    let mut text_budget = TextBudget::new(text_limit.max(1));
    let mut notes = Vec::new();
    for table in tables {
        ensure_active(signal)?;
        match parse_note_stream(
            &reader,
            table.offset,
            table.size,
            note_alignment(table.alignment),
            &mut entry_budget,
            &mut text_budget,
            Some(signal),
        ) {
            Ok(mut parsed) => notes.append(&mut parsed),
            Err(ElfNotesFailure::Cancelled) => return Err(ElfHardeningFailure::Cancelled),
            Err(ElfNotesFailure::Limit { message, .. }) => {
                return Ok(FeatureNotes {
                    words: HashMap::new(),
                    searched,
                    incomplete: Some(message),
                });
            }
            Err(failure) => return Err(ElfHardeningFailure::malformed(failure.to_string())),
        }
        ensure_active(signal)?;
    }

    let words = read_gnu_property_words(&notes, endian, property_alignment, signal)?;
    Ok(FeatureNotes {
        words,
        searched,
        incomplete,
    })
}

fn read_gnu_property_words(
    notes: &[ParsedNote<'_>],
    endian: Endian,
    property_alignment: u64,
    signal: &CancellationSignal,
) -> Result<HashMap<u32, GnuPropertyWord>, ElfHardeningFailure> {
    let alignment = usize::try_from(property_alignment)
        .ok()
        .filter(|&value| value > 0)
        .ok_or_else(|| ElfHardeningFailure::malformed("ELF property alignment is invalid"))?;
    let mut found: HashMap<u32, GnuPropertyWord> = HashMap::new();
    for (note_index, note) in notes.iter().enumerate() {
        if note_index.is_multiple_of(CANCELLATION_CHECKPOINT_STEPS) {
            ensure_active(signal)?;
        }
        if note.owner != b"GNU" || note.note_type != NT_GNU_PROPERTY_TYPE_0 {
            continue;
        }
        let descriptor = note.descriptor.bytes;
        let mut cursor = 0;
        let mut record_index = 0_usize;
        while cursor < descriptor.len() {
            if record_index.is_multiple_of(CANCELLATION_CHECKPOINT_STEPS) {
                ensure_active(signal)?;
            }
            let remaining = descriptor.len() - cursor;
            if remaining < 8 {
                return Err(ElfHardeningFailure::malformed(
                    "ELF GNU property record is truncated.",
                ));
            }
            let property_type = endian.u32(descriptor, cursor).ok_or_else(|| {
                ElfHardeningFailure::malformed("ELF GNU property record is truncated.")
            })?;
            let data_size = endian.u32(descriptor, cursor + 4).ok_or_else(|| {
                ElfHardeningFailure::malformed("ELF GNU property record is truncated.")
            })?;
            let data_size = usize::try_from(data_size).unwrap_or(usize::MAX);
            if data_size > remaining - 8 {
                return Err(ElfHardeningFailure::malformed(
                    "ELF GNU property data extends outside the note descriptor.",
                ));
            }
            let raw_size = 8_usize.checked_add(data_size).ok_or_else(|| {
                ElfHardeningFailure::malformed("ELF GNU property record is truncated.")
            })?;
            let padding = (alignment - raw_size % alignment) % alignment;
            let step = raw_size.checked_add(padding).ok_or_else(|| {
                ElfHardeningFailure::malformed("ELF GNU property record is truncated.")
            })?;
            let next = cursor.checked_add(step).ok_or_else(|| {
                ElfHardeningFailure::malformed("ELF GNU property record is truncated.")
            })?;
            if next > descriptor.len() {
                return Err(ElfHardeningFailure::malformed(
                    "ELF GNU property record is truncated.",
                ));
            }

            if matches!(
                property_type,
                GNU_PROPERTY_X86_FEATURE_1_AND | GNU_PROPERTY_AARCH64_FEATURE_1_AND
            ) {
                if data_size != 4 {
                    return Err(ElfHardeningFailure::malformed(
                        "ELF GNU feature property is not a 4-byte word.",
                    ));
                }
                let value = endian.u32(descriptor, cursor + 8).ok_or_else(|| {
                    ElfHardeningFailure::malformed(
                        "ELF GNU property data extends outside the note descriptor.",
                    )
                })?;
                let descriptor_offset = u64::try_from(note.descriptor.offset).map_err(|_| {
                    ElfHardeningFailure::malformed(
                        "ELF offset or size exceeds exact host precision",
                    )
                })?;
                let property_offset = u64::try_from(cursor + 8).map_err(|_| {
                    ElfHardeningFailure::malformed(
                        "ELF offset or size exceeds exact host precision",
                    )
                })?;
                let offset = descriptor_offset
                    .checked_add(property_offset)
                    .ok_or_else(|| {
                        ElfHardeningFailure::malformed("ELF offset or size exceeds a safe integer.")
                    })?;
                let previous = found.get(&property_type).copied();
                found.insert(
                    property_type,
                    GnuPropertyWord {
                        value: previous.map_or(value, |word| word.value),
                        offset: previous.map_or(offset, |word| word.offset),
                        conflict: previous.is_some_and(|word| word.conflict || word.value != value),
                    },
                );
            }
            cursor = next;
            record_index += 1;
        }
    }
    ensure_active(signal)?;
    Ok(found)
}

pub(super) fn feature_row(
    property: BinaryHardeningProperty,
    applicable: bool,
    feature_type: u32,
    label: &str,
    features: &FeatureNotes,
) -> BinaryHardeningRow {
    let feature = features.words.get(&feature_type).copied();
    let row = |state, confidence, basis: String, location, note| BinaryHardeningRow {
        property,
        state,
        confidence,
        basis,
        location,
        note,
        next_probe: None,
    };
    if !applicable {
        return row(
            BinaryHardeningState::NotApplicable,
            BinaryHardeningConfidence::Observed,
            format!("{label} notes apply to a different architecture."),
            None,
            None,
        );
    }
    if let Some(incomplete) = &features.incomplete {
        return row(
            BinaryHardeningState::Unknown,
            BinaryHardeningConfidence::Observed,
            format!("{label} GNU property notes were not fully read."),
            None,
            Some(incomplete.clone()),
        );
    }
    if let Some(feature) = feature.filter(|word| word.conflict) {
        return row(
            BinaryHardeningState::Unknown,
            BinaryHardeningConfidence::Observed,
            format!("{label} GNU property notes disagree."),
            file_range(feature.offset),
            None,
        );
    }
    if feature.is_none() && !features.searched {
        let reason = format!(
            "{label} GNU property note is unknown because section headers and PT_GNU_PROPERTY are absent."
        );
        return row(
            BinaryHardeningState::Unknown,
            BinaryHardeningConfidence::Observed,
            reason.clone(),
            None,
            Some(reason),
        );
    }
    let Some(feature) = feature else {
        return row(
            BinaryHardeningState::Disabled,
            BinaryHardeningConfidence::Observed,
            format!("{label} GNU property note is absent. These bits are opt-in."),
            None,
            None,
        );
    };
    if feature.value & 0b11 == 0 {
        return row(
            BinaryHardeningState::Disabled,
            BinaryHardeningConfidence::Observed,
            format!("{label} GNU property word has neither feature bit set."),
            file_range(feature.offset),
            None,
        );
    }
    let both = feature.value & 0b11 == 0b11;
    row(
        if both {
            BinaryHardeningState::Enabled
        } else {
            BinaryHardeningState::Partial
        },
        BinaryHardeningConfidence::Derived,
        format!("{label} GNU property word is 0x{:x}.", feature.value),
        file_range(feature.offset),
        None,
    )
}

fn file_range(offset: u64) -> Option<ElfFileRange> {
    Some(ElfFileRange {
        offset: u32::try_from(offset).ok()?,
        bytes: 4,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::descriptors::Descriptor;
    use crate::elf::header::{ElfProgramHeader, ElfSectionHeader};
    use crate::elf::image::{ProgramRecord, SectionRecord};
    use crate::elf::notes::ParsedNote;

    fn little_word(value: u32) -> [u8; 4] {
        value.to_le_bytes()
    }

    fn property_note(descriptor: &[u8], offset: usize) -> ParsedNote<'_> {
        ParsedNote {
            offset: 0,
            bytes: 0,
            namesz: 4,
            descsz: u32::try_from(descriptor.len()).unwrap_or(u32::MAX),
            note_type: NT_GNU_PROPERTY_TYPE_0,
            owner: b"GNU",
            name_bytes: b"GNU\0",
            descriptor: Descriptor {
                bytes: descriptor,
                offset,
            },
        }
    }

    fn note_bytes() -> Vec<u8> {
        let mut bytes = vec![0; 28];
        bytes[0..4].copy_from_slice(&little_word(4));
        bytes[4..8].copy_from_slice(&little_word(12));
        bytes[8..12].copy_from_slice(&little_word(NT_GNU_PROPERTY_TYPE_0));
        bytes[12..16].copy_from_slice(b"GNU\0");
        bytes[16..20].copy_from_slice(&little_word(GNU_PROPERTY_X86_FEATURE_1_AND));
        bytes[20..24].copy_from_slice(&little_word(4));
        bytes[24..28].copy_from_slice(&little_word(3));
        bytes
    }

    fn section(flags: u64, offset: u64, size: u64) -> SectionRecord {
        SectionRecord {
            header: ElfSectionHeader {
                name_offset: 0,
                section_type: SHT_NOTE,
                flags,
                address: 0,
                offset,
                size,
                link: 0,
                info: 0,
                alignment: 4,
                entry_size: 0,
            },
            header_offset: 0,
            name: None,
            file_backed: true,
        }
    }

    fn program(program_type: u32, offset: u64, size: u64) -> ProgramRecord {
        ProgramRecord {
            header: ElfProgramHeader {
                program_type,
                flags: 0,
                offset,
                virtual_address: 0,
                file_size: size,
                memory_size: size,
                alignment: 4,
            },
            header_offset: 0,
        }
    }

    #[test]
    fn feature_word_keeps_first_location_and_reports_conflicts() {
        let mut descriptor = Vec::new();
        for value in [1, 3] {
            descriptor.extend_from_slice(&little_word(GNU_PROPERTY_X86_FEATURE_1_AND));
            descriptor.extend_from_slice(&little_word(4));
            descriptor.extend_from_slice(&little_word(value));
        }
        let note = property_note(&descriptor, 100);
        let words = read_gnu_property_words(
            &[note],
            Endian { little: true },
            4,
            &CancellationSignal::new(),
        )
        .expect("well-formed GNU property records");
        assert_eq!(
            words.get(&GNU_PROPERTY_X86_FEATURE_1_AND),
            Some(&GnuPropertyWord {
                value: 1,
                offset: 108,
                conflict: true,
            })
        );
    }

    #[test]
    fn compressed_note_section_is_not_reinterpreted_through_pt_note() {
        let bytes = note_bytes();
        let note_program = program(super::super::PT_NOTE, 0, bytes.len() as u64);
        let features = read_feature_notes(
            &bytes,
            &[section(SHF_COMPRESSED, 0, bytes.len() as u64)],
            None,
            vec![&note_program],
            Endian { little: true },
            4,
            &CancellationSignal::new(),
        )
        .expect("compressed section is an incomplete observation, not malformed notes");
        assert!(features.words.is_empty());
        assert_eq!(
            features.incomplete.as_deref(),
            Some(
                "A compressed SHT_NOTE section may hold GNU property notes, and its descriptors were not read."
            )
        );
    }

    #[test]
    fn exact_property_aliases_are_walked_once_without_incompleteness() {
        let bytes = note_bytes();
        let property_program = program(super::super::PT_GNU_PROPERTY, 0, bytes.len() as u64);
        let note_program = program(super::super::PT_NOTE, 0, bytes.len() as u64);
        let features = read_feature_notes(
            &bytes,
            &[section(0, 0, bytes.len() as u64)],
            Some(&property_program),
            vec![&note_program],
            Endian { little: true },
            4,
            &CancellationSignal::new(),
        )
        .expect("matching property and note tables are aliases");
        assert_eq!(features.incomplete, None);
        assert_eq!(
            features.words.get(&GNU_PROPERTY_X86_FEATURE_1_AND),
            Some(&GnuPropertyWord {
                value: 3,
                offset: 24,
                conflict: false,
            })
        );
    }

    #[test]
    fn overlapping_tables_require_matching_boundaries_and_alignment() {
        let accepted = [NoteTable {
            offset: 0,
            size: 28,
            alignment: 4,
        }];
        let mut incomplete = None;
        let admitted = admit_disjoint_tables(
            &accepted,
            &[NoteTable {
                offset: 4,
                size: 12,
                alignment: 4,
            }],
            &mut incomplete,
        );
        assert_eq!(admitted.len(), 1);
        assert_eq!(
            incomplete.as_deref(),
            Some(
                "An ELF note table starts or ends inside another note table, so its notes may not be notes of the covering stream."
            )
        );

        let mut incomplete = None;
        let admitted = admit_disjoint_tables(
            &accepted,
            &[NoteTable {
                offset: 0,
                size: 28,
                alignment: 8,
            }],
            &mut incomplete,
        );
        assert_eq!(admitted.len(), 1);
        assert_eq!(
            incomplete.as_deref(),
            Some(
                "ELF note tables name the same bytes with different note alignments, so they may frame different notes."
            )
        );
    }
}
