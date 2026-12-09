//! Public-API tests for bounded PE32 and PE32+ resource-tree parsing.

#![allow(clippy::expect_used, clippy::panic)]

use rea_domain::cancellation::CancellationSignal;
use rea_domain::digest::Sha256Digest;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_resources::{
    InspectPeResourcesInput, PeResourceCoverageStatus, PeResourceRange, PeResources,
};
use rea_native::pe::{PeResourcesFailure, PeResourcesLimit, parse_pe_resources};
use rea_test_fixtures::pe_resources::{
    PeResourceFixture, Resource, pe_resource_fixture, pe_resource_fixture_with_record_alignment,
};

/// Parse fixture bytes through the public resource parser with an explicit entry budget.
fn parse(bytes: &[u8], max_entries: u64) -> Result<PeResources, PeResourcesFailure> {
    let input = InspectPeResourcesInput {
        path: "/fixtures/example.exe".to_owned(),
        max_file_bytes: 64 * 1024 * 1024,
        max_entries,
    };
    parse_pe_resources(
        bytes,
        InspectedArtifact {
            path: input.path.clone(),
            sha256: Sha256Digest::of(bytes),
            bytes: u32::try_from(bytes.len()).expect("fixture is bounded"),
        },
        &input,
        &CancellationSignal::new(),
    )
}

fn offset_u32(offset: usize) -> u32 {
    u32::try_from(offset).expect("fixture offset fits u32")
}

fn section_sizes(fixture: &PeResourceFixture) -> (u32, u32) {
    let at = fixture.section_offset;
    let virtual_size = u32::from_le_bytes(
        fixture.bytes[at + 8..at + 12]
            .try_into()
            .expect("section virtual size bytes"),
    );
    let raw_size = u32::from_le_bytes(
        fixture.bytes[at + 16..at + 20]
            .try_into()
            .expect("section raw size bytes"),
    );
    (virtual_size, raw_size)
}

fn write_data_entry(fixture: &mut PeResourceFixture, rva: u32, size: u32) {
    let at = fixture.data_offsets[0];
    fixture.bytes[at..at + 4].copy_from_slice(&rva.to_le_bytes());
    fixture.bytes[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
}

#[test]
fn inventories_pe32_and_pe32_plus_resources_and_icon_candidates() {
    for plus in [false, true] {
        let fixture = pe_resource_fixture(plus, None);
        let report = parse(&fixture.bytes, 4096).expect("valid fixture");
        assert_eq!(report.format, if plus { "pe32-plus" } else { "pe32" });
        assert_eq!(report.resources.len(), 5);
        assert_eq!(report.coverage.status, PeResourceCoverageStatus::Complete);
        assert!(report.resources.iter().any(|resource| {
            matches!(
                &resource.name,
                rea_domain::native::pe_resources::PeResourceIdentity::Name {
                    name,
                    utf16le_hex,
                    ..
                } if name == "7" && utf16le_hex == "3700"
            )
        }));
        assert_eq!(
            report.icon_groups[0].images[0].candidate_resource_indices,
            [0, 1]
        );
        assert_eq!(
            report.icon_groups[0].images[0].same_language_resource_index,
            Some(0)
        );
        assert_eq!(report.icon_groups[0].images[0].size_matches, Some(true));
        assert!(
            report.icon_groups[0].images[1]
                .candidate_resource_indices
                .is_empty()
        );
        assert_eq!(
            report.icon_groups[0].images[1].same_language_resource_index,
            None
        );
    }
}

#[test]
fn dos_mz_without_a_pe_pointer_is_unsupported_but_truncated_mz_is_malformed() {
    let mut dos = vec![0; 64];
    dos[..2].copy_from_slice(b"MZ");
    dos[2..4].copy_from_slice(&64u16.to_le_bytes());
    dos[4..6].copy_from_slice(&1u16.to_le_bytes());
    dos[8..10].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        parse(&dos, 4096),
        Err(PeResourcesFailure::Unsupported(_))
    ));
    assert!(matches!(
        parse(&dos[..63], 4096),
        Err(PeResourcesFailure::Malformed(_))
    ));
}

#[test]
fn accepts_two_byte_aligned_records_after_utf16_names() {
    for plus in [false, true] {
        for (resource, named_type) in [
            (
                Resource::leaf_with_named_language(10, 1, "AB", b"opaque resource"),
                false,
            ),
            (
                Resource::leaf_with_named_type("AB", 1, 1033, b"opaque resource"),
                true,
            ),
        ] {
            let mut fixture =
                pe_resource_fixture_with_record_alignment(plus, Some(vec![resource]), 2);
            let data_offset = fixture.data_offsets[0];
            assert_eq!(data_offset % 4, 2);
            if named_type {
                assert!(
                    fixture
                        .directory_offsets
                        .iter()
                        .any(|offset| offset % 4 == 2)
                );
            }

            let report = parse(&fixture.bytes, 4096).expect("word-aligned records");
            assert_eq!(
                report
                    .directories
                    .iter()
                    .map(|directory| directory.location.offset)
                    .collect::<Vec<_>>(),
                fixture
                    .directory_offsets
                    .iter()
                    .map(|offset| offset_u32(*offset))
                    .collect::<Vec<_>>()
            );
            assert_eq!(report.coverage.resources, 1);
            assert_eq!(
                report.resources[0].data_entry_location,
                PeResourceRange {
                    offset: offset_u32(data_offset),
                    bytes: 16,
                }
            );
            assert_eq!(
                report.resources[0].payload.sha256,
                Sha256Digest::of(b"opaque resource").to_string()
            );

            let data_directory_size = data_offset - 0x400 + 15;
            let declared_size = offset_u32(data_directory_size);
            fixture.bytes[fixture.directory_offset + 4..fixture.directory_offset + 8]
                .copy_from_slice(&declared_size.to_le_bytes());
            assert!(matches!(
                parse(&fixture.bytes, 4096),
                Err(PeResourcesFailure::Malformed(_))
            ));
        }
    }
}

#[test]
fn absent_and_empty_resource_trees_are_distinct() {
    let mut fixture = pe_resource_fixture(false, Some(Vec::new()));
    let empty = parse(&fixture.bytes, 4096).expect("present empty tree");
    assert!(empty.directory.is_some());
    assert_eq!(empty.directories.len(), 1);
    assert!(empty.resources.is_empty());
    fixture.bytes[fixture.directory_offset..fixture.directory_offset + 8].fill(0);
    let absent = parse(&fixture.bytes, 4096).expect("absent resource tree");
    assert!(absent.directory.is_none());
    assert!(absent.directories.is_empty());
}

#[test]
fn preserves_empty_branch_path_and_incoming_entry_location() {
    let mut fixture = pe_resource_fixture(false, Some(vec![Resource::leaf(10, 7, 1033, b"data")]));
    let populated = parse(&fixture.bytes, 4096).expect("populated tree");
    let branch = fixture.directory_offsets[1];
    fixture.bytes[branch + 12..branch + 16].fill(0);
    let empty = parse(&fixture.bytes, 4096).expect("empty branch");
    assert!(empty.resources.is_empty());
    assert_eq!(empty.directories.len(), 2);
    assert_eq!(
        empty.directories[1].path,
        vec![populated.resources[0].resource_type.clone()]
    );
    assert_eq!(
        empty.directories[1].entry_locations,
        vec![populated.resources[0].entry_locations[0]],
    );
}

#[test]
fn rejects_malformed_cycles_duplicate_ids_and_budget_exhaustion() {
    let mut fixture = pe_resource_fixture(false, None);
    let cycle_target = fixture.entry_offsets[0] + 4;
    fixture.bytes[cycle_target..cycle_target + 4].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    assert!(matches!(
        parse(&fixture.bytes, 4096),
        Err(PeResourcesFailure::Malformed(_))
    ));

    let budget_fixture = pe_resource_fixture(false, None);
    assert!(matches!(
        parse(&budget_fixture.bytes, 1),
        Err(PeResourcesFailure::Limit {
            limit: PeResourcesLimit::Entries,
            ..
        })
    ));

    let mut duplicate_id_fixture = pe_resource_fixture(false, None);
    let first = duplicate_id_fixture.entry_offsets[0];
    duplicate_id_fixture
        .bytes
        .copy_within(first..first + 4, first + 8);
    assert!(matches!(
        parse(&duplicate_id_fixture.bytes, 4096),
        Err(PeResourcesFailure::Malformed(_))
    ));
}

#[test]
fn accepts_exact_shared_payload_ranges_and_rejects_partial_overlap() {
    let fixture = pe_resource_fixture(false, None);
    let first_rva = u32::from_le_bytes(
        fixture.bytes[fixture.data_offsets[0]..fixture.data_offsets[0] + 4]
            .try_into()
            .expect("first payload RVA bytes"),
    );

    let mut shared = fixture;
    let second = shared.data_offsets[1];
    shared.bytes[second..second + 4].copy_from_slice(&first_rva.to_le_bytes());
    let report = parse(&shared.bytes, 4096).expect("identical shared range");
    assert_eq!(report.resources[0].payload, report.resources[1].payload);

    let mut overlapping = pe_resource_fixture(false, None);
    let overlapping_second_entry = overlapping.data_offsets[1];
    let overlap_rva = first_rva + 1;
    overlapping.bytes[overlapping_second_entry..overlapping_second_entry + 4]
        .copy_from_slice(&overlap_rva.to_le_bytes());
    assert!(matches!(
        parse(&overlapping.bytes, 4096),
        Err(PeResourcesFailure::Malformed(_))
    ));
}

#[test]
fn preserves_icon_size_mismatch_and_unresolved_language_states() {
    let mut fixture = pe_resource_fixture(false, None);
    let group_data = *fixture.data_offsets.last().expect("icon-group data entry");
    let group_rva = u32::from_le_bytes(
        fixture.bytes[group_data..group_data + 4]
            .try_into()
            .expect("icon-group payload RVA bytes"),
    );
    let payload = usize::try_from(group_rva - 0x1c00).expect("fixture payload offset");
    fixture.bytes[payload + 14..payload + 18].copy_from_slice(&123u32.to_le_bytes());

    let mismatch = parse(&fixture.bytes, 4096).expect("icon size mismatch is metadata");
    assert_eq!(
        mismatch.icon_groups[0].images[0].same_language_resource_index,
        Some(0)
    );
    assert_eq!(mismatch.icon_groups[0].images[0].size_matches, Some(false));

    let language_entry = usize::try_from(mismatch.resources[4].entry_locations[2].offset)
        .expect("fixture entry location fits usize");
    fixture.bytes[language_entry..language_entry + 4].copy_from_slice(&2057u32.to_le_bytes());
    let unresolved = parse(&fixture.bytes, 4096).expect("unresolved language is metadata");
    assert_eq!(
        unresolved.icon_groups[0].images[0].candidate_resource_indices,
        [0, 1]
    );
    assert_eq!(
        unresolved.icon_groups[0].images[0].same_language_resource_index,
        None
    );
    assert_eq!(unresolved.icon_groups[0].images[0].size_matches, None);
}

#[test]
fn rejects_payload_ranges_that_cross_or_leave_virtual_section_extent() {
    for (within, expected) in [
        (
            0u32,
            "Resource RVA has missing or overlapping section mappings.",
        ),
        (
            u32::MAX,
            "Resource range leaves its section's virtual size.",
        ),
    ] {
        let mut fixture = pe_resource_fixture(false, None);
        let (virtual_size, raw_size) = section_sizes(&fixture);
        assert!(raw_size.saturating_sub(virtual_size) >= 8);
        let offset = if within == u32::MAX {
            virtual_size - 2
        } else {
            virtual_size
        };
        write_data_entry(&mut fixture, 0x2000 + offset, 4);
        assert!(matches!(
            parse(&fixture.bytes, 4096),
            Err(PeResourcesFailure::Malformed(message)) if message == expected
        ));
    }
}

#[test]
fn accepts_empty_payload_at_virtual_end_and_rejects_it_past_the_end() {
    let mut fixture = pe_resource_fixture(false, None);
    let (virtual_size, _) = section_sizes(&fixture);
    write_data_entry(&mut fixture, 0x2000 + virtual_size, 0);
    let report = parse(&fixture.bytes, 4096).expect("empty payload at section end");
    assert_eq!(
        report.resources[0].payload.location,
        PeResourceRange {
            offset: offset_u32(0x400 + usize::try_from(virtual_size).expect("RVA fits usize")),
            bytes: 0,
        }
    );
    assert_eq!(
        report.resources[0].payload.sha256,
        Sha256Digest::of(&[]).to_string()
    );

    let mut past_end_fixture = pe_resource_fixture(false, None);
    let (past_end_virtual_size, _) = section_sizes(&past_end_fixture);
    write_data_entry(&mut past_end_fixture, 0x2000 + past_end_virtual_size + 1, 0);
    assert!(matches!(
        parse(&past_end_fixture.bytes, 4096),
        Err(PeResourcesFailure::Malformed(message))
            if message == "Resource RVA has missing or overlapping section mappings."
    ));
}

#[test]
fn rejects_empty_payload_at_unbacked_virtual_end() {
    let mut fixture = pe_resource_fixture(false, None);
    let (_, raw_size) = section_sizes(&fixture);
    let virtual_size = raw_size + 1;
    fixture.bytes[fixture.section_offset + 8..fixture.section_offset + 12]
        .copy_from_slice(&virtual_size.to_le_bytes());
    write_data_entry(&mut fixture, 0x2000 + virtual_size, 0);
    assert!(matches!(
        parse(&fixture.bytes, 4096),
        Err(PeResourcesFailure::Malformed(message))
            if message == "Resource range is not entirely file-backed in one section."
    ));
}

#[test]
fn maps_empty_payload_at_a_section_boundary_into_the_later_section() {
    let mut fixture = pe_resource_fixture(false, None);
    let (virtual_size, _) = section_sizes(&fixture);
    let later_rva = 0x2000 + virtual_size;
    let raw_offset = fixture.bytes.len();
    fixture.bytes.extend_from_slice(b"LATE");
    fixture.bytes[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    let later = fixture.section_offset + 40;
    fixture.bytes[later + 8..later + 12].copy_from_slice(&4u32.to_le_bytes());
    fixture.bytes[later + 12..later + 16].copy_from_slice(&later_rva.to_le_bytes());
    fixture.bytes[later + 16..later + 20].copy_from_slice(&4u32.to_le_bytes());
    fixture.bytes[later + 20..later + 24].copy_from_slice(&offset_u32(raw_offset).to_le_bytes());
    write_data_entry(&mut fixture, later_rva, 0);

    let report = parse(&fixture.bytes, 4096).expect("boundary maps to the next section");
    assert_eq!(
        report.resources[0].payload.location,
        PeResourceRange {
            offset: offset_u32(raw_offset),
            bytes: 0,
        }
    );
}

#[test]
fn zero_virtual_size_uses_the_file_backed_raw_extent() {
    let mut fixture = pe_resource_fixture(false, None);
    fixture.bytes[fixture.section_offset + 8..fixture.section_offset + 12].fill(0);
    let report = parse(&fixture.bytes, 4096).expect("zero VirtualSize uses raw size");
    assert_eq!(report.coverage.resources, 5);
}

#[test]
fn maps_a_later_section_starting_inside_earlier_raw_padding() {
    let mut fixture = pe_resource_fixture(false, None);
    let (virtual_size, raw_size) = section_sizes(&fixture);
    let later_rva = 0x2000 + virtual_size.div_ceil(4) * 4;
    assert!(later_rva > 0x2000 + virtual_size);
    assert!(later_rva < 0x2000 + raw_size);
    let raw_offset = fixture.bytes.len();
    fixture.bytes.extend_from_slice(b"LATE");
    fixture.bytes[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    let later = fixture.section_offset + 40;
    fixture.bytes[later + 8..later + 12].copy_from_slice(&4u32.to_le_bytes());
    fixture.bytes[later + 12..later + 16].copy_from_slice(&later_rva.to_le_bytes());
    fixture.bytes[later + 16..later + 20].copy_from_slice(&4u32.to_le_bytes());
    fixture.bytes[later + 20..later + 24].copy_from_slice(&offset_u32(raw_offset).to_le_bytes());
    write_data_entry(&mut fixture, later_rva, 4);

    let report = parse(&fixture.bytes, 4096).expect("later section owns the payload");
    assert_eq!(
        report.resources[0].payload.location,
        PeResourceRange {
            offset: offset_u32(raw_offset),
            bytes: 4,
        }
    );
    assert_eq!(
        report.resources[0].payload.sha256,
        Sha256Digest::of(b"LATE").to_string()
    );
}

#[test]
fn payload_hashes_match_source_ranges_and_cancellation_is_typed() {
    let fixture = pe_resource_fixture(false, None);
    let report = parse(&fixture.bytes, 4096).expect("valid fixture");
    for resource in report.resources {
        let range = resource.payload.location;
        let start = usize::try_from(range.offset).expect("payload offset fits usize");
        let length = usize::try_from(range.bytes).expect("payload size fits usize");
        let end = start + length;
        assert_eq!(
            resource.payload.sha256,
            Sha256Digest::of(&fixture.bytes[start..end]).to_string()
        );
    }
    let signal = CancellationSignal::new();
    signal.cancel();
    let input = InspectPeResourcesInput::new("/fixtures/example.exe");
    assert_eq!(
        parse_pe_resources(
            &fixture.bytes,
            InspectedArtifact {
                path: input.path.clone(),
                sha256: Sha256Digest::of(&fixture.bytes),
                bytes: u32::try_from(fixture.bytes.len()).expect("fixture is bounded"),
            },
            &input,
            &signal,
        ),
        Err(PeResourcesFailure::Cancelled)
    );
}
