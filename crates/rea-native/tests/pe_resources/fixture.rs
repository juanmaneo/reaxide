#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Identity {
    Name(Vec<u16>),
    Id(u32),
}

impl From<u32> for Identity {
    fn from(value: u32) -> Self {
        Self::Id(value)
    }
}

impl From<&str> for Identity {
    fn from(value: &str) -> Self {
        Self::Name(value.encode_utf16().collect())
    }
}

#[derive(Debug)]
enum Node {
    Directory(BTreeMap<Identity, Node>),
    Leaf(Vec<u8>),
}

impl Node {
    fn directory() -> Self {
        Self::Directory(BTreeMap::new())
    }
}

#[derive(Debug)]
pub(super) struct Resource {
    resource_type: Identity,
    name: Identity,
    language: Identity,
    payload: Vec<u8>,
}

impl Resource {
    pub(super) fn leaf(resource_type: u32, name: u32, language: u32, payload: &[u8]) -> Self {
        Self {
            resource_type: resource_type.into(),
            name: name.into(),
            language: language.into(),
            payload: payload.to_vec(),
        }
    }

    pub(super) fn leaf_with_named_type(
        resource_type: &str,
        name: u32,
        language: u32,
        payload: &[u8],
    ) -> Self {
        Self {
            resource_type: resource_type.into(),
            name: name.into(),
            language: language.into(),
            payload: payload.to_vec(),
        }
    }

    pub(super) fn leaf_with_named_language(
        resource_type: u32,
        name: u32,
        language: &str,
        payload: &[u8],
    ) -> Self {
        Self {
            resource_type: resource_type.into(),
            name: name.into(),
            language: language.into(),
            payload: payload.to_vec(),
        }
    }
}

#[derive(Debug)]
pub(super) struct PeResourceFixture {
    pub(super) bytes: Vec<u8>,
    pub(super) directory_offset: usize,
    pub(super) section_offset: usize,
    pub(super) entry_offsets: Vec<usize>,
    pub(super) directory_offsets: Vec<usize>,
    pub(super) data_offsets: Vec<usize>,
}

fn icon_group() -> Vec<u8> {
    let mut bytes = vec![0; 34];
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[4..6].copy_from_slice(&2u16.to_le_bytes());
    for (index, id) in [1u16, 99].into_iter().enumerate() {
        let at = 6 + index * 14;
        bytes[at] = 16;
        bytes[at + 1] = 16;
        bytes[at + 4..at + 6].copy_from_slice(&1u16.to_le_bytes());
        bytes[at + 6..at + 8].copy_from_slice(&32u16.to_le_bytes());
        bytes[at + 8..at + 12].copy_from_slice(&4u32.to_le_bytes());
        bytes[at + 12..at + 14].copy_from_slice(&id.to_le_bytes());
    }
    bytes
}

fn defaults() -> Vec<Resource> {
    vec![
        Resource::leaf(3, 1, 1033, b"ICON"),
        Resource::leaf(3, 1, 1041, b"JAPN"),
        Resource {
            resource_type: 10.into(),
            name: "7".into(),
            language: 1033.into(),
            payload: b"Hello".to_vec(),
        },
        Resource::leaf(10, 7, 1041, b"World"),
        Resource::leaf(14, 42, 1033, &icon_group()),
    ]
}

fn insert(root: &mut Node, resource: Resource) {
    let Resource {
        resource_type,
        name,
        language,
        payload,
    } = resource;
    let path = vec![resource_type, name, language];
    let mut payload = Some(payload);
    let mut node = root;
    for (index, identity) in path.into_iter().enumerate() {
        let Node::Directory(children) = node else {
            panic!("fixture path collides with an existing leaf");
        };
        let child = children.entry(identity).or_insert_with(Node::directory);
        if index == 2 {
            *child = Node::Leaf(payload.take().expect("leaf has a payload"));
        }
        node = child;
    }
}

fn allocate(section: &mut [u8], cursor: &mut usize, size: usize, alignment: usize) -> usize {
    *cursor = cursor.div_ceil(alignment) * alignment;
    let at = *cursor;
    *cursor += size;
    assert!(
        *cursor <= section.len(),
        "fixture section capacity exceeded"
    );
    at
}

#[allow(
    clippy::too_many_arguments,
    reason = "the recursive fixture encoder threads independent output buffers"
)]
fn emit(
    node: &Node,
    section: &mut [u8],
    cursor: &mut usize,
    entry_offsets: &mut Vec<usize>,
    directory_offsets: &mut Vec<usize>,
    data_offsets: &mut Vec<usize>,
    leaves: &mut Vec<(usize, Vec<u8>)>,
    record_alignment: usize,
) -> usize {
    let Node::Directory(children) = node else {
        panic!("fixture directory expected");
    };
    let at = allocate(section, cursor, 16 + children.len() * 8, record_alignment);
    directory_offsets.push(at + 0x400);
    let named = children
        .keys()
        .filter(|identity| matches!(identity, Identity::Name(_)))
        .count();
    section[at + 12..at + 14].copy_from_slice(&(named as u16).to_le_bytes());
    section[at + 14..at + 16].copy_from_slice(&((children.len() - named) as u16).to_le_bytes());

    for (index, (identity, child)) in children.iter().enumerate() {
        let entry = at + 16 + index * 8;
        entry_offsets.push(entry + 0x400);
        let encoded_identity = match identity {
            Identity::Name(units) => {
                let name_at = allocate(section, cursor, 2 + units.len() * 2, 2);
                section[name_at..name_at + 2].copy_from_slice(&(units.len() as u16).to_le_bytes());
                for (unit_index, unit) in units.iter().enumerate() {
                    let start = name_at + 2 + unit_index * 2;
                    section[start..start + 2].copy_from_slice(&unit.to_le_bytes());
                }
                0x8000_0000 | u32::try_from(name_at).expect("fixture offset fits")
            }
            Identity::Id(id) => *id,
        };
        section[entry..entry + 4].copy_from_slice(&encoded_identity.to_le_bytes());
        let target = match child {
            Node::Directory(_) => {
                0x8000_0000
                    | u32::try_from(emit(
                        child,
                        section,
                        cursor,
                        entry_offsets,
                        directory_offsets,
                        data_offsets,
                        leaves,
                        record_alignment,
                    ))
                    .expect("fixture offset fits")
            }
            Node::Leaf(payload) => {
                let data_at = allocate(section, cursor, 16, record_alignment);
                data_offsets.push(data_at + 0x400);
                leaves.push((data_at, payload.clone()));
                u32::try_from(data_at).expect("fixture offset fits")
            }
        };
        section[entry + 4..entry + 8].copy_from_slice(&target.to_le_bytes());
    }
    at
}

/// Build a small PE32/PE32+ image with a hand-authored resource tree.
///
/// The fixture encoder is independent of the production parser so mutations
/// exercise the declared byte layout rather than shared decoding helpers.
pub(super) fn pe_resource_fixture(
    plus: bool,
    resources: Option<Vec<Resource>>,
) -> PeResourceFixture {
    pe_resource_fixture_with_record_alignment(plus, resources, 4)
}

pub(super) fn pe_resource_fixture_with_record_alignment(
    plus: bool,
    resources: Option<Vec<Resource>>,
    record_alignment: usize,
) -> PeResourceFixture {
    let items = resources.unwrap_or_else(defaults);
    let mut root = Node::directory();
    for item in items {
        insert(&mut root, item);
    }

    let mut section = vec![0; 65_536];
    let mut cursor = 0;
    let mut entry_offsets = Vec::new();
    let mut directory_offsets = Vec::new();
    let mut data_offsets = Vec::new();
    let mut leaves = Vec::new();
    emit(
        &root,
        &mut section,
        &mut cursor,
        &mut entry_offsets,
        &mut directory_offsets,
        &mut data_offsets,
        &mut leaves,
        record_alignment,
    );
    for (data_at, payload) in &leaves {
        let payload_at = allocate(&mut section, &mut cursor, payload.len(), 4);
        section[payload_at..payload_at + payload.len()].copy_from_slice(payload);
        section[*data_at..*data_at + 4]
            .copy_from_slice(&(0x2000u32 + payload_at as u32).to_le_bytes());
        section[*data_at + 4..*data_at + 8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        section[*data_at + 8..*data_at + 12].copy_from_slice(&65001u32.to_le_bytes());
    }

    let raw_size = cursor.div_ceil(512) * 512;
    let mut bytes = vec![0; 0x400 + raw_size];
    bytes[0..2].copy_from_slice(&0x5a4du16.to_le_bytes());
    bytes[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&(if plus { 0x8664u16 } else { 0x14cu16 }).to_le_bytes());
    bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    let optional_size = if plus { 240usize } else { 224usize };
    bytes[0x94..0x96].copy_from_slice(&(optional_size as u16).to_le_bytes());
    let optional = 0x98;
    bytes[optional..optional + 2]
        .copy_from_slice(&(if plus { 0x20bu16 } else { 0x10bu16 }).to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes());
    let (directory_base, count_offset) = if plus { (112usize, 108usize) } else { (96, 92) };
    bytes[optional + count_offset..optional + count_offset + 4]
        .copy_from_slice(&16u32.to_le_bytes());
    let directory_offset = optional + directory_base + 2 * 8;
    bytes[directory_offset..directory_offset + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[directory_offset + 4..directory_offset + 8]
        .copy_from_slice(&(cursor as u32).to_le_bytes());
    let section_offset = optional + optional_size;
    bytes[section_offset..section_offset + 5].copy_from_slice(b".rsrc");
    bytes[section_offset + 8..section_offset + 12].copy_from_slice(&(cursor as u32).to_le_bytes());
    bytes[section_offset + 12..section_offset + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[section_offset + 16..section_offset + 20]
        .copy_from_slice(&(raw_size as u32).to_le_bytes());
    bytes[section_offset + 20..section_offset + 24].copy_from_slice(&0x400u32.to_le_bytes());
    bytes[0x400..0x400 + raw_size].copy_from_slice(&section[..raw_size]);

    PeResourceFixture {
        bytes,
        directory_offset,
        section_offset,
        entry_offsets,
        directory_offsets,
        data_offsets,
    }
}
