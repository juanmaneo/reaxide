//! Hand-authored PE resource-tree builder.
//!
//! The encoder is independent of the production parser so mutations exercise
//! the declared byte layout rather than shared decoding helpers.

use std::collections::BTreeMap;

/// Capacity of the scratch `.rsrc` section the encoder writes into.
const SECTION_CAPACITY: usize = 65_536;
/// Alignment of directory tables and data entries inside the section.
const RECORD_ALIGNMENT: usize = 4;
/// File offset of the `.rsrc` raw data.
const RAW_DATA_OFFSET: usize = 0x400;
/// Relative virtual address of the `.rsrc` section.
const SECTION_RVA: u32 = 0x2000;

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

/// One resource leaf addressed by type, name, and language.
#[derive(Debug)]
pub struct Resource {
    resource_type: Identity,
    name: Identity,
    language: Identity,
    payload: Vec<u8>,
}

impl Resource {
    /// A leaf addressed by numeric type, name, and language identifiers.
    pub fn leaf(resource_type: u32, name: u32, language: u32, payload: &[u8]) -> Self {
        Self {
            resource_type: resource_type.into(),
            name: name.into(),
            language: language.into(),
            payload: payload.to_vec(),
        }
    }

    /// A leaf with a string-named resource type and numeric name and language.
    pub fn leaf_with_named_type(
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

    /// A leaf with a string-named language and numeric type and name.
    pub fn leaf_with_named_language(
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

/// A synthetic PE image plus the offsets tests mutate.
#[derive(Debug)]
pub struct PeResourceFixture {
    /// The whole image.
    pub bytes: Vec<u8>,
    /// File offset of the resource data-directory entry.
    pub directory_offset: usize,
    /// File offset of the `.rsrc` section header.
    pub section_offset: usize,
    /// File offsets of resource directory entries, in emission order.
    pub entry_offsets: Vec<usize>,
    /// File offsets of resource directory records, in emission order.
    pub directory_offsets: Vec<usize>,
    /// File offsets of each `IMAGE_RESOURCE_DATA_ENTRY`, in emission order.
    pub data_offsets: Vec<usize>,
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
    let mut pending_payload = Some(payload);
    let mut node = root;
    for (index, identity) in path.into_iter().enumerate() {
        let Node::Directory(children) = node else {
            panic!("fixture path collides with an existing leaf");
        };
        let child = children.entry(identity).or_insert_with(Node::directory);
        if index == 2 {
            *child = Node::Leaf(pending_payload.take().expect("leaf has a payload"));
        }
        node = child;
    }
}

fn offset32(value: usize) -> u32 {
    u32::try_from(value).expect("fixture offset fits u32")
}

fn count16(value: usize) -> u16 {
    u16::try_from(value).expect("fixture count fits u16")
}

/// Writes a resource tree into a fixed-capacity scratch section.
struct ResourceEncoder {
    section: Vec<u8>,
    cursor: usize,
    record_alignment: usize,
    entry_offsets: Vec<usize>,
    directory_offsets: Vec<usize>,
    data_offsets: Vec<usize>,
    leaves: Vec<(usize, Vec<u8>)>,
}

impl ResourceEncoder {
    fn new(record_alignment: usize) -> Self {
        Self {
            section: vec![0; SECTION_CAPACITY],
            cursor: 0,
            record_alignment,
            entry_offsets: Vec::new(),
            directory_offsets: Vec::new(),
            data_offsets: Vec::new(),
            leaves: Vec::new(),
        }
    }

    fn allocate(&mut self, size: usize, alignment: usize) -> usize {
        self.cursor = self.cursor.div_ceil(alignment) * alignment;
        let at = self.cursor;
        self.cursor += size;
        assert!(
            self.cursor <= self.section.len(),
            "fixture section capacity exceeded"
        );
        at
    }

    fn put16(&mut self, at: usize, value: u16) {
        self.section[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(&mut self, at: usize, value: u32) {
        self.section[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Emits `node` and everything below it, returning the directory offset.
    fn emit(&mut self, node: &Node) -> usize {
        let Node::Directory(children) = node else {
            panic!("fixture directory expected");
        };
        let at = self.allocate(16 + children.len() * 8, self.record_alignment);
        self.directory_offsets.push(at + RAW_DATA_OFFSET);
        let named = children
            .keys()
            .filter(|identity| matches!(identity, Identity::Name(_)))
            .count();
        self.put16(at + 12, count16(named));
        self.put16(at + 14, count16(children.len() - named));

        for (index, (identity, child)) in children.iter().enumerate() {
            let entry = at + 16 + index * 8;
            self.entry_offsets.push(entry + RAW_DATA_OFFSET);
            let encoded_identity = match identity {
                Identity::Name(units) => {
                    let name_at = self.allocate(2 + units.len() * 2, 2);
                    self.put16(name_at, count16(units.len()));
                    for (unit_index, unit) in units.iter().enumerate() {
                        self.put16(name_at + 2 + unit_index * 2, *unit);
                    }
                    0x8000_0000 | offset32(name_at)
                }
                Identity::Id(id) => *id,
            };
            self.put32(entry, encoded_identity);
            let target = match child {
                Node::Directory(_) => 0x8000_0000 | offset32(self.emit(child)),
                Node::Leaf(payload) => {
                    let data_at = self.allocate(16, self.record_alignment);
                    self.data_offsets.push(data_at + RAW_DATA_OFFSET);
                    self.leaves.push((data_at, payload.clone()));
                    offset32(data_at)
                }
            };
            self.put32(entry + 4, target);
        }
        at
    }

    /// Places each leaf payload after the tree and fills its data entry.
    fn place_payloads(&mut self) {
        let leaves = std::mem::take(&mut self.leaves);
        for (data_at, payload) in &leaves {
            let payload_at = self.allocate(payload.len(), 4);
            self.section[payload_at..payload_at + payload.len()].copy_from_slice(payload);
            self.put32(*data_at, SECTION_RVA + offset32(payload_at));
            self.put32(*data_at + 4, offset32(payload.len()));
            self.put32(*data_at + 8, 65001);
        }
    }
}

/// Build a small PE32/PE32+ image with a hand-authored resource tree.
///
/// `None` selects a default tree with icon, string-named, and icon-group
/// resources. The fixture encoder is independent of the production parser so
/// mutations exercise the declared byte layout rather than shared decoding
/// helpers.
pub fn pe_resource_fixture(plus: bool, resources: Option<Vec<Resource>>) -> PeResourceFixture {
    pe_resource_fixture_with_record_alignment(plus, resources, RECORD_ALIGNMENT)
}

/// Build a resource fixture with a selected alignment for directory and data records.
///
/// Use an alignment of two to exercise valid word-aligned records that are not
/// four-byte aligned. Resource names and payloads retain their required alignment.
pub fn pe_resource_fixture_with_record_alignment(
    plus: bool,
    resources: Option<Vec<Resource>>,
    record_alignment: usize,
) -> PeResourceFixture {
    assert!(record_alignment.is_power_of_two() && record_alignment >= 2);
    let items = resources.unwrap_or_else(defaults);
    let mut root = Node::directory();
    for item in items {
        insert(&mut root, item);
    }

    let mut encoder = ResourceEncoder::new(record_alignment);
    encoder.emit(&root);
    encoder.place_payloads();
    let ResourceEncoder {
        section,
        cursor,
        entry_offsets,
        directory_offsets,
        data_offsets,
        ..
    } = encoder;

    let raw_size = cursor.div_ceil(512) * 512;
    let used = offset32(cursor);
    let mut bytes = vec![0; RAW_DATA_OFFSET + raw_size];
    bytes[0..2].copy_from_slice(&0x5a4du16.to_le_bytes());
    bytes[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&(if plus { 0x8664u16 } else { 0x14cu16 }).to_le_bytes());
    bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    let optional_size: u16 = if plus { 240 } else { 224 };
    bytes[0x94..0x96].copy_from_slice(&optional_size.to_le_bytes());
    let optional = 0x98;
    bytes[optional..optional + 2]
        .copy_from_slice(&(if plus { 0x20bu16 } else { 0x10bu16 }).to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes());
    let (directory_base, count_offset) = if plus { (112usize, 108usize) } else { (96, 92) };
    bytes[optional + count_offset..optional + count_offset + 4]
        .copy_from_slice(&16u32.to_le_bytes());
    let directory_offset = optional + directory_base + 2 * 8;
    bytes[directory_offset..directory_offset + 4].copy_from_slice(&SECTION_RVA.to_le_bytes());
    bytes[directory_offset + 4..directory_offset + 8].copy_from_slice(&used.to_le_bytes());
    let section_offset = optional + usize::from(optional_size);
    bytes[section_offset..section_offset + 5].copy_from_slice(b".rsrc");
    bytes[section_offset + 8..section_offset + 12].copy_from_slice(&used.to_le_bytes());
    bytes[section_offset + 12..section_offset + 16].copy_from_slice(&SECTION_RVA.to_le_bytes());
    bytes[section_offset + 16..section_offset + 20]
        .copy_from_slice(&offset32(raw_size).to_le_bytes());
    bytes[section_offset + 20..section_offset + 24]
        .copy_from_slice(&offset32(RAW_DATA_OFFSET).to_le_bytes());
    bytes[RAW_DATA_OFFSET..RAW_DATA_OFFSET + raw_size].copy_from_slice(&section[..raw_size]);

    PeResourceFixture {
        bytes,
        directory_offset,
        section_offset,
        entry_offsets,
        directory_offsets,
        data_offsets,
    }
}
