//! Hand-authored FDT v16/v17 fixtures independent of the production parser.

use std::collections::HashMap;
use std::num::TryFromIntError;

/// One test node in declaration order.
#[derive(Debug, Clone)]
pub struct FixtureNode {
    /// Node name; the FDT root has an empty name.
    pub name: String,
    /// Properties in declaration order.
    pub properties: Vec<(String, Vec<u8>)>,
    /// Child nodes in declaration order.
    pub children: Vec<Self>,
}

impl FixtureNode {
    /// Create an empty node.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            properties: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Add one property and return the node for builder chaining.
    pub fn with_property(mut self, name: impl Into<String>, bytes: Vec<u8>) -> Self {
        self.properties.push((name.into(), bytes));
        self
    }

    /// Add one child and return the node for builder chaining.
    pub fn with_child(mut self, child: Self) -> Self {
        self.children.push(child);
        self
    }
}

/// Encode one or more big-endian FDT cells.
pub fn cells(values: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(values.len().saturating_mul(4));
    for value in values {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes
}

/// Encode a NUL-terminated FDT string.
pub fn dt_string(value: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(value.len().saturating_add(1));
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
    bytes
}

/// The default tree used for the normal complete-report case.
pub fn sample_tree() -> FixtureNode {
    FixtureNode::new("")
        .with_property("compatible", dt_string("test,board"))
        .with_property("model", dt_string("Test board"))
        .with_property("#address-cells", cells(&[1]))
        .with_property("#size-cells", cells(&[1]))
        .with_child(
            FixtureNode::new("chosen")
                .with_property("bootargs", dt_string("console=ttyS0"))
                .with_property("stdout-path", dt_string("serial0")),
        )
        .with_child(FixtureNode::new("aliases").with_property("serial0", dt_string("/serial@1000")))
        .with_child(
            FixtureNode::new("serial@1000")
                .with_property("reg", cells(&[0x1000, 0x100]))
                .with_property("phandle", cells(&[1]))
                .with_property("interrupt-parent", cells(&[99])),
        )
        .with_child(FixtureNode::new("consumer").with_property("remote-endpoint", cells(&[1])))
}

/// Encode a synthetic, aligned FDT v16 or v17 image.
///
/// # Errors
///
/// Returns an integer conversion error if a generated block cannot fit the FDT
/// format's 32-bit size and offset fields.
pub fn devicetree_fixture(root: &FixtureNode, version: u32) -> Result<Vec<u8>, TryFromIntError> {
    let mut names = HashMap::new();
    let mut strings = Vec::new();
    let mut structure = Vec::new();
    encode_node(root, &mut names, &mut strings, &mut structure)?;
    structure.extend_from_slice(&cells(&[9]));

    let structure_offset = 72_usize;
    let strings_offset = structure_offset.saturating_add(structure.len());
    let total_size = strings_offset.saturating_add(strings.len());
    let mut header = Vec::with_capacity(40);
    header.extend_from_slice(&cells(&[
        0xd00d_feed,
        u32::try_from(total_size)?,
        u32::try_from(structure_offset)?,
        u32::try_from(strings_offset)?,
        40,
        version,
        16,
        0,
        u32::try_from(strings.len())?,
        u32::try_from(structure.len())?,
    ]));

    let mut reservations = vec![0; 32];
    reservations[0..8].copy_from_slice(&0x8000_0000_u64.to_be_bytes());
    reservations[8..16].copy_from_slice(&0x1000_u64.to_be_bytes());
    header.extend_from_slice(&reservations);
    header.extend_from_slice(&structure);
    header.extend_from_slice(&strings);
    Ok(header)
}

fn encode_node(
    node: &FixtureNode,
    names: &mut HashMap<String, u32>,
    strings: &mut Vec<u8>,
    structure: &mut Vec<u8>,
) -> Result<(), TryFromIntError> {
    structure.extend_from_slice(&cells(&[1]));
    let mut name = dt_string(&node.name);
    pad_four(&mut name);
    structure.extend_from_slice(&name);

    for (property_name, value) in &node.properties {
        let name_offset = match names.get(property_name) {
            Some(offset) => *offset,
            None => {
                let offset = u32::try_from(strings.len())?;
                strings.extend_from_slice(&dt_string(property_name));
                names.insert(property_name.clone(), offset);
                offset
            }
        };
        structure.extend_from_slice(&cells(&[3, u32::try_from(value.len())?, name_offset]));
        let mut data = value.clone();
        pad_four(&mut data);
        structure.extend_from_slice(&data);
    }
    for child in &node.children {
        encode_node(child, names, strings, structure)?;
    }
    structure.extend_from_slice(&cells(&[2]));
    Ok(())
}

fn pad_four(bytes: &mut Vec<u8>) {
    let padding = (4 - bytes.len() % 4) % 4;
    bytes.resize(bytes.len().saturating_add(padding), 0);
}
