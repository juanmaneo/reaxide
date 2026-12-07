//! Behavioral tests for JVM class-file identity as observed through Mach-O hardening.
//!
//! A complete JVM class file shares the `CAFEBABE` magic with a universal
//! Mach-O (FAT) header. `parse_macho_hardening` reports a complete class file
//! as "not ELF, PE, or Mach-O" and parses every other `CAFEBABE` input as a FAT
//! archive. Every fixture below is versioned and sized so that the FAT reading
//! of a non-class input fails with a different error (an oversized
//! architecture count, an empty table, or a truncated table).

// Tests assert by panicking, so the expect lint is allowed here.
#![allow(clippy::expect_used)]

use rea_domain::cancellation::CancellationSignal;
use rea_native::macho_hardening::{MachOHardeningFailure, parse_macho_hardening};

const NOT_NATIVE_REASON: &str = "File is not ELF, PE, or Mach-O";
const IDENTITY_LIMIT_REASON: &str =
    "FAT/JVM identity is unresolved because the class identity scan exceeds the 16 MiB limit";
const IDENTITY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
const MAGIC_LENGTH: usize = 4;
const POOL_COUNT_OFFSET: usize = 8;

fn put_u2(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend(value.to_be_bytes());
}

fn count_u2(length: usize) -> u16 {
    u16::try_from(length).expect("fixture count fits in u16")
}

fn utf8(value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![1];
    put_u2(&mut bytes, count_u2(value.len()));
    bytes.extend(value);
    bytes
}

fn reference(tag: u8, first: u16) -> Vec<u8> {
    let mut bytes = vec![tag];
    put_u2(&mut bytes, first);
    bytes
}

fn pair(tag: u8, first: u16, second: u16) -> Vec<u8> {
    let mut bytes = reference(tag, first);
    put_u2(&mut bytes, second);
    bytes
}

fn handle(kind: u8, target: u16) -> Vec<u8> {
    let mut bytes = vec![15, kind];
    put_u2(&mut bytes, target);
    bytes
}

#[derive(Clone)]
struct Attribute {
    name: u16,
    payload: Vec<u8>,
}

impl Attribute {
    fn write(&self, bytes: &mut Vec<u8>) {
        put_u2(bytes, self.name);
        bytes.extend(
            u32::try_from(self.payload.len())
                .expect("fixture attribute length fits in u32")
                .to_be_bytes(),
        );
        bytes.extend(&self.payload);
    }
}

#[derive(Clone)]
struct Member {
    name: u16,
    descriptor: u16,
    attributes: Vec<Attribute>,
}

#[derive(Clone)]
struct Class {
    minor: u16,
    major: u16,
    pool: Vec<Vec<u8>>,
    this_class: u16,
    super_class: u16,
    interfaces: Vec<u16>,
    fields: Vec<Member>,
    methods: Vec<Member>,
    attributes: Vec<Attribute>,
}

impl Default for Class {
    fn default() -> Self {
        Self {
            minor: 0,
            major: 65,
            pool: vec![
                reference(7, 2),
                utf8(b"Hello"),
                reference(7, 4),
                utf8(b"java/lang/Object"),
            ],
            this_class: 1,
            super_class: 3,
            interfaces: vec![],
            fields: vec![],
            methods: vec![],
            attributes: vec![],
        }
    }
}

impl Class {
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = 0xcafe_babe_u32.to_be_bytes().to_vec();
        put_u2(&mut bytes, self.minor);
        put_u2(&mut bytes, self.major);
        let slots: usize = self
            .pool
            .iter()
            .map(|entry| if matches!(entry[0], 5 | 6) { 2 } else { 1 })
            .sum();
        put_u2(&mut bytes, count_u2(slots + 1));
        for entry in &self.pool {
            bytes.extend(entry);
        }
        for value in [0x21, self.this_class, self.super_class] {
            put_u2(&mut bytes, value);
        }
        put_u2(&mut bytes, count_u2(self.interfaces.len()));
        for interface in &self.interfaces {
            put_u2(&mut bytes, *interface);
        }
        for members in [&self.fields, &self.methods] {
            put_u2(&mut bytes, count_u2(members.len()));
            for member in members {
                for value in [0, member.name, member.descriptor] {
                    put_u2(&mut bytes, value);
                }
                put_u2(&mut bytes, count_u2(member.attributes.len()));
                for attribute in &member.attributes {
                    attribute.write(&mut bytes);
                }
            }
        }
        put_u2(&mut bytes, count_u2(self.attributes.len()));
        for attribute in &self.attributes {
            attribute.write(&mut bytes);
        }
        bytes
    }

    fn with_pool(entries: impl IntoIterator<Item = Vec<u8>>) -> Self {
        let mut class = Self::default();
        class.pool.extend(entries);
        class
    }
}

fn rich_class() -> Class {
    let mut class = Class {
        interfaces: vec![1, 3],
        attributes: vec![
            Attribute {
                name: 2,
                payload: vec![0xff, 0, 1],
            },
            Attribute {
                name: 4,
                payload: vec![],
            },
        ],
        ..Class::default()
    };
    let member = Member {
        name: 2,
        descriptor: 4,
        attributes: class.attributes.clone(),
    };
    class.fields = vec![member.clone(), member.clone()];
    class.methods = vec![member];
    class.pool.extend([
        pair(12, 2, 4), // 5: NameAndType
        pair(9, 1, 5),  // 6: Fieldref
        pair(10, 1, 5), // 7: Methodref
        pair(11, 1, 5), // 8: InterfaceMethodref
        reference(8, 2),
        reference(16, 4),
        reference(19, 2),
        reference(20, 2),
        pair(17, u16::MAX, 5),
        pair(18, u16::MAX, 5),
        handle(1, 6),
        handle(6, 8),
        vec![3, 0, 0, 0, 0],
        vec![4, 0xff, 0xff, 0xff, 0xff],
        vec![5, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![6, 0, 0, 0, 0, 0, 0, 0, 0],
    ]);
    class
}

fn inspect(bytes: &[u8]) -> Result<(), MachOHardeningFailure> {
    parse_macho_hardening(bytes, &CancellationSignal::new()).map(|_| ())
}

fn is_identified_as_class_file(bytes: &[u8]) -> bool {
    matches!(
        inspect(bytes),
        Err(MachOHardeningFailure::Unsupported(reason)) if reason == NOT_NATIVE_REASON
    )
}

fn set_u2(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

#[test]
fn identifies_a_minimal_class_file() {
    assert!(
        is_identified_as_class_file(&Class::default().bytes()),
        "a minimal complete class file should be identified as a JVM class"
    );
}

#[test]
fn identifies_a_class_file_with_every_constant_kind_member_and_attribute() {
    assert!(
        is_identified_as_class_file(&rich_class().bytes()),
        "a class file using every constant kind, members, and attributes should be identified"
    );
}

#[test]
fn identifies_a_class_file_inside_a_larger_buffer_by_its_slice_bounds() {
    for class in [Class::default(), rich_class()] {
        let bytes = class.bytes();
        let mut padded = vec![0xff; 7];
        padded.extend(&bytes);
        padded.extend([0xff; 5]);

        assert!(
            is_identified_as_class_file(&padded[7..7 + bytes.len()]),
            "a class file addressed as a subslice should ignore the bytes around it"
        );
    }
}

#[test]
fn rejects_every_truncated_prefix_of_a_class_file_that_keeps_the_magic() {
    for class in [Class::default(), rich_class()] {
        let bytes = class.bytes();
        for end in MAGIC_LENGTH..bytes.len() {
            assert!(
                !is_identified_as_class_file(&bytes[..end]),
                "a {end}-byte prefix of a {}-byte class file should not be identified",
                bytes.len()
            );
        }
    }
}

#[test]
fn rejects_trailing_bytes_after_a_class_file() {
    for class in [Class::default(), rich_class()] {
        let mut bytes = class.bytes();
        bytes.push(0);

        assert!(
            !is_identified_as_class_file(&bytes),
            "a class file followed by a trailing byte should not be identified"
        );
    }
}

#[test]
fn accepts_every_minor_version_and_major_versions_from_45() {
    for major in [45, 46, 65, u16::MAX] {
        for minor in [0, 3, u16::MAX] {
            let class = Class {
                major,
                minor,
                ..Class::default()
            };

            assert!(
                is_identified_as_class_file(&class.bytes()),
                "major {major}, minor {minor} should be identified as a class file"
            );
        }
    }
}

#[test]
fn rejects_major_versions_below_45() {
    for major in [0, 44] {
        let class = Class {
            major,
            ..Class::default()
        };

        assert!(
            !is_identified_as_class_file(&class.bytes()),
            "major {major} should not be identified as a class file"
        );
    }
}

#[test]
fn rejects_a_zero_constant_pool_count() {
    let mut bytes = Class::default().bytes();
    set_u2(&mut bytes, POOL_COUNT_OFFSET, 0);

    assert!(
        !is_identified_as_class_file(&bytes),
        "a constant pool count of zero should not be identified as a class file"
    );
}

#[test]
fn rejects_a_class_without_constant_pool_entries() {
    let mut class = Class::default();
    class.pool.clear();

    assert!(
        !is_identified_as_class_file(&class.bytes()),
        "a class whose this_class has no constant pool entry should not be identified"
    );
}

#[test]
fn rejects_unknown_constant_tags() {
    for tag in 0..=u8::MAX {
        if matches!(tag, 1 | 3..=12 | 15..=20) {
            continue;
        }
        let class = Class::with_pool([vec![tag]]);

        assert!(
            !is_identified_as_class_file(&class.bytes()),
            "constant tag {tag} should not be identified as a class file"
        );
    }
}

#[test]
fn accepts_long_and_double_constants_occupying_two_slots() {
    for tag in [5, 6] {
        let class = Class::with_pool([vec![tag, 0, 0, 0, 0, 0, 0, 0, 0]]);

        assert!(
            is_identified_as_class_file(&class.bytes()),
            "a tag {tag} constant that occupies two slots should be identified"
        );
    }
}

#[test]
fn rejects_a_pool_ending_inside_a_long_or_double_slot_pair() {
    for tag in [5, 6] {
        let class = Class::with_pool([vec![tag, 0, 0, 0, 0, 0, 0, 0, 0]]);
        let mut bytes = class.bytes();
        set_u2(&mut bytes, POOL_COUNT_OFFSET, 6);

        assert!(
            !is_identified_as_class_file(&bytes),
            "a pool count leaving no second slot for a tag {tag} constant should be rejected"
        );
    }
}

#[test]
fn rejects_class_references_to_long_and_double_slots() {
    for tag in [5, 6] {
        for slot in [5, 6] {
            let mut class = Class::with_pool([vec![tag, 0, 0, 0, 0, 0, 0, 0, 0]]);
            class.interfaces = vec![slot];

            assert!(
                !is_identified_as_class_file(&class.bytes()),
                "an interface referencing slot {slot} of a tag {tag} constant should be rejected"
            );
        }
    }
}

#[test]
fn gates_single_index_constants_by_major_version() {
    for (tag, minimum) in [(7, 45), (8, 45), (16, 51), (19, 53), (20, 53)] {
        for major in [minimum - 1, minimum, u16::MAX] {
            let mut class = Class::with_pool([reference(tag, 2)]);
            class.major = major;

            assert_eq!(
                is_identified_as_class_file(&class.bytes()),
                major >= minimum,
                "tag {tag} at major {major} should be admitted only from major {minimum}"
            );
        }
    }
}

#[test]
fn requires_single_index_constants_to_reference_utf8_entries() {
    for tag in [7, 8, 16, 19, 20] {
        for index in [0, 1, 5, u16::MAX] {
            let class = Class::with_pool([reference(tag, index)]);

            assert!(
                !is_identified_as_class_file(&class.bytes()),
                "tag {tag} referencing index {index} should be rejected"
            );
        }
    }
}

#[test]
fn validates_member_reference_targets() {
    for tag in [9, 10, 11] {
        for (class_index, name_and_type_index, valid) in [
            (1, 5, true),
            (3, 5, true),
            (0, 5, false),
            (2, 5, false),
            (u16::MAX, 5, false),
            (1, 0, false),
            (1, 1, false),
            (1, 6, false),
            (1, u16::MAX, false),
        ] {
            let class =
                Class::with_pool([pair(12, 2, 4), pair(tag, class_index, name_and_type_index)]);

            assert_eq!(
                is_identified_as_class_file(&class.bytes()),
                valid,
                "tag {tag} with class {class_index} and name-and-type {name_and_type_index}"
            );
        }
    }
}

#[test]
fn validates_name_and_type_targets() {
    for (name_index, descriptor_index, valid) in [
        (2, 4, true),
        (2, 2, true),
        (0, 4, false),
        (1, 4, false),
        (2, 0, false),
        (2, 3, false),
        (u16::MAX, 4, false),
        (2, u16::MAX, false),
    ] {
        let class = Class::with_pool([pair(12, name_index, descriptor_index)]);

        assert_eq!(
            is_identified_as_class_file(&class.bytes()),
            valid,
            "name {name_index} with descriptor {descriptor_index}"
        );
    }
}

#[test]
fn gates_dynamic_constants_by_major_version_ignoring_the_bootstrap_index() {
    for (tag, minimum) in [(17, 55), (18, 51)] {
        for major in [minimum - 1, minimum, u16::MAX] {
            for bootstrap in [0, u16::MAX] {
                let mut class = Class::with_pool([pair(12, 2, 4), pair(tag, bootstrap, 5)]);
                class.major = major;

                assert_eq!(
                    is_identified_as_class_file(&class.bytes()),
                    major >= minimum,
                    "tag {tag} at major {major} with bootstrap {bootstrap} should be admitted only from major {minimum}"
                );
            }
        }
    }
}

#[test]
fn requires_dynamic_constants_to_reference_a_name_and_type_entry() {
    for tag in [17, 18] {
        for index in [0, 1, 2, 6, u16::MAX] {
            let class = Class::with_pool([pair(12, 2, 4), pair(tag, 0, index)]);

            assert!(
                !is_identified_as_class_file(&class.bytes()),
                "tag {tag} referencing name-and-type index {index} should be rejected"
            );
        }
    }
}

#[test]
fn validates_method_handle_kind_target_and_version_matrix() {
    for major in [50, 51, 52, u16::MAX] {
        for kind in (0..=10).chain([u8::MAX]) {
            for target in [0, 1, 2, 5, 6, 7, 8, 9, u16::MAX] {
                let mut class = Class::with_pool([
                    pair(12, 2, 4),
                    pair(9, 1, 5),
                    pair(10, 1, 5),
                    pair(11, 1, 5),
                    handle(kind, target),
                ]);
                class.major = major;
                let valid = major >= 51
                    && match kind {
                        1..=4 => target == 6,
                        5 | 8 => target == 7,
                        6 | 7 => target == 7 || (major >= 52 && target == 8),
                        9 => target == 8,
                        _ => false,
                    };

                assert_eq!(
                    is_identified_as_class_file(&class.bytes()),
                    valid,
                    "major {major}, kind {kind}, target {target}"
                );
            }
        }
    }
}

#[test]
fn requires_this_class_to_be_a_class_entry() {
    for index in [0, 2, 4, 5, u16::MAX] {
        let class = Class {
            this_class: index,
            ..Class::default()
        };

        assert!(
            !is_identified_as_class_file(&class.bytes()),
            "this_class {index} should be rejected"
        );
    }
}

#[test]
fn requires_super_class_to_be_zero_or_a_class_entry() {
    for index in [0, 2, 4, 5, u16::MAX] {
        let class = Class {
            super_class: index,
            ..Class::default()
        };

        assert_eq!(
            is_identified_as_class_file(&class.bytes()),
            index == 0,
            "super_class {index} should be admitted only when it is zero"
        );
    }
}

#[test]
fn requires_every_interface_to_be_a_class_entry() {
    for index in [0, 2, 4, 5, u16::MAX] {
        let class = Class {
            interfaces: vec![1, index],
            ..Class::default()
        };

        assert!(
            !is_identified_as_class_file(&class.bytes()),
            "interface {index} should be rejected"
        );
    }
}

#[test]
fn accepts_interfaces_on_a_class_without_a_super_class() {
    let class = Class {
        super_class: 0,
        interfaces: vec![3],
        ..Class::default()
    };

    assert!(
        is_identified_as_class_file(&class.bytes()),
        "a zero super_class with a class interface should be identified"
    );
}

#[test]
fn requires_member_and_attribute_names_and_descriptors_to_be_utf8_entries() {
    type Corruption = (&'static str, fn(&mut Class, u16));
    let corruptions: [Corruption; 7] = [
        ("field name", |class, index| class.fields[0].name = index),
        ("field descriptor", |class, index| {
            class.fields[0].descriptor = index;
        }),
        ("method name", |class, index| class.methods[0].name = index),
        ("method descriptor", |class, index| {
            class.methods[0].descriptor = index;
        }),
        ("field attribute name", |class, index| {
            class.fields[0].attributes[0].name = index;
        }),
        ("method attribute name", |class, index| {
            class.methods[0].attributes[0].name = index;
        }),
        ("class attribute name", |class, index| {
            class.attributes[0].name = index;
        }),
    ];

    for index in [0, 1, 3, u16::MAX] {
        for (label, corrupt) in corruptions {
            let mut class = rich_class();
            corrupt(&mut class, index);

            assert!(
                !is_identified_as_class_file(&class.bytes()),
                "{label} referencing index {index} should be rejected"
            );
        }
    }
}

#[test]
fn rejects_an_attribute_length_beyond_the_buffer() {
    let mut class = Class::default();
    class.attributes.push(Attribute {
        name: 2,
        payload: vec![],
    });
    let mut bytes = class.bytes();
    let end = bytes.len();
    bytes[end - 4..].copy_from_slice(&u32::MAX.to_be_bytes());

    assert!(
        !is_identified_as_class_file(&bytes),
        "an attribute length of u32::MAX should be rejected"
    );
}

#[test]
fn rejects_a_constant_pool_count_beyond_the_buffer() {
    let mut bytes = Class::default().bytes();
    set_u2(&mut bytes, POOL_COUNT_OFFSET, u16::MAX);

    assert!(
        !is_identified_as_class_file(&bytes),
        "a constant pool count of u16::MAX should be rejected"
    );
}

#[test]
fn rejects_an_attribute_count_beyond_the_buffer() {
    let mut bytes = Class::default().bytes();
    let end = bytes.len();
    set_u2(&mut bytes, end - 2, u16::MAX);

    assert!(
        !is_identified_as_class_file(&bytes),
        "a class attribute count of u16::MAX should be rejected"
    );
}

#[test]
fn does_not_validate_opaque_utf8_payloads() {
    let mut class = Class::default();
    class.pool[1] = utf8(&[0xff, 0, 0xc0]);
    class.pool[3] = utf8(b"");

    assert!(
        is_identified_as_class_file(&class.bytes()),
        "invalid UTF-8 and empty names should not stop identification"
    );
}

fn class_of_exact_length(minor: u16, length: usize) -> Vec<u8> {
    let mut class = Class {
        minor,
        ..Class::default()
    };
    class.attributes.push(Attribute {
        name: 2,
        payload: vec![],
    });
    let base_length = class.bytes().len();
    class.attributes[0].payload = vec![
        0;
        length
            .checked_sub(base_length)
            .expect("fixture length is large enough")
    ];
    let bytes = class.bytes();
    assert_eq!(
        bytes.len(),
        length,
        "the fixture should have the requested length"
    );
    bytes
}

#[test]
fn identifies_a_class_file_exactly_at_the_identity_scan_limit() {
    // A non-zero minor version makes the FAT reading of the same bytes declare
    // an oversized architecture count, so a skipped class check is observable.
    let bytes = class_of_exact_length(1, IDENTITY_LIMIT_BYTES);

    assert!(
        is_identified_as_class_file(&bytes),
        "a complete class file of exactly 16 MiB should still be identified"
    );
}

#[test]
fn leaves_a_class_file_one_byte_above_the_identity_scan_limit_unresolved() {
    let bytes = class_of_exact_length(0, IDENTITY_LIMIT_BYTES + 1);

    assert!(
        matches!(
            inspect(&bytes),
            Err(MachOHardeningFailure::Unsupported(reason)) if reason == IDENTITY_LIMIT_REASON
        ),
        "a complete class file above 16 MiB should report the unresolved identity limit"
    );
}
