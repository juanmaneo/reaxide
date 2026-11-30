//! JVM class-file identity for disambiguating the shared CAFEBABE Mach-O FAT magic.
//!
//! Mirrors `upstream:src/domain/apple/jvmClassFile.ts`: validates complete framing
//! and constant-pool references, not bytecode or full JVMS semantic validity.
//! Callers own buffer admission and the identity-scan size limit.

/// Maximum complete class-file buffer retained by callers for FAT/JVM identity.
pub(crate) const MAX_JVM_CLASS_IDENTITY_BYTES: usize = 16 * 1024 * 1024;

pub(crate) const JVM_CLASS_IDENTITY_LIMIT_REASON: &str =
    "FAT/JVM identity is unresolved because the class identity scan exceeds the 16 MiB limit";

struct Cursor<'a> {
    remaining: &'a [u8],
}

impl Cursor<'_> {
    fn take(&mut self, length: usize) -> Option<&[u8]> {
        let (value, remaining) = self.remaining.split_at_checked(length)?;
        self.remaining = remaining;
        Some(value)
    }

    fn u1(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u2(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u4(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

// A zero tag denotes index zero or the unusable second slot of a long/double.
#[derive(Clone, Copy, Default)]
struct Constant {
    tag: u8,
    first: u16,
    second: u16,
}

struct Pool(Vec<Constant>);

impl Pool {
    fn read(cursor: &mut Cursor<'_>, count: u16) -> Option<Self> {
        let mut entries = vec![Constant::default(); usize::from(count)];
        let mut index = 1;
        while index < entries.len() {
            let tag = cursor.u1()?;
            let mut entry = Constant {
                tag,
                ..Constant::default()
            };
            match tag {
                1 => {
                    let length = cursor.u2()?;
                    cursor.take(usize::from(length))?;
                }
                3 | 4 => {
                    cursor.u4()?;
                }
                5 | 6 => {
                    if index + 1 >= entries.len() {
                        return None;
                    }
                    cursor.take(8)?;
                }
                7 | 8 | 16 | 19 | 20 => entry.first = cursor.u2()?,
                9..=12 | 17 | 18 => {
                    entry.first = cursor.u2()?;
                    entry.second = cursor.u2()?;
                }
                15 => {
                    entry.first = u16::from(cursor.u1()?);
                    entry.second = cursor.u2()?;
                }
                _ => return None,
            }
            entries[index] = entry;
            index += if matches!(tag, 5 | 6) { 2 } else { 1 };
        }
        Some(Self(entries))
    }

    fn has_tag(&self, index: u16, tags: &[u8]) -> bool {
        index != 0
            && self
                .0
                .get(usize::from(index))
                .is_some_and(|entry| tags.contains(&entry.tag))
    }

    fn valid_references(&self, major: u16) -> bool {
        self.0.iter().skip(1).all(|entry| {
            let Constant { tag, first, second } = *entry;
            match tag {
                7 | 8 | 16 | 19 | 20 => {
                    self.has_tag(first, &[1])
                        && (tag != 16 || major >= 51)
                        && (!matches!(tag, 19 | 20) || major >= 53)
                }
                9..=11 => self.has_tag(first, &[7]) && self.has_tag(second, &[12]),
                12 => self.has_tag(first, &[1]) && self.has_tag(second, &[1]),
                15 => self.valid_method_handle(first, second, major),
                // The bootstrap-method index is not a constant-pool reference.
                17 | 18 => self.has_tag(second, &[12]) && major >= if tag == 17 { 55 } else { 51 },
                _ => true,
            }
        })
    }

    fn valid_method_handle(&self, kind: u16, reference: u16, major: u16) -> bool {
        if major < 51 {
            return false;
        }
        match kind {
            1..=4 => self.has_tag(reference, &[9]),
            5 | 8 => self.has_tag(reference, &[10]),
            6 | 7 if major >= 52 => self.has_tag(reference, &[10, 11]),
            6 | 7 => self.has_tag(reference, &[10]),
            9 => self.has_tag(reference, &[11]),
            _ => false,
        }
    }
}

fn read_attributes(cursor: &mut Cursor<'_>, pool: &Pool, count: u16) -> Option<()> {
    for _ in 0..count {
        let name = cursor.u2()?;
        let length = cursor.u4()?;
        if !pool.has_tag(name, &[1]) {
            return None;
        }
        cursor.take(usize::try_from(length).ok()?)?;
    }
    Some(())
}

fn read_members(cursor: &mut Cursor<'_>, pool: &Pool) -> Option<()> {
    let count = cursor.u2()?;
    for _ in 0..count {
        cursor.u2()?; // Access flags are framed, not interpreted.
        let name = cursor.u2()?;
        let descriptor = cursor.u2()?;
        let attributes = cursor.u2()?;
        if !pool.has_tag(name, &[1]) || !pool.has_tag(descriptor, &[1]) {
            return None;
        }
        read_attributes(cursor, pool, attributes)?;
    }
    Some(())
}

fn read_class_file(bytes: &[u8]) -> Option<()> {
    let mut cursor = Cursor { remaining: bytes };
    if cursor.u4()? != 0xcafe_babe {
        return None;
    }
    cursor.u2()?; // Upstream accepts every minor version.
    let major = cursor.u2()?;
    let pool_count = cursor.u2()?;
    if major < 45 || pool_count == 0 {
        return None;
    }
    let pool = Pool::read(&mut cursor, pool_count)?;
    if !pool.valid_references(major) {
        return None;
    }
    cursor.u2()?;
    let this_class = cursor.u2()?;
    let super_class = cursor.u2()?;
    if !pool.has_tag(this_class, &[7]) || (super_class != 0 && !pool.has_tag(super_class, &[7])) {
        return None;
    }
    let interfaces = cursor.u2()?;
    for _ in 0..interfaces {
        if !pool.has_tag(cursor.u2()?, &[7]) {
            return None;
        }
    }
    read_members(&mut cursor, &pool)?;
    read_members(&mut cursor, &pool)?;
    let attributes = cursor.u2()?;
    read_attributes(&mut cursor, &pool, attributes)?;
    cursor.remaining.is_empty().then_some(())
}

/// Check complete class-file identity, without imposing a buffer-size cutoff.
///
/// Malformed, truncated, or trailing input returns `false`. Attribute payloads,
/// UTF-8 contents, flags, and names/descriptors are deliberately opaque, as in
/// upstream; this is not a JVM verifier.
pub(crate) fn is_jvm_class_file(bytes: &[u8]) -> bool {
    read_class_file(bytes).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u2(bytes: &mut Vec<u8>, value: u16) {
        bytes.extend(value.to_be_bytes());
    }

    fn utf8(value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![1];
        u2(&mut bytes, value.len().try_into().unwrap());
        bytes.extend(value);
        bytes
    }

    fn reference(tag: u8, first: u16) -> Vec<u8> {
        let mut bytes = vec![tag];
        u2(&mut bytes, first);
        bytes
    }

    fn pair(tag: u8, first: u16, second: u16) -> Vec<u8> {
        let mut bytes = reference(tag, first);
        u2(&mut bytes, second);
        bytes
    }

    fn handle(kind: u8, reference: u16) -> Vec<u8> {
        let mut bytes = vec![15, kind];
        u2(&mut bytes, reference);
        bytes
    }

    #[derive(Clone)]
    struct Attribute {
        name: u16,
        payload: Vec<u8>,
    }

    impl Attribute {
        fn write(&self, bytes: &mut Vec<u8>) {
            u2(bytes, self.name);
            bytes.extend(u32::try_from(self.payload.len()).unwrap().to_be_bytes());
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
            u2(&mut bytes, self.minor);
            u2(&mut bytes, self.major);
            let slots: usize = self
                .pool
                .iter()
                .map(|entry| if matches!(entry[0], 5 | 6) { 2 } else { 1 })
                .sum();
            u2(&mut bytes, (slots + 1).try_into().unwrap());
            for entry in &self.pool {
                bytes.extend(entry);
            }
            for value in [0x21, self.this_class, self.super_class] {
                u2(&mut bytes, value);
            }
            u2(&mut bytes, self.interfaces.len().try_into().unwrap());
            for interface in &self.interfaces {
                u2(&mut bytes, *interface);
            }
            for members in [&self.fields, &self.methods] {
                u2(&mut bytes, members.len().try_into().unwrap());
                for member in members {
                    for value in [0, member.name, member.descriptor] {
                        u2(&mut bytes, value);
                    }
                    u2(&mut bytes, member.attributes.len().try_into().unwrap());
                    for attribute in &member.attributes {
                        attribute.write(&mut bytes);
                    }
                }
            }
            u2(&mut bytes, self.attributes.len().try_into().unwrap());
            for attribute in &self.attributes {
                attribute.write(&mut bytes);
            }
            bytes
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

    #[test]
    fn complete_minimal_and_rich_classes_and_subslices() {
        for class in [Class::default(), rich_class()] {
            let bytes = class.bytes();
            assert!(is_jvm_class_file(&bytes));
            let mut padded = vec![0xff; 7];
            padded.extend(&bytes);
            padded.extend([0xff; 5]);
            assert!(is_jvm_class_file(&padded[7..7 + bytes.len()]));
        }
    }

    #[test]
    fn rejects_every_truncation_and_requires_exact_eof() {
        for class in [Class::default(), rich_class()] {
            let mut bytes = class.bytes();
            for end in 0..bytes.len() {
                assert!(!is_jvm_class_file(&bytes[..end]), "prefix {end}");
            }
            bytes.push(0);
            assert!(!is_jvm_class_file(&bytes));
        }
    }

    #[test]
    fn validates_header_without_extra_version_restrictions() {
        for major in [45, 46, 65, u16::MAX] {
            for minor in [0, 3, u16::MAX] {
                let class = Class {
                    major,
                    minor,
                    ..Class::default()
                };
                assert!(is_jvm_class_file(&class.bytes()));
            }
        }
        for major in [0, 1, 44] {
            let class = Class {
                major,
                ..Class::default()
            };
            assert!(!is_jvm_class_file(&class.bytes()));
        }
        let mut bytes = Class::default().bytes();
        bytes[0] ^= 1;
        assert!(!is_jvm_class_file(&bytes));
        let mut bytes = Class::default().bytes();
        bytes[8..10].copy_from_slice(&0_u16.to_be_bytes());
        assert!(!is_jvm_class_file(&bytes));
        let mut class = Class::default();
        class.pool.clear();
        assert!(!is_jvm_class_file(&class.bytes()));
    }

    #[test]
    fn rejects_unknown_constant_tags() {
        for tag in 0..=u8::MAX {
            if matches!(tag, 1 | 3..=12 | 15..=20) {
                continue;
            }
            let mut class = Class::default();
            class.pool.push(vec![tag]);
            assert!(!is_jvm_class_file(&class.bytes()), "tag {tag}");
        }
    }

    #[test]
    fn long_and_double_require_two_slots_and_cannot_be_referenced_as_classes() {
        for tag in [5, 6] {
            let mut class = Class::default();
            class.pool.push(vec![tag, 0, 0, 0, 0, 0, 0, 0, 0]);
            assert!(is_jvm_class_file(&class.bytes()));
            let mut bytes = class.bytes();
            bytes[8..10].copy_from_slice(&6_u16.to_be_bytes());
            assert!(!is_jvm_class_file(&bytes));
            for reference in [5, 6] {
                class.interfaces = vec![reference];
                assert!(!is_jvm_class_file(&class.bytes()));
            }
        }
    }

    #[test]
    fn validates_all_single_index_constants_and_version_gates() {
        for (tag, minimum) in [(7, 45), (8, 45), (16, 51), (19, 53), (20, 53)] {
            for major in [minimum - 1, minimum, u16::MAX] {
                let mut class = Class {
                    major,
                    ..Class::default()
                };
                class.pool.push(reference(tag, 2));
                assert_eq!(is_jvm_class_file(&class.bytes()), major >= minimum);
            }
            for index in [0, 1, 5, u16::MAX] {
                let mut class = Class::default();
                class.pool.push(reference(tag, index));
                assert!(
                    !is_jvm_class_file(&class.bytes()),
                    "tag {tag}, index {index}"
                );
            }
        }
    }

    #[test]
    fn validates_member_reference_and_name_and_type_constants() {
        for tag in [9, 10, 11] {
            for (first, second, valid) in [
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
                let mut class = Class::default();
                class
                    .pool
                    .extend([pair(12, 2, 4), pair(tag, first, second)]);
                assert_eq!(is_jvm_class_file(&class.bytes()), valid);
            }
        }
        for (first, second, valid) in [
            (2, 4, true),
            (2, 2, true),
            (0, 4, false),
            (1, 4, false),
            (2, 0, false),
            (2, 3, false),
            (u16::MAX, 4, false),
            (2, u16::MAX, false),
        ] {
            let mut class = Class::default();
            class.pool.push(pair(12, first, second));
            assert_eq!(is_jvm_class_file(&class.bytes()), valid);
        }
    }

    #[test]
    fn dynamic_constants_gate_versions_and_only_check_name_and_type_reference() {
        for (tag, minimum) in [(17, 55), (18, 51)] {
            for major in [minimum - 1, minimum, u16::MAX] {
                for bootstrap in [0, u16::MAX] {
                    let mut class = Class {
                        major,
                        ..Class::default()
                    };
                    class.pool.extend([pair(12, 2, 4), pair(tag, bootstrap, 5)]);
                    assert_eq!(is_jvm_class_file(&class.bytes()), major >= minimum);
                }
            }
            for index in [0, 1, 2, 6, u16::MAX] {
                let mut class = Class::default();
                class.pool.extend([pair(12, 2, 4), pair(tag, 0, index)]);
                assert!(!is_jvm_class_file(&class.bytes()));
            }
        }
    }

    #[test]
    fn method_handle_kind_target_and_version_matrix() {
        for major in [50, 51, 52, u16::MAX] {
            for kind in 0..=10 {
                for target in [0, 1, 2, 5, 6, 7, 8, 9, u16::MAX] {
                    let mut class = Class {
                        major,
                        ..Class::default()
                    };
                    class.pool.extend([
                        pair(12, 2, 4),
                        pair(9, 1, 5),
                        pair(10, 1, 5),
                        pair(11, 1, 5),
                        handle(kind, target),
                    ]);
                    let valid = major >= 51
                        && match kind {
                            1..=4 => target == 6,
                            5 | 8 => target == 7,
                            6 | 7 => target == 7 || (major >= 52 && target == 8),
                            9 => target == 8,
                            _ => false,
                        };
                    assert_eq!(
                        is_jvm_class_file(&class.bytes()),
                        valid,
                        "major {major}, kind {kind}, target {target}"
                    );
                }
            }
        }
        let mut class = rich_class();
        class.pool.push(handle(u8::MAX, 7));
        assert!(!is_jvm_class_file(&class.bytes()));
    }

    #[test]
    fn this_super_and_interfaces_require_class_entries() {
        for reference in [0, 2, 4, 5, u16::MAX] {
            let class = Class {
                this_class: reference,
                ..Class::default()
            };
            assert!(!is_jvm_class_file(&class.bytes()));
            let class = Class {
                super_class: reference,
                ..Class::default()
            };
            assert_eq!(is_jvm_class_file(&class.bytes()), reference == 0);
            let class = Class {
                interfaces: vec![1, reference],
                ..Class::default()
            };
            assert!(!is_jvm_class_file(&class.bytes()));
        }
        let class = Class {
            super_class: 0,
            interfaces: vec![3],
            ..Class::default()
        };
        assert!(is_jvm_class_file(&class.bytes()));
    }

    #[test]
    fn fields_methods_and_attributes_require_utf8_names_and_descriptors() {
        for reference in [0, 1, 3, u16::MAX] {
            for location in 0..7 {
                let mut class = rich_class();
                match location {
                    0 => class.fields[0].name = reference,
                    1 => class.fields[0].descriptor = reference,
                    2 => class.methods[0].name = reference,
                    3 => class.methods[0].descriptor = reference,
                    4 => class.fields[0].attributes[0].name = reference,
                    5 => class.methods[0].attributes[0].name = reference,
                    _ => class.attributes[0].name = reference,
                }
                assert!(!is_jvm_class_file(&class.bytes()), "location {location}");
            }
        }
    }

    #[test]
    fn rejects_oversized_attribute_lengths_and_counts_without_panicking() {
        let mut class = Class::default();
        class.attributes.push(Attribute {
            name: 2,
            payload: vec![],
        });
        let mut bytes = class.bytes();
        let end = bytes.len();
        bytes[end - 4..].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(!is_jvm_class_file(&bytes));
        let mut bytes = Class::default().bytes();
        bytes[8..10].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(!is_jvm_class_file(&bytes));
        let mut bytes = Class::default().bytes();
        let end = bytes.len();
        bytes[end - 2..].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(!is_jvm_class_file(&bytes));
    }

    #[test]
    fn opaque_utf8_payloads_are_not_semantically_validated() {
        let mut class = Class::default();
        class.pool[1] = utf8(&[0xff, 0, 0xc0]);
        class.pool[3] = utf8(b"");
        assert!(is_jvm_class_file(&class.bytes()));
    }

    #[test]
    fn caller_limit_constants_do_not_impose_an_internal_cutoff() {
        assert_eq!(MAX_JVM_CLASS_IDENTITY_BYTES, 16_777_216);
        assert_eq!(
            JVM_CLASS_IDENTITY_LIMIT_REASON,
            "FAT/JVM identity is unresolved because the class identity scan exceeds the 16 MiB limit"
        );
        let mut class = Class::default();
        class.attributes.push(Attribute {
            name: 2,
            payload: vec![0; MAX_JVM_CLASS_IDENTITY_BYTES],
        });
        let bytes = class.bytes();
        assert!(bytes.len() > MAX_JVM_CLASS_IDENTITY_BYTES);
        assert!(is_jvm_class_file(&bytes));
    }
}
