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
        let attribute_length = match usize::try_from(length) {
            Ok(attribute_length) => attribute_length,
            Err(_) => return None,
        };
        cursor.take(attribute_length)?;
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
