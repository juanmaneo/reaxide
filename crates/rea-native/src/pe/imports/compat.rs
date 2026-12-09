//! Compatibility checks against pefile's section-bounded reads.

use super::super::hardening::{PeHardeningFailure, PeImage};

pub(super) struct PefileReadCompatibility {
    sections: Vec<CompatSection>,
    file_bytes: u128,
    layout_agrees: bool,
}

#[derive(Clone)]
struct CompatSection {
    name: String,
    virtual_address: u32,
    virtual_size: u32,
    raw_size: u32,
    raw_offset: u32,
    characteristics: u32,
}

impl PefileReadCompatibility {
    pub(super) fn new(image: &PeImage<'_>) -> Result<Self, PeHardeningFailure> {
        let mut sections: Vec<_> = image
            .sections
            .iter()
            .map(|section| CompatSection {
                name: section.name.clone(),
                virtual_address: section.virtual_address,
                virtual_size: section.virtual_size,
                raw_size: section.raw_size,
                raw_offset: section.raw_offset,
                characteristics: section.characteristics,
            })
            .collect();
        sections.sort_by_key(|section| section.virtual_address);
        let file_bytes = u128::try_from(image.bytes.len()).map_err(|_| {
            PeHardeningFailure::Malformed("PE image size exceeds the supported range".to_owned())
        })?;
        let alignment = if image.section_alignment < 0x1000 {
            image.file_alignment
        } else {
            image.section_alignment
        };
        let mut layout_agrees = sections.len() <= 0x800;
        let mut previous_end = 0u64;
        for section in &sections {
            let start = u64::from(section.virtual_address);
            let empty_header = section.name.is_empty()
                && section.virtual_address == 0
                && section.virtual_size == 0
                && section.raw_size == 0
                && section.raw_offset == 0
                && section.characteristics == 0;
            let raw_end = u64::from(section.raw_offset) + u64::from(section.raw_size);
            let warnings = usize::from(u128::from(raw_end) > file_bytes)
                + usize::from(u128::from((u64::from(section.raw_offset) / 512) * 512) > file_bytes)
                + usize::from(section.virtual_size > 0x1000_0000)
                + usize::from(section.virtual_address > 0x1000_0000)
                + usize::from(
                    image.file_alignment != 0 && section.raw_offset % image.file_alignment != 0,
                );
            if empty_header
                || warnings >= 3
                || (alignment > 0 && section.virtual_address % alignment != 0)
                || section.raw_offset % 0x200 != 0
                || start < previous_end
            {
                layout_agrees = false;
            }
            previous_end = start + u64::from(section.raw_size.max(section.virtual_size));
        }
        Ok(Self {
            sections,
            file_bytes,
            layout_agrees,
        })
    }

    pub(super) fn compatible(&self, rva: u32, size: usize, offset: usize) -> bool {
        if !self.layout_agrees {
            return false;
        }
        let mut low = 0usize;
        let mut high = self.sections.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if self.sections[middle].virtual_address <= rva {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        let rva_offset = match usize::try_from(rva) {
            Ok(rva_offset) => rva_offset,
            Err(_) => return false,
        };
        let Some(section) = low
            .checked_sub(1)
            .and_then(|section_index| self.sections.get(section_index))
        else {
            return offset == rva_offset;
        };
        let start = u64::from(section.virtual_address);
        let end = start + u64::from(section.raw_size.max(section.virtual_size));
        if u64::from(rva) >= end {
            return offset == rva_offset;
        }
        let relative = u64::from(rva) - start;
        let expected = u64::from(section.raw_offset) + relative;
        let Some(raw_remaining) = u64::from(section.raw_size).checked_sub(relative) else {
            return false;
        };
        let file_offset = match u64::try_from(offset) {
            Ok(file_offset) => file_offset,
            Err(_) => return false,
        };
        let read_size = match u64::try_from(size) {
            Ok(read_size) => read_size,
            Err(_) => return false,
        };
        let Some(file_end) = file_offset.checked_add(read_size) else {
            return false;
        };
        file_offset == expected
            && read_size <= raw_remaining
            && u128::from(file_end) <= self.file_bytes
    }
}
