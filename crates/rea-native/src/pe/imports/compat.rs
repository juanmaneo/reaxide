//! Compatibility checks against pefile's section-bounded reads.

use super::super::hardening::PeImage;

pub(super) struct PefileReadCompatibility {
    sections: Vec<CompatSection>,
    file_bytes: u64,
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
    pub(super) fn new(image: &PeImage<'_>) -> Self {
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
        let file_bytes = image.bytes.len() as u64;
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
            let warnings = usize::from(raw_end > file_bytes)
                + usize::from((u64::from(section.raw_offset) / 512) * 512 > file_bytes)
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
        Self {
            sections,
            file_bytes,
            layout_agrees,
        }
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
        let Some(section) = low
            .checked_sub(1)
            .and_then(|index| self.sections.get(index))
        else {
            return offset == rva as usize;
        };
        let start = u64::from(section.virtual_address);
        let end = start + u64::from(section.raw_size.max(section.virtual_size));
        if u64::from(rva) >= end {
            return offset == rva as usize;
        }
        let relative = u64::from(rva) - start;
        let expected = u64::from(section.raw_offset) + relative;
        let raw_remaining = i64::from(section.raw_size) - relative as i64;
        u64::try_from(offset).ok() == Some(expected)
            && i64::try_from(size).is_ok_and(|size| size <= raw_remaining)
            && u64::try_from(offset)
                .ok()
                .and_then(|offset| offset.checked_add(size as u64))
                .is_some_and(|end| end <= self.file_bytes)
    }
}
