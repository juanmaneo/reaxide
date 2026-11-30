//! Indexed virtual-address mapping used by the PE import reader.

use std::collections::BTreeMap;

use super::super::hardening::{Mapping, ZeroFill};

/// Failure encountered while translating a PE virtual address to a file offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::pe) enum MappingFailure {
    /// A span cannot be represented or is structurally invalid.
    Malformed(String),
    /// A span does not map to file-backed bytes.
    Unmapped(String),
    /// A span has conflicting file or zero-fill mappings.
    Ambiguous(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Translation {
    Gap,
    Mapped(i128),
    Conflict,
}

/// Indexed virtual-address mapping shared by PE directory parsers.
#[derive(Debug)]
pub(in crate::pe) struct FileMappingIndex {
    boundaries: Vec<u128>,
    translations: Vec<Translation>,
    run_ends: Vec<u128>,
    ambiguous_prefix: Vec<usize>,
    previous_mapped: Vec<isize>,
    next_mapped: Vec<usize>,
    translation_runs: Vec<usize>,
    zero_starts: Vec<u128>,
    zero_reach: Vec<u128>,
}

impl FileMappingIndex {
    /// Builds an index from the image's file-backed and zero-fill spans.
    pub(in crate::pe) fn new(mappings: &[Mapping], zero_fills: &[ZeroFill]) -> Self {
        let mut events: BTreeMap<u128, (Vec<i128>, Vec<i128>)> = BTreeMap::new();
        for mapping in mappings.iter().filter(|span| span.size > 0) {
            let Some(end) = mapping.address.checked_add(mapping.size) else {
                continue;
            };
            let (Ok(offset), Ok(address)) = (
                i128::try_from(mapping.offset),
                i128::try_from(mapping.address),
            ) else {
                continue;
            };
            let translation = offset - address;
            events
                .entry(mapping.address)
                .or_default()
                .1
                .push(translation);
            events.entry(end).or_default().0.push(translation);
        }
        let boundaries: Vec<u128> = events.keys().copied().collect();
        let mut active = BTreeMap::<i128, usize>::new();
        let mut translations = Vec::with_capacity(boundaries.len());
        for boundary in &boundaries {
            if let Some((removals, additions)) = events.get(boundary) {
                for value in removals {
                    if let Some(count) = active.get_mut(value) {
                        *count -= 1;
                        if *count == 0 {
                            active.remove(value);
                        }
                    }
                }
                for value in additions {
                    *active.entry(*value).or_default() += 1;
                }
            }
            translations.push(match active.len() {
                0 => Translation::Gap,
                1 => Translation::Mapped(*active.keys().next().unwrap_or(&0)),
                _ => Translation::Conflict,
            });
        }
        let mut run_ends = vec![0; boundaries.len()];
        for index in (0..boundaries.len()).rev() {
            let next = boundaries
                .get(index + 1)
                .copied()
                .unwrap_or(boundaries[index]);
            run_ends[index] = if index + 1 < boundaries.len()
                && matches!(translations[index], Translation::Mapped(_))
                && translations[index] == translations[index + 1]
            {
                run_ends[index + 1]
            } else {
                next
            };
        }
        let mut ambiguous_prefix = vec![0; boundaries.len() + 1];
        let mut previous_mapped = vec![-1; boundaries.len()];
        let mut translation_runs = vec![0; boundaries.len()];
        let mut last_translation = None;
        let mut last_index = -1isize;
        let mut runs = 0usize;
        for index in 0..boundaries.len() {
            ambiguous_prefix[index + 1] =
                ambiguous_prefix[index] + usize::from(translations[index] == Translation::Conflict);
            if let Translation::Mapped(value) = translations[index] {
                if last_translation != Some(value) {
                    runs += 1;
                    last_translation = Some(value);
                }
                last_index = index as isize;
            }
            previous_mapped[index] = last_index;
            translation_runs[index] = runs;
        }
        let mut next_mapped = vec![boundaries.len(); boundaries.len()];
        let mut next = boundaries.len();
        for index in (0..boundaries.len()).rev() {
            if matches!(translations[index], Translation::Mapped(_)) {
                next = index;
            }
            next_mapped[index] = next;
        }
        let mut zero_spans: Vec<(u128, u128)> = zero_fills
            .iter()
            .filter_map(|span| {
                (span.size > 0)
                    .then(|| {
                        span.address
                            .checked_add(span.size)
                            .map(|end| (span.address, end))
                    })
                    .flatten()
            })
            .collect();
        zero_spans.sort_unstable_by_key(|span| span.0);
        let mut zero_starts = Vec::with_capacity(zero_spans.len());
        let mut zero_reach = Vec::with_capacity(zero_spans.len());
        let mut reach = 0;
        for (start, end) in zero_spans {
            reach = reach.max(end);
            zero_starts.push(start);
            zero_reach.push(reach);
        }
        Self {
            boundaries,
            translations,
            run_ends,
            ambiguous_prefix,
            previous_mapped,
            next_mapped,
            translation_runs,
            zero_starts,
            zero_reach,
        }
    }

    /// Resolves a virtual address range to its file offset.
    pub(in crate::pe) fn offset(&self, address: u128, size: u128) -> Result<usize, MappingFailure> {
        if size == 0 {
            return Err(MappingFailure::Malformed(
                "Virtual span size is invalid".to_owned(),
            ));
        }
        let end = address
            .checked_add(size)
            .ok_or_else(|| MappingFailure::Malformed("Virtual span size is invalid".to_owned()))?;
        let interval = last_at_or_below(&self.boundaries, address);
        if interval < 0 {
            return Err(MappingFailure::Unmapped(
                "Virtual address or string range is not file mapped".to_owned(),
            ));
        }
        let lower = interval as usize;
        let upper = last_at_or_below(&self.boundaries, end - 1).max(0) as usize;
        let first = self
            .next_mapped
            .get(lower)
            .copied()
            .unwrap_or(self.boundaries.len());
        let last = self.previous_mapped.get(upper).copied().unwrap_or(-1);
        if self.ambiguous_prefix[upper + 1] > self.ambiguous_prefix[lower]
            || (first <= upper
                && last >= lower as isize
                && self.translation_runs[first] != self.translation_runs[last as usize])
        {
            return Err(MappingFailure::Ambiguous(
                "Virtual span has ambiguous or noncontiguous file mappings".to_owned(),
            ));
        }
        let Translation::Mapped(translation) = self.translations[lower] else {
            return Err(MappingFailure::Unmapped(
                "Virtual address or string range is not file mapped".to_owned(),
            ));
        };
        if self.run_ends[lower] < end {
            return Err(MappingFailure::Unmapped(
                "Virtual address or string range is not file mapped".to_owned(),
            ));
        }
        let zero_index = last_at_or_below(&self.zero_starts, end - 1);
        if zero_index >= 0 && self.zero_reach[zero_index as usize] > address {
            return Err(MappingFailure::Ambiguous(
                "Virtual address has ambiguous file and zero-fill mappings".to_owned(),
            ));
        }
        let offset = i128::try_from(address)
            .ok()
            .and_then(|address| address.checked_add(translation))
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or_else(|| MappingFailure::Malformed("PE mapped offset is invalid".to_owned()))?;
        Ok(offset)
    }

    pub(super) fn read_cstring(
        &self,
        bytes: &[u8],
        address: u128,
        max: usize,
    ) -> Result<String, MappingFailure> {
        let mut collected = Vec::new();
        let mut length = 0usize;
        while length <= max {
            let cursor = address.checked_add(length as u128).ok_or_else(|| {
                MappingFailure::Malformed("Virtual span size is invalid".to_owned())
            })?;
            let start = self.offset(cursor, 1)?;
            let interval = last_at_or_below(&self.boundaries, cursor);
            if interval < 0 {
                return Err(MappingFailure::Unmapped(
                    "Virtual address or string range is not file mapped".to_owned(),
                ));
            }
            let allowance = max + 1 - length;
            let run = usize::try_from(self.run_ends[interval as usize] - cursor)
                .unwrap_or(allowance)
                .min(allowance);
            let end = start.checked_add(run).ok_or_else(|| {
                MappingFailure::Malformed("PE mapped range is invalid".to_owned())
            })?;
            let chunk = bytes.get(start..end).ok_or_else(|| {
                MappingFailure::Unmapped(
                    "Virtual address or string range is not file mapped".to_owned(),
                )
            })?;
            let terminator = chunk.iter().position(|byte| *byte == 0);
            let consumed = terminator.map_or(chunk.len(), |index| index + 1);
            self.offset(cursor, consumed as u128)?;
            if let Some(index) = terminator {
                collected.extend_from_slice(&chunk[..index]);
                return Ok(collected.into_iter().map(char::from).collect());
            }
            collected.extend_from_slice(chunk);
            length += chunk.len();
        }
        Err(MappingFailure::Malformed(format!(
            "String termination was not established within its {max}-byte read allowance"
        )))
    }
}

fn last_at_or_below(values: &[u128], value: u128) -> isize {
    match values.binary_search(&value) {
        Ok(index) => index as isize,
        Err(0) => -1,
        Err(index) => (index - 1) as isize,
    }
}
