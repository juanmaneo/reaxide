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
    previous_mapped: Vec<Option<usize>>,
    next_mapped: Vec<usize>,
    translation_runs: Vec<usize>,
    zero_starts: Vec<u128>,
    zero_reach: Vec<u128>,
}

impl FileMappingIndex {
    /// Builds an index from the image's file-backed and zero-fill spans.
    pub(in crate::pe) fn new(
        mappings: &[Mapping],
        zero_fills: &[ZeroFill],
    ) -> Result<Self, MappingFailure> {
        let mut events: BTreeMap<u128, (Vec<i128>, Vec<i128>)> = BTreeMap::new();
        for mapping in mappings.iter().filter(|span| span.size > 0) {
            let end = mapping.address.checked_add(mapping.size).ok_or_else(|| {
                MappingFailure::Malformed("PE file mapping range overflows".to_owned())
            })?;
            let file_offset = i128::try_from(mapping.offset).map_err(|_| {
                MappingFailure::Malformed("PE mapping exceeds exact host precision".to_owned())
            })?;
            let virtual_address = i128::try_from(mapping.address).map_err(|_| {
                MappingFailure::Malformed("PE mapping exceeds exact host precision".to_owned())
            })?;
            let translation = file_offset.checked_sub(virtual_address).ok_or_else(|| {
                MappingFailure::Malformed("PE mapping translation overflows".to_owned())
            })?;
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
            let translation = match active.len() {
                0 => Translation::Gap,
                1 => {
                    let mapped = active.keys().next().copied().ok_or_else(|| {
                        MappingFailure::Malformed(
                            "PE mapping index lost its active translation".to_owned(),
                        )
                    })?;
                    Translation::Mapped(mapped)
                }
                _ => Translation::Conflict,
            };
            translations.push(translation);
        }
        let mut run_ends = vec![0; boundaries.len()];
        for index in (0..boundaries.len()).rev() {
            let next = match boundaries.get(index + 1).copied() {
                Some(next_boundary) => next_boundary,
                None => *boundaries.get(index).ok_or_else(|| {
                    MappingFailure::Malformed(
                        "PE mapping boundary index is inconsistent".to_owned(),
                    )
                })?,
            };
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
        let mut previous_mapped = vec![None; boundaries.len()];
        let mut translation_runs = vec![0; boundaries.len()];
        let mut last_translation = None;
        let mut last_index = None;
        let mut runs = 0usize;
        for index in 0..boundaries.len() {
            ambiguous_prefix[index + 1] =
                ambiguous_prefix[index] + usize::from(translations[index] == Translation::Conflict);
            if let Translation::Mapped(value) = translations[index] {
                if last_translation != Some(value) {
                    runs += 1;
                    last_translation = Some(value);
                }
                last_index = Some(index);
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
        let mut zero_spans = Vec::new();
        for zero_fill in zero_fills.iter().filter(|span| span.size > 0) {
            let end = zero_fill
                .address
                .checked_add(zero_fill.size)
                .ok_or_else(|| {
                    MappingFailure::Malformed("PE zero-fill range overflows".to_owned())
                })?;
            zero_spans.push((zero_fill.address, end));
        }
        zero_spans.sort_unstable_by_key(|span| span.0);
        let mut zero_starts = Vec::with_capacity(zero_spans.len());
        let mut zero_reach = Vec::with_capacity(zero_spans.len());
        let mut reach = 0;
        for (start, end) in zero_spans {
            reach = reach.max(end);
            zero_starts.push(start);
            zero_reach.push(reach);
        }
        Ok(Self {
            boundaries,
            translations,
            run_ends,
            ambiguous_prefix,
            previous_mapped,
            next_mapped,
            translation_runs,
            zero_starts,
            zero_reach,
        })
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
        let lower = last_at_or_below(&self.boundaries, address).ok_or_else(|| {
            MappingFailure::Unmapped(
                "Virtual address or string range is not file mapped".to_owned(),
            )
        })?;
        let upper = last_at_or_below(&self.boundaries, end - 1).ok_or_else(|| {
            MappingFailure::Unmapped(
                "Virtual address or string range is not file mapped".to_owned(),
            )
        })?;
        let first = self.next_mapped.get(lower).copied().ok_or_else(|| {
            MappingFailure::Malformed("PE next-mapping index is inconsistent".to_owned())
        })?;
        let last = self.previous_mapped.get(upper).copied().ok_or_else(|| {
            MappingFailure::Malformed("PE previous-mapping index is inconsistent".to_owned())
        })?;
        let crosses_mapping = first <= upper
            && last.is_some_and(|last_index| {
                last_index >= lower
                    && self.translation_runs[first] != self.translation_runs[last_index]
            });
        if self.ambiguous_prefix[upper + 1] > self.ambiguous_prefix[lower] || crosses_mapping {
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
        if last_at_or_below(&self.zero_starts, end - 1)
            .is_some_and(|zero_index| self.zero_reach[zero_index] > address)
        {
            return Err(MappingFailure::Ambiguous(
                "Virtual address has ambiguous file and zero-fill mappings".to_owned(),
            ));
        }
        let signed_address = i128::try_from(address)
            .map_err(|_| MappingFailure::Malformed("PE mapped offset is invalid".to_owned()))?;
        let signed_offset = signed_address
            .checked_add(translation)
            .ok_or_else(|| MappingFailure::Malformed("PE mapped offset is invalid".to_owned()))?;
        usize::try_from(signed_offset)
            .map_err(|_| MappingFailure::Malformed("PE mapped offset is invalid".to_owned()))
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
            let length_offset = u128::try_from(length).map_err(|_| {
                MappingFailure::Malformed("Virtual span size is invalid".to_owned())
            })?;
            let cursor = address.checked_add(length_offset).ok_or_else(|| {
                MappingFailure::Malformed("Virtual span size is invalid".to_owned())
            })?;
            let start = self.offset(cursor, 1)?;
            let interval = last_at_or_below(&self.boundaries, cursor).ok_or_else(|| {
                MappingFailure::Unmapped(
                    "Virtual address or string range is not file mapped".to_owned(),
                )
            })?;
            let allowance = max + 1 - length;
            let available = self
                .run_ends
                .get(interval)
                .copied()
                .and_then(|run_end| run_end.checked_sub(cursor))
                .ok_or_else(|| {
                    MappingFailure::Malformed("PE mapping interval is inconsistent".to_owned())
                })?;
            let run = match usize::try_from(available) {
                Ok(addressable_run) => addressable_run.min(allowance),
                Err(_) => allowance,
            };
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
            let consumed_bytes = u128::try_from(consumed).map_err(|_| {
                MappingFailure::Malformed("Virtual span size is invalid".to_owned())
            })?;
            self.offset(cursor, consumed_bytes)?;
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

fn last_at_or_below(values: &[u128], value: u128) -> Option<usize> {
    match values.binary_search(&value) {
        Ok(index) => Some(index),
        Err(0) => None,
        Err(index) => Some(index - 1),
    }
}
