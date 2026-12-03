//! Bounded PE export-directory decoding.
//!
//! Upstream reference: `upstream:src/native/exports/NativeExportParser.ts`.

use std::collections::BTreeMap;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::native_exports::{
    MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES, MAX_NATIVE_EXPORT_ROWS, NativeExportIssue,
    NativeExports, NativeExportsCoverage, NativeExportsCoverageStatus, PeExport, PeExportDirectory,
};

use super::hardening::{Mapping, PeHardeningFailure, PeImage, ZeroFill, read_pe_image};

const EXPORT_DIRECTORY: usize = 0;
const EXPORT_DIRECTORY_BYTES: usize = 40;
const MAXIMUM_NAME_BYTES: usize = 4096;
const STRING_SCAN_CHUNK: usize = 256;
const LIMITATIONS: [&str; 2] = [
    "Rows reproduce the PE export directory; they do not establish that an export is reachable, safe to call or loaded at runtime.",
    "Forwarded exports resolve in another DLL, which is not opened; ordinal-only exports have no name in this image.",
];

/// Fixed resource boundaries for PE export inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeExportsLimitBoundary {
    /// The number of declared or retained export rows.
    Rows,
    /// Text retained for export names and forwarders.
    RetainedText,
    /// Memory required for bounded parser indexes or output rows.
    Allocation,
}

/// Why PE export inspection failed without a report.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeExportsFailure {
    /// The PE structure is malformed.
    #[error("{0}")]
    Malformed(String),
    /// The image uses a format or machine this reader does not support.
    #[error("{0}")]
    Unsupported(String),
    /// A required range is not file-backed.
    #[error("{0}")]
    Unmapped(String),
    /// A required range has conflicting mappings.
    #[error("{0}")]
    Ambiguous(String),
    /// A fixed resource boundary was exceeded.
    #[error("{message}")]
    Limit {
        /// Boundary that was exhausted.
        boundary: PeExportsLimitBoundary,
        /// Source-derived failure text.
        message: String,
    },
    /// The caller cancelled the inspection.
    #[error("inspection was cancelled")]
    Cancelled,
}

impl From<PeHardeningFailure> for PeExportsFailure {
    fn from(failure: PeHardeningFailure) -> Self {
        match failure {
            PeHardeningFailure::Malformed(message) => Self::Malformed(message),
            PeHardeningFailure::Unsupported(message) => Self::Unsupported(message),
            PeHardeningFailure::Unmapped(message) => Self::Unmapped(message),
            PeHardeningFailure::Ambiguous(message) => Self::Ambiguous(message),
            PeHardeningFailure::Cancelled => Self::Cancelled,
        }
    }
}

/// Decode one PE32 or PE32+ export directory without executing the image.
pub(crate) fn parse_pe_exports(
    bytes: &[u8],
    artifact: InspectedArtifact,
    signal: &CancellationSignal,
) -> Result<NativeExports, PeExportsFailure> {
    ensure_active(signal)?;
    let image = read_pe_image(bytes, signal)?;
    let (architecture, bits) = (pe_architecture(image.machine), image.bits);
    let Some((rva, size)) = image.data_directory(EXPORT_DIRECTORY) else {
        return Ok(absent(artifact, architecture, bits));
    };
    if rva == 0 {
        return Ok(absent(artifact, architecture, bits));
    }

    let directory_end = u64::from(rva) + u64::from(size);
    let mappings = MappingIndex::new(&image, signal)?;
    let header = mappings.map_range(
        u128::from(image.image_base) + u128::from(rva),
        EXPORT_DIRECTORY_BYTES as u128,
        bytes,
    )?;
    let timestamp = read_u32(bytes, header + 4)?;
    let dll_name_rva = read_u32(bytes, header + 12)?;
    let ordinal_base = read_u32(bytes, header + 16)?;
    let function_count = read_u32(bytes, header + 20)?;
    let name_count = read_u32(bytes, header + 24)?;
    let functions_rva = read_u32(bytes, header + 28)?;
    let names_rva = read_u32(bytes, header + 32)?;
    let ordinals_rva = read_u32(bytes, header + 36)?;
    check_declared_row_budget(function_count, "PE export address table")?;
    check_declared_row_budget(name_count, "PE export name table")?;

    let functions = map_table(&mappings, functions_rva, function_count, 4, bytes)?;
    let names = map_table(&mappings, names_rva, name_count, 4, bytes)?;
    let ordinals = map_table(&mappings, ordinals_rva, name_count, 2, bytes)?;

    let mut issues = Vec::new();
    let dll_name = match mapped_c_string(
        &mappings,
        bytes,
        dll_name_rva,
        MAXIMUM_NAME_BYTES,
        false,
        true,
        signal,
    ) {
        Ok(value) => value,
        Err(message) => {
            ensure_active(signal)?;
            issues.push(NativeExportIssue {
                code: "name_unreadable".to_owned(),
                location: Some(hex(u64::from(dll_name_rva))),
                message: format!("Export directory DLL name: {message}"),
            });
            None
        }
    };

    let function_len = usize::try_from(function_count).map_err(|_| {
        PeHardeningFailure::Malformed("PE export function count is invalid".to_owned())
    })?;
    let mut names_by_slot = Vec::new();
    names_by_slot.try_reserve_exact(function_len).map_err(|_| {
        PeHardeningFailure::Malformed("PE export-name index allocation failed".to_owned())
    })?;
    names_by_slot.resize_with(function_len, Vec::<String>::new);
    let mut named_slots = Vec::new();
    named_slots.try_reserve_exact(function_len).map_err(|_| {
        PeHardeningFailure::Malformed("PE named-slot index allocation failed".to_owned())
    })?;
    named_slots.resize(function_len, false);

    let mut retained_text = 0usize;
    for index in 0..name_count {
        poll_periodically(signal, index)?;
        let ordinal_at = table_entry_offset(ordinals, index, 2)?;
        let name_at = table_entry_offset(names, index, 4)?;
        let slot = usize::from(read_u16(bytes, ordinal_at)?);
        let name_rva = read_u32(bytes, name_at)?;
        if slot >= function_len {
            issues.push(NativeExportIssue {
                code: "malformed_entry".to_owned(),
                location: Some(hex(u64::from(name_rva))),
                message: format!(
                    "Export name {index} selects address-table slot {slot}, outside its {function_count} slots"
                ),
            });
            continue;
        }
        named_slots[slot] = true;
        let address_at = table_entry_offset(
            functions,
            u32::try_from(slot).map_err(|_| {
                PeHardeningFailure::Malformed("PE export slot index is invalid".to_owned())
            })?,
            4,
        )?;
        let function_rva = read_u32(bytes, address_at)?;
        match mapped_c_string(
            &mappings,
            bytes,
            name_rva,
            MAXIMUM_NAME_BYTES,
            false,
            function_rva != 0,
            signal,
        ) {
            Ok(Some(name)) => {
                retain_text(&mut retained_text, &name)?;
                names_by_slot[slot].try_reserve(1).map_err(|_| {
                    PeHardeningFailure::Malformed("PE export alias allocation failed".to_owned())
                })?;
                names_by_slot[slot].push(name);
            }
            Ok(None) => {}
            Err(message) => {
                ensure_active(signal)?;
                issues.push(NativeExportIssue {
                    code: "name_unreadable".to_owned(),
                    location: Some(hex(u64::from(name_rva))),
                    message,
                });
            }
        }
    }

    let mut exports = Vec::new();
    for index in 0..function_count {
        poll_periodically(signal, index)?;
        let function_at = table_entry_offset(functions, index, 4)?;
        let function_rva = read_u32(bytes, function_at)?;
        if function_rva == 0 {
            continue;
        }
        let ordinal = u64::from(ordinal_base)
            .checked_add(u64::from(index))
            .ok_or_else(|| {
                PeHardeningFailure::Malformed("PE export ordinal overflows".to_owned())
            })?;
        let (address, forwarder) = if u64::from(function_rva) >= u64::from(rva)
            && u64::from(function_rva) < directory_end
        {
            let remaining = directory_end - u64::from(function_rva);
            let maximum_payload = usize::try_from(remaining.saturating_sub(1))
                .unwrap_or(usize::MAX)
                .min(MAXIMUM_NAME_BYTES);
            match mapped_c_string(
                &mappings,
                bytes,
                function_rva,
                maximum_payload,
                true,
                true,
                signal,
            ) {
                Ok(value) => (None, value),
                Err(message) => {
                    ensure_active(signal)?;
                    issues.push(NativeExportIssue {
                        code: "malformed_entry".to_owned(),
                        location: Some(hex(u64::from(function_rva))),
                        message: format!("Forwarder of ordinal {ordinal}: {message}"),
                    });
                    continue;
                }
            }
        } else {
            let address = u128::from(image.image_base) + u128::from(function_rva);
            (Some(hex_u128(address)), None)
        };

        let slot = usize::try_from(index).map_err(|_| {
            PeHardeningFailure::Malformed("PE export slot index is invalid".to_owned())
        })?;
        let slot_names = std::mem::take(&mut names_by_slot[slot]);
        if !slot_names.is_empty() {
            for name in slot_names {
                append_export(
                    &mut exports,
                    &mut retained_text,
                    PeExport {
                        name: Some(name),
                        ordinal,
                        address: address.clone(),
                        forwarder: forwarder.clone(),
                    },
                )?;
            }
        } else if !named_slots[slot] {
            append_export(
                &mut exports,
                &mut retained_text,
                PeExport {
                    name: None,
                    ordinal,
                    address,
                    forwarder,
                },
            )?;
        }
    }

    ensure_active(signal)?;
    let coverage = coverage(issues.len(), function_count, exports.len());
    Ok(NativeExports::Pe {
        artifact,
        architecture,
        bits,
        export_directory: Some(PeExportDirectory {
            rva,
            size,
            dll_name,
            ordinal_base,
            timestamp,
        }),
        exports,
        coverage,
        issues,
        limitations: LIMITATIONS
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
    })
}

fn absent(artifact: InspectedArtifact, architecture: String, bits: u8) -> NativeExports {
    NativeExports::Pe {
        artifact,
        architecture,
        bits,
        export_directory: None,
        exports: Vec::new(),
        coverage: coverage(0, 0, 0),
        issues: Vec::new(),
        limitations: std::iter::once(
            "The image declares no export directory, so it exports nothing by name or ordinal."
                .to_owned(),
        )
        .chain(LIMITATIONS.iter().map(|value| (*value).to_owned()))
        .collect(),
    }
}

fn coverage(issues: usize, examined: u32, exports: usize) -> NativeExportsCoverage {
    NativeExportsCoverage {
        status: if issues == 0 {
            NativeExportsCoverageStatus::Complete
        } else {
            NativeExportsCoverageStatus::Partial
        },
        reason: (issues > 0).then(|| {
            format!("{issues} export table issue(s) affect reported rows or metadata; see issues")
        }),
        examined_entries: examined,
        exports: u32::try_from(exports).unwrap_or(u32::MAX),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpanState {
    Mapped(i128),
    Ambiguous,
}

#[derive(Debug, Clone, Copy)]
struct MappingSpan {
    start: u128,
    end: u128,
    state: SpanState,
}

#[derive(Debug, Clone, Copy)]
enum MappingEventKind {
    FileStart(i128),
    FileEnd(i128),
    ZeroStart,
    ZeroEnd,
}

#[derive(Debug, Clone, Copy)]
struct MappingEvent {
    address: u128,
    kind: MappingEventKind,
}

/// Sorted virtual intervals let string reads walk mapped chunks instead of
/// rescanning every PE mapping for each byte.
struct MappingIndex {
    image_base: u64,
    spans: Vec<MappingSpan>,
}

impl MappingIndex {
    fn new(image: &PeImage<'_>, signal: &CancellationSignal) -> Result<Self, PeHardeningFailure> {
        let event_count = image
            .mappings
            .len()
            .checked_add(image.zero_fills.len())
            .and_then(|count| count.checked_mul(2))
            .ok_or_else(|| {
                PeHardeningFailure::Malformed("PE mapping index is too large".to_owned())
            })?;
        let mut events = Vec::new();
        events.try_reserve_exact(event_count).map_err(|_| {
            PeHardeningFailure::Malformed("PE mapping index allocation failed".to_owned())
        })?;
        for (index, mapping) in image.mappings.iter().enumerate() {
            poll_periodically(signal, u32::try_from(index).unwrap_or(u32::MAX))?;
            add_file_events(&mut events, *mapping)?;
        }
        for (index, zero_fill) in image.zero_fills.iter().enumerate() {
            poll_periodically(signal, u32::try_from(index).unwrap_or(u32::MAX))?;
            add_zero_events(&mut events, *zero_fill)?;
        }
        events.sort_unstable_by_key(|event| event.address);

        let mut spans: Vec<MappingSpan> = Vec::new();
        spans.try_reserve_exact(events.len()).map_err(|_| {
            PeHardeningFailure::Malformed("PE mapping spans allocation failed".to_owned())
        })?;
        let mut active_files = BTreeMap::<i128, usize>::new();
        let mut active_zero_fills = 0usize;
        let mut index = 0usize;
        while index < events.len() {
            poll_periodically(signal, u32::try_from(index).unwrap_or(u32::MAX))?;
            let start = events[index].address;
            let mut next = index;
            while next < events.len() && events[next].address == start {
                match events[next].kind {
                    MappingEventKind::FileStart(delta) => {
                        let count = active_files.get(&delta).copied().unwrap_or(0);
                        let count = count.checked_add(1).ok_or_else(|| {
                            PeHardeningFailure::Malformed(
                                "PE mapping overlap count overflows".to_owned(),
                            )
                        })?;
                        active_files.insert(delta, count);
                    }
                    MappingEventKind::FileEnd(delta) => {
                        let count = active_files.get(&delta).copied().ok_or_else(|| {
                            PeHardeningFailure::Malformed(
                                "PE mapping interval is inconsistent".to_owned(),
                            )
                        })?;
                        if count == 1 {
                            active_files.remove(&delta);
                        } else {
                            active_files.insert(delta, count - 1);
                        }
                    }
                    MappingEventKind::ZeroStart => {
                        active_zero_fills = active_zero_fills.checked_add(1).ok_or_else(|| {
                            PeHardeningFailure::Malformed(
                                "PE zero-fill overlap count overflows".to_owned(),
                            )
                        })?;
                    }
                    MappingEventKind::ZeroEnd => {
                        active_zero_fills = active_zero_fills.checked_sub(1).ok_or_else(|| {
                            PeHardeningFailure::Malformed(
                                "PE zero-fill interval is inconsistent".to_owned(),
                            )
                        })?;
                    }
                }
                next += 1;
            }
            let Some(end) = events.get(next).map(|event| event.address) else {
                break;
            };
            if start < end {
                let state = if active_files.len() > 1
                    || (active_zero_fills > 0 && !active_files.is_empty())
                {
                    Some(SpanState::Ambiguous)
                } else if active_zero_fills == 0 {
                    active_files
                        .iter()
                        .next()
                        .map(|(delta, _)| SpanState::Mapped(*delta))
                } else {
                    None
                };
                if let Some(state) = state {
                    if let Some(previous) = spans.last_mut()
                        && previous.end == start
                        && previous.state == state
                    {
                        previous.end = end;
                        index = next;
                        continue;
                    }
                    spans.push(MappingSpan { start, end, state });
                }
            }
            index = next;
        }
        Ok(Self {
            image_base: image.image_base,
            spans,
        })
    }

    fn span_at(&self, address: u128) -> Option<&MappingSpan> {
        let index = self.spans.partition_point(|span| span.end <= address);
        self.spans
            .get(index)
            .filter(|span| span.start <= address && address < span.end)
    }

    fn next_span_start(&self, address: u128) -> Option<u128> {
        let index = self.spans.partition_point(|span| span.end <= address);
        self.spans.get(index).map(|span| span.start)
    }

    fn map_range(
        &self,
        address: u128,
        size: u128,
        bytes: &[u8],
    ) -> Result<usize, PeHardeningFailure> {
        if size == 0 {
            return Err(PeHardeningFailure::Malformed(
                "Virtual span size is invalid".to_owned(),
            ));
        }
        let end = address.checked_add(size).ok_or_else(|| {
            PeHardeningFailure::Malformed("Virtual span size is invalid".to_owned())
        })?;
        // Conflicts anywhere in the span take precedence over gaps, as upstream does.
        let mut cursor = address;
        let mut translation = None;
        let mut gap = false;
        while cursor < end {
            let Some(span) = self.span_at(cursor) else {
                gap = true;
                cursor = self
                    .next_span_start(cursor)
                    .map_or(end, |start| start.min(end));
                continue;
            };
            let SpanState::Mapped(delta) = span.state else {
                return Err(PeHardeningFailure::Ambiguous(
                    "Virtual span has ambiguous or noncontiguous file mappings".to_owned(),
                ));
            };
            if translation.is_some_and(|previous| previous != delta) {
                return Err(PeHardeningFailure::Ambiguous(
                    "Virtual span has ambiguous or noncontiguous file mappings".to_owned(),
                ));
            }
            translation = Some(delta);
            cursor = end.min(span.end);
        }
        let delta = translation.filter(|_| !gap).ok_or_else(|| {
            PeHardeningFailure::Unmapped(
                "Virtual address or string range is not file mapped".to_owned(),
            )
        })?;
        let offset = mapped_offset(address, delta)?;
        let length = usize::try_from(size).map_err(|_| {
            PeHardeningFailure::Malformed("Virtual span size is invalid".to_owned())
        })?;
        let file_end = offset.checked_add(length).ok_or_else(|| {
            PeHardeningFailure::Malformed("PE mapped range is invalid".to_owned())
        })?;
        if file_end > bytes.len() {
            return Err(PeHardeningFailure::Unmapped(
                "Virtual address or string range is not file mapped".to_owned(),
            ));
        }
        Ok(offset)
    }
}

fn add_file_events(
    events: &mut Vec<MappingEvent>,
    mapping: Mapping,
) -> Result<(), PeHardeningFailure> {
    if mapping.size == 0 {
        return Ok(());
    }
    let end = mapping
        .address
        .checked_add(mapping.size)
        .ok_or_else(|| PeHardeningFailure::Malformed("PE mapping range overflows".to_owned()))?;
    let delta = i128::try_from(mapping.offset)
        .ok()
        .and_then(|offset| {
            i128::try_from(mapping.address)
                .ok()
                .and_then(|address| offset.checked_sub(address))
        })
        .ok_or_else(|| {
            PeHardeningFailure::Malformed("PE mapping exceeds exact host precision".to_owned())
        })?;
    events.push(MappingEvent {
        address: mapping.address,
        kind: MappingEventKind::FileStart(delta),
    });
    events.push(MappingEvent {
        address: end,
        kind: MappingEventKind::FileEnd(delta),
    });
    Ok(())
}

fn add_zero_events(
    events: &mut Vec<MappingEvent>,
    zero_fill: ZeroFill,
) -> Result<(), PeHardeningFailure> {
    if zero_fill.size == 0 {
        return Ok(());
    }
    let end = zero_fill
        .address
        .checked_add(zero_fill.size)
        .ok_or_else(|| PeHardeningFailure::Malformed("PE zero-fill range overflows".to_owned()))?;
    events.push(MappingEvent {
        address: zero_fill.address,
        kind: MappingEventKind::ZeroStart,
    });
    events.push(MappingEvent {
        address: end,
        kind: MappingEventKind::ZeroEnd,
    });
    Ok(())
}

fn map_table(
    mappings: &MappingIndex,
    rva: u32,
    count: u32,
    width: usize,
    bytes: &[u8],
) -> Result<usize, PeHardeningFailure> {
    if count == 0 {
        return Ok(0);
    }
    let size = u128::from(count)
        .checked_mul(width as u128)
        .ok_or_else(|| {
            PeHardeningFailure::Malformed("PE export table size overflows".to_owned())
        })?;
    mappings.map_range(
        u128::from(mappings.image_base) + u128::from(rva),
        size,
        bytes,
    )
}

fn mapped_c_string(
    mappings: &MappingIndex,
    bytes: &[u8],
    rva: u32,
    maximum_payload: usize,
    directory_bounded: bool,
    materialize: bool,
    signal: &CancellationSignal,
) -> Result<Option<String>, String> {
    let address = u128::from(mappings.image_base) + u128::from(rva);
    let maximum_scanned = maximum_payload
        .checked_add(1)
        .ok_or_else(|| "Export string limit overflows".to_owned())?;
    let mut scanned = 0usize;
    let mut output = materialize.then(String::new);
    while scanned < maximum_scanned {
        if signal.is_cancelled() {
            return Err("inspection was cancelled".to_owned());
        }
        let cursor = address
            .checked_add(scanned as u128)
            .ok_or_else(|| "Virtual address or string range is not file mapped".to_owned())?;
        let Some(span) = mappings.span_at(cursor) else {
            return Err("Virtual address or string range is not file mapped".to_owned());
        };
        let SpanState::Mapped(delta) = span.state else {
            return Err("Virtual span has ambiguous or noncontiguous file mappings".to_owned());
        };
        let offset = mapped_offset(cursor, delta).map_err(|error| error.to_string())?;
        let available = usize::try_from(span.end - cursor).unwrap_or(usize::MAX);
        let chunk_length = available.min(maximum_scanned - scanned);
        let file_end = offset
            .checked_add(chunk_length)
            .ok_or_else(|| "PE mapped range is invalid".to_owned())?;
        let mapped = bytes
            .get(offset..file_end)
            .ok_or_else(|| "Virtual address or string range is not file mapped".to_owned())?;
        let mut at = 0usize;
        while at < mapped.len() {
            if signal.is_cancelled() {
                return Err("inspection was cancelled".to_owned());
            }
            let end = at.saturating_add(STRING_SCAN_CHUNK).min(mapped.len());
            let chunk = &mapped[at..end];
            if let Some(terminator) = chunk.iter().position(|byte| *byte == 0) {
                let payload = &chunk[..terminator];
                let payload_length = scanned
                    .checked_add(at)
                    .and_then(|length| length.checked_add(terminator))
                    .ok_or_else(|| "Export string length overflows".to_owned())?;
                if payload_length == 0 {
                    return Err(format!(
                        "Export name at RVA {} is empty",
                        hex(u64::from(rva))
                    ));
                }
                if let Some(output) = output.as_mut() {
                    payload
                        .iter()
                        .for_each(|byte| output.push(char::from(*byte)));
                    return Ok(Some(std::mem::take(output)));
                }
                return Ok(None);
            }
            if let Some(output) = output.as_mut() {
                chunk.iter().for_each(|byte| output.push(char::from(*byte)));
            }
            at = end;
        }
        scanned = scanned
            .checked_add(mapped.len())
            .ok_or_else(|| "Export string length overflows".to_owned())?;
    }
    if directory_bounded {
        Err("Export forwarder string does not terminate inside the export directory".to_owned())
    } else {
        Err(format!(
            "Export name at RVA {} exceeds the {maximum_payload}-byte name allowance or is not NUL-terminated",
            hex(u64::from(rva))
        ))
    }
}

fn table_entry_offset(base: usize, index: u32, width: usize) -> Result<usize, PeHardeningFailure> {
    let relative = usize::try_from(index)
        .ok()
        .and_then(|index| index.checked_mul(width))
        .ok_or_else(|| {
            PeHardeningFailure::Malformed("PE export table index overflows".to_owned())
        })?;
    base.checked_add(relative)
        .ok_or_else(|| PeHardeningFailure::Malformed("PE export table offset overflows".to_owned()))
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, PeHardeningFailure> {
    let end = offset.checked_add(2).ok_or_else(|| {
        PeHardeningFailure::Malformed("PE export structure is truncated".to_owned())
    })?;
    bytes
        .get(offset..end)
        .and_then(|value| value.first_chunk::<2>())
        .copied()
        .map(u16::from_le_bytes)
        .ok_or_else(|| PeHardeningFailure::Malformed("PE export structure is truncated".to_owned()))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PeHardeningFailure> {
    let end = offset.checked_add(4).ok_or_else(|| {
        PeHardeningFailure::Malformed("PE export structure is truncated".to_owned())
    })?;
    bytes
        .get(offset..end)
        .and_then(|value| value.first_chunk::<4>())
        .copied()
        .map(u32::from_le_bytes)
        .ok_or_else(|| PeHardeningFailure::Malformed("PE export structure is truncated".to_owned()))
}

fn mapped_offset(address: u128, delta: i128) -> Result<usize, PeHardeningFailure> {
    i128::try_from(address)
        .ok()
        .and_then(|address| address.checked_add(delta))
        .and_then(|offset| u128::try_from(offset).ok())
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or_else(|| PeHardeningFailure::Malformed("PE mapped offset is invalid".to_owned()))
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn hex_u128(value: u128) -> String {
    format!("0x{value:x}")
}

fn ensure_active(signal: &CancellationSignal) -> Result<(), PeHardeningFailure> {
    if signal.is_cancelled() {
        Err(PeHardeningFailure::Cancelled)
    } else {
        Ok(())
    }
}

fn poll_periodically(signal: &CancellationSignal, index: u32) -> Result<(), PeHardeningFailure> {
    if index.is_multiple_of(1024) {
        ensure_active(signal)?;
    }
    Ok(())
}

fn check_declared_row_budget(count: u32, label: &str) -> Result<(), PeExportsFailure> {
    if usize::try_from(count).unwrap_or(usize::MAX) > MAX_NATIVE_EXPORT_ROWS {
        return Err(PeExportsFailure::Limit {
            boundary: PeExportsLimitBoundary::Rows,
            message: format!(
                "{label} declares {count} entries, above the {MAX_NATIVE_EXPORT_ROWS}-entry export inventory allowance"
            ),
        });
    }
    Ok(())
}

fn check_row_budget(count: usize) -> Result<(), PeExportsFailure> {
    if count > MAX_NATIVE_EXPORT_ROWS {
        return Err(PeExportsFailure::Limit {
            boundary: PeExportsLimitBoundary::Rows,
            message: format!(
                "Export inventory declares {count} entries, above the {MAX_NATIVE_EXPORT_ROWS}-entry export inventory allowance"
            ),
        });
    }
    Ok(())
}

fn retain_text(total: &mut usize, value: &str) -> Result<(), PeExportsFailure> {
    let next = total
        .checked_add(value.len())
        .ok_or_else(|| PeExportsFailure::Limit {
            boundary: PeExportsLimitBoundary::RetainedText,
            message: "Export names exceed the retained-text allowance".to_owned(),
        })?;
    if next > MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES {
        return Err(PeExportsFailure::Limit {
            boundary: PeExportsLimitBoundary::RetainedText,
            message: format!(
                "Export names exceed the {MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES}-byte retained-text allowance"
            ),
        });
    }
    *total = next;
    Ok(())
}

fn append_export(
    exports: &mut Vec<PeExport>,
    retained_text: &mut usize,
    export: PeExport,
) -> Result<(), PeExportsFailure> {
    let next_count = exports
        .len()
        .checked_add(1)
        .ok_or_else(|| PeExportsFailure::Limit {
            boundary: PeExportsLimitBoundary::Rows,
            message: "Export inventory size overflows".to_owned(),
        })?;
    check_row_budget(next_count)?;
    if let Some(forwarder) = export.forwarder.as_deref() {
        retain_text(retained_text, forwarder)?;
    }
    exports
        .try_reserve(1)
        .map_err(|_| PeExportsFailure::Limit {
            boundary: PeExportsLimitBoundary::Allocation,
            message: "PE export row allocation failed".to_owned(),
        })?;
    exports.push(export);
    Ok(())
}

fn pe_architecture(machine: u16) -> String {
    match machine {
        0x014c => "386".to_owned(),
        0x8664 => "amd64".to_owned(),
        0x01c0 | 0x01c2 | 0x01c4 => "arm".to_owned(),
        0xaa64 => "arm64".to_owned(),
        _ => format!("pe-machine-{machine}"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rea_domain::digest::Sha256Digest;

    use super::*;

    const IMAGE_BASE: u64 = 0x1_8000_0000;
    const SECTION_RVA: u32 = 0x1000;
    const SECTION_OFFSET: usize = 0x400;
    const SECTION_BYTES: usize = 0x400;
    const EXPORT_RVA: u32 = 0x1000;
    const EXPORT_SIZE: u32 = 0x200;

    fn artifact() -> InspectedArtifact {
        InspectedArtifact {
            path: "/fixture/native.dll".to_owned(),
            sha256: Sha256Digest::from_bytes([0; 32]),
            bytes: 0,
        }
    }

    fn fixture(
        bits: u8,
        functions: &[Option<u32>],
        names: &[(&str, u16)],
        in_headers: bool,
    ) -> Vec<u8> {
        let mut bytes = vec![0; SECTION_OFFSET + SECTION_BYTES];
        bytes[0..2].copy_from_slice(b"MZ");
        put_u32(&mut bytes, 0x3c, 0x80);
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let pe32_plus = bits == 64;
        put_u16(&mut bytes, 0x84, if pe32_plus { 0x8664 } else { 0x014c });
        put_u16(&mut bytes, 0x86, 1);
        let optional_offset = 0x98;
        let directory_offset = if pe32_plus { 112 } else { 96 };
        let optional_size = directory_offset + 16 * 8;
        put_u16(&mut bytes, 0x94, u16::try_from(optional_size).unwrap());
        put_u16(
            &mut bytes,
            optional_offset,
            if pe32_plus { 0x20b } else { 0x10b },
        );
        if pe32_plus {
            put_u64(&mut bytes, optional_offset + 24, IMAGE_BASE);
        } else {
            put_u32(&mut bytes, optional_offset + 28, 0x1000_0000);
        }
        put_u32(&mut bytes, optional_offset + directory_offset - 4, 16);
        put_u32(&mut bytes, optional_offset + 60, 0x400);
        let section_table = optional_offset + optional_size;
        write_section(
            &mut bytes,
            section_table,
            b".edata",
            SECTION_RVA,
            SECTION_BYTES as u32,
            SECTION_OFFSET as u32,
        );

        let (directory_rva, function_rva, names_rva, ordinals_rva) = if in_headers {
            (0x200, 0x240, 0x280, 0x2c0)
        } else {
            (EXPORT_RVA, 0x1040, 0x1080, 0x10c0)
        };
        let directory_offset_file = rva_to_offset(directory_rva);
        put_u32(
            &mut bytes,
            optional_offset + directory_offset,
            directory_rva,
        );
        put_u32(
            &mut bytes,
            optional_offset + directory_offset + 4,
            EXPORT_SIZE,
        );
        put_u32(&mut bytes, directory_offset_file + 4, 0x5f5e0ff);
        let dll_name_rva = if in_headers { 0x1000 } else { 0x1200 };
        put_u32(&mut bytes, directory_offset_file + 12, dll_name_rva);
        put_u32(&mut bytes, directory_offset_file + 16, 1);
        put_u32(
            &mut bytes,
            directory_offset_file + 20,
            u32::try_from(functions.len()).unwrap(),
        );
        put_u32(
            &mut bytes,
            directory_offset_file + 24,
            u32::try_from(names.len()).unwrap(),
        );
        put_u32(&mut bytes, directory_offset_file + 28, function_rva);
        put_u32(&mut bytes, directory_offset_file + 32, names_rva);
        put_u32(&mut bytes, directory_offset_file + 36, ordinals_rva);

        for (index, function) in functions.iter().enumerate() {
            put_u32(
                &mut bytes,
                rva_to_offset(function_rva) + index * 4,
                function.unwrap_or(0),
            );
        }
        let mut text_rva = if in_headers { 0x1010 } else { 0x1220 };
        for (index, (name, slot)) in names.iter().enumerate() {
            put_u32(&mut bytes, rva_to_offset(names_rva) + index * 4, text_rva);
            put_u16(&mut bytes, rva_to_offset(ordinals_rva) + index * 2, *slot);
            let text_offset = rva_to_offset(text_rva);
            let raw = name.as_bytes();
            bytes[text_offset..text_offset + raw.len()].copy_from_slice(raw);
            bytes[text_offset + raw.len()] = 0;
            text_rva = text_rva.saturating_add(u32::try_from(raw.len() + 1).unwrap());
        }
        let dll_offset = rva_to_offset(dll_name_rva);
        bytes[dll_offset..dll_offset + 11].copy_from_slice(b"fixture.dll");
        bytes[dll_offset + 11] = 0;
        bytes
    }

    fn section_boundary_fixture(conflict_at: Option<u32>) -> Vec<u8> {
        let mut bytes = fixture(64, &[Some(0x2000)], &[("BoundaryName", 0)], false);
        let section_table = 0x98 + usize::from(u16::from_le_bytes([bytes[0x94], bytes[0x95]]));
        let section_count = if conflict_at.is_some() { 3 } else { 2 };
        bytes.resize(if section_count == 3 { 0xb00 } else { 0xa00 }, 0);
        put_u16(&mut bytes, 0x86, section_count);

        write_section(&mut bytes, section_table, b".edata", 0x1000, 0x200, 0x400);
        write_section(
            &mut bytes,
            section_table + 40,
            b".data",
            0x1200,
            0x200,
            0x800,
        );
        if let Some(conflict_at) = conflict_at {
            write_section(
                &mut bytes,
                section_table + 80,
                b".alias",
                conflict_at,
                0x100,
                0xa00,
            );
        }

        let directory = rva_to_offset(EXPORT_RVA);
        put_u32(&mut bytes, directory + 12, 0x300);
        bytes[0x300..0x30b].copy_from_slice(b"fixture.dll");
        bytes[0x30b] = 0;
        put_u32(&mut bytes, rva_to_offset(0x1080), 0x11fc);
        let name = b"BoundaryName\0";
        bytes[0x5fc..0x600].copy_from_slice(&name[..4]);
        bytes[0x800..0x800 + name.len() - 4].copy_from_slice(&name[4..]);
        bytes
    }

    fn rva_to_offset(rva: u32) -> usize {
        if rva < 0x400 {
            usize::try_from(rva).unwrap()
        } else {
            SECTION_OFFSET + usize::try_from(rva - SECTION_RVA).unwrap()
        }
    }

    fn write_section(
        bytes: &mut [u8],
        at: usize,
        name: &[u8],
        rva: u32,
        size: u32,
        raw_offset: u32,
    ) {
        bytes[at..at + name.len()].copy_from_slice(name);
        put_u32(bytes, at + 8, size);
        put_u32(bytes, at + 12, rva);
        put_u32(bytes, at + 16, size);
        put_u32(bytes, at + 20, raw_offset);
        put_u32(bytes, at + 36, 0x40000040);
    }

    fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn parse(bytes: &[u8]) -> Result<NativeExports, PeExportsFailure> {
        parse_pe_exports(bytes, artifact(), &CancellationSignal::new())
    }

    fn pe_result(
        result: NativeExports,
    ) -> (Vec<PeExport>, NativeExportsCoverage, Vec<NativeExportIssue>) {
        match result {
            NativeExports::Pe {
                exports,
                coverage,
                issues,
                ..
            } => (exports, coverage, issues),
            NativeExports::Elf { .. } => panic!("PE parser returned an ELF result"),
        }
    }

    #[test]
    fn named_alias_ordinal_only_and_zero_slots_keep_upstream_ordering() {
        let mut bytes = fixture(
            64,
            &[Some(0x2000), Some(0), Some(0x2010), Some(0x1100)],
            &[
                ("Alias", 0),
                ("Forwarded", 3),
                ("Primary", 0),
                ("Unused", 1),
            ],
            false,
        );
        let directory = rva_to_offset(EXPORT_RVA);
        put_u32(&mut bytes, directory + 16, u32::MAX);
        bytes[rva_to_offset(0x1100)..rva_to_offset(0x1100) + 13].copy_from_slice(b"OTHER.Target\0");

        let result = parse(&bytes).unwrap();
        let (exports, coverage, issues) = pe_result(result);
        assert_eq!(
            exports,
            vec![
                PeExport {
                    name: Some("Alias".to_owned()),
                    ordinal: u64::from(u32::MAX),
                    address: Some("0x180002000".to_owned()),
                    forwarder: None,
                },
                PeExport {
                    name: Some("Primary".to_owned()),
                    ordinal: u64::from(u32::MAX),
                    address: Some("0x180002000".to_owned()),
                    forwarder: None,
                },
                PeExport {
                    name: None,
                    ordinal: u64::from(u32::MAX) + 2,
                    address: Some("0x180002010".to_owned()),
                    forwarder: None,
                },
                PeExport {
                    name: Some("Forwarded".to_owned()),
                    ordinal: u64::from(u32::MAX) + 3,
                    address: None,
                    forwarder: Some("OTHER.Target".to_owned()),
                },
            ]
        );
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
        assert_eq!(coverage.examined_entries, 4);
        assert_eq!(coverage.exports, 4);
        assert!(issues.is_empty());
    }

    #[test]
    fn header_tables_and_section_strings_are_mapped_independently() {
        let bytes = fixture(32, &[Some(0x2000)], &[("HeaderTable", 0)], true);
        let result = parse(&bytes).unwrap();
        let (exports, coverage, issues) = pe_result(result);
        assert_eq!(exports[0].name.as_deref(), Some("HeaderTable"));
        assert_eq!(exports[0].address.as_deref(), Some("0x10002000"));
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
        assert!(issues.is_empty());
    }

    #[test]
    fn strings_cross_adjacent_section_mappings_and_stop_before_later_conflicts() {
        let (exports, coverage, issues) =
            pe_result(parse(&section_boundary_fixture(None)).unwrap());
        assert_eq!(exports[0].name.as_deref(), Some("BoundaryName"));
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
        assert!(issues.is_empty());

        let (exports, coverage, issues) =
            pe_result(parse(&section_boundary_fixture(Some(0x1209))).unwrap());
        assert_eq!(exports[0].name.as_deref(), Some("BoundaryName"));
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
        assert!(issues.is_empty());
    }

    #[test]
    fn conflicting_table_translations_take_precedence_over_a_gap() {
        let mut bytes = section_boundary_fixture(None);
        let section_table = 0x98 + usize::from(u16::from_le_bytes([bytes[0x94], bytes[0x95]]));
        put_u32(&mut bytes, section_table + 40 + 12, 0x1210);
        let directory = rva_to_offset(EXPORT_RVA);
        put_u32(&mut bytes, directory + 20, 8);
        put_u32(&mut bytes, directory + 28, 0x11fc);

        assert!(
            matches!(parse(&bytes), Err(PeExportsFailure::Ambiguous(_))),
            "conflicting file translations must take precedence over an intervening gap"
        );
    }

    #[test]
    fn conflicting_section_mapping_inside_a_name_marks_coverage_partial() {
        let (exports, coverage, issues) =
            pe_result(parse(&section_boundary_fixture(Some(0x1204))).unwrap());
        assert!(exports.is_empty());
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Partial);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].code, "name_unreadable");
    }

    #[test]
    fn zero_sized_export_directory_keeps_non_forwarder_slots_as_addresses() {
        let mut bytes = fixture(64, &[Some(0x1100)], &[], false);
        let optional_offset = 0x98;
        let directory_offset = 112;
        put_u32(&mut bytes, optional_offset + directory_offset + 4, 0);
        let result = parse(&bytes).unwrap();
        assert!(matches!(
            &result,
            NativeExports::Pe {
                export_directory: Some(PeExportDirectory { size: 0, .. }),
                ..
            }
        ));
        let (exports, coverage, issues) = pe_result(result);
        assert_eq!(exports[0].address.as_deref(), Some("0x180001100"));
        assert_eq!(exports[0].forwarder, None);
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
        assert!(issues.is_empty());
    }

    #[test]
    fn unreadable_and_out_of_range_names_mark_partial_without_fabricating_rows() {
        let mut bytes = fixture(
            64,
            &[Some(0x2000), Some(0x2010)],
            &[("Unreadable", 0), ("Stray", 9), ("Kept", 1)],
            false,
        );
        put_u32(&mut bytes, rva_to_offset(0x1080), 0x9000);
        let result = parse(&bytes).unwrap();
        let (exports, coverage, issues) = pe_result(result);
        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].name.as_deref(), Some("Kept"));
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Partial);
        assert_eq!(coverage.examined_entries, 2);
        assert_eq!(coverage.exports, 1);
        assert_eq!(issues.len(), 2);
        assert_eq!(issues[0].code, "name_unreadable");
        assert_eq!(issues[0].location.as_deref(), Some("0x9000"));
        assert_eq!(issues[1].code, "malformed_entry");
    }

    #[test]
    fn forwarder_nul_may_be_the_last_directory_byte_but_not_the_next_byte() {
        let mut accepted = fixture(64, &[Some(0x11f5)], &[], false);
        let forwarder = b"DLL.Target\0";
        accepted[rva_to_offset(0x11f5)..rva_to_offset(0x11f5) + forwarder.len()]
            .copy_from_slice(forwarder);
        let (exports, coverage, issues) = pe_result(parse(&accepted).unwrap());
        assert_eq!(exports[0].forwarder.as_deref(), Some("DLL.Target"));
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Complete);
        assert!(issues.is_empty());

        let mut rejected = fixture(64, &[Some(0x11f6)], &[], false);
        let directory = rva_to_offset(EXPORT_RVA);
        put_u32(&mut rejected, directory + 12, 0x1300);
        let dll = b"fixture.dll\0";
        rejected[rva_to_offset(0x1300)..rva_to_offset(0x1300) + dll.len()].copy_from_slice(dll);
        rejected[rva_to_offset(0x11f6)..rva_to_offset(0x11f6) + forwarder.len()]
            .copy_from_slice(forwarder);
        let (exports, coverage, issues) = pe_result(parse(&rejected).unwrap());
        assert!(exports.is_empty());
        assert_eq!(coverage.status, NativeExportsCoverageStatus::Partial);
        assert_eq!(issues[0].code, "malformed_entry");
        assert!(issues[0].message.contains("inside the export directory"));
    }

    #[test]
    fn rejects_declared_tables_above_the_row_budget_before_mapping_them() {
        let mut bytes = fixture(64, &[], &[], false);
        put_u32(
            &mut bytes,
            rva_to_offset(EXPORT_RVA) + 20,
            u32::try_from(MAX_NATIVE_EXPORT_ROWS + 1).unwrap(),
        );
        assert!(matches!(
            parse(&bytes),
            Err(PeExportsFailure::Limit {
                boundary: PeExportsLimitBoundary::Rows,
                message
            }) if message.contains("export inventory allowance")
        ));
    }

    #[test]
    fn output_alias_expansion_is_bounded_by_the_row_allowance() {
        let count = MAX_NATIVE_EXPORT_ROWS / 2 + 1;
        let section_bytes = 0x150000_u32;
        let mut bytes = fixture(64, &[Some(0x2000)], &[("Alias", 0)], false);
        bytes.resize(SECTION_OFFSET + usize::try_from(section_bytes).unwrap(), 0);

        let section_table = 0x98 + usize::from(u16::from_le_bytes([bytes[0x94], bytes[0x95]]));
        write_section(
            &mut bytes,
            section_table,
            b".edata",
            SECTION_RVA,
            section_bytes,
            SECTION_OFFSET as u32,
        );
        let directory = rva_to_offset(EXPORT_RVA);
        let count_u32 = u32::try_from(count).unwrap();
        put_u32(&mut bytes, directory + 20, count_u32);
        put_u32(&mut bytes, directory + 24, count_u32);
        put_u32(&mut bytes, directory + 28, 0x1040);
        put_u32(&mut bytes, directory + 32, 0x82000);
        put_u32(&mut bytes, directory + 36, 0x103000);

        let functions = rva_to_offset(0x1040);
        let names = rva_to_offset(0x82000);
        let ordinals = rva_to_offset(0x103000);
        let name = rva_to_offset(0x150000);
        bytes[name..name + 6].copy_from_slice(b"Alias\0");
        for index in 0..count {
            put_u32(&mut bytes, functions + index * 4, 0x2000);
            put_u32(&mut bytes, names + index * 4, 0x150000);
            put_u16(&mut bytes, ordinals + index * 2, 0);
        }

        assert!(matches!(
            parse(&bytes),
            Err(PeExportsFailure::Limit {
                boundary: PeExportsLimitBoundary::Rows,
                message
            }) if message.contains("export inventory allowance")
        ));
    }

    #[test]
    fn retained_text_budget_counts_utf8_bytes_before_accepting_text() {
        let mut retained = MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES - 1;
        assert!(matches!(
            retain_text(&mut retained, "ÿ"),
            Err(PeExportsFailure::Limit {
                boundary: PeExportsLimitBoundary::RetainedText,
                message
            }) if message.contains("retained-text allowance")
        ));
        assert_eq!(retained, MAX_NATIVE_EXPORT_RETAINED_TEXT_BYTES - 1);
    }

    #[test]
    fn caller_cancellation_is_not_discarded() {
        let bytes = fixture(64, &[], &[], false);
        let signal = CancellationSignal::new();
        signal.cancel();
        assert_eq!(
            parse_pe_exports(&bytes, artifact(), &signal),
            Err(PeExportsFailure::Cancelled)
        );
    }
}
