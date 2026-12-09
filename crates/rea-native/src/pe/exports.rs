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
const EXPORT_DIRECTORY_BYTES: u128 = 40;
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
        EXPORT_DIRECTORY_BYTES,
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
            let maximum_payload_u64 = u64::try_from(MAXIMUM_NAME_BYTES).map_err(|_| {
                PeHardeningFailure::Malformed(
                    "PE export-name limit exceeds the supported range".to_owned(),
                )
            })?;
            let maximum_payload_bytes = remaining
                .checked_sub(1)
                .ok_or_else(|| {
                    PeHardeningFailure::Malformed("PE forwarder range is empty".to_owned())
                })?
                .min(maximum_payload_u64);
            let maximum_payload = usize::try_from(maximum_payload_bytes).map_err(|_| {
                PeHardeningFailure::Malformed(
                    "PE forwarder read limit exceeds the host range".to_owned(),
                )
            })?;
            match mapped_c_string(
                &mappings,
                bytes,
                function_rva,
                maximum_payload,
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
    let export_count = u32::try_from(exports.len()).map_err(|_| {
        PeHardeningFailure::Malformed("PE export count exceeds the 32-bit result range".to_owned())
    })?;
    let coverage = coverage(issues.len(), function_count, export_count);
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

fn coverage(issues: usize, examined: u32, exports: u32) -> NativeExportsCoverage {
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
        exports,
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
            poll_periodically(signal, index)?;
            add_file_events(&mut events, *mapping)?;
        }
        for (index, zero_fill) in image.zero_fills.iter().enumerate() {
            poll_periodically(signal, index)?;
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
            poll_periodically(signal, index)?;
            let start = events[index].address;
            let mut next = index;
            while next < events.len() && events[next].address == start {
                match events[next].kind {
                    MappingEventKind::FileStart(delta) => {
                        let active_count = active_files.get(&delta).copied().unwrap_or(0);
                        let next_count = active_count.checked_add(1).ok_or_else(|| {
                            PeHardeningFailure::Malformed(
                                "PE mapping overlap count overflows".to_owned(),
                            )
                        })?;
                        active_files.insert(delta, next_count);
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
                let span_state = if active_files.len() > 1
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
                if let Some(new_state) = span_state {
                    if let Some(previous) = spans.last_mut()
                        && previous.end == start
                        && previous.state == new_state
                    {
                        previous.end = end;
                        index = next;
                        continue;
                    }
                    spans.push(MappingSpan {
                        start,
                        end,
                        state: new_state,
                    });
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
    let signed_offset = i128::try_from(mapping.offset).map_err(|_| {
        PeHardeningFailure::Malformed("PE mapping exceeds exact host precision".to_owned())
    })?;
    let signed_address = i128::try_from(mapping.address).map_err(|_| {
        PeHardeningFailure::Malformed("PE mapping exceeds exact host precision".to_owned())
    })?;
    let delta = signed_offset.checked_sub(signed_address).ok_or_else(|| {
        PeHardeningFailure::Malformed("PE mapping translation overflows".to_owned())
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
    let table_width = u128::try_from(width).map_err(|_| {
        PeHardeningFailure::Malformed(
            "PE export table width exceeds the supported range".to_owned(),
        )
    })?;
    let size = u128::from(count).checked_mul(table_width).ok_or_else(|| {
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
    materialize: bool,
    signal: &CancellationSignal,
) -> Result<Option<String>, String> {
    let address = u128::from(mappings.image_base) + u128::from(rva);
    let maximum_scanned = maximum_payload
        .checked_add(1)
        .ok_or_else(|| "Export string limit overflows".to_owned())?;
    let mut scanned = 0usize;
    let mut materialized_output = materialize.then(String::new);
    while scanned < maximum_scanned {
        if signal.is_cancelled() {
            return Err("inspection was cancelled".to_owned());
        }
        let scanned_offset =
            u128::try_from(scanned).map_err(|_| "String range is not file mapped".to_owned())?;
        let cursor = address
            .checked_add(scanned_offset)
            .ok_or_else(|| "String range is not file mapped".to_owned())?;
        let Some(span) = mappings.span_at(cursor) else {
            return Err("String range is not file mapped".to_owned());
        };
        let SpanState::Mapped(delta) = span.state else {
            return Err("Virtual span has ambiguous or noncontiguous file mappings".to_owned());
        };
        let offset = mapped_offset(cursor, delta).map_err(|error| error.to_string())?;
        let span_length = span
            .end
            .checked_sub(cursor)
            .ok_or_else(|| "String range is not file mapped".to_owned())?;
        let remaining_scan = maximum_scanned - scanned;
        let remaining_scan_u128 = u128::try_from(remaining_scan)
            .map_err(|_| "String scan allowance is invalid".to_owned())?;
        let chunk_length = usize::try_from(span_length.min(remaining_scan_u128))
            .map_err(|_| "String range is not addressable".to_owned())?;
        let file_end = offset
            .checked_add(chunk_length)
            .ok_or_else(|| "PE mapped range is invalid".to_owned())?;
        let mapped = bytes
            .get(offset..file_end)
            .ok_or_else(|| "String range is not file mapped".to_owned())?;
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
                if let Some(output_buffer) = materialized_output.as_mut() {
                    payload
                        .iter()
                        .for_each(|byte| output_buffer.push(char::from(*byte)));
                    return Ok(Some(std::mem::take(output_buffer)));
                }
                return Ok(None);
            }
            if let Some(output_buffer) = materialized_output.as_mut() {
                chunk
                    .iter()
                    .for_each(|byte| output_buffer.push(char::from(*byte)));
            }
            at = end;
        }
        scanned = scanned
            .checked_add(mapped.len())
            .ok_or_else(|| "Export string length overflows".to_owned())?;
    }
    Err(format!(
        "String termination was not established within its {maximum_payload}-byte read allowance"
    ))
}

fn table_entry_offset(base: usize, index: u32, width: usize) -> Result<usize, PeHardeningFailure> {
    let table_index = usize::try_from(index)
        .map_err(|_| PeHardeningFailure::Malformed("PE export table index overflows".to_owned()))?;
    let relative = table_index.checked_mul(width).ok_or_else(|| {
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
    let signed_address = i128::try_from(address)
        .map_err(|_| PeHardeningFailure::Malformed("PE mapped offset is invalid".to_owned()))?;
    let signed_offset = signed_address
        .checked_add(delta)
        .ok_or_else(|| PeHardeningFailure::Malformed("PE mapped offset is invalid".to_owned()))?;
    let unsigned_offset = u128::try_from(signed_offset)
        .map_err(|_| PeHardeningFailure::Malformed("PE mapped offset is invalid".to_owned()))?;
    usize::try_from(unsigned_offset)
        .map_err(|_| PeHardeningFailure::Malformed("PE mapped offset is invalid".to_owned()))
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

fn poll_periodically(
    signal: &CancellationSignal,
    index: impl TryInto<u64>,
) -> Result<(), PeHardeningFailure> {
    let poll_index = index.try_into().map_err(|_| {
        PeHardeningFailure::Malformed("PE export index exceeds the polling range".to_owned())
    })?;
    if poll_index.is_multiple_of(1024) {
        ensure_active(signal)?;
    }
    Ok(())
}

fn check_declared_row_budget(count: u32, label: &str) -> Result<(), PeExportsFailure> {
    let maximum_rows = u64::try_from(MAX_NATIVE_EXPORT_ROWS).map_err(|_| {
        PeExportsFailure::Malformed(
            "PE export row allowance exceeds the supported range".to_owned(),
        )
    })?;
    if u64::from(count) > maximum_rows {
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
