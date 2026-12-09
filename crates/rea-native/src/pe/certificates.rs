//! Bounded PE security-directory and `WIN_CERTIFICATE` decoding.
//!
//! PKCS#7 is decoded structurally; no signature, chain, timestamp, or
//! Authenticode digest verification is performed.

use std::fmt;

use rea_domain::cancellation::CancellationSignal;
use rea_domain::native::elf::InspectedArtifact;
use rea_domain::native::pe_certificates::{
    InspectPeCertificatesInput, PeCertificateCoverage, PeCertificateCoverageStatus,
    PeCertificateDistinguishedName, PeCertificateEntry, PeCertificateNameAttribute,
    PeCertificatePayload, PeCertificatePkcs7, PeCertificateRange, PeCertificateSigner,
    PeCertificateTableLocation, PeCertificateType, PeCertificates, PeEmbeddedCertificate,
};
use sha2::{Digest, Sha256};

use super::certificates_asn1::{
    DecodeAllowance, DecodeFailure, DecodedPkcs7, decode_pkcs7, oid_name,
};

const PE32_MAGIC: u16 = 0x10b;
const PE32_PLUS_MAGIC: u16 = 0x20b;
const SECURITY_DIRECTORY_INDEX: usize = 4;
const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
const LIMITATIONS: [&str; 2] = [
    "This workflow does not verify signatures, certificate chains, timestamps, or Authenticode digest coverage of image bytes.",
    "PKCS#7 fields are decoded structurally; cryptographic validity remains unobserved.",
];
const ABSENT_LIMITATIONS: [&str; 2] = [
    "IMAGE_DIRECTORY_ENTRY_SECURITY is absent. That is not proof the image is unsigned in every catalog or overlay sense.",
    LIMITATIONS[0],
];
const TELETEX_LIMITATION: &str = "TeletexString values use OpenSSL's ISO-8859-1 compatibility mapping; this is not a full T.61 decoder.";
const UNSIGNED_ATTRIBUTES_LIMITATION: &str = "Signer unsigned attribute contents are not decoded; nested signatures and timestamp token certificates and times may be omitted.";

/// Why PE certificate parsing stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PeCertificatesFailure {
    /// A malformed or truncated structure.
    Malformed(String),
    /// A recognized but unsupported PE form.
    Unsupported(String),
    /// Caller-selected table-entry budget was exceeded.
    EntryLimit(String),
    /// A fixed PKCS#7 decoder allowance was exceeded.
    DecoderLimit {
        /// Exhausted fixed allowance.
        allowance: DecodeAllowance,
        /// Maximum allowed values or bytes.
        limit: usize,
        /// Failure description.
        message: String,
    },
    /// The caller cancelled the operation.
    Cancelled,
}

impl fmt::Display for PeCertificatesFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(message) | Self::Unsupported(message) | Self::EntryLimit(message) => {
                formatter.write_str(message)
            }
            Self::DecoderLimit { message, .. } => formatter.write_str(message),
            Self::Cancelled => formatter.write_str("PE certificate inspection was cancelled."),
        }
    }
}

impl std::error::Error for PeCertificatesFailure {}

/// Decode one PE security directory and its complete certificate table.
pub(crate) fn parse_pe_certificates(
    bytes: &[u8],
    artifact: InspectedArtifact,
    input: &InspectPeCertificatesInput,
    signal: &CancellationSignal,
) -> Result<PeCertificates, PeCertificatesFailure> {
    ensure_active(signal)?;
    let headers = read_headers(bytes)?;
    let security = match headers.security {
        Some(security) if security.address != 0 || security.size != 0 => security,
        _ => {
            return Ok(PeCertificates {
                artifact,
                format: headers.format.to_owned(),
                machine: u32::from(headers.machine),
                table: None,
                entries: Vec::new(),
                coverage: PeCertificateCoverage {
                    status: PeCertificateCoverageStatus::Complete,
                    examined_entries: 0,
                    certificates: 0,
                },
                limitations: ABSENT_LIMITATIONS
                    .iter()
                    .map(|value| (*value).to_owned())
                    .collect(),
            });
        }
    };

    let table_offset = usize::try_from(security.address)
        .map_err(|_| malformed("PE certificate table offset is invalid."))?;
    let table_size = usize::try_from(security.size)
        .map_err(|_| malformed("PE certificate table size is invalid."))?;
    if table_size == 0 || table_offset < headers.header_size {
        return Err(malformed(
            "PE certificate table offset overlaps headers or has zero size.",
        ));
    }
    let table_end = table_offset
        .checked_add(table_size)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| {
            malformed(format!(
                "PE certificate range {} + {} leaves the artifact.",
                security.address, security.size
            ))
        })?;
    let table_bytes = bytes
        .get(table_offset..table_end)
        .ok_or_else(|| malformed("PE certificate table leaves the artifact."))?;
    let security_directory_offset = headers
        .security_directory_offset
        .ok_or_else(|| malformed("PE security-directory location is invalid."))?;
    let directory_location = range(security_directory_offset, 8)?;
    let table = PeCertificateTableLocation {
        location: range(table_offset, table_size)?,
        data_directory_location: directory_location,
    };

    let mut entries = Vec::new();
    let mut at = 0usize;
    let mut teletex_used = false;
    let mut unsigned_attributes_present = false;
    while at < table_bytes.len() {
        ensure_active(signal)?;
        if table_bytes.len() - at < 8 {
            return Err(malformed("WIN_CERTIFICATE header is truncated."));
        }
        let examined = entries.len().checked_add(1).ok_or_else(|| {
            PeCertificatesFailure::EntryLimit(format!(
                "PE certificate table exceeds the {}-entry budget.",
                input.max_entries
            ))
        })?;
        let examined_u64 = u64::try_from(examined).map_err(|_| {
            PeCertificatesFailure::EntryLimit(format!(
                "PE certificate table exceeds the {}-entry budget.",
                input.max_entries
            ))
        })?;
        if examined_u64 > input.max_entries {
            return Err(PeCertificatesFailure::EntryLimit(format!(
                "PE certificate table exceeds the {}-entry budget.",
                input.max_entries
            )));
        }
        let length = read_u32(table_bytes, at)?;
        let revision = u32::from(read_u16(table_bytes, at + 4)?);
        let certificate_type = u32::from(read_u16(table_bytes, at + 6)?);
        let length_usize = usize::try_from(length)
            .map_err(|_| malformed("WIN_CERTIFICATE dwLength is invalid."))?;
        if length_usize < 8 {
            return Err(malformed(
                "WIN_CERTIFICATE dwLength is shorter than its header.",
            ));
        }
        let entry_end = at
            .checked_add(length_usize)
            .filter(|end| *end <= table_bytes.len())
            .ok_or_else(|| malformed("WIN_CERTIFICATE dwLength exceeds the certificate table."))?;
        let entry_payload = table_bytes
            .get(at + 8..entry_end)
            .ok_or_else(|| malformed("WIN_CERTIFICATE payload is truncated."))?;

        let mut payload = entry_payload;
        let mut pkcs7 = None;
        let named_type = certificate_type_name(certificate_type);
        if named_type == PeCertificateType::Pkcs7 {
            let decoded = match decode_pkcs7(entry_payload) {
                Ok(decoded) => decoded,
                Err(DecodeFailure::Malformed(message)) => {
                    return Err(malformed(format!(
                        "PKCS#7 signedData is malformed: {message}"
                    )));
                }
                Err(DecodeFailure::Limit {
                    message,
                    allowance,
                    limit,
                }) => {
                    return Err(PeCertificatesFailure::DecoderLimit {
                        allowance,
                        limit,
                        message,
                    });
                }
            };
            let padding_bytes = entry_payload.len().saturating_sub(decoded.root_bytes);
            let aligned_length = decoded
                .root_bytes
                .checked_add(8)
                .and_then(align8)
                .ok_or_else(|| malformed("WIN_CERTIFICATE PKCS#7 range overflows."))?;
            if padding_bytes != 0
                && (8usize
                    .checked_add(entry_payload.len())
                    .is_none_or(|computed_entry_length| computed_entry_length != aligned_length)
                    || !entry_payload
                        .get(decoded.root_bytes..)
                        .is_some_and(|padding| padding.iter().all(|byte| *byte == 0)))
            {
                return Err(malformed(
                    "WIN_CERTIFICATE has invalid PKCS#7 alignment padding.",
                ));
            }
            payload = entry_payload
                .get(..decoded.root_bytes)
                .ok_or_else(|| malformed("PKCS#7 root exceeds the certificate payload."))?;
            teletex_used |= decoded.teletex_string_compatibility_used;
            unsigned_attributes_present |= decoded
                .signers
                .iter()
                .any(|signer| signer.unsigned_attribute_oids.is_some());
            pkcs7 = Some(project_pkcs7(decoded, table_offset, at, payload)?);
        }

        let entry_offset = table_offset
            .checked_add(at)
            .ok_or_else(|| malformed("WIN_CERTIFICATE file offset overflows."))?;
        let payload_offset = entry_offset
            .checked_add(8)
            .ok_or_else(|| malformed("WIN_CERTIFICATE payload offset overflows."))?;
        let payload_bytes = u32::try_from(payload.len())
            .map_err(|_| malformed("WIN_CERTIFICATE payload exceeds the result range."))?;
        let entry_index = u32::try_from(entries.len())
            .map_err(|_| malformed("WIN_CERTIFICATE entry index exceeds the result range."))?;
        entries.push(PeCertificateEntry {
            index: entry_index,
            location: range(entry_offset, length_usize)?,
            length,
            revision,
            certificate_type,
            certificate_type_name: named_type,
            payload: PeCertificatePayload {
                location: range(payload_offset, payload.len())?,
                bytes: payload_bytes,
                sha256: sha256(payload),
            },
            pkcs7,
        });
        let next = at
            .checked_add(length_usize)
            .and_then(align8)
            .ok_or_else(|| malformed("WIN_CERTIFICATE alignment did not advance."))?;
        if next <= at {
            return Err(malformed("WIN_CERTIFICATE alignment did not advance."));
        }
        at = next;
    }

    let certificates = entries.iter().try_fold(0_u32, |count, entry| {
        let certificate_count = match entry.pkcs7.as_ref() {
            Some(pkcs7) => u32::try_from(pkcs7.certificates.len())
                .map_err(|_| malformed("PE certificate count exceeds the 32-bit result range"))?,
            None => 0,
        };
        count
            .checked_add(certificate_count)
            .ok_or_else(|| malformed("PE certificate count overflows"))
    })?;
    let examined_entries = u32::try_from(entries.len())
        .map_err(|_| malformed("PE certificate entry count exceeds the 32-bit result range"))?;
    let mut limitations = LIMITATIONS
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    if teletex_used {
        limitations.push(TELETEX_LIMITATION.to_owned());
    }
    if unsigned_attributes_present {
        limitations.push(UNSIGNED_ATTRIBUTES_LIMITATION.to_owned());
    }

    Ok(PeCertificates {
        artifact,
        format: headers.format.to_owned(),
        machine: u32::from(headers.machine),
        table: Some(table),
        coverage: PeCertificateCoverage {
            status: if unsigned_attributes_present {
                PeCertificateCoverageStatus::Partial
            } else {
                PeCertificateCoverageStatus::Complete
            },
            examined_entries,
            certificates,
        },
        entries,
        limitations,
    })
}

fn project_pkcs7(
    decoded: DecodedPkcs7,
    table_offset: usize,
    entry_offset: usize,
    payload: &[u8],
) -> Result<PeCertificatePkcs7, PeCertificatesFailure> {
    let absolute_payload_offset = table_offset
        .checked_add(entry_offset)
        .and_then(|offset| offset.checked_add(8))
        .ok_or_else(|| malformed("PKCS#7 payload file offset overflows."))?;
    let certificates = decoded
        .certificates
        .into_iter()
        .map(|certificate| {
            let start = certificate.start;
            let end = certificate.end;
            let encoded = payload
                .get(start..end)
                .ok_or_else(|| malformed("Decoded X.509 certificate range leaves PKCS#7."))?;
            let offset = absolute_payload_offset
                .checked_add(start)
                .ok_or_else(|| malformed("X.509 certificate file offset overflows."))?;
            Ok(PeEmbeddedCertificate {
                location: range(offset, encoded.len())?,
                der_sha256: sha256(encoded),
                serial_hex: certificate.serial_hex,
                issuer: project_name(certificate.issuer),
                subject: project_name(certificate.subject),
                not_before: certificate.not_before,
                not_after: certificate.not_after,
                signature_algorithm_oid: certificate.signature_algorithm_oid.clone(),
                signature_algorithm_name: oid_name(&certificate.signature_algorithm_oid)
                    .map(str::to_owned),
            })
        })
        .collect::<Result<Vec<_>, PeCertificatesFailure>>()?;
    let signers = decoded
        .signers
        .into_iter()
        .map(|signer| PeCertificateSigner {
            digest_algorithm_name: oid_name(&signer.digest_algorithm_oid).map(str::to_owned),
            signature_algorithm_name: oid_name(&signer.signature_algorithm_oid).map(str::to_owned),
            digest_algorithm_oid: signer.digest_algorithm_oid,
            signature_algorithm_oid: signer.signature_algorithm_oid,
            issuer: signer.issuer.map(project_name),
            serial_hex: signer.serial_hex,
            subject_key_identifier_hex: signer.subject_key_identifier_hex,
            authenticated_attributes: signer.authenticated_attributes,
            unsigned_attribute_oids: signer.unsigned_attribute_oids,
        })
        .collect();
    Ok(PeCertificatePkcs7 {
        content_type_name: oid_name(&decoded.content_type_oid).map(str::to_owned),
        content_type_oid: decoded.content_type_oid,
        digest_algorithm_oids: decoded.digest_algorithm_oids,
        certificates,
        signers,
    })
}

fn project_name(
    name: super::certificates_asn1::DistinguishedName,
) -> PeCertificateDistinguishedName {
    PeCertificateDistinguishedName {
        text: name.text,
        attributes: name
            .attributes
            .into_iter()
            .map(|attribute| PeCertificateNameAttribute {
                oid: attribute.oid,
                oid_name: attribute.oid_name,
                value: attribute.value,
            })
            .collect(),
    }
}

#[derive(Clone, Copy)]
struct SecurityDirectory {
    address: u32,
    size: u32,
}

struct PeHeaders {
    machine: u16,
    format: &'static str,
    header_size: usize,
    security_directory_offset: Option<usize>,
    security: Option<SecurityDirectory>,
}

fn read_headers(bytes: &[u8]) -> Result<PeHeaders, PeCertificatesFailure> {
    require_range(bytes, 0, 64)?;
    if bytes.get(..2) != Some(b"MZ") {
        return Err(malformed("Expected an MZ PE image."));
    }
    let pe_offset = usize::try_from(read_u32(bytes, 60)?)
        .map_err(|_| malformed("PE header offset is invalid."))?;
    let signature = bytes
        .get(pe_offset..pe_offset.saturating_add(4))
        .ok_or_else(|| {
            malformed("MZ header does not declare a PE image in the inspected bytes.")
        })?;
    if signature != PE_SIGNATURE {
        if pe_offset == 0 {
            return Err(PeCertificatesFailure::Unsupported(
                "DOS MZ images do not contain PE resource or certificate tables".to_owned(),
            ));
        }
        return Err(malformed(
            "MZ header does not declare a PE image in the inspected bytes.",
        ));
    }
    require_range(bytes, pe_offset, 24)?;
    let machine = read_u16(bytes, pe_offset + 4)?;
    let section_count = usize::from(read_u16(bytes, pe_offset + 6)?);
    let optional_size = usize::from(read_u16(bytes, pe_offset + 20)?);
    let optional_offset = pe_offset
        .checked_add(24)
        .ok_or_else(|| malformed("PE optional header offset overflows."))?;
    require_range(bytes, optional_offset, optional_size)?;
    if optional_size < 2 {
        return Err(malformed("Truncated PE optional header."));
    }
    let magic = read_u16(bytes, optional_offset)?;
    let (format, directory_base, count_offset) = match magic {
        PE32_MAGIC => ("pe32", 96usize, 92usize),
        PE32_PLUS_MAGIC => ("pe32-plus", 112usize, 108usize),
        _ => {
            return Err(PeCertificatesFailure::Unsupported(
                "Only PE32 and PE32+ image optional headers are supported".to_owned(),
            ));
        }
    };
    if optional_size < directory_base {
        return Err(malformed(
            "Truncated PE optional header data-directory table.",
        ));
    }
    let directory_count = usize::try_from(read_u32(bytes, optional_offset + count_offset)?)
        .map_err(|_| malformed("PE data-directory count is invalid."))?;
    if directory_count > (optional_size - directory_base) / 8 {
        return Err(malformed("PE directory count exceeds its optional header."));
    }
    let header_size = usize::try_from(read_u32(bytes, optional_offset + 60)?)
        .map_err(|_| malformed("PE SizeOfHeaders is invalid."))?;
    let optional_end = optional_offset
        .checked_add(optional_size)
        .ok_or_else(|| malformed("PE optional header range overflows."))?;
    let section_table_bytes = section_count
        .checked_mul(40)
        .ok_or_else(|| malformed("PE section table range overflows."))?;
    let section_table_end = optional_end
        .checked_add(section_table_bytes)
        .ok_or_else(|| malformed("PE section table range overflows."))?;
    require_range(bytes, optional_end, section_table_bytes)?;
    if header_size < section_table_end || header_size > bytes.len() {
        return Err(malformed("Invalid PE SizeOfHeaders."));
    }
    let (security_directory_offset, security) = if directory_count > SECURITY_DIRECTORY_INDEX {
        let directory = optional_offset
            .checked_add(directory_base)
            .and_then(|offset| offset.checked_add(SECURITY_DIRECTORY_INDEX * 8))
            .ok_or_else(|| malformed("PE security-directory location overflows."))?;
        let address = read_u32(bytes, directory)?;
        let size = read_u32(bytes, directory + 4)?;
        (Some(directory), Some(SecurityDirectory { address, size }))
    } else {
        (None, None)
    };
    Ok(PeHeaders {
        machine,
        format,
        header_size,
        security_directory_offset,
        security,
    })
}

fn certificate_type_name(kind: u32) -> PeCertificateType {
    match kind {
        1 => PeCertificateType::X509,
        2 => PeCertificateType::Pkcs7,
        3 => PeCertificateType::Reserved,
        4 => PeCertificateType::TsStackSigned,
        _ => PeCertificateType::Unknown,
    }
}

fn require_range(bytes: &[u8], offset: usize, length: usize) -> Result<(), PeCertificatesFailure> {
    if offset > bytes.len() || length > bytes.len().saturating_sub(offset) {
        return Err(malformed(format!(
            "PE range {offset} + {length} leaves the artifact."
        )));
    }
    Ok(())
}

fn range(offset: usize, bytes: usize) -> Result<PeCertificateRange, PeCertificatesFailure> {
    let report_offset =
        u32::try_from(offset).map_err(|_| malformed("PE file offset exceeds the result range."))?;
    let report_bytes = u32::try_from(bytes)
        .map_err(|_| malformed("PE file range length exceeds the result range."))?;
    Ok(PeCertificateRange {
        offset: report_offset,
        bytes: report_bytes,
    })
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, PeCertificatesFailure> {
    let value = bytes
        .get(
            offset
                ..offset
                    .checked_add(2)
                    .ok_or_else(|| malformed("PE range overflows."))?,
        )
        .and_then(|slice| slice.first_chunk::<2>())
        .ok_or_else(|| malformed("Truncated PE structure."))?;
    Ok(u16::from_le_bytes(*value))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PeCertificatesFailure> {
    let value = bytes
        .get(
            offset
                ..offset
                    .checked_add(4)
                    .ok_or_else(|| malformed("PE range overflows."))?,
        )
        .and_then(|slice| slice.first_chunk::<4>())
        .ok_or_else(|| malformed("Truncated PE structure."))?;
    Ok(u32::from_le_bytes(*value))
}

fn align8(value: usize) -> Option<usize> {
    value.checked_add(7).map(|rounded| rounded & !7)
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn ensure_active(signal: &CancellationSignal) -> Result<(), PeCertificatesFailure> {
    if signal.is_cancelled() {
        Err(PeCertificatesFailure::Cancelled)
    } else {
        Ok(())
    }
}

fn malformed(message: impl Into<String>) -> PeCertificatesFailure {
    PeCertificatesFailure::Malformed(message.into())
}
