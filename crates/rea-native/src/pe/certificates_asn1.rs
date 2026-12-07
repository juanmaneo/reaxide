//! Bounded BER CMS and X.509 projection for PE certificate payloads.
//!
//! This decoder reports structural observations only. It does not verify
//! signatures, certificate chains, timestamps, or Authenticode coverage.

use std::error::Error;
use std::fmt;

const ASN1_NODE_BUDGET: usize = 16_384;
const ASN1_MAX_DEPTH: usize = 32;
const MAX_DECODED_TEXT_BYTES: usize = 65_536;
const MAX_OID_BYTES: usize = 256;
const MAX_OID_ARC_BYTES: usize = 32;
const SIGNED_DATA_OID: &str = "1.2.840.113549.1.7.2";

/// A bounded CMS / X.509 decode result. Certificate offsets are payload-relative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecodedPkcs7 {
    pub(crate) root_bytes: usize,
    pub(crate) content_type_oid: String,
    pub(crate) digest_algorithm_oids: Vec<String>,
    pub(crate) certificates: Vec<DecodedCertificate>,
    pub(crate) signers: Vec<DecodedSigner>,
    pub(crate) teletex_string_compatibility_used: bool,
}

/// Structural certificate fields projected from a DER X.509 Certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecodedCertificate {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) serial_hex: String,
    pub(crate) issuer: DistinguishedName,
    pub(crate) subject: DistinguishedName,
    pub(crate) not_before: String,
    pub(crate) not_after: String,
    pub(crate) signature_algorithm_oid: String,
}

/// A name and its decoded attribute values, in encoded RDN order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DistinguishedName {
    pub(crate) text: String,
    pub(crate) attributes: Vec<DistinguishedNameAttribute>,
}

/// One projected X.509 distinguished-name attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DistinguishedNameAttribute {
    pub(crate) oid: String,
    pub(crate) oid_name: Option<String>,
    pub(crate) value: String,
}

/// A CMS SignerInfo structural projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecodedSigner {
    pub(crate) digest_algorithm_oid: String,
    pub(crate) signature_algorithm_oid: String,
    pub(crate) issuer: Option<DistinguishedName>,
    pub(crate) serial_hex: Option<String>,
    pub(crate) subject_key_identifier_hex: Option<String>,
    pub(crate) authenticated_attributes: bool,
    pub(crate) unsigned_attribute_oids: Option<Vec<String>>,
}

/// A fixed decoder allowance that can reject an otherwise parseable payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeAllowance {
    Asn1Nodes,
    DecodedTextBytes,
}

/// A malformed-input failure or a fixed per-payload resource-limit failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecodeFailure {
    Malformed(String),
    Limit {
        message: String,
        allowance: DecodeAllowance,
        limit: usize,
    },
}

impl fmt::Display for DecodeFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(message) => formatter.write_str(message),
            Self::Limit { message, .. } => formatter.write_str(message),
        }
    }
}

impl Error for DecodeFailure {}

fn malformed(message: impl Into<String>) -> DecodeFailure {
    DecodeFailure::Malformed(message.into())
}

fn limit_failure(
    message: impl Into<String>,
    allowance: DecodeAllowance,
    limit: usize,
) -> DecodeFailure {
    DecodeFailure::Limit {
        message: message.into(),
        allowance,
        limit,
    }
}

/// Return a familiar name for the OIDs projected by this parser.
pub(crate) fn oid_name(oid: &str) -> Option<&'static str> {
    match oid {
        "1.2.840.113549.1.7.1" => Some("data"),
        "1.2.840.113549.1.7.2" => Some("signedData"),
        "1.2.840.113549.1.1.1" => Some("rsaEncryption"),
        "1.2.840.113549.1.1.5" => Some("sha1WithRSAEncryption"),
        "1.2.840.113549.1.1.11" => Some("sha256WithRSAEncryption"),
        "1.2.840.113549.1.1.12" => Some("sha384WithRSAEncryption"),
        "1.2.840.113549.1.1.13" => Some("sha512WithRSAEncryption"),
        "1.2.840.113549.1.9.3" => Some("contentType"),
        "1.2.840.113549.1.9.4" => Some("messageDigest"),
        "1.2.840.113549.1.9.5" => Some("signingTime"),
        "1.3.14.3.2.26" => Some("sha1"),
        "2.5.4.3" => Some("commonName"),
        "2.5.4.6" => Some("countryName"),
        "2.5.4.10" => Some("organizationName"),
        "2.5.4.11" => Some("organizationalUnitName"),
        "2.16.840.1.101.3.4.2.1" => Some("sha256"),
        "2.16.840.1.101.3.4.2.2" => Some("sha384"),
        "2.16.840.1.101.3.4.2.3" => Some("sha512"),
        _ => None,
    }
}

#[derive(Debug)]
struct Node {
    tag: u8,
    indefinite: bool,
    start: usize,
    content_start: usize,
    content_end: usize,
    end: usize,
    children: Vec<Node>,
}

impl Node {
    fn content<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], DecodeFailure> {
        bytes
            .get(self.content_start..self.content_end)
            .ok_or_else(|| malformed("ASN.1 node content range is invalid."))
    }
}

struct BerReader<'a> {
    bytes: &'a [u8],
    remaining_nodes: usize,
}

impl<'a> BerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            remaining_nodes: ASN1_NODE_BUDGET,
        }
    }

    fn read_root(&mut self) -> Result<Node, DecodeFailure> {
        self.read_node(0, self.bytes.len(), 0)
    }

    fn read_node(
        &mut self,
        offset: usize,
        parent_end: usize,
        depth: usize,
    ) -> Result<Node, DecodeFailure> {
        if depth > ASN1_MAX_DEPTH {
            return Err(malformed(format!(
                "ASN.1 nesting exceeds {ASN1_MAX_DEPTH} levels."
            )));
        }
        if self.remaining_nodes == 0 {
            return Err(limit_failure(
                format!("ASN.1 value count exceeds the {ASN1_NODE_BUDGET}-node budget."),
                DecodeAllowance::Asn1Nodes,
                ASN1_NODE_BUDGET,
            ));
        }
        self.remaining_nodes -= 1;

        if offset >= parent_end {
            return Err(malformed("Truncated ASN.1 tag or length."));
        }
        let length_offset = offset
            .checked_add(1)
            .ok_or_else(|| malformed("ASN.1 offset overflow."))?;
        let length_byte_offset = length_offset
            .checked_add(1)
            .ok_or_else(|| malformed("ASN.1 offset overflow."))?;
        if length_byte_offset > parent_end {
            return Err(malformed("Truncated ASN.1 tag or length."));
        }
        let tag = self
            .bytes
            .get(offset)
            .copied()
            .ok_or_else(|| malformed("Truncated ASN.1 tag."))?;
        if tag & 0x1f == 0x1f {
            return Err(malformed(format!(
                "High-tag-number form at byte {offset} is unsupported."
            )));
        }
        if tag == 0 {
            return Err(malformed(
                "Unexpected end-of-contents marker outside an indefinite value.",
            ));
        }
        let constructed = tag & 0x20 != 0;
        let length_byte = self
            .bytes
            .get(length_offset)
            .copied()
            .ok_or_else(|| malformed("Truncated ASN.1 length."))?;
        let mut cursor = length_byte_offset;
        let indefinite = length_byte == 0x80;
        let content_length = if indefinite {
            if !constructed {
                return Err(malformed(
                    "Primitive ASN.1 values cannot use indefinite length.",
                ));
            }
            None
        } else if length_byte & 0x80 == 0 {
            Some(usize::from(length_byte))
        } else {
            let width = usize::from(length_byte & 0x7f);
            if width > 4 {
                return Err(malformed("Unsupported ASN.1 long-form length width."));
            }
            let length_end = cursor
                .checked_add(width)
                .ok_or_else(|| malformed("ASN.1 length offset overflow."))?;
            if length_end > parent_end {
                return Err(malformed("Truncated ASN.1 long length."));
            }
            let mut length = 0usize;
            for index in cursor..length_end {
                let byte = self
                    .bytes
                    .get(index)
                    .copied()
                    .ok_or_else(|| malformed("Truncated ASN.1 length."))?;
                length = length
                    .checked_mul(256)
                    .and_then(|value| value.checked_add(usize::from(byte)))
                    .ok_or_else(|| malformed("ASN.1 length overflows address space."))?;
            }
            cursor = length_end;
            Some(length)
        };
        let content_start = cursor;
        let mut children = Vec::new();
        let (content_end, end) = match content_length {
            None => read_indefinite_children(self, cursor, parent_end, depth, &mut children)?,
            Some(length) => {
                let content_end = cursor
                    .checked_add(length)
                    .ok_or_else(|| malformed("ASN.1 content length overflows address space."))?;
                if content_end > parent_end {
                    return Err(malformed("ASN.1 value exceeds its parent."));
                }
                if constructed {
                    let mut at = cursor;
                    while at < content_end {
                        let child = self.read_node(at, content_end, depth + 1)?;
                        if child.end <= at {
                            return Err(malformed("ASN.1 child did not advance."));
                        }
                        at = child.end;
                        children.push(child);
                    }
                    if at != content_end {
                        return Err(malformed("ASN.1 children exceed their parent."));
                    }
                }
                (content_end, content_end)
            }
        };
        Ok(Node {
            tag,
            indefinite,
            start: offset,
            content_start,
            content_end,
            end,
            children,
        })
    }
}

// BER recursion's EOC branch needs to return both offsets. Kept separate from
// the match expression so malformed EOC values are rejected as child nodes.
fn read_indefinite_children(
    reader: &mut BerReader<'_>,
    mut at: usize,
    parent_end: usize,
    depth: usize,
    children: &mut Vec<Node>,
) -> Result<(usize, usize), DecodeFailure> {
    while at < parent_end {
        if parent_end - at >= 2
            && reader.bytes.get(at) == Some(&0)
            && at.checked_add(1).and_then(|next| reader.bytes.get(next)) == Some(&0)
        {
            let eoc_end = at
                .checked_add(2)
                .ok_or_else(|| malformed("ASN.1 EOC offset overflow."))?;
            return Ok((at, eoc_end));
        }
        let child = reader.read_node(at, parent_end, depth + 1)?;
        if child.end <= at {
            return Err(malformed("ASN.1 child did not advance."));
        }
        at = child.end;
        children.push(child);
    }
    Err(malformed(
        "Indefinite ASN.1 value has no end-of-contents marker.",
    ))
}

#[derive(Debug)]
struct TextBudget {
    remaining: usize,
    teletex_string_compatibility_used: bool,
}

impl TextBudget {
    fn new() -> Self {
        Self {
            remaining: MAX_DECODED_TEXT_BYTES,
            teletex_string_compatibility_used: false,
        }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), DecodeFailure> {
        if bytes > self.remaining {
            return Err(limit_failure(
                format!(
                    "Certificate text exceeds the {MAX_DECODED_TEXT_BYTES}-byte decoded budget."
                ),
                DecodeAllowance::DecodedTextBytes,
                MAX_DECODED_TEXT_BYTES,
            ));
        }
        self.remaining -= bytes;
        Ok(())
    }

    fn charge_multiple(&mut self, count: usize, multiplier: usize) -> Result<(), DecodeFailure> {
        let bytes = count.checked_mul(multiplier).ok_or_else(|| {
            limit_failure(
                format!(
                    "Certificate text exceeds the {MAX_DECODED_TEXT_BYTES}-byte decoded budget."
                ),
                DecodeAllowance::DecodedTextBytes,
                MAX_DECODED_TEXT_BYTES,
            )
        })?;
        self.charge(bytes)
    }
}

fn decode_oid(content: &[u8]) -> Result<String, DecodeFailure> {
    if content.is_empty() {
        return Err(malformed("Empty OBJECT IDENTIFIER."));
    }
    if content.len() > MAX_OID_BYTES {
        return Err(malformed(format!(
            "OBJECT IDENTIFIER exceeds {MAX_OID_BYTES} bytes."
        )));
    }

    let mut arcs = Vec::<String>::new();
    let mut decimal_digits = vec![0u8];
    let mut arc_bytes = 0usize;
    for byte in content.iter().copied() {
        arc_bytes += 1;
        if arc_bytes > MAX_OID_ARC_BYTES {
            return Err(malformed(format!(
                "OBJECT IDENTIFIER arc exceeds {MAX_OID_ARC_BYTES} bytes."
            )));
        }
        if arc_bytes == 1 && byte == 0x80 {
            return Err(malformed("Non-minimal OBJECT IDENTIFIER component."));
        }
        decimal_multiply_add(&mut decimal_digits, 128, u16::from(byte & 0x7f));
        if byte & 0x80 != 0 {
            continue;
        }

        let value = decimal_string(&decimal_digits);
        if arcs.is_empty() {
            let (first, second) = if decimal_less_than(&value, "40") {
                ("0", value)
            } else if decimal_less_than(&value, "80") {
                ("1", decimal_subtract_small(&value, 40))
            } else {
                ("2", decimal_subtract_small(&value, 80))
            };
            arcs.push(first.to_owned());
            arcs.push(second);
        } else {
            arcs.push(value);
        }
        decimal_digits.clear();
        decimal_digits.push(0);
        arc_bytes = 0;
    }
    if arc_bytes != 0 {
        return Err(malformed("Truncated OBJECT IDENTIFIER component."));
    }
    Ok(arcs.join("."))
}

fn decimal_multiply_add(digits: &mut Vec<u8>, multiplier: u16, addend: u16) {
    let mut carry = addend;
    for digit in digits.iter_mut() {
        let value = u16::from(*digit) * multiplier + carry;
        *digit = (value % 10) as u8;
        carry = value / 10;
    }
    while carry != 0 {
        digits.push((carry % 10) as u8);
        carry /= 10;
    }
}

fn decimal_string(digits: &[u8]) -> String {
    digits
        .iter()
        .rev()
        .map(|digit| char::from(b'0' + *digit))
        .collect()
}

fn decimal_less_than(value: &str, bound: &str) -> bool {
    value.len() < bound.len() || (value.len() == bound.len() && value < bound)
}

fn decimal_subtract_small(value: &str, amount: u8) -> String {
    let mut digits: Vec<u8> = value.bytes().rev().collect();
    let mut borrow = amount;
    for digit in &mut digits {
        let subtrahend = borrow % 10;
        borrow /= 10;
        if *digit >= b'0' + subtrahend {
            *digit -= subtrahend;
        } else {
            *digit = *digit + 10 - subtrahend;
            borrow += 1;
        }
        if borrow == 0 {
            break;
        }
    }
    while digits.len() > 1 && digits.last() == Some(&b'0') {
        digits.pop();
    }
    digits.reverse();
    digits.into_iter().map(char::from).collect()
}

fn sequence<'a>(node: &'a Node, label: &str) -> Result<&'a [Node], DecodeFailure> {
    if node.tag != 0x30 {
        return Err(malformed(format!("Expected SEQUENCE for {label}.")));
    }
    Ok(&node.children)
}

fn required_child<'a>(
    children: &'a [Node],
    index: usize,
    message: &str,
) -> Result<&'a Node, DecodeFailure> {
    children
        .get(index)
        .ok_or_else(|| malformed(message.to_owned()))
}

fn algorithm_oid(bytes: &[u8], node: &Node) -> Result<String, DecodeFailure> {
    let children = sequence(node, "AlgorithmIdentifier")?;
    let oid = children
        .first()
        .filter(|child| child.tag == 0x06)
        .ok_or_else(|| malformed("AlgorithmIdentifier is missing an OBJECT IDENTIFIER."))?;
    decode_oid(oid.content(bytes)?)
}

fn charge_decoded_oid(budget: &mut TextBudget, content_len: usize) -> Result<(), DecodeFailure> {
    // Dotted decimal output is at most four characters per encoded OID byte.
    budget.charge_multiple(content_len, 4)
}

fn decode_utf8(bytes: &[u8], budget: &mut TextBudget) -> Result<String, DecodeFailure> {
    budget.charge(bytes.len())?;
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| malformed("DirectoryString is not valid UTF-8."))
}

fn decode_directory_string(
    bytes: &[u8],
    node: &Node,
    budget: &mut TextBudget,
) -> Result<String, DecodeFailure> {
    let content = node.content(bytes)?;
    match node.tag {
        0x1c => {
            if content.len() % 4 != 0 {
                return Err(malformed("UniversalString length is not a multiple of 4."));
            }
            budget.charge(content.len())?;
            let mut decoded = String::new();
            let (quads, _) = content.as_chunks::<4>();
            for octets in quads {
                let code_point = u32::from_be_bytes(*octets);
                if (0xd800..=0xdfff).contains(&code_point) {
                    return Err(malformed("UniversalString holds a surrogate code point."));
                }
                let character = char::from_u32(code_point)
                    .ok_or_else(|| malformed("UniversalString holds an invalid code point."))?;
                decoded.push(character);
            }
            Ok(decoded)
        }
        0x1e => {
            if content.len() % 2 != 0 {
                return Err(malformed("BMPString length is odd."));
            }
            budget.charge(content.len())?;
            let mut decoded = String::new();
            let (units, _) = content.as_chunks::<2>();
            let code_units = units.iter().map(|octets| u16::from_be_bytes(*octets));
            for character in char::decode_utf16(code_units) {
                decoded.push(
                    character.map_err(|_| malformed("BMPString holds a surrogate code point."))?,
                );
            }
            Ok(decoded)
        }
        0x13 => {
            let decoded = decode_utf8(content, budget)?;
            if !decoded.bytes().all(is_printable_string_byte) {
                return Err(malformed(
                    "PrintableString holds a character outside its alphabet.",
                ));
            }
            Ok(decoded)
        }
        0x16 => {
            budget.charge(content.len())?;
            if !content.is_ascii() {
                return Err(malformed("IA5String holds a non-ASCII character."));
            }
            // ASCII was checked above, so this conversion cannot replace bytes.
            Ok(content.iter().copied().map(char::from).collect())
        }
        0x0c | 0x17 | 0x18 => decode_utf8(content, budget),
        0x14 => {
            budget.charge(content.len())?;
            budget.teletex_string_compatibility_used = true;
            Ok(content.iter().copied().map(char::from).collect())
        }
        _ => Err(malformed(format!(
            "Unsupported certificate name encoding (DER tag 0x{:02x}).",
            node.tag
        ))),
    }
}

fn is_printable_string_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b' ' | b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
        )
}

fn decode_name(
    bytes: &[u8],
    node: &Node,
    budget: &mut TextBudget,
) -> Result<DistinguishedName, DecodeFailure> {
    let mut attributes = Vec::new();
    for rdn in sequence(node, "Name")? {
        if rdn.tag != 0x31 {
            return Err(malformed("Name RDN is not a SET."));
        }
        for attribute in &rdn.children {
            let parts = sequence(attribute, "AttributeTypeAndValue")?;
            let oid_node = parts
                .first()
                .filter(|part| part.tag == 0x06)
                .ok_or_else(|| malformed("AttributeTypeAndValue is truncated."))?;
            let value_node = parts
                .get(1)
                .ok_or_else(|| malformed("AttributeTypeAndValue is truncated."))?;
            let oid = decode_oid(oid_node.content(bytes)?)?;
            let value = decode_directory_string(bytes, value_node, budget)?;
            attributes.push(DistinguishedNameAttribute {
                oid_name: oid_name(&oid).map(str::to_owned),
                oid,
                value,
            });
        }
    }
    let mut text = String::new();
    for (index, attribute) in attributes.iter().enumerate() {
        if index != 0 {
            text.push_str(", ");
        }
        text.push_str(attribute.oid_name.as_deref().unwrap_or(&attribute.oid));
        text.push('=');
        text.push_str(&attribute.value);
    }
    Ok(DistinguishedName { text, attributes })
}

fn integer_hex(
    content: &[u8],
    budget: &mut TextBudget,
    label: &str,
) -> Result<String, DecodeFailure> {
    if content.is_empty() {
        return Err(malformed(format!("{label} INTEGER is empty.")));
    }
    if let [first, second, ..] = content
        && ((*first == 0 && *second < 0x80) || (*first == 0xff && *second >= 0x80))
    {
        return Err(malformed(format!(
            "{label} INTEGER is not minimally encoded."
        )));
    }
    let mut start = 0usize;
    while start < content.len().saturating_sub(1) && content.get(start) == Some(&0) {
        start += 1;
    }
    let significant = content
        .get(start..)
        .ok_or_else(|| malformed(format!("{label} INTEGER range is invalid.")))?;
    budget.charge_multiple(significant.len(), 2)?;
    Ok(hex_encode(significant))
}

fn octet_hex(content: &[u8], budget: &mut TextBudget) -> Result<String, DecodeFailure> {
    budget.charge_multiple(content.len(), 2)?;
    Ok(hex_encode(content))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes.iter().copied() {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn require_bit_string_content(content: &[u8], label: &str) -> Result<(), DecodeFailure> {
    let unused = content
        .first()
        .copied()
        .filter(|unused| *unused <= 7)
        .ok_or_else(|| {
            malformed(format!(
                "{label} BIT STRING is truncated or has invalid unused bits."
            ))
        })?;
    let last = content.last().copied().unwrap_or(0);
    let invalid_empty_padding = content.len() == 1 && unused != 0;
    let padding_mask = (1u8 << unused) - 1;
    if invalid_empty_padding || last & padding_mask != 0 {
        return Err(malformed(format!(
            "{label} BIT STRING has invalid padding bits."
        )));
    }
    Ok(())
}

fn require_bit_string(node: Option<&Node>, bytes: &[u8], label: &str) -> Result<(), DecodeFailure> {
    let node = node
        .filter(|node| node.tag == 0x03)
        .ok_or_else(|| malformed(format!("{label} is not a BIT STRING.")))?;
    require_bit_string_content(node.content(bytes)?, label)
}

fn validity_time(
    node: &Node,
    bytes: &[u8],
    budget: &mut TextBudget,
) -> Result<String, DecodeFailure> {
    if node.tag != 0x17 && node.tag != 0x18 {
        return Err(malformed(
            "Validity instant is not UTCTime or GeneralizedTime.",
        ));
    }
    let content = node.content(bytes)?;
    budget.charge_multiple(content.len(), 6)?;
    let (label, layout, expected_len, year_digits) = if node.tag == 0x17 {
        ("UTCTime", "YYMMDDHHMMSSZ", 13, 2)
    } else {
        ("GeneralizedTime", "YYYYMMDDHHMMSSZ", 15, 4)
    };
    if content.len() != expected_len || content.last() != Some(&b'Z') {
        return Err(malformed(format!(
            "{label} validity instant is not {layout}."
        )));
    }
    let digit_bytes = content
        .get(..expected_len - 1)
        .ok_or_else(|| malformed(format!("{label} validity instant is not {layout}.")))?;
    if !digit_bytes.iter().all(u8::is_ascii_digit) {
        return Err(malformed(format!(
            "{label} validity instant is not {layout}."
        )));
    }
    let year = parse_decimal(digit_bytes, 0, year_digits)
        .ok_or_else(|| malformed(format!("{label} validity instant is not {layout}.")))?;
    let month_at = year_digits;
    let month = parse_decimal(digit_bytes, month_at, month_at + 2)
        .ok_or_else(|| malformed(format!("{label} validity instant is not {layout}.")))?;
    let day_at = month_at + 2;
    let day = parse_decimal(digit_bytes, day_at, day_at + 2)
        .ok_or_else(|| malformed(format!("{label} validity instant is not {layout}.")))?;
    let hour_at = day_at + 2;
    let hour = parse_decimal(digit_bytes, hour_at, hour_at + 2)
        .ok_or_else(|| malformed(format!("{label} validity instant is not {layout}.")))?;
    let minute_at = hour_at + 2;
    let minute = parse_decimal(digit_bytes, minute_at, minute_at + 2)
        .ok_or_else(|| malformed(format!("{label} validity instant is not {layout}.")))?;
    let second_at = minute_at + 2;
    let second = parse_decimal(digit_bytes, second_at, second_at + 2)
        .ok_or_else(|| malformed(format!("{label} validity instant is not {layout}.")))?;
    let full_year = if node.tag == 0x17 {
        if year < 50 { year + 2000 } else { year + 1900 }
    } else {
        year
    };
    if !is_calendar_instant(full_year, month, day, hour, minute, second) {
        return Err(malformed(format!(
            "{label} validity instant is not a calendar time."
        )));
    }
    std::str::from_utf8(content)
        .map(str::to_owned)
        .map_err(|_| malformed(format!("{label} validity instant is not {layout}.")))
}

fn parse_decimal(bytes: &[u8], start: usize, end: usize) -> Option<u32> {
    let digits = bytes.get(start..end)?;
    let mut value = 0u32;
    for digit in digits.iter().copied() {
        if !digit.is_ascii_digit() {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(u32::from(digit - b'0'))?;
    }
    Some(value)
}

fn is_calendar_instant(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> bool {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days_in_month = match month {
        1 => 31,
        2 if leap => 29,
        2 => 28,
        3 => 31,
        4 => 30,
        5 => 31,
        6 => 30,
        7 => 31,
        8 => 31,
        9 => 30,
        10 => 31,
        11 => 30,
        12 => 31,
        _ => 0,
    };
    day >= 1 && day <= days_in_month && hour <= 23 && minute <= 59 && second <= 59
}

fn require_definite_encoding(node: &Node, label: &str) -> Result<(), DecodeFailure> {
    if node.indefinite {
        return Err(malformed(format!(
            "{label} must use definite DER length encoding."
        )));
    }
    for child in &node.children {
        require_definite_encoding(child, label)?;
    }
    Ok(())
}

fn require_subject_public_key_info(bytes: &[u8], node: &Node) -> Result<(), DecodeFailure> {
    let children = sequence(node, "SubjectPublicKeyInfo")?;
    let algorithm = children.first().ok_or_else(|| {
        malformed("SubjectPublicKeyInfo is missing algorithm or subjectPublicKey.")
    })?;
    let key = children.get(1).ok_or_else(|| {
        malformed("SubjectPublicKeyInfo is missing algorithm or subjectPublicKey.")
    })?;
    if children.len() != 2 {
        return Err(malformed(
            "SubjectPublicKeyInfo is missing algorithm or subjectPublicKey.",
        ));
    }
    algorithm_oid(bytes, algorithm)?;
    require_bit_string(Some(key), bytes, "SubjectPublicKeyInfo subjectPublicKey")
}

fn require_extensions(bytes: &[u8], extensions: &[Node]) -> Result<(), DecodeFailure> {
    let mut seen = Vec::<String>::new();
    for extension in extensions {
        let fields = sequence(extension, "TBSCertificate extension")?;
        let extn_id = fields
            .first()
            .filter(|field| field.tag == 0x06)
            .ok_or_else(|| {
                malformed(
                    "TBSCertificate extension is not an OID, optional BOOLEAN, and OCTET STRING.",
                )
            })?;
        let extn_value = fields.last().ok_or_else(|| {
            malformed("TBSCertificate extension is not an OID, optional BOOLEAN, and OCTET STRING.")
        })?;
        let critical = if fields.len() == 3 {
            fields.get(1)
        } else {
            None
        };
        if (fields.len() != 2 && fields.len() != 3)
            || critical.is_some_and(|field| {
                field.tag != 0x01
                    || field
                        .content(bytes)
                        .map_or(true, |content| content.len() != 1)
            })
            || extn_value.tag != 0x04
        {
            return Err(malformed(
                "TBSCertificate extension is not an OID, optional BOOLEAN, and OCTET STRING.",
            ));
        }
        let oid = decode_oid(extn_id.content(bytes)?)?;
        if seen.iter().any(|seen_oid| seen_oid == &oid) {
            return Err(malformed(format!(
                "TBSCertificate repeats extension {oid}."
            )));
        }
        seen.push(oid);
    }
    Ok(())
}

fn finish_tbs_certificate(
    bytes: &[u8],
    children: &[Node],
    start: usize,
    version: u8,
) -> Result<(), DecodeFailure> {
    let mut cursor = start;
    if children.get(cursor).is_some_and(|node| node.tag == 0x81) {
        if version < 1 {
            return Err(malformed(
                "TBSCertificate issuerUniqueID requires version 2 or 3.",
            ));
        }
        require_bit_string_content(
            children
                .get(cursor)
                .ok_or_else(|| malformed("TBSCertificate issuerUniqueID is missing."))?
                .content(bytes)?,
            "TBSCertificate issuerUniqueID",
        )?;
        cursor += 1;
    }
    if children.get(cursor).is_some_and(|node| node.tag == 0x82) {
        if version < 1 {
            return Err(malformed(
                "TBSCertificate subjectUniqueID requires version 2 or 3.",
            ));
        }
        require_bit_string_content(
            children
                .get(cursor)
                .ok_or_else(|| malformed("TBSCertificate subjectUniqueID is missing."))?
                .content(bytes)?,
            "TBSCertificate subjectUniqueID",
        )?;
        cursor += 1;
    }
    if children.get(cursor).is_some_and(|node| node.tag == 0xa3) {
        if version != 2 {
            return Err(malformed("TBSCertificate extensions require version 3."));
        }
        let wrapper = children
            .get(cursor)
            .ok_or_else(|| malformed("TBSCertificate extensions are missing."))?;
        let body = wrapper.children.first().filter(|child| child.tag == 0x30);
        if wrapper.children.len() != 1 || body.is_none() {
            return Err(malformed("TBSCertificate extensions are not a SEQUENCE."));
        }
        require_extensions(
            bytes,
            &body
                .ok_or_else(|| malformed("TBSCertificate extensions are not a SEQUENCE."))?
                .children,
        )?;
        cursor += 1;
    }
    if cursor != children.len() {
        return Err(malformed("TBSCertificate has unexpected trailing fields."));
    }
    Ok(())
}

fn parse_certificate(
    bytes: &[u8],
    node: &Node,
    budget: &mut TextBudget,
) -> Result<DecodedCertificate, DecodeFailure> {
    require_definite_encoding(node, "X.509 Certificate")?;
    let children = sequence(node, "Certificate")?;
    let tbs = children.first().ok_or_else(|| {
        malformed("Certificate is missing TBSCertificate, signatureAlgorithm, or signatureValue.")
    })?;
    let signature_algorithm = children.get(1).ok_or_else(|| {
        malformed("Certificate is missing TBSCertificate, signatureAlgorithm, or signatureValue.")
    })?;
    let signature_value = children.get(2).ok_or_else(|| {
        malformed("Certificate is missing TBSCertificate, signatureAlgorithm, or signatureValue.")
    })?;
    if children.len() != 3 {
        return Err(malformed("Certificate has unexpected trailing fields."));
    }
    require_bit_string(Some(signature_value), bytes, "Certificate signatureValue")?;
    let tbs_children = sequence(tbs, "TBSCertificate")?;
    let mut index = 0usize;
    let mut version = 0u8;
    if tbs_children.first().is_some_and(|field| field.tag == 0xa0) {
        let version_field = tbs_children
            .first()
            .ok_or_else(|| malformed("TBSCertificate version is not an INTEGER."))?;
        let version_number = version_field
            .children
            .first()
            .filter(|field| field.tag == 0x02);
        if version_field.children.len() != 1 || version_number.is_none() {
            return Err(malformed("TBSCertificate version is not an INTEGER."));
        }
        let number = version_number
            .ok_or_else(|| malformed("TBSCertificate version is not an INTEGER."))?
            .content(bytes)?;
        if number.len() != 1 || number.first().is_none_or(|value| *value > 2) {
            return Err(malformed("TBSCertificate version is not v1, v2 or v3."));
        }
        version = number
            .first()
            .copied()
            .ok_or_else(|| malformed("TBSCertificate version is not v1, v2 or v3."))?;
        index = 1;
    }
    let serial = tbs_children.get(index).filter(|field| field.tag == 0x02);
    let tbs_signature = tbs_children.get(index + 1);
    let issuer = tbs_children.get(index + 2);
    let validity = tbs_children.get(index + 3);
    let subject = tbs_children.get(index + 4);
    let subject_public_key_info = tbs_children.get(index + 5);
    if serial.is_none()
        || tbs_signature.is_none()
        || issuer.is_none()
        || validity.is_none()
        || subject.is_none()
        || subject_public_key_info.is_none()
    {
        return Err(malformed(
            "TBSCertificate is missing serial, signature, issuer, validity, subject, or subjectPublicKeyInfo.",
        ));
    }
    let serial = serial.ok_or_else(|| malformed("TBSCertificate serialNumber is missing."))?;
    let tbs_signature =
        tbs_signature.ok_or_else(|| malformed("TBSCertificate signature is missing."))?;
    let issuer = issuer.ok_or_else(|| malformed("TBSCertificate issuer is missing."))?;
    let validity = validity.ok_or_else(|| malformed("TBSCertificate validity is missing."))?;
    let subject = subject.ok_or_else(|| malformed("TBSCertificate subject is missing."))?;
    let subject_public_key_info = subject_public_key_info
        .ok_or_else(|| malformed("TBSCertificate subjectPublicKeyInfo is missing."))?;
    algorithm_oid(bytes, tbs_signature)?;
    if signature_algorithm.tag != tbs_signature.tag
        || signature_algorithm.content(bytes)? != tbs_signature.content(bytes)?
    {
        return Err(malformed(
            "Certificate signatureAlgorithm differs from the TBSCertificate signature.",
        ));
    }
    require_subject_public_key_info(bytes, subject_public_key_info)?;
    finish_tbs_certificate(bytes, tbs_children, index + 6, version)?;

    let validity_children = sequence(validity, "Validity")?;
    let not_before = validity_children
        .first()
        .ok_or_else(|| malformed("Validity is missing notBefore or notAfter."))?;
    let not_after = validity_children
        .get(1)
        .ok_or_else(|| malformed("Validity is missing notBefore or notAfter."))?;
    if validity_children.len() != 2 {
        return Err(malformed("Validity is missing notBefore or notAfter."));
    }
    Ok(DecodedCertificate {
        start: node.start,
        end: node.end,
        serial_hex: integer_hex(
            serial.content(bytes)?,
            budget,
            "TBSCertificate serialNumber",
        )?,
        issuer: decode_name(bytes, issuer, budget)?,
        subject: decode_name(bytes, subject, budget)?,
        not_before: validity_time(not_before, bytes, budget)?,
        not_after: validity_time(not_after, bytes, budget)?,
        signature_algorithm_oid: algorithm_oid(bytes, signature_algorithm)?,
    })
}

type SignerIdentifier = (Option<DistinguishedName>, Option<String>, Option<String>);

fn signer_identifier(
    bytes: &[u8],
    sid: &Node,
    budget: &mut TextBudget,
) -> Result<SignerIdentifier, DecodeFailure> {
    if sid.tag == 0x30 {
        let name = sid.children.first().filter(|child| child.tag == 0x30);
        let serial = sid.children.get(1).filter(|child| child.tag == 0x02);
        if sid.children.len() != 2 || name.is_none() || serial.is_none() {
            return Err(malformed("SignerInfo issuerAndSerialNumber is truncated."));
        }
        let name =
            name.ok_or_else(|| malformed("SignerInfo issuerAndSerialNumber is truncated."))?;
        let serial =
            serial.ok_or_else(|| malformed("SignerInfo issuerAndSerialNumber is truncated."))?;
        return Ok((
            Some(decode_name(bytes, name, budget)?),
            Some(integer_hex(
                serial.content(bytes)?,
                budget,
                "SignerInfo issuerAndSerialNumber serialNumber",
            )?),
            None,
        ));
    }
    if sid.tag == 0x80 {
        let content = sid.content(bytes)?;
        if content.is_empty() {
            return Err(malformed("SignerInfo subjectKeyIdentifier is empty."));
        }
        return Ok((None, None, Some(octet_hex(content, budget)?)));
    }
    Err(malformed(
        "SignerInfo sid is not issuerAndSerialNumber or subjectKeyIdentifier.",
    ))
}

fn parse_signer(
    bytes: &[u8],
    node: &Node,
    budget: &mut TextBudget,
) -> Result<DecodedSigner, DecodeFailure> {
    let children = sequence(node, "SignerInfo")?;
    let version = children
        .first()
        .filter(|child| child.tag == 0x02)
        .ok_or_else(|| malformed("SignerInfo is missing version."))?;
    let sid = required_child(children, 1, "SignerInfo is missing sid or digestAlgorithm.")?;
    let digest_algorithm =
        required_child(children, 2, "SignerInfo is missing sid or digestAlgorithm.")?;
    let (issuer, serial_hex, subject_key_identifier_hex) = signer_identifier(bytes, sid, budget)?;
    let (expected_version, identifier) = if sid.tag == 0x80 {
        (3, "subjectKeyIdentifier")
    } else {
        (1, "issuerAndSerialNumber")
    };
    let version_content = version.content(bytes)?;
    if version_content.len() != 1 || version_content.first() != Some(&expected_version) {
        return Err(malformed(format!(
            "SignerInfo version must be {expected_version} with {identifier}."
        )));
    }
    let mut cursor = 3usize;
    let authenticated_attributes = children.get(cursor).is_some_and(|field| field.tag == 0xa0);
    if authenticated_attributes {
        require_definite_encoding(
            children
                .get(cursor)
                .ok_or_else(|| malformed("SignerInfo signedAttrs are missing."))?,
            "SignerInfo signedAttrs",
        )?;
        cursor += 1;
    }
    let signature_algorithm = required_child(
        children,
        cursor,
        "SignerInfo is missing signatureAlgorithm.",
    )?;
    let signature_index = cursor + 1;
    let signature = children
        .get(signature_index)
        .filter(|field| field.tag == 0x04)
        .ok_or_else(|| malformed("SignerInfo is missing its signature OCTET STRING."))?;
    if signature.content(bytes)?.is_empty() {
        return Err(malformed("SignerInfo signature OCTET STRING is empty."));
    }
    cursor += 2;
    let mut unsigned_attribute_oids = None;
    if let Some(unsigned) = children.get(cursor).filter(|field| field.tag == 0xa1) {
        let mut oids = Vec::new();
        for attribute in &unsigned.children {
            let fields = sequence(attribute, "SignerInfo unsigned attribute")?;
            let oid = fields
                .first()
                .filter(|field| field.tag == 0x06)
                .ok_or_else(|| {
                    malformed("SignerInfo unsigned attribute is missing its type or values.")
                })?;
            if fields.len() != 2 || fields.get(1).is_none_or(|field| field.tag != 0x31) {
                return Err(malformed(
                    "SignerInfo unsigned attribute is missing its type or values.",
                ));
            }
            charge_decoded_oid(budget, oid.content(bytes)?.len())?;
            oids.push(decode_oid(oid.content(bytes)?)?);
        }
        unsigned_attribute_oids = Some(oids);
        cursor += 1;
    }
    if cursor != children.len() {
        return Err(malformed("SignerInfo has unexpected trailing fields."));
    }
    Ok(DecodedSigner {
        digest_algorithm_oid: algorithm_oid(bytes, digest_algorithm)?,
        signature_algorithm_oid: algorithm_oid(bytes, signature_algorithm)?,
        issuer,
        serial_hex,
        subject_key_identifier_hex,
        authenticated_attributes,
        unsigned_attribute_oids,
    })
}

type SignedDataParts = (Vec<String>, Vec<DecodedCertificate>, Vec<DecodedSigner>);

fn parse_signed_data(
    bytes: &[u8],
    node: &Node,
    budget: &mut TextBudget,
) -> Result<SignedDataParts, DecodeFailure> {
    let children = sequence(node, "SignedData")?;
    if children.first().is_none_or(|field| field.tag != 0x02) {
        return Err(malformed("SignedData is missing version."));
    }
    let digest_set = children
        .get(1)
        .filter(|field| field.tag == 0x31)
        .ok_or_else(|| malformed("SignedData is missing digestAlgorithms."))?;
    // Presence check only: the encapsulated content is not decoded here.
    children
        .get(2)
        .filter(|field| {
            field.tag == 0x30
                && field
                    .children
                    .first()
                    .is_some_and(|child| child.tag == 0x06)
        })
        .ok_or_else(|| malformed("SignedData is missing encapContentInfo."))?;

    let mut digest_algorithm_oids = Vec::new();
    for algorithm in &digest_set.children {
        digest_algorithm_oids.push(algorithm_oid(bytes, algorithm)?);
    }

    let mut cursor = 3usize;
    let certificate_set = children.get(cursor).filter(|field| field.tag == 0xa0);
    if certificate_set.is_some() {
        cursor += 1;
    }
    if children.get(cursor).is_some_and(|field| field.tag == 0xa1) {
        cursor += 1;
    }
    let signer_set = children
        .get(cursor)
        .filter(|field| field.tag == 0x31)
        .ok_or_else(|| malformed("SignedData is missing signerInfos."))?;
    if signer_set.children.is_empty() {
        return Err(malformed("SignedData signerInfos contains no SignerInfo."));
    }
    if cursor != children.len().saturating_sub(1) {
        return Err(malformed("SignedData has unexpected trailing fields."));
    }

    let mut certificates = Vec::new();
    if let Some(certificate_set) = certificate_set {
        for certificate in &certificate_set.children {
            certificates.push(parse_certificate(bytes, certificate, budget)?);
        }
    }
    let mut signers = Vec::new();
    for signer in &signer_set.children {
        signers.push(parse_signer(bytes, signer, budget)?);
    }
    Ok((digest_algorithm_oids, certificates, signers))
}

/// Decode one bounded BER ContentInfo containing SignedData.
pub(crate) fn decode_pkcs7(payload: &[u8]) -> Result<DecodedPkcs7, DecodeFailure> {
    let mut reader = BerReader::new(payload);
    let root = reader.read_root()?;
    let root_bytes = root.end;
    let children = sequence(&root, "ContentInfo")?;
    let content_type = children
        .first()
        .filter(|field| field.tag == 0x06)
        .ok_or_else(|| malformed("ContentInfo is missing contentType."))?;
    let content = children
        .get(1)
        .filter(|field| field.tag == 0xa0)
        .ok_or_else(|| malformed("signedData content is missing."))?;
    if children.len() != 2 {
        return Err(malformed("ContentInfo has unexpected trailing fields."));
    }
    let content_type_oid = decode_oid(content_type.content(payload)?)?;
    if content_type_oid != SIGNED_DATA_OID {
        return Err(malformed(format!(
            "PKCS#7 contentType {content_type_oid} is not signedData."
        )));
    }
    let signed_data = content
        .children
        .first()
        .ok_or_else(|| malformed("signedData content is missing."))?;
    if content.children.len() != 1 {
        return Err(malformed(
            "signedData content has unexpected trailing fields.",
        ));
    }
    let mut budget = TextBudget::new();
    let (digest_algorithm_oids, certificates, signers) =
        parse_signed_data(payload, signed_data, &mut budget)?;
    Ok(DecodedPkcs7 {
        root_bytes,
        content_type_oid,
        digest_algorithm_oids,
        certificates,
        signers,
        teletex_string_compatibility_used: budget.teletex_string_compatibility_used,
    })
}
