const TABLE_OFFSET: usize = 0x300;
const HEADERS_SIZE: u32 = 0x200;
const SECURITY_DIRECTORY_INDEX: usize = 4;

const TEST_ALGORITHM: &[u8] = &[0x2a, 0x03];
const SIGNED_DATA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

fn encode_length(length: usize, output: &mut Vec<u8>) {
    if length < 0x80 {
        output.push(u8::try_from(length).expect("short-form length fits in one byte"));
        return;
    }
    let bytes = length.to_be_bytes();
    let significant = &bytes[bytes.iter().take_while(|byte| **byte == 0).count()..];
    output.push(0x80 | u8::try_from(significant.len()).expect("length octets fit in one byte"));
    output.extend_from_slice(significant);
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    encode_length(content.len(), &mut encoded);
    encoded.extend_from_slice(content);
    encoded
}

pub(super) fn sequence(content: &[u8]) -> Vec<u8> {
    tlv(0x30, content)
}

fn set(content: &[u8]) -> Vec<u8> {
    tlv(0x31, content)
}

fn oid(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}

fn algorithm(oid_content: &[u8]) -> Vec<u8> {
    sequence(&oid(oid_content))
}

fn integer(value: u8) -> Vec<u8> {
    tlv(0x02, &[value])
}

fn name(value: &[u8], string_tag: u8) -> Vec<u8> {
    let mut attribute = oid(&[0x55, 0x04, 0x03]);
    attribute.extend(tlv(string_tag, value));
    sequence(&set(&sequence(&attribute)))
}

pub(super) fn extension(oid_content: &[u8], value: &[u8]) -> Vec<u8> {
    let mut fields = oid(oid_content);
    fields.extend(tlv(0x04, value));
    sequence(&fields)
}

#[derive(Debug, Clone)]
pub(super) struct Certificate {
    pub(super) value: Vec<u8>,
    pub(super) string_tag: u8,
    pub(super) not_before: &'static [u8],
    pub(super) signature_oid: Vec<u8>,
    pub(super) outer_signature_oid: Vec<u8>,
    pub(super) extensions: Option<Vec<u8>>,
    pub(super) indefinite: bool,
}

impl Certificate {
    pub(super) fn named(value: &[u8]) -> Self {
        Self {
            value: value.to_vec(),
            string_tag: 0x0c,
            not_before: b"240101000000Z",
            signature_oid: TEST_ALGORITHM.to_vec(),
            outer_signature_oid: TEST_ALGORITHM.to_vec(),
            extensions: None,
            indefinite: false,
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut tbs = Vec::new();
        if self.extensions.is_some() {
            tbs.extend(tlv(0xa0, &integer(2)));
        }
        tbs.extend(integer(1));
        tbs.extend(algorithm(&self.signature_oid));
        tbs.extend(name(&self.value, self.string_tag));
        let mut validity = tlv(0x17, self.not_before);
        validity.extend(tlv(0x17, b"250101000000Z"));
        tbs.extend(sequence(&validity));
        tbs.extend(name(&self.value, self.string_tag));
        let mut spki = algorithm(TEST_ALGORITHM);
        spki.extend(tlv(0x03, &[0, 1]));
        tbs.extend(sequence(&spki));
        if let Some(extensions) = &self.extensions {
            tbs.extend(tlv(0xa3, &sequence(extensions)));
        }
        let mut body = sequence(&tbs);
        body.extend(algorithm(&self.outer_signature_oid));
        body.extend(tlv(0x03, &[0, 1]));
        if self.indefinite {
            indefinite_sequence(&body)
        } else {
            sequence(&body)
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum SignerIdentifier {
    IssuerAndSerial,
    SubjectKeyIdentifier(Vec<u8>),
}

#[derive(Debug, Clone)]
pub(super) struct Signer {
    pub(super) version: u8,
    pub(super) identifier: SignerIdentifier,
    pub(super) authenticated_attributes: bool,
    pub(super) unsigned_attribute_oid: Option<Vec<u8>>,
}

impl Signer {
    pub(super) fn standard() -> Self {
        Self {
            version: 1,
            identifier: SignerIdentifier::IssuerAndSerial,
            authenticated_attributes: false,
            unsigned_attribute_oid: None,
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut fields = integer(self.version);
        match &self.identifier {
            SignerIdentifier::IssuerAndSerial => {
                let mut sid = name(b"issuer", 0x0c);
                sid.extend(integer(1));
                fields.extend(sequence(&sid));
            }
            SignerIdentifier::SubjectKeyIdentifier(identifier) => {
                fields.extend(tlv(0x80, identifier));
            }
        }
        fields.extend(algorithm(TEST_ALGORITHM));
        if self.authenticated_attributes {
            fields.extend(tlv(0xa0, &[]));
        }
        fields.extend(algorithm(TEST_ALGORITHM));
        fields.extend(tlv(0x04, &[0x7f]));
        if let Some(attribute_oid) = &self.unsigned_attribute_oid {
            let mut attribute = oid(attribute_oid);
            attribute.extend(set(&[]));
            fields.extend(tlv(0xa1, &sequence(&attribute)));
        }
        sequence(&fields)
    }
}

pub(super) fn subject_key_identifier_signer() -> Signer {
    Signer {
        version: 3,
        identifier: SignerIdentifier::SubjectKeyIdentifier(vec![0, 0xab, 1]),
        authenticated_attributes: true,
        unsigned_attribute_oid: Some(TEST_ALGORITHM.to_vec()),
    }
}

fn content_info_body(certificates: &[u8], signer: &Signer) -> Vec<u8> {
    let mut signed_data = integer(1);
    signed_data.extend(set(&algorithm(TEST_ALGORITHM)));
    signed_data.extend(sequence(&oid(TEST_ALGORITHM)));
    signed_data.extend(tlv(0xa0, certificates));
    signed_data.extend(set(&signer.encode()));
    let mut body = oid(SIGNED_DATA_OID);
    body.extend(tlv(0xa0, &sequence(&signed_data)));
    body
}

pub(super) fn content_info(certificates: &[u8], signer: &Signer) -> Vec<u8> {
    sequence(&content_info_body(certificates, signer))
}

pub(super) fn indefinite_content_info(certificates: &[u8], signer: &Signer) -> Vec<u8> {
    indefinite_sequence(&content_info_body(certificates, signer))
}

pub(super) fn indefinite_sequence(content: &[u8]) -> Vec<u8> {
    let mut encoded = vec![0x30, 0x80];
    encoded.extend_from_slice(content);
    encoded.extend_from_slice(&[0, 0]);
    encoded
}

pub(super) fn pad_to_alignment(bytes: &[u8], fill: u8) -> Vec<u8> {
    let mut padded = bytes.to_vec();
    while !padded.len().is_multiple_of(8) {
        padded.push(fill);
    }
    padded
}

pub(super) fn win_certificate(certificate_type: u16, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(8 + payload.len()).expect("test WIN_CERTIFICATE fits in u32");
    let mut entry = length.to_le_bytes().to_vec();
    entry.extend_from_slice(&0x0200u16.to_le_bytes());
    entry.extend_from_slice(&certificate_type.to_le_bytes());
    entry.extend_from_slice(payload);
    while !entry.len().is_multiple_of(8) {
        entry.push(0);
    }
    entry
}

pub(super) enum Security<'a> {
    Zeroed,
    Table(&'a [u8]),
}

pub(super) fn pe_image(plus: bool, security: Security<'_>) -> Vec<u8> {
    let (address, table): (u32, &[u8]) = match security {
        Security::Zeroed => (0, &[]),
        Security::Table(table) => (
            u32::try_from(TABLE_OFFSET).expect("table offset fits in u32"),
            table,
        ),
    };
    let mut bytes = vec![0u8; 0x400 + table.len()];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");

    let coff = 0x84;
    let (machine, optional_size, magic): (u16, u16, u16) = if plus {
        (0x8664, 240, 0x20b)
    } else {
        (0x14c, 224, 0x10b)
    };
    bytes[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    bytes[coff + 16..coff + 18].copy_from_slice(&optional_size.to_le_bytes());

    let optional = coff + 20;
    bytes[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&HEADERS_SIZE.to_le_bytes());
    let (count_at, directories_at) = if plus { (108, 112) } else { (92, 96) };
    bytes[optional + count_at..optional + count_at + 4].copy_from_slice(&16u32.to_le_bytes());

    let directory = optional + directories_at + SECURITY_DIRECTORY_INDEX * 8;
    let size = u32::try_from(table.len()).expect("test certificate table fits in u32");
    bytes[directory..directory + 4].copy_from_slice(&address.to_le_bytes());
    bytes[directory + 4..directory + 8].copy_from_slice(&size.to_le_bytes());
    bytes[TABLE_OFFSET..TABLE_OFFSET + table.len()].copy_from_slice(table);
    bytes
}
