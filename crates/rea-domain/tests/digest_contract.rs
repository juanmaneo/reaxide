//! Contract tests for `Sha256Digest` and `PrefixedDigest` text forms.

// Tests assert by panicking; clippy's restriction lints do not apply to assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rea_domain::digest::{
    EvidenceFamily, InvalidDigest, InvalidPrefixedDigest, PrefixedDigest, Sha256Digest,
};

type EvidenceId = PrefixedDigest<EvidenceFamily>;

const ABC_DIGEST: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[test]
fn digest_displays_as_lowercase_hex() {
    assert_eq!(
        Sha256Digest::of(b"abc").to_string(),
        ABC_DIGEST,
        "the digest of `abc` should display as its lowercase hex SHA-256"
    );
}

#[test]
fn digest_text_parses_back_to_the_same_digest() {
    let digest = Sha256Digest::of(b"abc");
    assert_eq!(
        ABC_DIGEST.parse::<Sha256Digest>(),
        Ok(digest),
        "the displayed digest should parse back to the original digest"
    );
}

#[test]
fn digest_rejects_uppercase_hex() {
    assert_eq!(
        ABC_DIGEST.to_uppercase().parse::<Sha256Digest>(),
        Err(InvalidDigest),
        "uppercase hex should not be accepted as a digest"
    );
}

#[test]
fn digest_rejects_text_shorter_than_64_characters() {
    assert_eq!(
        ABC_DIGEST[1..].parse::<Sha256Digest>(),
        Err(InvalidDigest),
        "a 63 character digest should be rejected"
    );
}

#[test]
fn prefixed_digest_displays_with_family_prefix() {
    let id = EvidenceId::new(Sha256Digest::of(b"abc"));
    assert_eq!(
        id.to_string(),
        format!("ev_{ABC_DIGEST}"),
        "an evidence identifier should display as `ev_` plus the digest"
    );
}

#[test]
fn prefixed_digest_text_parses_back_to_the_same_identifier() {
    let id = EvidenceId::new(Sha256Digest::of(b"abc"));
    assert_eq!(
        id.to_string().parse::<EvidenceId>(),
        Ok(id),
        "the displayed identifier should parse back to the original identifier"
    );
}

#[test]
fn prefixed_digest_rejects_other_family_prefix() {
    let error: InvalidPrefixedDigest = format!("xx_{ABC_DIGEST}")
        .parse::<EvidenceId>()
        .expect_err("an `xx_` identifier should not parse as an evidence identifier");
    assert_eq!(
        error.to_string(),
        "expected a ev_ prefixed lowercase sha256 digest",
        "the error should name the expected `ev` prefix"
    );
}

#[test]
fn prefixed_digest_rejects_bare_digest() {
    assert!(
        ABC_DIGEST.parse::<EvidenceId>().is_err(),
        "a bare digest without the family prefix should be rejected"
    );
}
