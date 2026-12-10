//! Provider-reported native string observations.
//!
//! Upstream reference: `upstream:src/domain/native/nativeString.ts`.

use serde::{Deserialize, Serialize};

/// One string object or candidate reported at a native address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeString {
    /// Canonical provider address.
    pub address: String,
    /// Decoded text reported for the string.
    pub value: String,
    /// Encoding and termination facts reported for the string.
    pub string: NativeStringFacts,
}

/// Typed source facts associated with a native string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeStringFacts {
    /// Provider encoding identifier; interpretation remains provider-specific.
    pub encoding: String,
    /// Whether the encoding was directly reported or inferred, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding_status: Option<NativeStringEncodingStatus>,
    /// Whether the source had a terminator or did not require one.
    pub termination: NativeStringTermination,
    /// Encoded source byte length, including any recorded terminator.
    pub byte_length: u64,
}

/// Provenance of a string's encoding label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum NativeStringEncodingStatus {
    /// The provider declared this encoding.
    Observed,
    /// REA inferred the encoding from other retained facts.
    Inferred,
}

/// Terminator state reported for a native string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum NativeStringTermination {
    /// No terminator was present in the reported source bytes.
    Missing,
    /// A terminator was present or the encoding does not require one.
    PresentOrNotRequired,
}
