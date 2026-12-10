//! Pure, side-effect-free REA domain semantics.
//!
//! This crate is the innermost layer of the workspace. It owns the Evidence
//! envelope and its semantic identity, canonical JSON digests, the
//! caller-visible analysis error contract, and format-specific result
//! declarations. It performs no I/O and depends on no other workspace crate.
//!
//! Upstream reference: `upstream:src/domain/`.

pub mod byte_entropy_view;
pub mod cancellation;
pub mod digest;
pub mod erlang;
pub mod erlang_beam_view;
pub mod error;
pub mod evidence;
pub mod firmware;
pub mod go;
pub mod go_binary;
pub mod go_binary_view;
pub mod input;
pub mod json;
pub mod native;
pub mod native_exports_view;
pub mod providers;
pub mod rust_binary;
