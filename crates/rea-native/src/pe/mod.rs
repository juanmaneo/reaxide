//! Portable Executable readers.
//!
//! Readers parse already-admitted bytes and never execute or modify the image.

mod go_build_info;
mod hardening;
mod imports;

pub use go_build_info::parse_pe_go_build_info;
pub use hardening::{PeHardeningFailure, parse_pe_hardening};
pub use imports::{PeImportsFailure, PeImportsProvider, parse_pe_imports};
