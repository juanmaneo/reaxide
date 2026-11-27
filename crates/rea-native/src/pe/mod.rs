//! Portable Executable readers.
//!
//! Readers parse already-admitted bytes and never execute or modify the image.

mod hardening;

pub use hardening::{PeHardeningFailure, parse_pe_hardening};
