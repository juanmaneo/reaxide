//! Lossless projection and stable-file provider for Apple .ips crash reports.
//!
//! Upstream reference: `upstream:src/native/apple/`.

mod parser;
mod provider;

pub use parser::{AppleIpsFailure, AppleIpsLimit, parse_apple_ips};
pub use provider::AppleIpsProvider;
