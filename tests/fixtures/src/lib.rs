//! Test-only byte-level fixture builders shared by the integration tests of
//! several crates.
//!
//! Every builder is independent of the production parsers it exercises, so a
//! mutation tests the declared byte layout rather than shared decoding code.
//! This crate must not depend on `rea-native`: its tests dev-depend on this
//! crate, and a cycle would link two copies of `rea-native`.

pub mod apple_ips;
pub mod devicetree;
pub mod elf_notes;
pub mod erlang_beam;
pub mod kernel_module;
pub mod pe_certificates;
pub mod pe_hardening;
pub mod pe_load_config;
pub mod pe_resources;
