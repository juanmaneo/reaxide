//! Native binary format declarations and result contracts.
//!
//! Upstream reference: `upstream:src/domain/native/`.

pub mod apple_ips;
pub mod binary_hardening;
pub mod byte_entropy;
pub mod electron_fuses;
pub mod elf;
pub mod elf_notes;
pub mod kernel_module;
pub mod native_exports;
pub mod native_strings;
pub mod pe_certificates;
pub mod pe_imports;
pub mod pe_load_config;
pub mod pe_resources;
