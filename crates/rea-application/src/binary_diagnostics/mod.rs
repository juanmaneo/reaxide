//! Execution-free binary diagnostics.
//!
//! Upstream reference: `upstream:src/application/binaryDiagnostics/`.

pub mod apple_ips;
pub mod byte_entropy;
pub mod devicetree;
pub mod electron_fuses;
pub mod elf_notes;
pub mod hardening;
pub mod kernel_module;
pub mod native_exports;
pub mod pe_certificates;
pub mod pe_imports;
pub mod pe_load_config;
pub mod pe_resources;
pub(crate) mod pe_subject;
