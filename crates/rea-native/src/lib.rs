//! In-process native binary format readers.
//!
//! Each reader parses bytes already admitted by `rea-filesystem` into the
//! result contracts declared in `rea_domain::native`. Readers never execute
//! the target and never modify it.
//!
//! Upstream reference: `upstream:src/native/`.

pub mod apple_ips;
mod artifact_read;
pub mod byte_entropy;
pub mod devicetree;
pub mod electron_fuses;
pub mod elf;
pub mod erlang;
mod go_binary_provider;
mod jvm_class_identity;
mod macho_go_build_info;
pub mod macho_hardening;
mod native_exports;
pub mod pe;
pub mod rust_binary;

pub use electron_fuses::ElectronFuseProvider;
pub use go_binary_provider::GoBinaryProvider;
pub use macho_go_build_info::parse_macho_go_build_info;
pub use native_exports::NativeExportsProvider;
pub use rust_binary::RustBinaryProvider;
