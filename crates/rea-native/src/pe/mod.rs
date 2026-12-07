//! Portable Executable readers.
//!
//! Readers parse already-admitted bytes and never execute or modify the image.

mod certificates;
mod certificates_asn1;
mod certificates_provider;
mod exports;
mod go_build_info;
mod hardening;
mod imports;
mod load_config;
mod load_config_provider;
mod resources;
mod resources_provider;

pub use certificates_provider::PeCertificatesProvider;
pub(crate) use exports::parse_pe_exports;
pub use exports::{PeExportsFailure, PeExportsLimitBoundary};
pub use go_build_info::parse_pe_go_build_info;
pub(crate) use hardening::read_pe_image;
pub use hardening::{PeHardeningFailure, parse_pe_hardening};
pub use imports::{PeImportsFailure, PeImportsProvider, parse_pe_imports};
pub use load_config::{PeLoadConfigFailure, PeLoadConfigLimit, parse_pe_load_config};
pub use load_config_provider::PeLoadConfigProvider;
pub use resources::{PeResourcesFailure, PeResourcesLimit, parse_pe_resources};
pub use resources_provider::PeResourcesProvider;
