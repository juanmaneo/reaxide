//! PE standard and delay-load import inventory.

mod compat;
mod imphash;
mod mapping;
pub(in crate::pe) use mapping::{FileMappingIndex, MappingFailure};
mod ordinal_names;
mod parser;
mod provider;

pub use parser::{PeImportsFailure, parse_pe_imports};
pub use provider::PeImportsProvider;
