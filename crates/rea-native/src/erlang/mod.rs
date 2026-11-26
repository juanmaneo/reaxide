//! Erlang BEAM readers.
//!
//! [`parse_erlang_beam`] decodes one `FOR1`/`BEAM` IFF container into the
//! `inspect_erlang_beam` result contract. [`BeamProvider`] reads the file
//! once and then parses it.

mod parser;
mod provider;

pub use parser::{ErlangBeamFailure, parse_erlang_beam};
pub use provider::BeamProvider;
