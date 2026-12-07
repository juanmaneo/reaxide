//! Error contract, cleanup composition, and projection tests.
//!
//! These share one test binary because they share `checker`, the schema
//! validator every projected error must satisfy.

mod checker;
mod cleanup;
mod contract;
mod projection;
