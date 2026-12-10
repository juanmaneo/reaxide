//! Kuna-backed, single-function deep analysis.
//!
//! Upstream references: `src/kuna/KunaProvider.ts` and
//! `src/kuna/KunaSessionClient.ts`.

mod artifact;
mod command;

pub mod decompile;
pub mod procedures;
pub mod strings;
