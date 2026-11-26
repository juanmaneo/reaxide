//! Writing one structured result to stdout.
//!
//! Upstream reference: `jsonOutputParts` in `upstream:src/cli/jsonOutput.ts`.

use std::io::{self, IsTerminal, Write};
use std::time::Instant;

use rea_domain::json::{JsonLayout, write_json};
use serde_json::Value;

use crate::arguments::{OutputControls, OutputFormat};
use crate::token_count::estimate_token_count;

/// Write `value` and a final newline. JSON is indented for a terminal
/// reader and compact when piped or redirected, where indentation adds
/// tokens but no information. With `token_count`, write the estimated token
/// count of that same text instead.
pub fn write_document(value: &Value, controls: OutputControls) -> io::Result<()> {
    let stdout = io::stdout();
    let layout = if stdout.is_terminal() {
        JsonLayout::Pretty
    } else {
        JsonLayout::Compact
    };
    let mut out = io::BufWriter::new(stdout.lock());
    match controls.format {
        OutputFormat::Json if controls.token_count => {
            let mut text = Vec::new();
            write_json(value, layout, &mut text)?;
            text.push(b'\n');
            let count = estimate_token_count(&String::from_utf8_lossy(&text));
            writeln!(out, "{count}")?;
        }
        OutputFormat::Json => {
            write_json(value, layout, &mut out)?;
            out.write_all(b"\n")?;
        }
    }
    out.flush()
}

/// Whole milliseconds since `started`, rounded as upstream's `Math.round` does.
pub fn elapsed_ms(started: Instant) -> u64 {
    (started.elapsed().as_secs_f64() * 1000.0).round() as u64
}
