//! `rea mcp`: the MCP server over stdin and stdout until stdin ends.
//!
//! Upstream reference: `upstream:src/server/` (`EvidenceMcpServer` over stdio).

use std::io;
use std::process::ExitCode;

/// Serve MCP until the client closes stdin.
pub fn run() -> ExitCode {
    match rea_mcp::serve(io::stdin().lock(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rea: MCP transport failed: {error}");
            ExitCode::FAILURE
        }
    }
}
