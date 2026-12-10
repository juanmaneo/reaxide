//! The MCP stdio adapter served by `rea mcp`.
//!
//! Reads newline-delimited JSON-RPC 2.0 messages and writes one response per
//! request. The tools are the ported Evidence workflows, which run the same
//! admission and produce the same Evidence and error projection as the CLI.
//!
//! Upstream reference: `upstream:src/server/` (`EvidenceMcpServer`,
//! `ToolResultDelivery`, `toolRegistrationOptions`).

mod framing;
mod protocol;
mod tools;

use std::io::{self, BufRead, Write};

use framing::Frame;

/// Serve MCP requests from `input` until it ends, writing responses to `output`.
///
/// Each response is flushed before the next request is read. Notifications
/// and client responses get no reply. A failure to read or write the transport
/// is returned; a failed request is a JSON-RPC error response, not an `Err`.
pub fn serve<R: BufRead, W: Write>(mut input: R, mut output: W) -> io::Result<()> {
    let mut message = Vec::new();
    let mut session = tools::ToolSession::default();
    loop {
        let maybe_response = match framing::read_frame(&mut input, &mut message)? {
            Frame::End => return Ok(()),
            Frame::Oversized => Some(protocol::oversized_response()),
            Frame::Message if message.iter().all(u8::is_ascii_whitespace) => None,
            Frame::Message => protocol::handle(&message, &mut session),
        };
        if let Some(response) = maybe_response {
            serde_json::to_writer(&mut output, &response)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}
