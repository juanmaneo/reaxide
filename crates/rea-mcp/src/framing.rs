//! Newline-delimited message framing with a bounded message size.

use std::io::{self, BufRead};

/// The largest message accepted. This matches the MCP SDK's stdio receive
/// buffer (`STDIO_DEFAULT_MAX_BUFFER_SIZE`, 10 MiB).
pub const MAX_MESSAGE_BYTES: usize = 10 * 1024 * 1024;

/// One unit read from the input stream.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    /// A complete line, without its terminator, stored in the caller's buffer.
    Message,
    /// A line longer than [`MAX_MESSAGE_BYTES`]. Its bytes were discarded.
    Oversized,
    /// The input ended before another line began.
    End,
}

/// Read one line into `message`. Past the limit, the rest of the line is
/// discarded so that the message buffer never grows beyond the limit.
pub fn read_frame<R: BufRead>(input: &mut R, message: &mut Vec<u8>) -> io::Result<Frame> {
    message.clear();
    let mut oversized = false;
    let mut started = false;
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            return Ok(match (started, oversized) {
                (false, _) => Frame::End,
                (true, true) => Frame::Oversized,
                (true, false) => Frame::Message,
            });
        }
        started = true;
        let newline = chunk.iter().position(|&byte| byte == b'\n');
        let body_len = newline.unwrap_or(chunk.len());
        if !oversized {
            if message.len() + body_len > MAX_MESSAGE_BYTES {
                oversized = true;
                message.clear();
            } else {
                message.extend_from_slice(&chunk[..body_len]);
            }
        }
        input.consume(body_len + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(if oversized {
                Frame::Oversized
            } else {
                Frame::Message
            });
        }
    }
}
