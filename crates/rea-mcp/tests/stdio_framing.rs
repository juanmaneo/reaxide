//! Newline framing of the MCP stdio adapter at the end of the input stream,
//! observed through `serve`.
// Tests assert by panicking.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;

use rea_mcp::serve;
use serde_json::Value;

/// The largest message `serve` accepts: the MCP SDK's 10 MiB stdio buffer.
const MAX_MESSAGE_BYTES: usize = 10 * 1024 * 1024;

/// Serve `input` to the end of the stream and parse every response line.
fn responses_to(input: Vec<u8>) -> Vec<Value> {
    let mut output = Vec::new();
    serve(Cursor::new(input), &mut output).expect("serve should return once the input ends");
    String::from_utf8(output)
        .expect("responses should be UTF-8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("each response line should be JSON"))
        .collect()
}

#[test]
fn a_final_message_without_a_newline_is_still_answered() {
    let input = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\
                  {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}"
        .to_vec();

    let responses = responses_to(input);

    let ids: Vec<&Value> = responses.iter().map(|response| &response["id"]).collect();
    assert_eq!(
        ids,
        [1, 2],
        "both the terminated and the unterminated message should get a response"
    );
}

#[test]
fn an_unterminated_oversized_line_is_refused_once_at_the_end_of_input() {
    let input = vec![b'a'; MAX_MESSAGE_BYTES + 1];

    let responses = responses_to(input);

    assert_eq!(
        responses.len(),
        1,
        "exactly one refusal should answer the oversized line: {responses:?}"
    );
    assert_eq!(
        responses[0]["id"],
        Value::Null,
        "the refusal should carry a null id"
    );
    assert_eq!(
        responses[0]["error"]["code"], -32600,
        "the refusal should be an invalid-request error"
    );
}
