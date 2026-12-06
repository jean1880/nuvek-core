//! MCP server helpers.
//!
//! - `mcp` feature: [`stdio`], a standard I/O transport with legacy/modern handshake
//!   compatibility. It bridges legacy MCP clients (like Claude Code, which begin with `initialize`)
//!   and modern stateless clients (like Antigravity / Gemini CLI, which probe with
//!   `server/discover` before initializing).
//! - `mcp-result` feature: [`tool_result`] and [`json_tool_result`], which turn a tool's `Result`
//!   into an `rmcp` [`CallToolResult`] whose `is_error` flag is set on failure, so a caller can
//!   tell a failed call from data without parsing the text.

#[cfg(feature = "mcp")]
use std::io::Cursor;
#[cfg(feature = "mcp")]
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};

#[cfg(feature = "mcp-result")]
pub use rmcp::model::CallToolResult;
#[cfg(feature = "mcp-result")]
use rmcp::model::ContentBlock;

/// A text tool result: `Ok(text)` succeeds with that text; `Err(e)` is an error result whose text
/// is `Error: {e:#}` (the alternate form prints an `anyhow` error's whole cause chain).
///
/// Use this instead of returning `Error: …` as a plain string: an error result carries
/// `is_error: true`, so an MCP client can tell a failed call from a successful one.
#[cfg(feature = "mcp-result")]
pub fn tool_result<E: std::fmt::Display>(r: Result<String, E>) -> CallToolResult {
    match r {
        Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
        Err(e) => CallToolResult::error(vec![ContentBlock::text(format!("Error: {e:#}"))]),
    }
}

/// A JSON tool result: `Ok(value)` succeeds with the value pretty-printed; `Err(e)` behaves as in
/// [`tool_result`].
///
/// A value that cannot be serialised (which `serde_json::Value` never is in practice) becomes an
/// error result rather than a panic.
#[cfg(feature = "mcp-result")]
pub fn json_tool_result<E: std::fmt::Display>(r: Result<serde_json::Value, E>) -> CallToolResult {
    match r {
        Ok(v) => match serde_json::to_string_pretty(&v) {
            Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
            Err(e) => {
                CallToolResult::error(vec![ContentBlock::text(format!("Error: serialise: {e}"))])
            }
        },
        Err(e) => tool_result::<E>(Err(e)),
    }
}

/// The largest first message [`stdio`] will buffer while sniffing for `server/discover`. It matches
/// rmcp's own per-message limit, so this pre-read is never the unbounded step.
#[cfg(feature = "mcp")]
pub const MAX_FIRST_LINE_BYTES: u64 = 16 * 1024 * 1024;

/// Create a standard I/O transport pair that is cross-compatible with both legacy MCP clients
/// and modern clients probing with `server/discover`.
///
/// If a client sends `server/discover`, this transport intercepts the probe, immediately returns
/// `-32601 Method not found` to stdout, and seamlessly forwards the subsequent `initialize`
/// request to the underlying server.
///
/// A first line longer than [`MAX_FIRST_LINE_BYTES`] is refused with `InvalidData` rather than
/// buffered.
#[cfg(feature = "mcp")]
pub async fn stdio() -> std::io::Result<(impl AsyncRead + Send + Unpin + 'static, tokio::io::Stdout)>
{
    let mut stdin = BufReader::new(tokio::io::stdin());
    let first_line = read_first_line(&mut stdin, MAX_FIRST_LINE_BYTES).await?;

    let initial_buf = if first_line.contains("\"server/discover\"") {
        let id = serde_json::from_str::<serde_json::Value>(&first_line)
            .ok()
            .and_then(|v| v.get("id").cloned())
            .unwrap_or(serde_json::Value::Number(1.into()));

        let err_response = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": "Method not found"
            }
        });

        let mut stdout = tokio::io::stdout();
        stdout
            .write_all(format!("{err_response}\n").as_bytes())
            .await?;
        stdout.flush().await?;

        stdin.buffer().to_vec()
    } else {
        let mut buf = first_line.into_bytes();
        buf.extend_from_slice(stdin.buffer());
        buf
    };

    let reader = Cursor::new(initial_buf).chain(stdin.into_inner());
    Ok((reader, tokio::io::stdout()))
}

/// Read one line whose message data (excluding the terminating newline) is at most `limit` bytes,
/// as rmcp counts it. Longer data is an `InvalidData` error; EOF before a newline returns what was
/// read.
#[cfg(feature = "mcp")]
async fn read_first_line<R>(reader: &mut R, limit: u64) -> std::io::Result<String>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut line = String::new();
    // One extra byte leaves room for the newline after a message of exactly `limit` bytes.
    let n = (&mut *reader).take(limit + 1).read_line(&mut line).await?;
    let data = n as u64 - u64::from(line.ends_with('\n'));
    if data > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("first MCP message exceeds {limit} bytes"),
        ));
    }
    Ok(line)
}

#[cfg(all(test, feature = "mcp"))]
mod first_line_tests {
    use super::*;

    #[tokio::test]
    async fn a_line_within_the_limit_is_returned_and_the_rest_stays_buffered() {
        let mut r = BufReader::new(&b"{\"id\":1}\nnext\n"[..]);
        assert_eq!(read_first_line(&mut r, 64).await.unwrap(), "{\"id\":1}\n");
        let mut rest = String::new();
        r.read_line(&mut rest).await.unwrap();
        assert_eq!(rest, "next\n");
    }

    #[tokio::test]
    async fn a_line_past_the_limit_is_refused() {
        let mut r = BufReader::new(&[b'x'; 100][..]);
        let err = read_first_line(&mut r, 16).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn exactly_the_limit_is_accepted_with_or_without_a_newline() {
        let mut with_nl = vec![b'x'; 16];
        with_nl.push(b'\n');
        let mut r = BufReader::new(&with_nl[..]);
        assert_eq!(read_first_line(&mut r, 16).await.unwrap().len(), 17);
        let mut r = BufReader::new(&[b'x'; 16][..]);
        assert_eq!(read_first_line(&mut r, 16).await.unwrap().len(), 16);
    }

    #[tokio::test]
    async fn one_byte_over_the_limit_is_refused_even_with_a_newline() {
        let mut over = vec![b'x'; 17];
        over.push(b'\n');
        let mut r = BufReader::new(&over[..]);
        let err = read_first_line(&mut r, 16).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn eof_without_a_newline_returns_what_was_read() {
        let mut r = BufReader::new(&b"short"[..]);
        assert_eq!(read_first_line(&mut r, 64).await.unwrap(), "short");
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn test_server_discover_detection() {
        let line = r#"{"jsonrpc":"2.0","id":42,"method":"server/discover","params":{}}"#;
        assert!(line.contains("\"server/discover\""));

        let val: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(val.get("id").and_then(|i| i.as_i64()), Some(42));
    }

    #[test]
    fn test_initialize_passthrough() {
        let line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        assert!(!line.contains("\"server/discover\""));
    }
}

#[cfg(all(test, feature = "mcp-result"))]
mod result_tests {
    use super::*;

    fn text(r: &CallToolResult) -> String {
        let v = serde_json::to_value(r).expect("serialise result");
        v["content"][0]["text"]
            .as_str()
            .expect("text block")
            .to_string()
    }

    #[test]
    fn ok_text_is_success() {
        let r = tool_result::<String>(Ok("hello".into()));
        assert_eq!(r.is_error, Some(false));
        assert_eq!(text(&r), "hello");
    }

    #[test]
    fn err_sets_is_error_and_keeps_the_cause_chain() {
        let e = anyhow::anyhow!("root cause").context("reading body");
        let r = tool_result::<anyhow::Error>(Err(e));
        assert_eq!(r.is_error, Some(true));
        assert_eq!(text(&r), "Error: reading body: root cause");
    }

    #[test]
    fn json_ok_is_pretty_printed_success() {
        let r = json_tool_result::<String>(Ok(serde_json::json!({"a": 1, "é": "ü"})));
        assert_eq!(r.is_error, Some(false));
        assert_eq!(text(&r), "{\n  \"a\": 1,\n  \"é\": \"ü\"\n}");
    }

    #[test]
    fn json_err_is_error() {
        let r = json_tool_result::<&str>(Err("boom"));
        assert_eq!(r.is_error, Some(true));
        assert_eq!(text(&r), "Error: boom");
    }
}
