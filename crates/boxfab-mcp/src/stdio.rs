//! Local `stdio` MCP transport: newline-delimited JSON-RPC 2.0 over stdin/stdout.
//!
//! All diagnostics and logs MUST go to stderr so stdout carries strictly framed JSON-RPC lines.

use std::io;
use std::sync::Arc;

use boxfab_mcp_core::mcp::{
    JSONRPC_INVALID_REQUEST, JSONRPC_PARSE_ERROR, JsonRpcResponse, McpServer,
};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Maximum size in bytes of a single newline-delimited JSON-RPC frame in `stdio` mode (4 MiB).
pub const MAX_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineRead {
    Eof,
    Line,
    TooLong,
}

/// Runs the MCP `stdio` server reading from process stdin and writing to process stdout.
pub async fn run_stdio(server: Arc<McpServer>) -> io::Result<()> {
    let reader = BufReader::new(tokio::io::stdin());
    let writer = tokio::io::stdout();
    run_stdio_io(server, reader, writer).await
}

/// Runs the newline-delimited JSON-RPC loop over arbitrary async streams (also used by tests).
pub async fn run_stdio_io<R, W>(server: Arc<McpServer>, reader: R, writer: W) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    run_stdio_io_with_limit(server, reader, writer, MAX_STDIO_LINE_BYTES).await
}

/// Runs the newline-delimited JSON-RPC loop with an explicit maximum frame size in bytes.
pub async fn run_stdio_io_with_limit<R, W>(
    server: Arc<McpServer>,
    mut reader: R,
    mut writer: W,
    max_line_bytes: usize,
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let auth = server.config().default_request_auth();
    let mut line_buf: Vec<u8> = Vec::new();

    loop {
        match read_bounded_line(&mut reader, &mut line_buf, max_line_bytes).await? {
            LineRead::Eof => break,
            LineRead::TooLong => {
                tracing::warn!(
                    max_line_bytes,
                    "rejected oversized stdio JSON-RPC line exceeding limit"
                );
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    format!("JSON-RPC frame exceeds maximum size of {max_line_bytes} bytes"),
                    None,
                );
                if let Ok(resp_value) = serde_json::to_value(err_resp) {
                    write_json_line(&mut writer, &resp_value).await?;
                }
                continue;
            }
            LineRead::Line => {}
        }

        let line = match std::str::from_utf8(&line_buf) {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(error = %err, "failed to decode stdio frame as UTF-8");
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("parse error: invalid UTF-8 ({err})"),
                    None,
                );
                if let Ok(resp_value) = serde_json::to_value(err_resp) {
                    write_json_line(&mut writer, &resp_value).await?;
                }
                continue;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response_opt = match serde_json::from_str::<Value>(trimmed) {
            Ok(payload) => server.handle_json_value(payload, &auth).await,
            Err(err) => {
                tracing::warn!(error = %err, "failed to parse stdio JSON-RPC line");
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("parse error: {err}"),
                    None,
                );
                serde_json::to_value(err_resp).ok()
            }
        };

        if let Some(resp_value) = response_opt {
            write_json_line(&mut writer, &resp_value).await?;
        }
    }

    Ok(())
}

/// Reads a single newline-delimited frame without allowing unbounded buffer allocation.
///
/// If a line exceeds `max_bytes`, the buffer is cleared immediately and the remainder of the
/// line is drained up to the next `\n` (or EOF) so subsequent frames stay synchronized.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<LineRead> {
    buf.clear();
    let mut exceeded = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if exceeded {
                Ok(LineRead::TooLong)
            } else if buf.is_empty() {
                Ok(LineRead::Eof)
            } else {
                Ok(LineRead::Line)
            };
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = newline_pos + 1;
            let line_part = &available[..newline_pos];
            if !exceeded && buf.len().saturating_add(line_part.len()) <= max_bytes {
                buf.extend_from_slice(line_part);
            } else {
                exceeded = true;
                buf.clear();
            }
            reader.consume(chunk_len);
            return Ok(if exceeded {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }

        let len = available.len();
        if !exceeded && buf.len().saturating_add(len) <= max_bytes {
            buf.extend_from_slice(available);
        } else {
            exceeded = true;
            buf.clear();
        }
        reader.consume(len);
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(writer: &mut W, value: &Value) -> io::Result<()> {
    let mut serialized = serde_json::to_string(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    serialized.push('\n');
    writer.write_all(serialized.as_bytes()).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use boxfab_mcp_core::{CoreConfig, MCP_PROTOCOL_VERSION, McpServer};
    use serde_json::{Value, json};

    use super::*;

    #[tokio::test]
    async fn stdio_framing_roundtrip_and_4mib_line_cap() {
        assert_eq!(MAX_STDIO_LINE_BYTES, 4 * 1024 * 1024);

        let config = CoreConfig::with_defaults().with_default_api_key(Some("fab_test".to_owned()));
        let server = Arc::new(McpServer::new(config).expect("server"));

        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "not-valid-json\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n"
        );
        let mut output: Vec<u8> = Vec::new();
        run_stdio_io(server.clone(), Cursor::new(input.as_bytes()), &mut output)
            .await
            .expect("stdio io");

        let out_str = String::from_utf8(output).expect("utf8 output");
        let lines: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json line"))
            .collect();

        // Notification produces no output line; 4 responses expected.
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(lines[1]["error"]["code"], JSONRPC_PARSE_ERROR);
        assert_eq!(lines[2]["id"], 2);
        assert_eq!(lines[2]["result"], json!({}));
        assert_eq!(lines[3]["id"], 3);
        assert_eq!(
            lines[3]["result"]["tools"].as_array().expect("tools").len(),
            17
        );

        // Oversized frame exceeding max_line_bytes returns -32600 and stays synchronized for next frame.
        let oversized = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"ping\",\"params\":{{\"pad\":\"{}\"}}}}\n{{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"ping\"}}\n",
            "x".repeat(512)
        );
        let mut capped_out: Vec<u8> = Vec::new();
        run_stdio_io_with_limit(
            server,
            Cursor::new(oversized.as_bytes()),
            &mut capped_out,
            256,
        )
        .await
        .expect("capped stdio");

        let capped_lines: Vec<Value> = String::from_utf8(capped_out)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();
        assert_eq!(capped_lines.len(), 2);
        assert_eq!(capped_lines[0]["error"]["code"], JSONRPC_INVALID_REQUEST);
        assert!(
            capped_lines[0]["error"]["message"]
                .as_str()
                .expect("msg")
                .contains("exceeds maximum size")
        );
        assert_eq!(capped_lines[1]["id"], 11);
        assert_eq!(capped_lines[1]["result"], json!({}));
    }
}
