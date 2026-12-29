//! Integration tests for `boxfab-mcp-core` using a lightweight loopback TCP HTTP/1.1 mock
//! (zero HTTP server framework dependencies).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use boxfab_mcp_core::tools::ALL_TOOL_NAMES;
use boxfab_mcp_core::{CoreConfig, MCP_PROTOCOL_VERSION, McpServer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct RecordedHit {
    method: String,
    target: String,
    authorization: Option<String>,
    body: String,
}

type HandlerFn = Arc<dyn Fn(&RecordedHit) -> (u16, String) + Send + Sync>;

async fn spawn_mock_http(handler: HandlerFn) -> (String, Arc<Mutex<Vec<RecordedHit>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let hits: Arc<Mutex<Vec<RecordedHit>>> = Arc::new(Mutex::new(Vec::new()));
    let hits_clone = hits.clone();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let h = handler.clone();
            let hits_ref = hits_clone.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_length = 0usize;

                loop {
                    let n = match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let headers_str = String::from_utf8_lossy(&raw[..pos]);
                        for line in headers_str.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_length
                    {
                        break;
                    }
                }

                let Some(end) = header_end else {
                    return;
                };
                let headers_str = String::from_utf8_lossy(&raw[..end - 4]);
                let mut lines = headers_str.lines();
                let request_line = lines.next().unwrap_or("");
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let target = parts.next().unwrap_or("").to_owned();
                let mut authorization = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("authorization")
                    {
                        authorization = Some(v.trim().to_owned());
                    }
                }
                let body = String::from_utf8_lossy(&raw[end..end + content_length]).to_string();

                let hit = RecordedHit {
                    method,
                    target,
                    authorization,
                    body,
                };
                let (status, resp_body) = h(&hit);
                hits_ref.lock().expect("hits").push(hit);

                let reason = match status {
                    200 => "OK",
                    201 => "Created",
                    204 => "No Content",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Error",
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (format!("http://{addr}"), hits)
}

async fn call_tool(server: &McpServer, tool: &str, args: Value) -> (bool, Value) {
    let auth = server.config().default_request_auth();
    let resp = server
        .handle_json_value(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }),
            &auth,
        )
        .await
        .expect("response");
    let result = &resp["result"];
    let is_error = result["isError"].as_bool().expect("isError");
    let text = result["content"][0]["text"].as_str().expect("text");
    let parsed: Value = serde_json::from_str(text).expect("tool json payload");
    (is_error, parsed)
}

#[tokio::test]
async fn initialize_and_tools_list_expose_all_17_tools() {
    let server = McpServer::new(CoreConfig::with_defaults()).expect("server");
    let auth = server.config().default_request_auth();

    let init = server
        .handle_json_value(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }),
            &auth,
        )
        .await
        .expect("init");
    assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(init["result"]["serverInfo"]["name"], "boxfab-mcp");

    let listed = server
        .handle_json_value(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list"
            }),
            &auth,
        )
        .await
        .expect("tools/list");
    let tools = listed["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 17);
    let names: BTreeSet<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("name"))
        .collect();
    let expected: BTreeSet<&str> = ALL_TOOL_NAMES.into_iter().collect();
    assert_eq!(names, expected);
}

#[tokio::test]
async fn dynamic_rack_discovery_caches_and_enforces_strict_plane_separation() {
    let (rack_us_url, rack_us_hits) = spawn_mock_http(Arc::new(|hit| {
        match (hit.method.as_str(), hit.target.as_str()) {
            ("POST", "/v1/sandboxes") => (
                201,
                json!({
                    "sandbox_id": "sb-us-001",
                    "template": "base",
                    "state": "running"
                })
                .to_string(),
            ),
            ("POST", "/v1/sandboxes/sb-us-001/exec") => (
                200,
                json!({
                    "exit_code": 0,
                    "stdout": "ok-us\n",
                    "stderr": "",
                    "duration_ms": 4,
                    "truncated": false
                })
                .to_string(),
            ),
            _ => (404, json!({ "error": "not_found" }).to_string()),
        }
    }))
    .await;

    let (rack_eu_url, rack_eu_hits) = spawn_mock_http(Arc::new(|hit| {
        match (hit.method.as_str(), hit.target.as_str()) {
            ("POST", "/v1/sandboxes") => (
                201,
                json!({
                    "sandbox_id": "sb-eu-001",
                    "template": "base",
                    "state": "running"
                })
                .to_string(),
            ),
            ("POST", "/v1/sandboxes/sb-eu-001/exec") => (
                200,
                json!({
                    "exit_code": 0,
                    "stdout": "ok-eu\n",
                    "stderr": "",
                    "duration_ms": 5,
                    "truncated": false
                })
                .to_string(),
            ),
            _ => (404, json!({ "error": "not_found" }).to_string()),
        }
    }))
    .await;

    let us_for_ctrl = rack_us_url.clone();
    let eu_for_ctrl = rack_eu_url.clone();
    let (control_url, control_hits) = spawn_mock_http(Arc::new(move |hit| {
        match (hit.method.as_str(), hit.target.as_str()) {
            ("GET", "/v1/racks") => (
                200,
                json!({
                    "tenant_id": "ten-001",
                    "default_rack_id": "us-west-1",
                    "default_rack_url": us_for_ctrl,
                    "racks": [
                        {
                            "rack_id": "us-west-1",
                            "endpoint_domain": "us-west-1.boxfab.dev",
                            "rack_url": us_for_ctrl,
                            "connected": true
                        },
                        {
                            "rack_id": "eu-central-1",
                            "endpoint_domain": "eu-central-1.boxfab.dev",
                            "rack_url": eu_for_ctrl,
                            "connected": true
                        }
                    ]
                })
                .to_string(),
            ),
            ("GET", "/v1/me") => (
                200,
                json!({
                    "user_id": "usr-1",
                    "tenants": [{ "id": "ten-001", "name": "Acme" }]
                })
                .to_string(),
            ),
            ("GET", "/v1/tenants/ten-001/secrets") => (
                200,
                json!({
                    "secrets": [{
                        "name": "OPENAI_API_KEY",
                        "allowed_hosts": ["api.openai.com"],
                        "header_name": "Authorization",
                        "version": 1
                    }]
                })
                .to_string(),
            ),
            _ => (404, json!({ "error": "not_found" }).to_string()),
        }
    }))
    .await;

    let config = CoreConfig::with_control_url(control_url)
        .with_default_api_key(Some("fab_live_core_test".to_owned()));
    let server = McpServer::new(config).expect("server");

    // 1. Create on default rack (us-west-1) -> triggers GET /v1/racks once.
    let (err1, created_us) =
        call_tool(&server, "sandbox_create", json!({ "template": "base" })).await;
    assert!(!err1, "create us failed: {created_us}");
    assert_eq!(created_us["sandbox_id"], "sb-us-001");

    // 2. Follow-up exec on sb-us-001 hits cached discovery + cached hint (zero additional /v1/racks calls).
    let (err2, exec_us) = call_tool(
        &server,
        "sandbox_exec",
        json!({ "sandbox_id": "sb-us-001", "command": "echo hi" }),
    )
    .await;
    assert!(!err2, "exec us failed: {exec_us}");
    assert_eq!(exec_us["stdout"], "ok-us\n");

    // 3. Create on eu-central-1 with explicit rack_id, then exec WITHOUT rack_id (uses sandbox hint cache).
    let (err3, created_eu) = call_tool(
        &server,
        "sandbox_create",
        json!({ "template": "base", "rack_id": "eu-central-1" }),
    )
    .await;
    assert!(!err3, "create eu failed: {created_eu}");
    assert_eq!(created_eu["sandbox_id"], "sb-eu-001");

    let (err4, exec_eu) = call_tool(
        &server,
        "sandbox_exec",
        json!({ "sandbox_id": "sb-eu-001", "command": "echo hi" }),
    )
    .await;
    assert!(!err4, "exec eu failed: {exec_eu}");
    assert_eq!(exec_eu["stdout"], "ok-eu\n");

    // 4. Control-plane tool routes strictly to control plane.
    let (err5, secrets) = call_tool(&server, "secret_list", json!({})).await;
    assert!(!err5, "secret_list failed: {secrets}");
    assert_eq!(secrets["count"], 1);
    assert_eq!(secrets["secrets"][0]["name"], "OPENAI_API_KEY");

    // Verify strict plane separation and caching.
    let us_hits = rack_us_hits.lock().expect("us hits");
    let eu_hits = rack_eu_hits.lock().expect("eu hits");
    let ctrl_hits = control_hits.lock().expect("ctrl hits");

    assert_eq!(us_hits.len(), 2);
    assert_eq!(eu_hits.len(), 2);
    assert!(us_hits[0].body.contains("\"template\":\"base\""));
    assert!(eu_hits[0].body.contains("\"template\":\"base\""));
    assert!(
        us_hits
            .iter()
            .all(|h| h.authorization.as_deref() == Some("Bearer fab_live_core_test"))
    );
    assert!(
        eu_hits
            .iter()
            .all(|h| h.authorization.as_deref() == Some("Bearer fab_live_core_test"))
    );

    let racks_calls = ctrl_hits.iter().filter(|h| h.target == "/v1/racks").count();
    assert_eq!(
        racks_calls, 2,
        "expected 1 discovery call for default + 1 for eu-central-1"
    );
    assert!(
        ctrl_hits
            .iter()
            .all(|h| !h.target.starts_with("/v1/sandboxes"))
    );
}

#[tokio::test]
async fn static_rack_url_override_makes_zero_control_plane_calls() {
    let (rack_url, rack_hits) = spawn_mock_http(Arc::new(|hit| {
        if hit.method == "GET" && hit.target == "/v1/sandboxes" {
            (200, json!({ "sandboxes": [] }).to_string())
        } else {
            (404, json!({ "error": "not_found" }).to_string())
        }
    }))
    .await;
    let (control_url, control_hits) = spawn_mock_http(Arc::new(|_| {
        (500, json!({ "error": "should_not_be_called" }).to_string())
    }))
    .await;

    let config = CoreConfig::new(rack_url, control_url)
        .with_default_api_key(Some("fab_live_offline".to_owned()));
    let server = McpServer::new(config).expect("server");

    let (is_err, out) = call_tool(&server, "sandbox_list", json!({})).await;
    assert!(!is_err, "sandbox_list failed: {out}");
    assert_eq!(rack_hits.lock().expect("rack hits").len(), 1);
    assert_eq!(control_hits.lock().expect("control hits").len(), 0);
}
