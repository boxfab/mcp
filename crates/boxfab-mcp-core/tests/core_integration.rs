//! Integration tests for `boxfab-mcp-core` using a lightweight loopback TCP HTTP/1.1 mock
//! (zero HTTP server framework dependencies).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use boxfab_mcp_core::client::{EgressConfigWire, SandboxWire, TemplateWire};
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

type TypedHandlerFn = Arc<dyn Fn(&RecordedHit) -> (u16, &'static str, String) + Send + Sync>;

async fn spawn_mock_http(handler: HandlerFn) -> (String, Arc<Mutex<Vec<RecordedHit>>>) {
    spawn_mock_http_typed(Arc::new(move |hit| {
        let (status, body) = handler(hit);
        (status, "application/json", body)
    }))
    .await
}

async fn spawn_mock_http_typed(handler: TypedHandlerFn) -> (String, Arc<Mutex<Vec<RecordedHit>>>) {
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
                let (status, content_type, resp_body) = h(&hit);
                hits_ref.lock().expect("hits").push(hit);

                let reason = match status {
                    200 => "OK",
                    201 => "Created",
                    202 => "Accepted",
                    204 => "No Content",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Error",
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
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
                    "default_rack_id": "us-west1",
                    "default_rack_url": us_for_ctrl,
                    "racks": [
                        {
                            "rack_id": "us-west1",
                            "endpoint_domain": "us-west1.boxfab.dev",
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

    // 1. Create on default rack (us-west1) -> triggers GET /v1/racks once.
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

#[tokio::test]
async fn sandbox_lifecycle_preserves_egress_and_exec_forwards_user() {
    let expected_egress = json!({
        "preset": "ai_apis",
        "allow_domains": ["mcp.context7.com"]
    });
    let egress_for_mock = expected_egress.clone();

    let (rack_url, rack_hits) = spawn_mock_http(Arc::new(move |hit| {
        match (hit.method.as_str(), hit.target.as_str()) {
            ("POST", "/v1/sandboxes") => (
                201,
                json!({
                    "sandbox_id": "sb-eg-001",
                    "template": "agent-claude",
                    "state": "running",
                    "egress": egress_for_mock
                })
                .to_string(),
            ),
            ("GET", "/v1/sandboxes") => (
                200,
                json!({
                    "sandboxes": [{
                        "sandbox_id": "sb-eg-001",
                        "template": "agent-claude",
                        "state": "running",
                        "egress": egress_for_mock
                    }]
                })
                .to_string(),
            ),
            ("POST", "/v1/sandboxes/sb-eg-001/scale") => (
                200,
                json!({
                    "sandbox_id": "sb-eg-001",
                    "template": "agent-claude",
                    "state": "running",
                    "egress": egress_for_mock
                })
                .to_string(),
            ),
            ("POST", "/v1/sandboxes/sb-eg-001/fork") => (
                201,
                json!({
                    "base_checkpoint": { "checkpoint_id": "cp-001" },
                    "branches": [{
                        "sandbox_id": "sb-eg-002",
                        "template": "agent-claude",
                        "state": "running",
                        "egress": egress_for_mock
                    }]
                })
                .to_string(),
            ),
            ("POST", "/v1/sandboxes/sb-eg-001/resume") => (
                200,
                json!({
                    "sandbox_id": "sb-eg-001",
                    "template": "agent-claude",
                    "state": "running",
                    "egress": egress_for_mock
                })
                .to_string(),
            ),
            ("POST", "/v1/sandboxes/sb-eg-001/exec") => {
                let req_body: Value = serde_json::from_str(&hit.body).expect("exec json");
                let user = req_body
                    .get("user")
                    .and_then(Value::as_str)
                    .unwrap_or("root");
                (
                    200,
                    json!({
                        "exit_code": 0,
                        "stdout": format!("uid={user}\n"),
                        "stderr": "",
                        "duration_ms": 3,
                        "truncated": false
                    })
                    .to_string(),
                )
            }
            _ => (404, json!({ "error": "not_found" }).to_string()),
        }
    }))
    .await;

    let (control_url, _) = spawn_mock_http(Arc::new(|_| {
        (500, json!({ "error": "should_not_be_called" }).to_string())
    }))
    .await;

    let config = CoreConfig::new(rack_url, control_url)
        .with_default_api_key(Some("fab_live_egress_test".to_owned()));
    let server = McpServer::new(config).expect("server");

    let expected_egress_wire = EgressConfigWire {
        preset: Some("ai_apis".to_owned()),
        allow_domains: vec!["mcp.context7.com".to_owned()],
    };

    // 1. sandbox_create echoes egress
    let (err, created) = call_tool(
        &server,
        "sandbox_create",
        json!({
            "template": "agent-claude",
            "egress_preset": "ai_apis",
            "allow_domains": ["mcp.context7.com"]
        }),
    )
    .await;
    assert!(!err, "sandbox_create failed: {created}");
    assert_eq!(created["egress"], expected_egress);
    let created_wire: SandboxWire = serde_json::from_value(created).expect("SandboxWire");
    assert_eq!(created_wire.egress.as_ref(), Some(&expected_egress_wire));

    // 2. sandbox_list echoes egress
    let (err, listed) = call_tool(&server, "sandbox_list", json!({})).await;
    assert!(!err, "sandbox_list failed: {listed}");
    assert_eq!(listed["sandboxes"][0]["egress"], expected_egress);
    let listed_wire: SandboxWire =
        serde_json::from_value(listed["sandboxes"][0].clone()).expect("SandboxWire");
    assert_eq!(listed_wire.egress.as_ref(), Some(&expected_egress_wire));

    // 3. sandbox_scale echoes egress
    let (err, scaled) = call_tool(
        &server,
        "sandbox_scale",
        json!({ "sandbox_id": "sb-eg-001", "vcpu": 4 }),
    )
    .await;
    assert!(!err, "sandbox_scale failed: {scaled}");
    assert_eq!(scaled["egress"], expected_egress);

    // 4. sandbox_fork echoes egress on branches
    let (err, forked) = call_tool(
        &server,
        "sandbox_fork",
        json!({ "sandbox_id": "sb-eg-001", "count": 1 }),
    )
    .await;
    assert!(!err, "sandbox_fork failed: {forked}");
    assert_eq!(forked["branches"][0]["egress"], expected_egress);

    // 5. sandbox_resume echoes egress
    let (err, resumed) = call_tool(
        &server,
        "sandbox_resume",
        json!({ "sandbox_id": "sb-eg-001" }),
    )
    .await;
    assert!(!err, "sandbox_resume failed: {resumed}");
    assert_eq!(resumed["egress"], expected_egress);

    // 6. sandbox_exec forwards trimmed non-empty user and omits unset/blank user
    let (err, exec_named) = call_tool(
        &server,
        "sandbox_exec",
        json!({ "sandbox_id": "sb-eg-001", "command": "whoami", "user": "  sandbox  " }),
    )
    .await;
    assert!(!err, "sandbox_exec named user failed: {exec_named}");
    assert_eq!(exec_named["stdout"], "uid=sandbox\n");

    let (err, exec_uid_gid) = call_tool(
        &server,
        "sandbox_exec",
        json!({ "sandbox_id": "sb-eg-001", "command": "id", "user": "1000:1000" }),
    )
    .await;
    assert!(!err, "sandbox_exec uid:gid failed: {exec_uid_gid}");
    assert_eq!(exec_uid_gid["stdout"], "uid=1000:1000\n");

    let (err, exec_blank) = call_tool(
        &server,
        "sandbox_exec",
        json!({ "sandbox_id": "sb-eg-001", "command": "id", "user": "   " }),
    )
    .await;
    assert!(!err, "sandbox_exec blank user failed: {exec_blank}");
    assert_eq!(exec_blank["stdout"], "uid=root\n");

    let (err, exec_omitted) = call_tool(
        &server,
        "sandbox_exec",
        json!({ "sandbox_id": "sb-eg-001", "command": "id" }),
    )
    .await;
    assert!(!err, "sandbox_exec omitted user failed: {exec_omitted}");
    assert_eq!(exec_omitted["stdout"], "uid=root\n");

    let exec_bodies: Vec<Value> = rack_hits
        .lock()
        .expect("rack hits")
        .iter()
        .filter(|h| h.target == "/v1/sandboxes/sb-eg-001/exec")
        .map(|h| serde_json::from_str(&h.body).expect("exec body json"))
        .collect();
    assert_eq!(exec_bodies.len(), 4);
    assert_eq!(exec_bodies[0]["user"], "sandbox");
    assert_eq!(exec_bodies[1]["user"], "1000:1000");
    assert!(
        exec_bodies[2].get("user").is_none(),
        "blank user must be omitted from wire payload"
    );
    assert!(
        exec_bodies[3].get("user").is_none(),
        "omitted user must be omitted from wire payload"
    );
}

#[tokio::test]
async fn template_build_forwards_and_returns_compute_defaults_and_rejects_invalid_bounds() {
    let build_seq = Arc::new(std::sync::atomic::AtomicUsize::new(1));
    let build_seq_mock = build_seq.clone();

    let (rack_url, rack_hits) = spawn_mock_http_typed(Arc::new(move |hit| {
        match (hit.method.as_str(), hit.target.as_str()) {
            ("POST", "/v1/templates/builds") => {
                let seq = build_seq_mock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let req: Value = serde_json::from_str(&hit.body).expect("build req json");
                let name = req["name"].as_str().unwrap_or("tpl").to_owned();
                let mut payload = json!({
                    "build_id": format!("bld_{seq:03}"),
                    "template_name": name,
                    "template_id": null,
                    "status": "queued",
                    "duration_ms": 0,
                    "error": null,
                    "logs": []
                });
                // Build 2 echoes compute defaults directly on the build record (poll path).
                if seq == 2
                    && let Some(obj) = payload.as_object_mut()
                {
                    for key in ["default_vcpu", "default_mem_mib", "max_vcpu", "max_mem_mib"] {
                        if let Some(v) = req.get(key) {
                            obj.insert(key.to_owned(), v.clone());
                        }
                    }
                }
                (202, "application/json", payload.to_string())
            }
            ("GET", "/v1/templates/builds/bld_001/logs") => {
                // Build 1 returns nested TemplateWire via SSE status event.
                let tpl = TemplateWire {
                    template_id: "tpl-001".to_owned(),
                    name: "sized-sse".to_owned(),
                    has_warm_snapshot: true,
                    default_vcpu: Some(4),
                    default_mem_mib: Some(4096),
                    max_vcpu: Some(16),
                    max_mem_mib: Some(16384),
                    ..TemplateWire::default()
                };
                let status_ev = json!({
                    "status": "ready",
                    "template_id": "tpl-001",
                    "duration_ms": 950,
                    "error": null,
                    "template": tpl
                });
                let sse = format!(
                    "event: log\ndata: {{\"timestamp_unix\":1767000001,\"stage\":\"build\",\"line\":\"layer ready\"}}\n\nevent: status\ndata: {status_ev}\n\n"
                );
                (200, "text/event-stream", sse)
            }
            ("GET", "/v1/templates/builds/bld_002/logs") => (
                404,
                "application/json",
                json!({ "error": "unavailable" }).to_string(),
            ),
            ("GET", "/v1/templates/builds/bld_002") => (
                200,
                "application/json",
                json!({
                    "build_id": "bld_002",
                    "template_name": "sized-poll",
                    "template_id": "tpl-002",
                    "status": "ready",
                    "duration_ms": 420,
                    "error": null,
                    "logs": [],
                    "default_vcpu": 8,
                    "default_mem_mib": 8192,
                    "max_vcpu": 32,
                    "max_mem_mib": 32768
                })
                .to_string(),
            ),
            ("GET", "/v1/templates/builds/bld_003/logs") => {
                let status_ev = json!({
                    "status": "ready",
                    "template_id": "tpl-003",
                    "duration_ms": 300,
                    "error": null
                });
                let sse = format!("event: status\ndata: {status_ev}\n\n");
                (200, "text/event-stream", sse)
            }
            _ => (
                404,
                "application/json",
                json!({ "error": "not_found" }).to_string(),
            ),
        }
    }))
    .await;

    let (control_url, _) = spawn_mock_http(Arc::new(|_| {
        (500, json!({ "error": "should_not_be_called" }).to_string())
    }))
    .await;

    let config = CoreConfig::new(rack_url, control_url)
        .with_default_api_key(Some("fab_live_tpl_test".to_owned()));
    let server = McpServer::new(config).expect("server");

    // 1. SSE path forwards all 4 compute defaults and returns them from TemplateWire
    let (err, out1) = call_tool(
        &server,
        "template_build",
        json!({
            "name": "sized-sse",
            "base_image": "python:3.15-slim-trixie",
            "default_vcpu": 4,
            "default_mem_mib": 4096,
            "max_vcpu": 16,
            "max_mem_mib": 16384,
            "ready_command": "python3 --version"
        }),
    )
    .await;
    assert!(!err, "template_build sse failed: {out1}");
    assert_eq!(out1["template_id"], "tpl-001");
    assert_eq!(out1["default_vcpu"], 4);
    assert_eq!(out1["default_mem_mib"], 4096);
    assert_eq!(out1["max_vcpu"], 16);
    assert_eq!(out1["max_mem_mib"], 16384);

    // 2. Polling fallback path preserves top-level returned compute defaults
    let (err, out2) = call_tool(
        &server,
        "template_build",
        json!({
            "name": "sized-poll",
            "dockerfile": "FROM debian:trixie-slim\n",
            "default_vcpu": 8,
            "default_mem_mib": 8192,
            "max_vcpu": 32,
            "max_mem_mib": 32768
        }),
    )
    .await;
    assert!(!err, "template_build poll failed: {out2}");
    assert_eq!(out2["template_id"], "tpl-002");
    assert_eq!(out2["default_vcpu"], 8);
    assert_eq!(out2["default_mem_mib"], 8192);
    assert_eq!(out2["max_vcpu"], 32);
    assert_eq!(out2["max_mem_mib"], 32768);

    // 3. Omitting compute defaults omits them from wire request and response when absent
    let (err, out3) = call_tool(
        &server,
        "template_build",
        json!({
            "name": "plain-oci",
            "base_image": "debian:trixie-slim"
        }),
    )
    .await;
    assert!(!err, "template_build plain failed: {out3}");
    for key in ["default_vcpu", "default_mem_mib", "max_vcpu", "max_mem_mib"] {
        assert!(out3.get(key).is_none(), "unexpected {key} in {out3}");
    }

    let post_bodies: Vec<Value> = rack_hits
        .lock()
        .expect("rack hits")
        .iter()
        .filter(|h| h.method == "POST" && h.target == "/v1/templates/builds")
        .map(|h| serde_json::from_str(&h.body).expect("post body json"))
        .collect();
    assert_eq!(post_bodies.len(), 3);
    assert_eq!(post_bodies[0]["default_vcpu"], 4);
    assert_eq!(post_bodies[0]["default_mem_mib"], 4096);
    assert_eq!(post_bodies[0]["max_vcpu"], 16);
    assert_eq!(post_bodies[0]["max_mem_mib"], 16384);
    for key in ["default_vcpu", "default_mem_mib", "max_vcpu", "max_mem_mib"] {
        assert!(
            post_bodies[2].get(key).is_none(),
            "unset {key} must be omitted from build request"
        );
    }

    // 4. Invalid compute bounds fail locally with invalid_arguments before hitting rack
    let hits_before_invalid = rack_hits.lock().expect("rack hits").len();
    for bad_args in [
        json!({ "name": "bad-zero-vcpu", "base_image": "debian:trixie-slim", "default_vcpu": 0 }),
        json!({ "name": "bad-vcpu-order", "base_image": "debian:trixie-slim", "default_vcpu": 16, "max_vcpu": 8 }),
        json!({ "name": "bad-odd-mem", "base_image": "debian:trixie-slim", "default_mem_mib": 257 }),
        json!({ "name": "bad-mem-order", "base_image": "debian:trixie-slim", "default_mem_mib": 8192, "max_mem_mib": 4096 }),
    ] {
        let (is_err, payload) = call_tool(&server, "template_build", bad_args).await;
        assert!(is_err, "expected validation error, got: {payload}");
        assert_eq!(payload["error"], "invalid_arguments");
    }
    assert_eq!(
        rack_hits.lock().expect("rack hits").len(),
        hits_before_invalid,
        "invalid template_build arguments must not send requests to rack"
    );
}
