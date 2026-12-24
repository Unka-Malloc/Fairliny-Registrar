//! Process contract proof over a synthetic framed-protocol backend.
//!
//! The subject is the real `flr` binary serving declaratively-registered
//! services; every backend session is the deterministic `flr-stub-backend`
//! fixture — an echo responder with synthetic data and no network. The
//! proofs cover the union catalog, per-registration caller admission, the
//! reserved control channel, tool search, Top-K schema projection, connector
//! reload behaviour and lifecycle custody.

#![cfg(unix)]

use fairliny_registrar::MAX_MCP_FRAME_BYTES;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

const FLR: &str = env!("CARGO_BIN_EXE_flr");
const STUB: &str = env!("CARGO_BIN_EXE_flr-stub-backend");

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    stub_dir: PathBuf,
    config: PathBuf,
}

fn service_block(name: &str, callers: &str, control: &str, tools: &str) -> String {
    marked_service_block(name, callers, control, name, tools)
}

/// The marker identifies which registration's backend answered.
fn marked_service_block(
    name: &str,
    callers: &str,
    control: &str,
    marker: &str,
    tools: &str,
) -> String {
    format!(
        r#"[[service]]
name = "{name}"
callers = [{callers}]
{control}
[service.backend]
program = "{STUB}"
args = ["--stub-dir", "{{stub-dir}}", "--marker", "{marker}"]
protocol = "flr.stdio.v1"
invoke = ["echo", "{{request}}"]
[service.backend.env]
CARGO_PKG_VERSION = "overridden"
{tools}
"#
    )
}

fn tool(name: &str, effect: bool) -> String {
    format!(
        r#"[[service.tools]]
name = "{name}"
effect = {effect}
input_schema_json = '''
{{"type":"object","additionalProperties":false,
 "properties":{{"text":{{"type":"string","minLength":1,"maxLength":1024}}}},
 "required":[]}}
'''
"#
    )
}

fn described_tool(name: &str, description: &str, effect: bool) -> String {
    format!(
        r#"[[service.tools]]
name = "{name}"
description = "{description}"
effect = {effect}
input_schema_json = '''
{{"type":"object","additionalProperties":false,
 "properties":{{"text":{{"type":"string","minLength":1,"maxLength":1024}}}},
 "required":[]}}
'''
"#
    )
}

impl Fixture {
    fn new() -> Self {
        Self::with_config(None)
    }

    fn with_config(config: Option<String>) -> Self {
        let root = std::env::temp_dir().join(format!("flr-contract-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        // Canonicalize so macOS /var→/private/var symlinks never confuse the
        // link-rejecting custody checks.
        let root = root.canonicalize().unwrap();
        let home = root.join("home");
        let stub_dir = root.join("stub");
        fs::create_dir_all(&stub_dir).unwrap();
        let text = config.unwrap_or_else(|| {
            format!(
                r#"[server]
name = "fixture-dispatcher"
version = "0.1.0"

[[context]]
attribute = "conversationId"
header = "x-fixture-conversation"
env = "CARGO_PKG_NAME"

{alpha}
{beta}
"#,
                alpha = service_block(
                    "alpha",
                    r#""fixture", "other-caller""#,
                    r#"control = ["fixture_cancel"]"#,
                    &[
                        tool("fixture_echo", true),
                        tool("fixture_hold", false),
                        tool("fixture_cancel", true),
                    ]
                    .concat(),
                ),
                beta = service_block("beta", r#""other-caller""#, "", &tool("beta_echo", false),),
            )
        });
        let config = root.join("services.toml");
        fs::write(
            &config,
            text.replace("{stub-dir}", stub_dir.to_str().unwrap()),
        )
        .unwrap();
        Self {
            root,
            home,
            stub_dir,
            config,
        }
    }

    fn service(&self, args: &[&str]) -> std::process::Output {
        Command::new(FLR)
            .args(args)
            .arg("--home")
            .arg(&self.home)
            .output()
            .unwrap()
    }

    fn lifecycle(&self, action: &str) -> Value {
        let mut args = vec!["service", action];
        if matches!(action, "start" | "reload") {
            args.extend(["--config", self.config.to_str().unwrap()]);
        }
        let output = self.service(&args);
        assert!(
            output.status.success(),
            "service {action} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn connector(&self, caller: &str) -> Child {
        Command::new(FLR)
            .args(["connector", "--caller", caller])
            .arg("--home")
            .arg(&self.home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let mut command = if self.home.join("fixture-listener.json").exists() {
            let mut command = self.embedded();
            command.args(["service", "stop"]);
            command
        } else {
            let mut command = Command::new(FLR);
            command.args(["service", "stop", "--home"]).arg(&self.home);
            command
        };
        let _ = command.stdout(Stdio::null()).stderr(Stdio::null()).status();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn exchange(input: &mut impl Write, output: &mut impl BufRead, value: Value) -> Value {
    writeln!(input, "{value}").unwrap();
    input.flush().unwrap();
    let mut line = String::new();
    assert!(output.read_line(&mut line).unwrap() > 0);
    serde_json::from_str(&line).unwrap()
}

fn initialize(input: &mut impl Write, output: &mut impl BufRead) -> Value {
    exchange(
        input,
        output,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}),
    )
}

fn wait_for(path: &Path, what: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !path.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "fixture did not produce {what}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

impl Fixture {
    fn embedded(&self) -> Command {
        let mut command = Command::new(STUB);
        command.args(["--embedded", "--home"]).arg(&self.home);
        command
    }

    fn embedded_status(&self, action: &str) -> Value {
        let out = self.embedded().args(["service", action]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
}

#[test]
fn standalone_approval_is_checked_before_serve_start_and_reload() {
    use sha2::{Digest, Sha256};
    let fixture = Fixture::new();
    let config = fixture.config.to_str().unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(fs::read(FLR).unwrap()));
    let wrong = format!("sha256:{}", "0".repeat(64));
    for args in [
        vec!["serve", "--config", config, "--approved-digest", &wrong],
        vec![
            "service",
            "start",
            "--config",
            config,
            "--approved-digest",
            &wrong,
        ],
    ] {
        let refused = fixture.service(&args);
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("mcp_payload_not_approved"));
        assert!(!fixture.home.join("discovery.json").exists());
    }
    for args in [
        vec!["serve", "--config", config, "--approved-digest"],
        vec!["serve", "--config", config, "--approved-digest", ""],
        vec![
            "serve",
            "--config",
            config,
            "--approved-digest",
            &digest,
            "--approved-digest",
            &wrong,
        ],
        vec!["service", "stop", "--approved-digest", &digest],
    ] {
        assert!(!fixture.service(&args).status.success());
    }
    let started = fixture.service(&[
        "service",
        "start",
        "--config",
        config,
        "--approved-digest",
        &digest,
    ]);
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let discovery = fixture.home.join("discovery.json");
    let before = fs::read(&discovery).unwrap();
    let refused = fixture.service(&[
        "service",
        "reload",
        "--config",
        config,
        "--approved-digest",
        &wrong,
    ]);
    assert!(!refused.status.success());
    assert!(fs::read(discovery).unwrap() == before);
    assert_eq!(fixture.lifecycle("status")["state"], "running");
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

#[test]
fn embedded_lifecycle_uses_the_selected_approval_and_proven_endpoint() {
    let fixture = Fixture::new();
    let stopped = json!({"ok":true,"status":"stopped","endpoint":null});
    assert_eq!(fixture.embedded_status("status"), stopped);
    assert!(!fixture.home.exists());
    for action in ["serve", "start"] {
        let refused = fixture
            .embedded()
            .args(["service", action])
            .args(["--approved-digest", "not-the-approved-digest"])
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert_eq!(
            String::from_utf8(refused.stderr).unwrap().trim(),
            "mcp_payload_not_approved"
        );
        assert!(!fixture.home.join("fixture-listener.json").exists());
    }
    let started = fixture.embedded_status("start");
    assert_eq!(started["ok"], true);
    assert_eq!(started["status"], "running");
    assert!(fixture.home.join("fixture-listener.json").exists());
    assert!(!fixture.home.join("discovery.json").exists());
    assert!(
        started["endpoint"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1:")
    );
    assert_eq!(fixture.embedded_status("status"), started);
    assert_eq!(fixture.embedded_status("start"), started);
    let refused = fixture
        .embedded()
        .args(["service", "reload", "--approved-digest", "wrong"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert_eq!(fixture.embedded_status("status"), started);
    assert_eq!(fixture.embedded_status("stop"), stopped);
    assert_eq!(fixture.embedded_status("status"), stopped);
    assert!(!fixture.home.join("fixture-listener.json").exists());
}

#[test]
fn embedded_connector_uses_host_options_context_and_never_replays_a_lost_effect() {
    let fixture = Fixture::new();
    fixture.embedded_status("start");
    let absent = fixture.embedded().output().unwrap();
    assert!(!absent.status.success());
    assert!(absent.stdout.is_empty());
    let diagnostic = String::from_utf8(absent.stderr).unwrap();
    assert!(diagnostic.starts_with("fixture-bridge: "));
    assert!(diagnostic.contains("--caller"));
    let mut child = fixture
        .embedded()
        .args(["--caller", "seat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let init = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2030-01-01","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}),
    );
    assert_eq!(init["result"]["protocolVersion"], "2030-01-01");
    let call = |id, name: &str| json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":{}}});
    let lost = exchange(&mut input, &mut output, call(2, "apply"));
    assert_eq!(lost["error"]["data"]["reasonCode"], "mcp_outcome_unknown");
    assert_eq!(lost["error"]["data"]["requestMayHaveExecuted"], true);
    assert_eq!(lost["error"]["data"]["retryable"], false);
    let observed = exchange(&mut input, &mut output, call(3, "control"));
    assert_eq!(
        observed["result"]["structuredContent"],
        json!({"count":1,"authenticated":true,"id":"seat","attrs":{"tag":env!("CARGO_PKG_NAME")}})
    );
    drop(input);
    assert!(child.wait().unwrap().success());
    assert_eq!(fixture.embedded_status("stop")["status"], "stopped");
}

#[test]
fn jsonrpc_native_backend_uses_declared_methods_parameters_and_result_pointer() {
    let tools = [
        ("direct", "fixture.direct", ""),
        (
            "wrapped",
            "fixture.wrapped",
            "invoke = [\"run\", \"{request}\"]\nresult_pointer = \"/result/json\"",
        ),
        ("uncertain", "fixture.wrong_id", ""),
    ]
    .into_iter()
    .map(|(name, method, options)| {
        let service = service_block(name, "\"fixture\"", "", &tool(name, true));
        service.replace("flr.stdio.v1", "jsonrpc.stdio.v2").replace(
            "invoke = [\"echo\", \"{request}\"]",
            &format!("method = \"{method}\"\n{options}"),
        )
    })
    .collect::<String>();
    let fixture = Fixture::with_config(Some(tools));
    fixture.lifecycle("start");
    let mut child = fixture.connector("fixture");
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    initialize(&mut input, &mut output);
    let mut call = |id, name: &str| {
        exchange(&mut input,&mut output,
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":{"text":"hello"}}}))["result"]["structuredContent"].clone()
    };
    let envelope = |name: &str| json!({"name":name,"arguments":{"text":"hello"},"caller":{"providerId":"fixture"}});
    assert_eq!(
        call(2, "direct"),
        json!({"json":{"jsonrpc":"2.0","id":"1","method":"fixture.direct","params":envelope("direct")}})
    );
    let wrapped = call(3, "wrapped");
    assert_eq!(wrapped["method"], "fixture.wrapped");
    assert_eq!(wrapped["params"]["args"][0], "run");
    assert_eq!(
        serde_json::from_str::<Value>(wrapped["params"]["args"][1].as_str().unwrap()).unwrap(),
        envelope("wrapped")
    );
    let refused = call(4, "uncertain");
    assert_eq!(refused["reasonCode"], "mcp_outcome_unknown");
    assert_eq!(refused["retryable"], false);
    drop(input);
    assert!(child.wait().unwrap().success());
}

fn sync_service(rpc: bool, source: &str) -> String {
    let backend = if rpc {
        r#"protocol = "jsonrpc.stdio.v2"
method = "fixture.invoke"
result_pointer = "/result/json""#
    } else {
        r#"protocol = "flr.stdio.v1"
invoke = ["echo", "{request}"]"#
    };
    format!(
        r#"[[service]]
name = "synced"
callers = ["fixture"]
[service.backend]
program = "{STUB}"
args = ["--stub-dir", "{{stub-dir}}", "--marker", "sync"]
env = {{ CARGO_PKG_VERSION = "overridden" }}
{backend}
[service.catalog]
{source}
"#
    )
}

fn catalog_document(name: &str) -> Value {
    let schema = json!({"type":"object","additionalProperties":false,
                        "properties":{"text":{"type":"string"}},"required":["text"]});
    json!({"schema":"flr.catalog.v1","tools":[
        {"name":name,"description":"synthetic quartz","inputSchema":schema,"effect":false},
        {"name":"fixture_drop","inputSchema":schema,"effect":true,"control":true},
    ]})
}

fn exercise_catalog_sync(rpc: bool) {
    let config = |wrapped| {
        let source = match (rpc, wrapped) {
            (true, true) => {
                "method='fixture.discover'\nparams={wrapped=true}\ncatalog_pointer='/data'"
            }
            (true, false) => "method='fixture.discover'",
            (false, true) => {
                "args=['--catalog-stdin','{stub-dir}']\nstdin='{\"wrapped\":true}'\ncatalog_pointer='/data'"
            }
            (false, false) => "args=['--catalog','{stub-dir}']",
        };
        let service = sync_service(rpc, source);
        let service = if rpc {
            service
        } else {
            service.replace(
                "[service.backend]",
                "control=['fixture_drop']\n[service.backend]",
            ) + &tool("local", false)
        };
        format!("[server]\nprojection='top_k'\ntop_k=1\n{service}")
    };
    let fixture = Fixture::with_config(Some(config(true)));
    let path = fixture.stub_dir.join("catalog.json");
    fs::write(&path, catalog_document("first").to_string()).unwrap();
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let policy: Value =
        serde_json::from_slice(&fs::read(fixture.home.join("discovery.json")).unwrap()).unwrap();
    assert_eq!(policy["effectTools"], json!(["fixture_drop"]));
    assert_eq!(policy["controlTools"], json!(["fixture_drop"]));
    let mut child = fixture.connector("fixture");
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    initialize(&mut input, &mut output);
    let mut request = |id, method: &str, params: Value| {
        exchange(
            &mut input,
            &mut output,
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
        )
    };
    let full = request(2, "tools/list", json!({}));
    let names = full["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        if rpc {
            vec!["first", "fixture_drop"]
        } else {
            vec!["local", "first", "fixture_drop"]
        }
    );
    let ranked = request(3, "tools/search", json!({"query":"quartz"}));
    assert_eq!(ranked["result"]["tools"][0]["name"], "first");
    let projected = request(4, "tools/list", json!({"query":"quartz"}));
    assert_eq!(projected["result"]["projection"]["limit"], 1);
    assert_eq!(
        projected["result"]["tools"][0]["inputSchema"],
        catalog_document("first")["tools"][0]["inputSchema"]
    );
    let call = |name: &str| json!({"name":name,"arguments":{"text":"hello"}});
    let called = request(5, "tools/call", call("first"));
    let payload = &called["result"]["structuredContent"];
    let envelope = if rpc {
        assert_eq!(payload["method"], "fixture.invoke");
        &payload["params"]
    } else {
        &payload["request"]
    };
    assert_eq!(
        envelope,
        &json!({"name":"first","arguments":{"text":"hello"},"caller":{"providerId":"fixture"}})
    );
    let lost = request(6, "tools/call", call("fixture_drop"));
    let failure = &lost["result"]["structuredContent"];
    assert_eq!(failure["reasonCode"], "mcp_outcome_unknown");
    assert_eq!(failure["requestMayHaveExecuted"], true);
    assert_eq!(failure["retryable"], false);
    assert_eq!(
        fs::read_to_string(fixture.stub_dir.join("drops")).unwrap(),
        "once\n"
    );

    fs::write(&path, catalog_document("second").to_string()).unwrap();
    fs::write(
        &fixture.config,
        config(false).replace("{stub-dir}", fixture.stub_dir.to_str().unwrap()),
    )
    .unwrap();
    assert_eq!(
        request(7, "tools/search", json!({"query":"quartz"}))["result"]["tools"][0]["name"],
        "first"
    );
    assert_eq!(fixture.lifecycle("reload")["state"], "running");
    assert_eq!(
        request(8, "tools/search", json!({"query":"quartz"}))["result"]["tools"][0]["name"],
        "second"
    );
    assert!(
        request(9, "tools/call", call("first"))
            .get("error")
            .is_some()
    );
    assert_eq!(
        request(10, "tools/call", call("second"))["result"]["isError"],
        false
    );
    assert_eq!(
        fs::read_to_string(fixture.stub_dir.join("discoveries")).unwrap(),
        "once\nonce\n"
    );
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[test]
fn example_preset_serves_its_declared_tools_and_caller_scope() {
    let config = include_str!("../presets/example.toml").replace(
        "program = \"example-backend\"",
        &format!("program = {STUB:?}"),
    );
    let fixture = Fixture::with_config(Some(config));
    fixture.lifecycle("start");
    let policy: Value =
        serde_json::from_slice(&fs::read(fixture.home.join("discovery.json")).unwrap()).unwrap();
    assert_eq!(policy["effectTools"], json!(["item_apply", "item_cancel"]));
    assert_eq!(policy["controlTools"], json!(["item_cancel"]));
    let mut child = Command::new(FLR)
        .args(["connector", "--caller", "caller-a"])
        .arg("--home")
        .arg(&fixture.home)
        .env("EXAMPLE_SCOPE", "sample")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    initialize(&mut input, &mut output);
    let list = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    );
    let names = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        ["item_list", "item_inspect", "item_apply", "item_cancel"]
    );
    for (id, (name, arguments)) in [
        ("item_list", json!({})),
        ("item_inspect", json!({"id":"one"})),
        ("item_apply", json!({"id":"one","value":"sample"})),
        ("item_cancel", json!({"operationId":"two"})),
    ]
    .into_iter()
    .enumerate()
    {
        let reply = exchange(
            &mut input,
            &mut output,
            json!({"jsonrpc":"2.0","id":id+3,"method":"tools/call","params":{"name":name,"arguments":arguments}}),
        );
        assert_eq!(
            reply["result"]["structuredContent"]["request"],
            json!({"name":name,"arguments":arguments,"caller":{"providerId":"caller-a","scope":"sample"}})
        );
    }
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[test]
fn cli_catalog_sync_rebuilds_the_snapshot_on_reload() {
    exercise_catalog_sync(false);
}

#[test]
fn jsonrpc_catalog_sync_rebuilds_the_snapshot_on_reload() {
    exercise_catalog_sync(true);
}

#[test]
fn large_structured_replies_fit_until_the_encoded_frame_exceeds_the_limit() {
    let fixture = Fixture::with_config(Some(sync_service(true, "method='fixture.discover'")));
    fs::write(
        fixture.stub_dir.join("catalog.json"),
        catalog_document("sample").to_string(),
    )
    .unwrap();
    fixture.lifecycle("start");
    let mut child = fixture.connector("fixture");
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    initialize(&mut input, &mut output);
    let mut call = |id, text: &str| {
        exchange(
            &mut input,
            &mut output,
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
               "params":{"name":"sample","arguments":{"text":text}}}),
        )
    };

    // Both representations travel in the same MCP frame.
    let text = "x".repeat(36 * 1024);
    let reply = call(2, &text);
    let result = &reply["result"];
    assert_eq!(result["isError"], false);
    assert_eq!(
        result["structuredContent"]["params"]["arguments"]["text"],
        text
    );
    assert_eq!(
        serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
        result["structuredContent"]
    );
    let oversized = call(3, &"x".repeat(MAX_MCP_FRAME_BYTES / 2 + 1));
    assert_eq!(oversized["id"], 3);
    assert_eq!(
        oversized["error"]["data"]["reasonCode"],
        "mcp_result_too_large"
    );
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[test]
fn catalog_sync_refuses_invalid_sources_before_publishing() {
    let fixture = Fixture::new();
    let cli = sync_service(false, "args=['--catalog','{stub-dir}']");
    let rpc = sync_service(true, "method='fixture.discover'");
    let valid = catalog_document("item").to_string();
    let refuse = |config: &str, document: &str, reason: &str| {
        fs::write(
            &fixture.config,
            config.replace("{stub-dir}", fixture.stub_dir.to_str().unwrap()),
        )
        .unwrap();
        fs::write(fixture.stub_dir.join("catalog.json"), document).unwrap();
        let out = fixture.service(&["serve", "--config", fixture.config.to_str().unwrap()]);
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && error.contains(reason),
            "{reason}: {error}"
        );
        assert!(!fixture.home.join("discovery.json").exists());
    };
    refuse(&cli, "{", "flr_catalog_invalid");
    // The CLI fixture appends a newline. At that exact limit, one extra
    // byte, RPC framing or a merged static entry must each fail closed.
    let padding = "x".repeat(MAX_MCP_FRAME_BYTES - valid.len() - 1);
    let full = valid.replacen("quartz", &format!("quartz{padding}"), 1);
    assert_eq!(full.len() + 1, MAX_MCP_FRAME_BYTES);
    refuse(&cli, &format!("{full} "), "flr_catalog_too_large");
    refuse(&rpc, &full, "flr_catalog_too_large");
    let combined = format!("{cli}{}", tool("local", false));
    refuse(&combined, &full, "mcp_message_too_large");
    refuse(
        &cli,
        r#"{"schema":"flr.catalog.v1","tools":[]}"#,
        "flr_service_tools_empty",
    );
    refuse(
        &cli,
        &catalog_document("fixture_drop").to_string(),
        "flr_tool_name_collision",
    );
    refuse(
        &format!("{cli}{}", tool("item", false)),
        &valid,
        "flr_tool_name_collision",
    );
    let sibling = rpc.replace("name = \"synced\"", "name = \"sibling\"");
    refuse(
        &format!("{cli}{sibling}"),
        &valid,
        "flr_tool_name_collision",
    );
    refuse(
        &cli.replace(
            "[service.backend]",
            "control=['missing']\n[service.backend]",
        ),
        &valid,
        "flr_control_tool_undeclared",
    );
    let mut open = catalog_document("item");
    open["tools"][0]["inputSchema"]["additionalProperties"] = json!(true);
    refuse(&cli, &open.to_string(), "flr_tool_spec_invalid");
    open["tools"][0]["inputSchema"]
        .as_object_mut()
        .unwrap()
        .remove("additionalProperties");
    refuse(&rpc, &open.to_string(), "flr_tool_spec_invalid");
    refuse(
        &cli.replace("--catalog", "--catalog-fail"),
        &valid,
        "flr_catalog_exit_failed",
    );
    refuse(
        &rpc.replace("fixture.discover", "fixture.wrong_id"),
        &valid,
        "flr_rpc_invalid",
    );
    for source in [&cli, &rpc] {
        refuse(
            &format!("{source}catalog_pointer='/absent'\n"),
            &valid,
            "flr_catalog_pointer_missing",
        );
    }
    fs::write(fixture.stub_dir.join("stall"), "").unwrap();
    for source in [&cli, &rpc] {
        let start = std::time::Instant::now();
        refuse(
            &format!("{source}timeout_ms=100\n"),
            &valid,
            "flr_catalog_timeout",
        );
        assert!(start.elapsed() < Duration::from_secs(3));
    }
    assert_eq!(fixture.lifecycle("status")["state"], "stopped");
}

#[test]
fn union_catalog_per_caller_admission_and_caller_scope() {
    let fixture = Fixture::new();
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let mut connector = fixture.connector("fixture");
    let mut input = connector.stdin.take().unwrap();
    let mut output = BufReader::new(connector.stdout.take().unwrap());

    let initialized = initialize(&mut input, &mut output);
    assert_eq!(
        initialized["result"]["serverInfo"]["name"],
        "fixture-dispatcher"
    );

    // The union catalog: both registrations, in declaration order.
    let list = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    );
    assert_eq!(
        list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec![
            "fixture_echo",
            "fixture_hold",
            "fixture_cancel",
            "beta_echo"
        ]
    );

    // A routed call reaches the backend with the caller scope the context
    // channel declared: providerId plus the forwarded attribute, and the
    // child inherited the real environment.
    let called = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fixture_echo","arguments":{"text":"hi"}}}),
    );
    let request = &called["result"]["structuredContent"]["request"];
    assert_eq!(request["name"], "fixture_echo");
    assert_eq!(request["arguments"]["text"], "hi");
    assert_eq!(request["caller"]["providerId"], "fixture");
    assert_eq!(request["caller"]["conversationId"], env!("CARGO_PKG_NAME"));
    assert!(
        request["caller"].get("authenticated").is_none(),
        "the authenticated verdict never crosses the backend boundary"
    );
    assert_eq!(called["result"]["structuredContent"]["marker"], "alpha");
    assert_eq!(called["result"]["structuredContent"]["inherited"], true);
    assert_eq!(called["result"]["structuredContent"]["overridden"], true);

    // Per-registration admission: 'fixture' holds a seat but not on beta.
    let refused = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"beta_echo","arguments":{}}}),
    );
    assert_eq!(refused["result"]["isError"], true);
    assert_eq!(
        refused["result"]["structuredContent"]["reasonCode"],
        "remote_operation_not_allowed"
    );
    assert_eq!(refused["result"]["structuredContent"]["retryable"], false);

    // An undeclared tool name is a protocol error, never an admission error.
    let unknown = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"missing","arguments":{}}}),
    );
    assert_eq!(unknown["error"]["code"], -32601);

    // Closed schemas: an undeclared argument fails validation.
    let rejected = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"fixture_echo","arguments":{"unexpected":1}}}),
    );
    assert_eq!(rejected["error"]["code"], -32602);

    drop(input);
    assert!(connector.wait().unwrap().success());
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

#[test]
fn a_caller_calls_only_the_registrations_that_admit_it() {
    // Per-registration seats: 'other-caller' holds a seat on beta only, so the
    // alpha tool refuses it even though both appear in the union catalog.
    let fixture = Fixture::with_config(Some(format!(
        r#"[server]
name = "seated"
version = "0.1.0"

{alpha}
{beta}
"#,
        alpha = service_block("alpha", r#""fixture""#, "", &tool("alpha_tool", false)),
        beta = service_block("beta", r#""other-caller""#, "", &tool("beta_tool", false)),
    )));
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let mut connector = fixture.connector("other-caller");
    let mut input = connector.stdin.take().unwrap();
    let mut output = BufReader::new(connector.stdout.take().unwrap());
    initialize(&mut input, &mut output);
    let list = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    );
    assert_eq!(
        list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["alpha_tool", "beta_tool"]
    );
    let own = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"beta_tool","arguments":{}}}),
    );
    assert_eq!(
        own["result"]["structuredContent"]["request"]["name"],
        "beta_tool"
    );
    let refused = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"alpha_tool","arguments":{}}}),
    );
    assert_eq!(refused["result"]["isError"], true);
    assert_eq!(
        refused["result"]["structuredContent"]["reasonCode"],
        "remote_operation_not_allowed"
    );
    drop(input);
    assert!(connector.wait().unwrap().success());
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

#[test]
fn the_control_channel_bypasses_a_held_ordinary_call() {
    let fixture = Fixture::new();
    fixture.lifecycle("start");
    let mut connector = fixture.connector("fixture");
    let mut input = connector.stdin.take().unwrap();
    let mut output = BufReader::new(connector.stdout.take().unwrap());
    initialize(&mut input, &mut output);

    fs::write(fixture.stub_dir.join("hold"), "synthetic hold").unwrap();
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fixture_hold","arguments":{}}})
    )
    .unwrap();
    input.flush().unwrap();
    wait_for(
        &fixture.stub_dir.join("hold-started"),
        "the held call to start",
    );

    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fixture_cancel","arguments":{}}})
    )
    .unwrap();
    input.flush().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let responses = (0..2)
            .map(|_| {
                let mut line = String::new();
                output.read_line(&mut line).unwrap();
                serde_json::from_str::<Value>(&line).unwrap()
            })
            .collect::<Vec<_>>();
        send.send(responses).unwrap();
    });
    let responses = receive
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the control call must pass the held ordinary call");
    let cancel = responses.iter().find(|v| v["id"] == 3).unwrap();
    assert_eq!(
        cancel["result"]["structuredContent"]["request"]["name"],
        "fixture_cancel"
    );
    assert!(responses.iter().any(|v| v["id"] == 2));
    drop(input);
    assert!(connector.wait().unwrap().success());
}

#[test]
fn reload_renews_an_existing_connector_session() {
    let fixture = Fixture::new();
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let mut connector = fixture.connector("fixture");
    let mut input = connector.stdin.take().unwrap();
    let mut output = BufReader::new(connector.stdout.take().unwrap());
    initialize(&mut input, &mut output);
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");

    // A clean stop withdrew discovery: no frame was sent, so the outcome is a
    // plain retryable module-unavailable — never an uncertain execution.
    let unavailable = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"fixture_echo","arguments":{"text":"x"}}}),
    );
    assert_eq!(unavailable["id"], 30);
    assert_eq!(
        unavailable["error"]["data"]["reasonCode"],
        "mcp_module_unavailable"
    );
    assert_eq!(
        unavailable["error"]["data"]["requestMayHaveExecuted"],
        false
    );
    assert_eq!(unavailable["error"]["data"]["retryable"], true);

    // The same connector survives a reload: discovery changed, so it renews
    // the handshake on the next frame instead of dying.
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    assert_eq!(fixture.lifecycle("reload")["state"], "running");
    let call = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fixture_echo","arguments":{"text":"again"}}}),
    );
    assert_eq!(
        call["result"]["structuredContent"]["request"]["arguments"]["text"],
        "again"
    );
    drop(input);
    assert!(connector.wait().unwrap().success());
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

#[test]
fn stale_discovery_after_an_owned_service_crash_marks_outcomes_and_stops() {
    let fixture = Fixture::new();
    let mut service = Command::new(FLR)
        .args(["serve", "--config", fixture.config.to_str().unwrap()])
        .arg("--home")
        .arg(&fixture.home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if fixture.lifecycle("status")["state"] == "running" {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "synthetic service did not start"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }

    // A hard kill leaves stale discovery: the connector still reads it, but
    // the generation proof fails before the request ever crosses — a dead
    // or substituted peer sees no Bearer and no payload. Nothing was sent,
    // so every verdict is the clearly-not-executed, retryable one — even
    // for an effect tool, which is never resent automatically.
    let mut connector = fixture.connector("fixture");
    let mut input = connector.stdin.take().unwrap();
    let mut output = BufReader::new(connector.stdout.take().unwrap());
    initialize(&mut input, &mut output);
    service.kill().unwrap();
    service.wait().unwrap();

    for (id, tool) in [(2, "fixture_echo"), (3, "fixture_hold")] {
        let refused = exchange(
            &mut input,
            &mut output,
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool,"arguments":{}}}),
        );
        assert_eq!(
            refused["error"]["data"]["reasonCode"],
            "mcp_module_unavailable"
        );
        assert_eq!(refused["error"]["data"]["requestMayHaveExecuted"], false);
        assert_eq!(refused["error"]["data"]["retryable"], true);
    }

    // The stale lease must not block lifecycle custody: stop recognizes the
    // dead owner and withdraws the publication.
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
    assert!(!fixture.home.join("discovery.json").exists());
    drop(input);
    let _ = connector.wait();
}

#[test]
fn tools_search_projects_a_relevant_subset_over_the_connector() {
    // A catalog large enough that a cold caller would not want to list it
    // all, with one intent-bearing tool among synthetic inventory noise.
    let mut tools = String::new();
    tools.push_str(&described_tool(
        "fixture_collection_delete",
        "Delete a collection and all of its items",
        true,
    ));
    tools.push_str(&described_tool(
        "fixture_collection_list",
        "List every collection in the workspace",
        false,
    ));
    tools.push_str(&described_tool(
        "fixture_email_send",
        "Send an email message to a recipient",
        false,
    ));
    tools.push_str(&described_tool(
        "fixture_file_read",
        "Read a local file from disk",
        false,
    ));
    for number in 0..24 {
        tools.push_str(&described_tool(
            &format!("fixture_noise_{number:02}"),
            "Synthetic inventory bookkeeping operation",
            false,
        ));
    }
    let fixture = Fixture::with_config(Some(format!(
        r#"[server]
name = "searching"
version = "0.1.0"

{alpha}
"#,
        alpha = service_block("alpha", r#""fixture""#, "", &tools),
    )));
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let mut connector = fixture.connector("fixture");
    let mut input = connector.stdin.take().unwrap();
    let mut output = BufReader::new(connector.stdout.take().unwrap());
    initialize(&mut input, &mut output);

    let found = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/search","params":{"query":"delete a collection","limit":3}}),
    );
    assert_eq!(found["result"]["query"], "delete a collection");
    assert_eq!(found["result"]["limit"], 3);
    assert_eq!(
        found["result"]["tools"][0]["name"],
        "fixture_collection_delete"
    );
    assert_eq!(
        found["result"]["matches"][0]["name"],
        "fixture_collection_delete"
    );
    let returned = found["result"]["tools"].as_array().unwrap();
    assert!(returned.len() <= 3);
    assert_eq!(found["result"]["total"], 2);
    assert!(
        returned
            .iter()
            .all(|tool| tool["name"] != "fixture_email_send"),
        "the unrelated tool must not enter the projected subset"
    );

    // The projected entry is complete and callable through the same
    // connector, with the ordinary routing and admission rules.
    let called = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fixture_collection_delete","arguments":{"text":"x"}}}),
    );
    assert_eq!(
        called["result"]["structuredContent"]["request"]["name"],
        "fixture_collection_delete"
    );

    drop(input);
    assert!(connector.wait().unwrap().success());
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

#[test]
fn top_k_projection_cuts_the_listed_schema_volume_with_100_plus_tools() {
    // 108 declared tools: five collection-matching operations, two other
    // intent tools and a field of 101 inventory noise. The full catalog is
    // the context cost a cold caller would otherwise pay; the projected list
    // must carry only the relevant schemas while every catalog entry stays
    // callable.
    let mut tools = String::new();
    for (name, description) in [
        (
            "fixture_collection_delete",
            "Delete a collection and all of its items",
        ),
        (
            "fixture_collection_list",
            "List every collection in the workspace",
        ),
        (
            "fixture_collection_archive",
            "Archive a collection for later retrieval",
        ),
        ("fixture_collection_export", "Export a collection summary"),
        (
            "fixture_collection_pin",
            "Pin a collection to the top of the workspace",
        ),
        ("fixture_email_send", "Send an email message to a recipient"),
        ("fixture_file_read", "Read a local file from disk"),
    ] {
        tools.push_str(&described_tool(name, description, false));
    }
    for number in 0..101 {
        tools.push_str(&described_tool(
            &format!("fixture_inventory_{number:03}"),
            "Synthetic inventory bookkeeping operation for unrelated records",
            false,
        ));
    }
    let fixture = Fixture::with_config(Some(format!(
        r#"[server]
name = "projecting"
version = "0.1.0"
projection = "top_k"
top_k = 5

{alpha}
"#,
        alpha = service_block("alpha", r#""fixture""#, "", &tools),
    )));
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let mut connector = fixture.connector("fixture");
    let mut input = connector.stdin.take().unwrap();
    let mut output = BufReader::new(connector.stdout.take().unwrap());
    let initialized = initialize(&mut input, &mut output);
    assert_eq!(
        initialized["result"]["capabilities"]["tools"]["projection"]["mode"],
        "top_k"
    );
    assert_eq!(
        initialized["result"]["capabilities"]["tools"]["projection"]["limit"],
        5
    );

    // The compatibility switch: no query still returns every declared tool.
    let full = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    );
    assert_eq!(full["result"]["tools"].as_array().unwrap().len(), 108);

    let projected = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list",
               "params":{"query":"delete a collection","limit":5}}),
    );
    let returned = projected["result"]["tools"].as_array().unwrap();
    assert_eq!(
        returned.len(),
        5,
        "the configured top_k must bound the projected schemas"
    );
    assert_eq!(returned[0]["name"], "fixture_collection_delete");
    assert!(
        returned
            .iter()
            .all(|tool| tool["name"] != "fixture_email_send"),
        "unrelated tools must not enter the projected schemas"
    );
    assert_eq!(projected["result"]["projection"]["mode"], "top_k");
    assert_eq!(projected["result"]["projection"]["total"], 5);
    assert_eq!(projected["result"]["projection"]["catalogSize"], 108);
    assert_eq!(projected["result"]["projection"]["semanticRerank"], true);

    // Raw serialized bytes are a stable proxy for the context the caller
    // must carry: a 5-of-108 projection must be dramatically smaller than
    // the full list, not merely a little shorter.
    let full_bytes = serde_json::to_vec(&full["result"]).unwrap().len();
    let projected_bytes = serde_json::to_vec(&projected["result"]).unwrap().len();
    assert!(
        projected_bytes * 5 < full_bytes,
        "projection must cut the listed schema volume by more than 5x: \
         full={full_bytes} projected={projected_bytes}"
    );

    // The projected entry executes normally through the same connector, and
    // an entry omitted from the projection remains callable.
    for (id, name) in [
        (4_i64, "fixture_collection_delete"),
        (5_i64, "fixture_inventory_000"),
    ] {
        let called = exchange(
            &mut input,
            &mut output,
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
                   "params":{"name":name,"arguments":{"text":"x"}}}),
        );
        assert_eq!(
            called["result"]["structuredContent"]["request"]["name"], name,
            "a catalog entry must stay callable regardless of projection"
        );
    }

    drop(input);
    assert!(connector.wait().unwrap().success());
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

#[test]
fn colliding_tool_names_fail_closed_on_every_serving_path() {
    // Two upstreams declaring the same tool name is ambiguous routing, so
    // every serving path refuses it — never first-come-wins — and the
    // refusal happens before the boundary opens: nothing is published and
    // the service slot stays free.
    let fixture = Fixture::with_config(Some(format!(
        "{}\n{}\n{}",
        service_block("alpha", r#""fixture""#, "", &tool("shared_tool", false)),
        service_block("beta", r#""fixture""#, "", &tool("shared_tool", false)),
        service_block("gamma", r#""fixture""#, "", &tool("gamma_tool", false)),
    )));
    let output = fixture.service(&["serve", "--config", fixture.config.to_str().unwrap()]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("flr_tool_name_collision"),
        "unexpected refusal: {stderr}"
    );
    // A clean third tool cannot rescue the set, and no partial catalog ever
    // went up: no discovery, no listener, lifecycle still reports stopped.
    assert!(!fixture.home.join("discovery.json").exists());
    assert_eq!(fixture.lifecycle("status")["state"], "stopped");

    // The detached path refuses identically — the spawn fails fast and the
    // same nothing-published state holds.
    let output = fixture.service(&[
        "service",
        "start",
        "--config",
        fixture.config.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("mcp_start_failed"),
        "unexpected refusal: {stderr}"
    );
    assert!(!fixture.home.join("discovery.json").exists());
    assert_eq!(fixture.lifecycle("status")["state"], "stopped");

    // The collision check binds inside one registration too: a catalog that
    // names a tool twice is refused exactly like a cross-upstream collision.
    let duplicate = fixture.root.join("duplicate.toml");
    fs::write(
        &duplicate,
        format!(
            "[server]\nname = \"dups\"\nversion = \"1\"\n\n{}",
            service_block(
                "alpha",
                r#""fixture""#,
                "",
                &[tool("dup_tool", false), tool("dup_tool", false)].concat(),
            )
        ),
    )
    .unwrap();
    let output = fixture.service(&["serve", "--config", duplicate.to_str().unwrap()]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("flr_tool_name_collision"),
        "unexpected refusal: {stderr}"
    );
}

#[test]
fn an_unadmitted_caller_is_refused_before_any_frame() {
    let fixture = Fixture::new();
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let output = Command::new(FLR)
        .args(["connector", "--caller", "outsider"])
        .arg("--home")
        .arg(&fixture.home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not an admitted caller"), "{stderr}");
    assert!(stderr.contains("other-caller"), "{stderr}");
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

#[test]
fn an_effect_call_lost_after_the_backend_read_reports_outcome_unknown() {
    // The stub backend reads the framed request and exits without replying:
    // the request line left the dispatcher, so the effect call's outcome is
    // unknown and must be reported without any retry invitation.
    let fixture = Fixture::with_config(Some(format!(
        r#"[server]
name = "dropping"
version = "0.1.0"

{alpha}
"#,
        alpha = service_block(
            "alpha",
            r#""fixture""#,
            "",
            &[tool("fixture_drop", true), tool("fixture_echo", false)].concat(),
        ),
    )));
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let mut connector = fixture.connector("fixture");
    let mut input = connector.stdin.take().unwrap();
    let mut output = BufReader::new(connector.stdout.take().unwrap());
    initialize(&mut input, &mut output);

    let lost = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fixture_drop","arguments":{"text":"x"}}}),
    );
    // A successful JSON-RPC reply carrying the structured outcome-unknown
    // tool error: the backend read the request line, then died.
    assert_eq!(lost["result"]["isError"], true);
    let payload = &lost["result"]["structuredContent"];
    assert_eq!(payload["reasonCode"], "mcp_outcome_unknown");
    assert_eq!(payload["requestMayHaveExecuted"], true);
    assert_eq!(payload["retryable"], false);
    assert_eq!(payload["recovery"], "reconcile_before_retry");

    // The service stays healthy: the desynced session was dropped and the
    // next call spawns a fresh child session.
    let again = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fixture_echo","arguments":{"text":"still-here"}}}),
    );
    assert_eq!(
        again["result"]["structuredContent"]["request"]["arguments"]["text"],
        "still-here"
    );
    drop(input);
    assert!(connector.wait().unwrap().success());
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

/// One raw HTTP request against the published endpoint — the loopback
/// boundary answers and closes (`connection: close`).
fn raw_request(
    method: &str,
    address: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, BTreeMap<String, String>) {
    let mut request = format!("{method} {path} HTTP/1.1\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str(&format!("content-length: {}\r\n\r\n{body}", body.len()));
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, _) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .expect("a status line");
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    (status, headers)
}

/// One raw POST against `/mcp` — the shape the admission proofs all share.
fn raw_post(
    address: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, BTreeMap<String, String>) {
    raw_request("POST", address, "/mcp", headers, body)
}

#[test]
fn the_loopback_boundary_enforces_its_admission_contract() {
    // The published endpoint's admission contract, exercised with raw HTTP:
    // every check the boundary promises runs before session or tool state.
    let fixture = Fixture::new();
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let document: Value =
        serde_json::from_str(&fs::read_to_string(fixture.home.join("discovery.json")).unwrap())
            .unwrap();
    let endpoint = document["endpoint"].as_str().unwrap();
    let address = endpoint
        .strip_prefix("http://")
        .and_then(|rest| rest.strip_suffix("/mcp"))
        .expect("a numeric loopback endpoint");
    let token = document["tokens"]["fixture"].as_str().unwrap();
    let other_token = document["tokens"]["other-caller"].as_str().unwrap();
    let bearer = |token: &str| format!("Bearer {token}");
    let initialize_body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"raw\",\"version\":\"1\"}}}";
    let list_body = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}";
    let json = ("content-type", "application/json");
    let revision = ("mcp-protocol-version", "2025-06-18");
    let bearer_header = bearer(token);
    let authorization = ("authorization", bearer_header.as_str());

    // Exact Host: absent, or anything but the numeric loopback address.
    let (status, _) = raw_post(address, &[authorization, json, revision], initialize_body);
    assert_eq!(status, 400, "a missing Host must be refused");
    for wrong in ["localhost", "127.0.0.1", "example.com"] {
        let host = ("host", wrong);
        let (status, _) = raw_post(
            address,
            &[host, authorization, json, revision],
            initialize_body,
        );
        assert_eq!(status, 400, "Host '{wrong}' must be refused");
    }
    let host = ("host", address);

    // Any Origin header is a browser request — refused even with a bearer.
    let (status, _) = raw_post(
        address,
        &[
            host,
            ("origin", "http://attacker.example"),
            authorization,
            json,
            revision,
        ],
        initialize_body,
    );
    assert_eq!(status, 400, "an Origin must be refused");

    // Bearer identity: absent and wrong both fail before any route logic.
    let (status, _) = raw_post(address, &[host, json, revision], initialize_body);
    assert_eq!(status, 401, "a missing bearer must be refused");
    let (status, _) = raw_post(
        address,
        &[host, ("authorization", "Bearer deadbeef"), json, revision],
        initialize_body,
    );
    assert_eq!(status, 401, "a wrong bearer must be refused");

    // An unsupported mcp-protocol-version is refused before session logic.
    let (status, _) = raw_post(
        address,
        &[
            host,
            authorization,
            json,
            ("mcp-protocol-version", "1999-01-01"),
        ],
        initialize_body,
    );
    assert_eq!(status, 400, "an unsupported revision must be refused");

    // The well-formed handshake is admitted and mints a session.
    let (status, headers) = raw_post(
        address,
        &[host, authorization, json, revision],
        initialize_body,
    );
    assert_eq!(status, 200, "the handshake must succeed");
    let session = headers["mcp-session-id"].as_str();

    // A session id is caller-bound: another admitted caller holding it is
    // still a 404, and an invented id is equally foreign.
    let other_bearer = bearer(other_token);
    let other_authorization = ("authorization", other_bearer.as_str());
    let session_header = ("mcp-session-id", session);
    let (status, _) = raw_post(
        address,
        &[host, other_authorization, json, revision, session_header],
        list_body,
    );
    assert_eq!(status, 404, "a foreign session id must be refused");
    let (status, _) = raw_post(
        address,
        &[
            host,
            authorization,
            json,
            revision,
            ("mcp-session-id", "f".repeat(32).as_str()),
        ],
        list_body,
    );
    assert_eq!(status, 404, "an unknown session id must be refused");

    // A well-formed POST on the admitted session is served.
    let (status, _) = raw_post(
        address,
        &[host, authorization, json, revision, session_header],
        list_body,
    );
    assert_eq!(status, 200, "a session-bound call must succeed");
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

#[test]
fn look_alike_tools_on_peer_upstreams_route_to_their_own_backends() {
    // Namespace disambiguation is ownership routing: two upstreams may carry
    // identically-shaped tools under distinct names, and each call must reach
    // the backend its name's registration owns — proven by the per-backend
    // marker each stub child echoes back.
    let fixture = Fixture::with_config(Some(format!(
        r#"[server]
name = "routing"
version = "0.1.0"

{alpha}
{beta}
"#,
        alpha = marked_service_block(
            "alpha",
            r#""fixture""#,
            "",
            "alpha-owned",
            &described_tool("item_probe_alpha", "Inspect the item", false),
        ),
        beta = marked_service_block(
            "beta",
            r#""fixture""#,
            "",
            "beta-owned",
            &described_tool("item_probe_beta", "Inspect the item", false),
        ),
    )));
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let mut connector = fixture.connector("fixture");
    let mut input = connector.stdin.take().unwrap();
    let mut output = BufReader::new(connector.stdout.take().unwrap());
    initialize(&mut input, &mut output);

    let alpha = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"item_probe_alpha","arguments":{"text":"x"}}}),
    );
    assert_eq!(
        alpha["result"]["structuredContent"]["marker"],
        "alpha-owned"
    );
    assert_eq!(
        alpha["result"]["structuredContent"]["request"]["name"],
        "item_probe_alpha"
    );

    let beta = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"item_probe_beta","arguments":{"text":"y"}}}),
    );
    assert_eq!(beta["result"]["structuredContent"]["marker"], "beta-owned");
    assert_eq!(
        beta["result"]["structuredContent"]["request"]["name"],
        "item_probe_beta"
    );
    drop(input);
    assert!(connector.wait().unwrap().success());
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

#[test]
fn bearer_auth_fails_closed_on_every_loopback_route() {
    // Authentication precedes routing everywhere: no loopback surface —
    // health, session close, control, or an unknown path — runs any route
    // logic for a request that has not proven a bearer identity.
    let fixture = Fixture::new();
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let read_discovery = |fixture: &Fixture| -> Value {
        serde_json::from_str(&fs::read_to_string(fixture.home.join("discovery.json")).unwrap())
            .unwrap()
    };
    let document = read_discovery(&fixture);
    let endpoint = document["endpoint"].as_str().unwrap();
    let address = endpoint
        .strip_prefix("http://")
        .and_then(|rest| rest.strip_suffix("/mcp"))
        .expect("a numeric loopback endpoint");
    let token = document["tokens"]["fixture"].as_str().unwrap();
    let host = ("host", address);
    let json = ("content-type", "application/json");
    let revision = ("mcp-protocol-version", "2025-06-18");
    let initialize_body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"raw\",\"version\":\"1\"}}}";

    // Every surface refuses a missing bearer before its route logic runs.
    let foreign_session = "f".repeat(32);
    let session_header = ("mcp-session-id", foreign_session.as_str());
    for (method, path, headers, what) in [
        ("GET", "/health", vec![host], "health"),
        (
            "DELETE",
            "/mcp",
            vec![host, session_header],
            "session close",
        ),
        ("POST", "/control/stop", vec![host], "control stop"),
        (
            "POST",
            "/elsewhere",
            vec![host, json, revision],
            "unknown path",
        ),
    ] {
        let (status, _) = raw_request(method, address, path, &headers, "");
        assert_eq!(status, 401, "{what} without a bearer must be refused");
    }

    // A present but malformed authorization header is equally refused: raw
    // token, empty value, wrong scheme, lowercase scheme, scheme alone.
    for header in [
        token.to_owned(),
        String::new(),
        format!("Token {token}"),
        format!("bearer {token}"),
        "Bearer".to_owned(),
    ] {
        let authorization = ("authorization", header.as_str());
        let (status, _) = raw_post(
            address,
            &[host, authorization, json, revision],
            initialize_body,
        );
        assert_eq!(status, 401, "authorization '{header}' must be refused");
    }

    // A caller bearer is not the control credential: the stop route refuses
    // it exactly like a wrong token, and the service stays up.
    let bearer = format!("Bearer {token}");
    let authorization = ("authorization", bearer.as_str());
    let (status, _) = raw_request("POST", address, "/control/stop", &[host, authorization], "");
    assert_eq!(status, 401, "a caller token is not the control token");

    // With a valid bearer the route logic does run: an unknown path is a
    // routing refusal (404), and session close reaches the session route.
    let (status, _) = raw_request(
        "POST",
        address,
        "/elsewhere",
        &[host, authorization, json, revision],
        initialize_body,
    );
    assert_eq!(status, 404, "an authenticated unknown path is a 404");
    let (status, _) = raw_request(
        "DELETE",
        address,
        "/mcp",
        &[host, authorization, session_header, revision],
        "",
    );
    assert_eq!(status, 404, "an authenticated close reaches the route");

    // Bearer credentials are per-generation: a restart mints fresh tokens,
    // and the previous generation's token fails closed on the new endpoint.
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let renewed = read_discovery(&fixture);
    let endpoint = renewed["endpoint"].as_str().unwrap();
    let address = endpoint
        .strip_prefix("http://")
        .and_then(|rest| rest.strip_suffix("/mcp"))
        .expect("a numeric loopback endpoint");
    let fresh_token = renewed["tokens"]["fixture"].as_str().unwrap();
    let host = ("host", address);
    let (status, _) = raw_post(
        address,
        &[host, authorization, json, revision],
        initialize_body,
    );
    assert_eq!(
        status, 401,
        "a previous generation's bearer must be refused"
    );
    let fresh_bearer = format!("Bearer {fresh_token}");
    let fresh_authorization = ("authorization", fresh_bearer.as_str());
    let (status, headers) = raw_post(
        address,
        &[host, fresh_authorization, json, revision],
        initialize_body,
    );
    assert_eq!(status, 200, "the current generation's bearer is admitted");
    assert!(headers.contains_key("mcp-session-id"));
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}

#[test]
fn a_stalled_backend_fault_stays_isolated_to_its_own_registration() {
    // A wedged upstream child cannot stall the dispatcher: peer
    // registrations answer on their own backends, and even the stalled
    // registration keeps serving on a fresh pooled session — the held call
    // alone waits until the control call releases it.
    let fixture = Fixture::with_config(Some(format!(
        r#"[server]
name = "isolation"
version = "0.1.0"

{alpha}
{beta}
"#,
        alpha = marked_service_block(
            "alpha",
            r#""fixture""#,
            r#"control = ["fixture_cancel"]"#,
            "alpha-owned",
            &[
                tool("fixture_echo", false),
                tool("fixture_hold", false),
                tool("fixture_cancel", true),
            ]
            .concat(),
        ),
        beta = marked_service_block(
            "beta",
            r#""fixture""#,
            "",
            "beta-owned",
            &tool("beta_echo", false)
        ),
    )));
    assert_eq!(fixture.lifecycle("start")["state"], "running");
    let mut connector = fixture.connector("fixture");
    let mut input = connector.stdin.take().unwrap();
    let mut output = BufReader::new(connector.stdout.take().unwrap());
    initialize(&mut input, &mut output);

    fs::write(fixture.stub_dir.join("hold"), "synthetic hold").unwrap();
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fixture_hold","arguments":{}}})
    )
    .unwrap();
    input.flush().unwrap();
    wait_for(
        &fixture.stub_dir.join("hold-started"),
        "the held call to start",
    );

    // While alpha's child is wedged: beta's backend answers on its own
    // marker, and alpha itself still answers on a fresh pooled session.
    let peer = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"beta_echo","arguments":{}}}),
    );
    assert_eq!(peer["result"]["structuredContent"]["marker"], "beta-owned");
    let own = exchange(
        &mut input,
        &mut output,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fixture_echo","arguments":{"text":"still-answering"}}}),
    );
    assert_eq!(own["result"]["structuredContent"]["marker"], "alpha-owned");
    assert_eq!(
        own["result"]["structuredContent"]["request"]["arguments"]["text"],
        "still-answering"
    );

    // The control-channel call releases the wedged child; both its reply
    // and the long-held ordinary call's reply then arrive.
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fixture_cancel","arguments":{}}})
    )
    .unwrap();
    input.flush().unwrap();
    let mut replies = Vec::new();
    while replies.len() < 2 {
        let mut line = String::new();
        assert!(output.read_line(&mut line).unwrap() > 0);
        replies.push(serde_json::from_str::<Value>(&line).unwrap());
    }
    let held = replies.iter().find(|value| value["id"] == 2).unwrap();
    assert_eq!(held["result"]["structuredContent"]["marker"], "alpha-owned");
    assert_eq!(
        held["result"]["structuredContent"]["request"]["name"],
        "fixture_hold"
    );
    let cancel = replies.iter().find(|value| value["id"] == 5).unwrap();
    assert_eq!(
        cancel["result"]["structuredContent"]["request"]["name"],
        "fixture_cancel"
    );
    drop(input);
    assert!(connector.wait().unwrap().success());
    assert_eq!(fixture.lifecycle("stop")["state"], "stopped");
}
