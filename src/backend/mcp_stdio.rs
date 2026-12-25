//! Standard MCP stdio subservice backend.
//!
//! A host may already own a standards-speaking MCP server. This backend
//! converts that subservice into the same controlled boundary every other
//! registration uses: discovery validates and closes the catalog before the
//! service starts, invocation forwards only `tools/call` plus its declared
//! arguments, and transport failures keep the registry's outcome semantics.
//! Caller authentication stays at the outer boundary; the subservice is not
//! given a second, spoofable identity channel.

use crate::McpApplicationError;
use crate::registry::{Registration, ToolHandler, ToolRequest, ToolSpec};
use crate::wire::{McpMessage, McpRequestId, McpResponse, decode_stdio_line, encode_stdio_line};
use anyhow::{Result, anyhow, ensure};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_MAX_FRAME_BYTES: usize = 1024 * 1024;
const DEFAULT_DISCOVERY_TIMEOUT_MS: u64 = 5_000;
const CHILD_EXIT_GRACE: Duration = Duration::from_secs(2);
const MAX_DISCOVERY_PAGES: usize = 64;
const MAX_DISCOVERED_TOOLS: usize = 1024;

/// Launch settings for one standard MCP stdio subservice. The child inherits
/// the real process environment; `env` only layers explicit overrides.
#[derive(Clone)]
pub struct McpStdioSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub max_frame_bytes: usize,
    /// Catalog discovery is startup work, not an accepted tool call, so it
    /// is bounded. Runtime calls keep the registry's no-deadline discipline.
    pub discovery_timeout_ms: u64,
    pub client_name: String,
    pub client_version: String,
}

impl McpStdioSpec {
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Result<Self> {
        let spec = Self {
            program: program.into(),
            args,
            env: BTreeMap::new(),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            discovery_timeout_ms: DEFAULT_DISCOVERY_TIMEOUT_MS,
            client_name: "fairliny-registrar".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
        };
        spec.validate()?;
        Ok(spec)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            !self.program.is_empty()
                && self.max_frame_bytes > 0
                && (1..=60_000).contains(&self.discovery_timeout_ms)
                && !self.client_name.is_empty()
                && !self.client_version.is_empty(),
            "flr_mcp_stdio_spec_invalid"
        );
        Ok(())
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (name, value) in &self.env {
            command.env(name, value);
        }
        command
    }
}

/// A pooled client of one standard MCP stdio subservice. Ordinary and
/// control calls use independent child sessions when the registration split
/// requires it; every session is initialized before it becomes reusable.
pub struct McpStdioBackend {
    spec: McpStdioSpec,
    sessions: Mutex<Vec<McpChildSession>>,
}

impl McpStdioBackend {
    pub fn new(spec: McpStdioSpec) -> Result<Self> {
        spec.validate()?;
        Ok(Self {
            spec,
            sessions: Mutex::new(Vec::new()),
        })
    }

    /// Discover the subservice's `tools/list` catalog once, convert every
    /// entry to a validated [`ToolSpec`], and build the controlled
    /// registration. Open schemas, duplicate names, empty catalogs and
    /// control/effect references to undeclared tools fail before serving.
    ///
    /// Standard MCP has no effect/control vocabulary, so the host supplies
    /// those classifications explicitly by tool name.
    pub fn discover_registration(
        name: impl Into<String>,
        version: impl Into<String>,
        callers: Vec<String>,
        spec: McpStdioSpec,
        control_tools: &[&str],
        effect_tools: &[&str],
    ) -> Result<Registration> {
        let entries = discover_catalog(&spec)?;
        let declared = entries
            .iter()
            .filter_map(|entry| entry.get("name").and_then(Value::as_str))
            .collect::<BTreeSet<_>>();
        ensure!(
            control_tools.iter().all(|name| declared.contains(name))
                && effect_tools.iter().all(|name| declared.contains(name)),
            "flr_mcp_catalog_reference_invalid"
        );
        let control = control_tools.iter().copied().collect::<BTreeSet<_>>();
        let effect = effect_tools.iter().copied().collect::<BTreeSet<_>>();
        let mut tools = Vec::with_capacity(entries.len());
        for entry in entries {
            let tool_name = entry
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("flr_mcp_catalog_invalid"))?;
            let is_control = control.contains(tool_name);
            let is_effect = effect.contains(tool_name);
            tools.push(ToolSpec::new(entry, is_control, is_effect)?);
        }
        Registration::new(name, version, tools, callers, Self::new(spec)?)
    }
}

impl ToolHandler for McpStdioBackend {
    fn call(&self, request: &ToolRequest<'_>) -> std::result::Result<Value, McpApplicationError> {
        let mut session = self
            .sessions
            .lock()
            .map_err(|_| McpApplicationError::retryable("mcp_subservice_unavailable", "backend"))?
            .pop()
            .map(Ok)
            .unwrap_or_else(|| McpChildSession::start(&self.spec))
            .map_err(|_| McpApplicationError::retryable("mcp_subservice_unavailable", "backend"))?;
        let response = session.call_tool(request.tool, request.arguments);
        if !matches!(response, Err(SessionFailure::Unsent | SessionFailure::Sent)) {
            self.sessions
                .lock()
                .map_err(|_| {
                    McpApplicationError::retryable("mcp_subservice_unavailable", "backend")
                })?
                .push(session);
        }
        response.map_err(|failure| match failure {
            SessionFailure::Sent if request.effect => {
                McpApplicationError::outcome_unknown("backend")
            }
            SessionFailure::Refused => {
                McpApplicationError::permanent("mcp_subservice_call_refused", "backend")
            }
            _ => McpApplicationError::retryable("mcp_subservice_unavailable", "backend"),
        })
    }
}

enum SessionFailure {
    /// The newline-complete request never entered the child pipe.
    Unsent,
    /// The request may have executed, but its answer was lost or desynced.
    Sent,
    /// The subservice returned a JSON-RPC error; framing stayed intact.
    Refused,
}

struct McpChildSession {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    sequence: i64,
    max_frame_bytes: usize,
}

impl McpChildSession {
    fn start(spec: &McpStdioSpec) -> Result<Self> {
        let mut child = spec
            .command()
            .spawn()
            .map_err(|_| anyhow!("flr_mcp_subservice_unavailable"))?;
        let Some(input) = child.stdin.take() else {
            reap_child(&mut child);
            return Err(anyhow!("flr_mcp_subservice_unavailable"));
        };
        let Some(output) = child.stdout.take() else {
            drop(input);
            reap_child(&mut child);
            return Err(anyhow!("flr_mcp_subservice_unavailable"));
        };
        let mut session = Self {
            child,
            input: Some(input),
            output: BufReader::new(output),
            sequence: 0,
            max_frame_bytes: spec.max_frame_bytes,
        };
        session
            .initialize(spec)
            .map_err(|_| anyhow!("flr_mcp_subservice_unavailable"))?;
        Ok(session)
    }

    fn initialize(&mut self, spec: &McpStdioSpec) -> std::result::Result<(), SessionFailure> {
        let params = json!({
            "protocolVersion": crate::PROTOCOL_REVISION,
            "capabilities": {},
            "clientInfo": {
                "name": spec.client_name,
                "version": spec.client_version,
            },
        })
        .as_object()
        .cloned()
        .unwrap_or_default();
        let result = self.exchange("initialize", Some(params))?;
        if !result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .is_some_and(crate::supports_protocol_revision)
        {
            return Err(SessionFailure::Refused);
        }
        let initialized = McpMessage::notification("notifications/initialized", None)
            .map_err(|_| SessionFailure::Unsent)?;
        self.write_message(&initialized)
    }

    fn call_tool(
        &mut self,
        tool: &str,
        arguments: &Map<String, Value>,
    ) -> std::result::Result<Value, SessionFailure> {
        let params = json!({"name": tool, "arguments": arguments})
            .as_object()
            .cloned()
            .unwrap_or_default();
        let result = self.exchange("tools/call", Some(params))?;
        Ok(adapt_tool_result(result))
    }

    fn exchange(
        &mut self,
        method: &str,
        params: Option<Map<String, Value>>,
    ) -> std::result::Result<Map<String, Value>, SessionFailure> {
        self.sequence += 1;
        let id = McpRequestId::from(self.sequence);
        let message =
            McpMessage::request(id.clone(), method, params).map_err(|_| SessionFailure::Unsent)?;
        self.write_message(&message)?;
        self.read_response(&id)
    }

    fn write_message(&mut self, message: &McpMessage) -> std::result::Result<(), SessionFailure> {
        let encoded =
            encode_stdio_line(message, self.max_frame_bytes).map_err(|_| SessionFailure::Unsent)?;
        let input = self.input.as_mut().ok_or(SessionFailure::Unsent)?;
        // The newline is the final byte of the frame. Once `write_all` has
        // completed, the complete request may be visible to the child even
        // if the subsequent flush reports an error.
        input
            .write_all(&encoded)
            .map_err(|_| SessionFailure::Unsent)?;
        input.flush().map_err(|_| SessionFailure::Sent)
    }

    fn read_response(
        &mut self,
        expected: &McpRequestId,
    ) -> std::result::Result<Map<String, Value>, SessionFailure> {
        loop {
            let mut bytes = Vec::new();
            let frame_limit = self.max_frame_bytes.saturating_add(2);
            let count = (&mut self.output)
                .take(frame_limit as u64)
                .read_until(b'\n', &mut bytes)
                .map_err(|_| SessionFailure::Sent)?;
            if count == 0 || bytes.last() != Some(&b'\n') || bytes.len() > frame_limit {
                return Err(SessionFailure::Sent);
            }
            let message = decode_stdio_line(&bytes, self.max_frame_bytes)
                .map_err(|_| SessionFailure::Sent)?;
            match message {
                McpMessage::Notification { .. } => continue,
                McpMessage::Request { .. } => return Err(SessionFailure::Sent),
                McpMessage::Response { id, response } => {
                    if id.as_ref() != Some(expected) {
                        return Err(SessionFailure::Sent);
                    }
                    return match response {
                        McpResponse::Success(result) => Ok(result),
                        McpResponse::Error(_) => Err(SessionFailure::Refused),
                    };
                }
            }
        }
    }
}

impl Drop for McpChildSession {
    fn drop(&mut self) {
        drop(self.input.take());
        reap_child(&mut self.child);
    }
}

/// Convert a standard MCP tool result into the registrar backend payload.
/// Structured content is authoritative on success. Without it, text content
/// is preserved as plain text; richer content and tool errors retain their
/// standard shape so no information is silently discarded.
fn adapt_tool_result(result: Map<String, Value>) -> Value {
    let is_error = result.get("isError").and_then(Value::as_bool) == Some(true);
    if is_error {
        return Value::Object(result);
    }
    if let Some(structured) = result.get("structuredContent") {
        return structured.clone();
    }
    let text_items = result
        .get("content")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter(|item| item.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if let [text] = text_items.as_slice() {
        return json!({"text": text});
    }
    Value::Object(result)
}

fn discover_catalog(spec: &McpStdioSpec) -> Result<Vec<Value>> {
    spec.validate()?;
    let mut child = spec
        .command()
        .spawn()
        .map_err(|_| anyhow!("flr_mcp_catalog_unavailable"))?;
    let Some(input) = child.stdin.take() else {
        reap_child(&mut child);
        return Err(anyhow!("flr_mcp_catalog_unavailable"));
    };
    let Some(output) = child.stdout.take() else {
        drop(input);
        reap_child(&mut child);
        return Err(anyhow!("flr_mcp_catalog_unavailable"));
    };
    let probe_spec = spec.clone();
    let (tx, rx) = mpsc::sync_channel(1);
    let probe = match thread::Builder::new().spawn(move || {
        let _ = tx.send(probe_exchange(input, output, &probe_spec));
    }) {
        Ok(probe) => probe,
        Err(_) => {
            reap_child(&mut child);
            return Err(anyhow!("flr_mcp_catalog_unavailable"));
        }
    };
    let timeout = Duration::from_millis(spec.discovery_timeout_ms);
    let result = rx
        .recv_timeout(timeout)
        .map_err(|_| anyhow!("flr_mcp_catalog_timeout"));
    if result.is_err() {
        let _ = child.kill();
    }
    if result.is_ok() {
        // A successful probe is about to drop the child's stdin itself; join
        // it first so an ordinary exit does not spend the reaping grace.
        let _ = probe.join();
        reap_child(&mut child);
    } else {
        reap_child(&mut child);
        let _ = probe.join();
    }
    result?
}

fn probe_exchange(
    input: ChildStdin,
    output: ChildStdout,
    spec: &McpStdioSpec,
) -> Result<Vec<Value>> {
    let mut probe = ProbeConnection {
        input,
        output: BufReader::new(output),
        sequence: 0,
        max_frame_bytes: spec.max_frame_bytes,
    };
    let initialize = json!({
        "protocolVersion": crate::PROTOCOL_REVISION,
        "capabilities": {},
        "clientInfo": {"name": spec.client_name, "version": spec.client_version},
    })
    .as_object()
    .cloned()
    .unwrap_or_default();
    let initialized = probe.request("initialize", Some(initialize))?;
    ensure!(
        initialized
            .get("protocolVersion")
            .and_then(Value::as_str)
            .is_some_and(crate::supports_protocol_revision),
        "flr_mcp_catalog_refused"
    );
    probe.notify("notifications/initialized", None)?;
    let mut tools = Vec::new();
    let mut cursor = None;
    for _ in 0..MAX_DISCOVERY_PAGES {
        let params = cursor.as_ref().map(|cursor| {
            json!({"cursor": cursor})
                .as_object()
                .cloned()
                .unwrap_or_default()
        });
        let result = probe.request("tools/list", params)?;
        let page = result
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("flr_mcp_catalog_invalid"))?;
        ensure!(
            tools.len() + page.len() <= MAX_DISCOVERED_TOOLS,
            "flr_mcp_catalog_too_large"
        );
        tools.extend(page.iter().cloned());
        match result.get("nextCursor").and_then(Value::as_str) {
            Some(next) if !next.is_empty() => cursor = Some(next.to_owned()),
            _ => return Ok(tools),
        }
    }
    Err(anyhow!("flr_mcp_catalog_too_large"))
}

struct ProbeConnection {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    sequence: i64,
    max_frame_bytes: usize,
}

impl ProbeConnection {
    fn request(
        &mut self,
        method: &str,
        params: Option<Map<String, Value>>,
    ) -> Result<Map<String, Value>> {
        self.sequence += 1;
        let id = McpRequestId::from(self.sequence);
        let message = McpMessage::request(id.clone(), method, params)
            .map_err(|_| anyhow!("flr_mcp_catalog_invalid"))?;
        self.write(&message)?;
        loop {
            let message = self.read()?;
            match message {
                McpMessage::Notification { .. } => continue,
                McpMessage::Request { .. } => return Err(anyhow!("flr_mcp_catalog_invalid")),
                McpMessage::Response {
                    id: reply,
                    response,
                } => {
                    ensure!(reply.as_ref() == Some(&id), "flr_mcp_catalog_invalid");
                    return match response {
                        McpResponse::Success(result) => Ok(result),
                        McpResponse::Error(_) => Err(anyhow!("flr_mcp_catalog_refused")),
                    };
                }
            }
        }
    }

    fn notify(&mut self, method: &str, params: Option<Map<String, Value>>) -> Result<()> {
        let message = McpMessage::notification(method, params)
            .map_err(|_| anyhow!("flr_mcp_catalog_invalid"))?;
        self.write(&message)
    }

    fn write(&mut self, message: &McpMessage) -> Result<()> {
        let encoded = encode_stdio_line(message, self.max_frame_bytes)
            .map_err(|_| anyhow!("flr_mcp_catalog_invalid"))?;
        self.input
            .write_all(&encoded)
            .and_then(|()| self.input.flush())
            .map_err(|_| anyhow!("flr_mcp_catalog_unavailable"))
    }

    fn read(&mut self) -> Result<McpMessage> {
        let mut bytes = Vec::new();
        let frame_limit = self.max_frame_bytes.saturating_add(2);
        let count = (&mut self.output)
            .take(frame_limit as u64)
            .read_until(b'\n', &mut bytes)
            .map_err(|_| anyhow!("flr_mcp_catalog_unavailable"))?;
        ensure!(
            count > 0 && bytes.last() == Some(&b'\n') && bytes.len() <= frame_limit,
            "flr_mcp_catalog_invalid"
        );
        decode_stdio_line(&bytes, self.max_frame_bytes)
            .map_err(|_| anyhow!("flr_mcp_catalog_invalid"))
    }
}

fn reap_child(child: &mut Child) {
    let deadline = Instant::now() + CHILD_EXIT_GRACE;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_tool_results_adapt_without_losing_shape() {
        let structured = json!({
            "content": [{"type": "text", "text": "display"}],
            "structuredContent": {"answer": 42},
        })
        .as_object()
        .cloned()
        .unwrap();
        assert_eq!(adapt_tool_result(structured), json!({"answer": 42}));

        let text_only = json!({
            "content": [{"type": "text", "text": "plain answer"}],
        })
        .as_object()
        .cloned()
        .unwrap();
        assert_eq!(
            adapt_tool_result(text_only),
            json!({"text": "plain answer"})
        );

        let rich = json!({
            "content": [
                {"type": "text", "text": "first"},
                {"type": "text", "text": "second"},
            ],
        })
        .as_object()
        .cloned()
        .unwrap();
        let adapted = adapt_tool_result(rich);
        assert_eq!(adapted["content"].as_array().unwrap().len(), 2);

        let tool_error = json!({
            "isError": true,
            "content": [{"type": "text", "text": "tool failed"}],
        })
        .as_object()
        .cloned()
        .unwrap();
        assert_eq!(adapt_tool_result(tool_error)["isError"], true);
    }
}
