//! Conversion helpers for host-owned internal capabilities.
//!
//! The registry is the controlled MCP boundary: every source is converted
//! into an ordinary [`Registration`] with a declared closed catalog and a
//! caller allowlist before it can serve. These helpers keep that conversion
//! explicit without teaching the engine what any host's tools mean.

use crate::McpApplicationError;
use crate::backend::InProcessBackend;
use crate::registry::{Registration, ToolHandler, ToolRequest, ToolSpec, valid_tool_name};
use anyhow::{Result, ensure};
use serde_json::Value;

type PrimitiveHandler =
    dyn Fn(&ToolRequest<'_>) -> std::result::Result<Value, McpApplicationError> + Send + Sync;

/// Directly convert an in-process Rust handler into a controlled MCP
/// service registration. This is the explicit embedding counterpart of
/// `Registration::new(..., InProcessBackend::new(...))`: the host owns the
/// code, while the registry owns catalog validation, routing, allowlist
/// admission and invocation accounting.
pub fn in_process_registration(
    name: impl Into<String>,
    version: impl Into<String>,
    tools: Vec<ToolSpec>,
    callers: Vec<String>,
    handler: impl Fn(&ToolRequest<'_>) -> std::result::Result<Value, McpApplicationError>
    + Send
    + Sync
    + 'static,
) -> Result<Registration> {
    Registration::new(
        name,
        version,
        tools,
        callers,
        InProcessBackend::new(handler),
    )
}

/// A two-primitive channel backend. It is deliberately transport-neutral:
/// A4MC-style normalized channel adapters, test doubles and other host
/// channel primitives all provide the send/receive closures, while the host
/// declares the exact tool schemas, effect flags and caller set. The backend
/// only routes the two declared primitive names; anything else fails closed.
pub struct ChannelPrimitivesBackend {
    send_tool: String,
    receive_tool: String,
    send: Box<PrimitiveHandler>,
    receive: Box<PrimitiveHandler>,
}

impl ChannelPrimitivesBackend {
    pub fn new(
        send_tool: impl Into<String>,
        receive_tool: impl Into<String>,
        send: impl Fn(&ToolRequest<'_>) -> std::result::Result<Value, McpApplicationError>
        + Send
        + Sync
        + 'static,
        receive: impl Fn(&ToolRequest<'_>) -> std::result::Result<Value, McpApplicationError>
        + Send
        + Sync
        + 'static,
    ) -> Result<Self> {
        let send_tool = send_tool.into();
        let receive_tool = receive_tool.into();
        ensure!(
            valid_tool_name(&send_tool)
                && valid_tool_name(&receive_tool)
                && send_tool != receive_tool,
            "flr_channel_primitives_invalid"
        );
        Ok(Self {
            send_tool,
            receive_tool,
            send: Box::new(send),
            receive: Box::new(receive),
        })
    }
}

impl ToolHandler for ChannelPrimitivesBackend {
    fn call(&self, request: &ToolRequest<'_>) -> std::result::Result<Value, McpApplicationError> {
        if request.tool == self.send_tool {
            return (self.send)(request);
        }
        if request.tool == self.receive_tool {
            return (self.receive)(request);
        }
        Err(McpApplicationError::permanent(
            "remote_operation_not_allowed",
            "routing",
        ))
    }
}

/// Convert a pair of channel send/receive primitives into a controlled MCP
/// service registration. The host supplies the two complete tool specs —
/// including closed schemas and whether send is effect-bearing — so an
/// A4MC-shaped primitive can be exposed without this crate acquiring
/// messenger-platform semantics.
pub fn channel_primitive_registration(
    name: impl Into<String>,
    version: impl Into<String>,
    callers: Vec<String>,
    send_tool: ToolSpec,
    receive_tool: ToolSpec,
    send: impl Fn(&ToolRequest<'_>) -> std::result::Result<Value, McpApplicationError>
    + Send
    + Sync
    + 'static,
    receive: impl Fn(&ToolRequest<'_>) -> std::result::Result<Value, McpApplicationError>
    + Send
    + Sync
    + 'static,
) -> Result<Registration> {
    let backend =
        ChannelPrimitivesBackend::new(send_tool.name(), receive_tool.name(), send, receive)?;
    Registration::new(
        name,
        version,
        vec![send_tool, receive_tool],
        callers,
        backend,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{CallerContext, Channel};
    use serde_json::{Map, json};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    fn spec(name: &str, effect: bool) -> ToolSpec {
        ToolSpec::declared(
            name,
            None,
            json!({"type":"object","additionalProperties":false,"properties":{"payload":{"type":"object"}},"required":[]}),
            false,
            effect,
        )
        .unwrap()
    }

    #[test]
    fn channel_primitives_convert_to_one_controlled_registration() {
        let registration = channel_primitive_registration(
            "channel",
            "1",
            vec!["caller-a".to_owned()],
            spec("channel_send", true),
            spec("channel_receive", false),
            |_| Ok(json!({"sent": true})),
            |_| Ok(json!({"updates": []})),
        )
        .unwrap();
        assert_eq!(registration.name(), "channel");
        let backend = ChannelPrimitivesBackend::new(
            "channel_send",
            "channel_receive",
            |_| Ok(json!({})),
            |_| Ok(json!({})),
        )
        .unwrap();
        let caller = CallerContext {
            provider_id: "caller-a".to_owned(),
            attributes: BTreeMap::new(),
            authenticated: true,
        };
        let arguments = Map::new();
        let request = ToolRequest {
            tool: "unknown",
            arguments: &arguments,
            caller: &caller,
            channel: Channel::General,
            effect: false,
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let error = backend.call(&request).unwrap_err();
        assert_eq!(error.code, "remote_operation_not_allowed");
    }
}
