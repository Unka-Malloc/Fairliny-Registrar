//! Declarative registrations: `flr serve --config services.toml`.
//!
//! The file describes the same things a host embedding the crate builds in
//! Rust: per-`[[service]]` name, optional version, caller allowlist,
//! control-channel tool names, a native backend spec and an ordered tool
//! catalog of closed input schemas. Service-wide `[[context]]` tables declare
//! the caller-context channel (environment variable → loopback header →
//! caller-scope attribute). The optional `[server] projection = "top_k"`
//! switch enables query-bearing `tools/list` schema projection; omitting it
//! (or `projection = "full"`) keeps the traditional complete list.

use crate::application::{
    COMPATIBLE_PROTOCOL_REVISIONS, Dispatcher, MAX_MCP_FRAME_BYTES, PROTOCOL_REVISION,
};
use crate::backend::{NativeBackend, NativeSpec, REQUEST_PLACEHOLDER};
use crate::registry::{ContextField, Registration, ToolSpec};
use crate::search::{DEFAULT_PROJECTION_LIMIT, MAX_SEARCH_LIMIT, ToolProjection};
use crate::{CatalogSource, McpMessage, McpServerDefinition, Registry, encode_http_body};
use anyhow::{Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerTable {
    name: Option<String>,
    version: Option<String>,
    /// `full` (the default) serves the traditional complete catalog;
    /// `top_k` enables query-bearing `tools/list` projection.
    #[serde(default)]
    projection: ProjectionTable,
    /// Projection size, and the caller's upper bound in `top_k` mode.
    top_k: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ProjectionTable {
    #[default]
    Full,
    TopK,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackendTable {
    program: String,
    #[serde(default)]
    args: Vec<String>,
    protocol: String,
    workflow_id: Option<String>,
    method: Option<String>,
    result_pointer: Option<String>,
    /// The argv template each tool call renders; must hold at least one
    /// `{request}` element substituted with the serialized call envelope.
    #[serde(default)]
    invoke: Vec<String>,
    /// Explicit environment overrides layered on the inherited environment.
    #[serde(default)]
    env: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolTable {
    name: String,
    description: Option<String>,
    /// Effect-bearing: a transport failure mid-call leaves the outcome
    /// uncertain, so connectors must never replay it.
    #[serde(default)]
    effect: bool,
    /// The closed input schema as a TOML table.
    input_schema: Option<toml::Value>,
    /// The same schema as a JSON string, for hosts that keep schemas in JSON.
    input_schema_json: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceTable {
    name: String,
    version: Option<String>,
    /// The caller allowlist for this registration's tools.
    callers: Vec<String>,
    /// Tool names reserved to the control channel.
    #[serde(default)]
    control: Vec<String>,
    backend: BackendTable,
    catalog: Option<CatalogSource>,
    /// The ordered tool catalog; each entry declares `name`, optional
    /// `description`, optional `effect` and exactly one input schema form.
    #[serde(default)]
    tools: Vec<ToolTable>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServicesFile {
    server: Option<ServerTable>,
    /// Service-wide caller-context fields.
    #[serde(default)]
    context: Vec<ContextField>,
    /// The declared registrations; at least one.
    #[serde(rename = "service")]
    service: Vec<ServiceTable>,
}

/// Load the registration file and build the dispatcher plus the serving
/// identity. This is the `flr` composition root; embedding hosts build the
/// same `(Dispatcher, McpServerDefinition, Vec<ContextField>)` tuple in Rust
/// and never touch the file.
pub fn load_dispatcher(
    path: &Path,
) -> Result<(Dispatcher, McpServerDefinition, Vec<ContextField>)> {
    let text = fs::read_to_string(path).map_err(|_| anyhow!("flr_config_unavailable"))?;
    let file: ServicesFile = toml::from_str(&text).map_err(|_| anyhow!("flr_config_invalid"))?;
    build(&file)
}

fn build(file: &ServicesFile) -> Result<(Dispatcher, McpServerDefinition, Vec<ContextField>)> {
    ensure!(!file.service.is_empty(), "flr_config_services_empty");
    let mut attributes = BTreeSet::new();
    let mut headers = BTreeSet::new();
    let mut envs = BTreeSet::new();
    for field in &file.context {
        field.validate()?;
        ensure!(
            attributes.insert(&field.attribute)
                && headers.insert(&field.header)
                && envs.insert(&field.env),
            "flr_context_field_duplicate"
        );
    }

    let mut registrations = Vec::with_capacity(file.service.len());
    for service in &file.service {
        let backend = BackendTable::spec(&service.backend)?;
        let mut control: BTreeSet<&str> = service.control.iter().map(String::as_str).collect();
        let mut tools = Vec::with_capacity(service.tools.len());
        for tool in &service.tools {
            tools.push(ToolSpec::declared(
                &tool.name,
                tool.description.as_deref(),
                tool.input_schema()?,
                control.remove(tool.name.as_str()),
                tool.effect,
            )?);
        }
        if let Some(source) = &service.catalog {
            for item in backend.discover_catalog(source)?.tools {
                tools.push(item.tool_spec(control.remove(item.name.as_str()))?);
            }
        }
        ensure!(control.is_empty(), "flr_control_tool_undeclared");
        registrations.push(Registration::new(
            service.name.clone(),
            service.version.clone().unwrap_or_else(|| "1".to_owned()),
            tools,
            service.callers.clone(),
            NativeBackend::new(backend)?,
        )?);
    }
    let dispatcher = Dispatcher::new(Registry::new(registrations)?)
        .with_tool_projection(tool_projection(file.server.as_ref())?);
    if file.service.iter().any(|service| service.catalog.is_some()) {
        // Readiness needs an unprojected tools/list. Individually bounded
        // sources can still overflow that frame when merged.
        let tools = Value::Array(dispatcher.registry().catalog());
        let list = McpMessage::success(2_i64, [("tools".into(), tools)].into_iter().collect());
        encode_http_body(&list, MAX_MCP_FRAME_BYTES)?;
    }

    // The server definition borrows 'static strings by design; the deployed
    // identity lives for the rest of this process, so it is interned once
    // rather than carried as owned storage through the engine.
    let name = file
        .server
        .as_ref()
        .and_then(|server| server.name.clone())
        .unwrap_or_else(|| "flr".to_owned());
    let version = file
        .server
        .as_ref()
        .and_then(|server| server.version.clone())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    ensure!(
        !name.is_empty() && !version.is_empty(),
        "flr_server_identity_invalid"
    );
    let definition = McpServerDefinition {
        protocol_revision: PROTOCOL_REVISION,
        compatible_protocol_revisions: COMPATIBLE_PROTOCOL_REVISIONS,
        server_name: Box::leak(name.into_boxed_str()),
        server_version: Box::leak(version.into_boxed_str()),
        max_message_bytes: MAX_MCP_FRAME_BYTES,
    };
    Ok((dispatcher, definition, file.context.clone()))
}

/// Resolve the deployment's `tools/list` projection. A configured `top_k`
/// outside the search bound is a startup defect even in `full` mode, so a
/// typo can never sit silently in a file until someone flips the switch.
fn tool_projection(server: Option<&ServerTable>) -> Result<ToolProjection> {
    let Some(server) = server else {
        return Ok(ToolProjection::Full);
    };
    if let Some(limit) = server.top_k {
        ensure!(
            (1..=MAX_SEARCH_LIMIT).contains(&limit),
            "flr_projection_limit_invalid"
        );
    }
    match server.projection {
        ProjectionTable::Full => Ok(ToolProjection::Full),
        ProjectionTable::TopK => Ok(ToolProjection::TopK {
            limit: server.top_k.unwrap_or(DEFAULT_PROJECTION_LIMIT),
        }),
    }
}

impl BackendTable {
    fn spec(&self) -> Result<NativeSpec> {
        let mut spec = NativeSpec::new(
            self.program.clone(),
            self.args.clone(),
            self.protocol.clone(),
            self.invoke.clone(),
        )?;
        if let Some(workflow_id) = &self.workflow_id {
            ensure!(
                self.protocol != "jsonrpc.stdio.v2",
                "flr_native_spec_invalid"
            );
            spec.workflow_id = workflow_id.clone();
        }
        spec.method = self.method.clone();
        spec.result_pointer = self.result_pointer.clone();
        spec.env = self.env.clone();
        spec.validate()?;
        Ok(spec)
    }
}

impl ToolTable {
    fn input_schema(&self) -> Result<Value> {
        match (&self.input_schema, &self.input_schema_json) {
            (Some(schema), None) => toml_to_json(schema),
            (None, Some(text)) => {
                serde_json::from_str(text).map_err(|_| anyhow!("flr_tool_schema_invalid"))
            }
            _ => Err(anyhow!("flr_tool_schema_invalid")),
        }
    }
}

/// Deterministic TOML→JSON conversion for declared schemas. TOML datetimes
/// become their RFC 3339 text form; every other scalar maps one-to-one.
fn toml_to_json(value: &toml::Value) -> Result<Value> {
    Ok(match value {
        toml::Value::String(text) => Value::String(text.clone()),
        toml::Value::Integer(number) => Value::Number((*number).into()),
        toml::Value::Float(number) => Value::Number(
            serde_json::Number::from_f64(*number)
                .ok_or_else(|| anyhow!("flr_tool_schema_invalid"))?,
        ),
        toml::Value::Boolean(flag) => Value::Bool(*flag),
        toml::Value::Datetime(moment) => Value::String(moment.to_string()),
        toml::Value::Array(items) => {
            Value::Array(items.iter().map(toml_to_json).collect::<Result<_>>()?)
        }
        toml::Value::Table(table) => Value::Object(
            table
                .iter()
                .map(|(key, value)| Ok((key.clone(), toml_to_json(value)?)))
                .collect::<Result<_>>()?,
        ),
    })
}

/// The `{request}` literal a backend `invoke` template substitutes — re-exported
/// so config validation and documentation share one spelling.
pub const fn request_placeholder() -> &'static str {
    REQUEST_PLACEHOLDER
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(text: &str) -> ServicesFile {
        toml::from_str(text).expect("fixture parses")
    }

    #[test]
    fn a_minimal_service_builds_a_native_registration() {
        let file = file(
            r##"
[[service]]
name = "alpha"
callers = ["caller-a"]
[service.backend]
program = "backend-bin"
args = ["serve"]
protocol = "flr.stdio.v1"
invoke = ["call", "{request}"]
[[service.tools]]
name = "alpha_tool"
input_schema = {type = "object", additionalProperties = false, properties = {}, required = []}
"##,
        );
        let (dispatcher, definition, context) = build(&file).unwrap();
        assert_eq!(dispatcher.caller_providers(), vec!["caller-a"]);
        assert_eq!(dispatcher.catalog_names(), vec!["alpha_tool"]);
        assert_eq!(dispatcher.tool_projection(), ToolProjection::Full);
        assert_eq!(definition.server_name, "flr");
        assert_eq!(definition.protocol_revision, "2025-06-18");
        assert!(context.is_empty());
    }

    #[test]
    fn projection_settings_select_top_k_or_the_traditional_full_list() {
        let config = |settings: &str| {
            format!(
                r#"{settings}
[[service]]
name = "alpha"
callers = ["caller-a"]
[service.backend]
program = "a"
protocol = "flr.stdio.v1"
invoke = ["{{request}}"]
[[service.tools]]
name = "alpha_tool"
input_schema = {{type = "object", additionalProperties = false, properties = {{}}, required = []}}
"#
            )
        };
        let projection =
            |settings: &str| build(&file(&config(settings))).unwrap().0.tool_projection();

        // Omitted or explicit "full" is the traditional complete list.
        assert_eq!(projection("[server]\nname = \"flr\""), ToolProjection::Full);
        assert_eq!(
            projection("[server]\nprojection = \"full\"\ntop_k = 9"),
            ToolProjection::Full
        );
        // Top-K defaults to ten and honours an explicit smaller bound.
        assert_eq!(
            projection("[server]\nprojection = \"top_k\""),
            ToolProjection::TopK {
                limit: DEFAULT_PROJECTION_LIMIT
            }
        );
        assert_eq!(
            projection("[server]\nprojection = \"top_k\"\ntop_k = 7"),
            ToolProjection::TopK { limit: 7 }
        );

        // An out-of-range bound is a startup defect regardless of mode.
        for bad in ["0", "101"] {
            let error = build(&file(&config(&format!(
                "[server]\nprojection = \"top_k\"\ntop_k = {bad}"
            ))))
            .map(|_| ())
            .expect_err("an invalid projection bound must refuse startup");
            assert_eq!(error.to_string(), "flr_projection_limit_invalid");
        }
        assert!(
            toml::from_str::<ServicesFile>(&config("[server]\nprojection = \"sometimes\""))
                .is_err(),
            "an unknown projection mode is not guessed"
        );
    }

    #[test]
    fn two_services_serving_one_tool_name_is_refused() {
        let service = r##"
[[service]]
name = "alpha"
callers = ["caller-a"]
[service.backend]
program = "a"
protocol = "flr.stdio.v1"
invoke = ["{request}"]
[[service.tools]]
name = "shared"
input_schema_json = "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}"
[[service]]
name = "beta"
callers = ["caller-b"]
[service.backend]
program = "b"
protocol = "flr.stdio.v1"
invoke = ["{request}"]
[[service.tools]]
name = "shared"
input_schema_json = "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}"
"##;
        let file = file(service);
        let error = build(&file)
            .map(|_| ())
            .expect_err("colliding catalogs cannot serve");
        assert_eq!(error.to_string(), "flr_tool_name_collision");
    }

    #[test]
    fn control_must_name_a_declared_tool() {
        let file = file(
            r##"
[[service]]
name = "alpha"
callers = ["caller-a"]
control = ["not_a_tool"]
[service.backend]
program = "a"
protocol = "flr.stdio.v1"
invoke = ["{request}"]
[[service.tools]]
name = "real_tool"
input_schema_json = "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}"
"##,
        );
        let error = build(&file)
            .map(|_| ())
            .expect_err("an undeclared control tool is a config defect");
        assert_eq!(error.to_string(), "flr_control_tool_undeclared");
    }

    #[test]
    fn exactly_one_schema_form_is_accepted() {
        let tool = |line: &str| format!("name = \"t\"\n{line}\n");
        let table = tool("input_schema = {type = \"object\", properties = {}}");
        let tool_table: ToolTable = toml::from_str(&table).unwrap();
        assert_eq!(tool_table.input_schema().unwrap()["type"], "object");
        let text = tool("input_schema_json = \"{\\\"type\\\":\\\"object\\\"}\"");
        let tool_table: ToolTable = toml::from_str(&text).unwrap();
        assert_eq!(tool_table.input_schema().unwrap()["type"], "object");
        let both = tool("input_schema = {type = \"object\"}\ninput_schema_json = \"{}\"");
        let tool_table: ToolTable = toml::from_str(&both).unwrap();
        assert!(tool_table.input_schema().is_err());
        let neither = tool("");
        let tool_table: ToolTable = toml::from_str(&neither).unwrap();
        assert!(tool_table.input_schema().is_err());
    }

    #[test]
    fn context_fields_must_not_alias_each_other() {
        let file = file(
            r##"
[[context]]
attribute = "scopeId"
header = "x-a-one"
env = "A_ONE"
[[context]]
attribute = "scopeId"
header = "x-a-two"
env = "A_TWO"
[[service]]
name = "alpha"
callers = ["caller-a"]
[service.backend]
program = "a"
protocol = "flr.stdio.v1"
invoke = ["{request}"]
[[service.tools]]
name = "t"
input_schema_json = "{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{}}"
"##,
        );
        let error = build(&file)
            .map(|_| ())
            .expect_err("aliased attributes are ambiguous");
        assert_eq!(error.to_string(), "flr_context_field_duplicate");
    }

    #[test]
    fn toml_schemas_convert_without_loss() {
        let schema = toml_to_json(
            &toml::from_str::<toml::Value>(
                "type = \"object\"\nminimum = 1\nflag = true\nratio = 1.5\nnames = [\"a\"]",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["minimum"], 1);
        assert_eq!(schema["flag"], true);
        assert_eq!(schema["ratio"], 1.5);
        assert_eq!(schema["names"][0], "a");
    }
}
