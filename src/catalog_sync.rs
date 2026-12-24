//! Versioned capability descriptors shared by CLI and JSON-RPC discovery.

use crate::registry::ToolHandler;
use crate::{MAX_MCP_FRAME_BYTES, Registration, ToolSpec};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// One command or method, dispatched by its declared MCP name.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDescriptor {
    pub name: String,
    #[serde(
        default,
        deserialize_with = "description",
        skip_serializing_if = "Option::is_none"
    )]
    pub description: Option<String>,
    #[serde(rename = "inputSchema", alias = "input_schema")]
    pub input_schema: Value,
    pub effect: bool,
    #[serde(default)]
    pub control: bool,
}

impl CapabilityDescriptor {
    pub(crate) fn tool_spec(&self, reserve_control: bool) -> Result<ToolSpec> {
        ensure!(
            self.description
                .as_ref()
                .is_none_or(|s| !s.trim().is_empty()),
            "flr_tool_spec_invalid"
        );
        ToolSpec::declared(
            &self.name,
            self.description.as_deref(),
            self.input_schema.clone(),
            self.control || reserve_control,
            self.effect,
        )
    }
}

fn description<'de, D: Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    let text = String::deserialize(input)?;
    if text.trim().is_empty() {
        return Err(serde::de::Error::custom("flr_tool_spec_invalid"));
    }
    Ok(Some(text))
}

const SCHEMA: &str = "flr.catalog.v1";

fn schema<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let tag = String::deserialize(input)?;
    if tag != SCHEMA {
        return Err(serde::de::Error::custom("flr_catalog_invalid"));
    }
    Ok(tag)
}

/// The document returned by a discovery command or JSON-RPC method.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityCatalog {
    #[serde(deserialize_with = "schema")]
    schema: String,
    pub tools: Vec<CapabilityDescriptor>,
}

impl CapabilityCatalog {
    pub fn new(tools: Vec<CapabilityDescriptor>) -> Self {
        Self {
            schema: SCHEMA.to_owned(),
            tools,
        }
    }

    /// Decode the wire document. Registration checks the tools and their
    /// schemas against the same rules as static declarations.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_MCP_FRAME_BYTES, "flr_catalog_too_large");
        serde_json::from_slice(bytes).map_err(|_| anyhow!("flr_catalog_invalid"))
    }
}

impl Registration {
    /// Register a command/method table without a second set of tool specs.
    pub fn from_capabilities(
        name: impl Into<String>,
        version: impl Into<String>,
        capabilities: &[CapabilityDescriptor],
        callers: Vec<String>,
        handler: impl ToolHandler + 'static,
    ) -> Result<Self> {
        let tools = capabilities
            .iter()
            .map(|item| item.tool_spec(false))
            .collect::<Result<_>>()?;
        Self::new(name, version, tools, callers, handler)
    }
}

/// Select exactly one source: CLI `args` (optional literal `stdin`) or a
/// JSON-RPC `method` (optional object/array `params`). The optional pointer
/// is relative to the CLI document or the correlated JSON-RPC result.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogSource {
    pub args: Option<Vec<String>>,
    pub stdin: Option<String>,
    pub method: Option<String>,
    pub params: Option<Value>,
    pub catalog_pointer: Option<String>,
    pub timeout_ms: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InProcessBackend, Registry};
    use serde_json::json;

    fn document() -> Value {
        json!({"schema":"flr.catalog.v1","tools":[{
            "name":"item", "effect":true,
            "inputSchema":{"type":"object","additionalProperties":false,"properties":{}}
        }]})
    }

    fn registration(items: &[CapabilityDescriptor]) -> Result<Registration> {
        Registration::from_capabilities(
            "example",
            "1",
            items,
            vec!["caller".into()],
            InProcessBackend::new(|_| Ok(Value::Null)),
        )
    }

    #[test]
    fn sdk_preserves_descriptor_order_admission_and_policy() {
        let mut catalog = CapabilityCatalog::from_json(document().to_string().as_bytes()).unwrap();
        let mut other = catalog.tools[0].clone();
        other.name = "another".into();
        other.effect = false;
        other.control = true;
        catalog.tools.push(other);
        let registry = Registry::new(vec![registration(&catalog.tools).unwrap()]).unwrap();
        assert_eq!(registry.catalog_names(), ["item", "another"]);
        assert_eq!(registry.effect_tools(), ["item"]);
        assert_eq!(registry.control_tools(), ["another"]);
        assert!(registry.admits("item", "caller"));
        assert!(!registry.admits("item", "other"));
        assert_eq!(registry.catalog()[0]["description"], "item");

        catalog.tools[1].name = "item".into();
        assert!(registration(&catalog.tools).is_err());
        catalog.tools[1].name = "second".into();
        catalog.tools[1].description = Some(" ".into());
        assert!(registration(&catalog.tools).is_err());
        catalog.tools[1].description = None;
        catalog.tools[1].input_schema["additionalProperties"] = json!(true);
        assert!(registration(&catalog.tools).is_err());
        assert!(registration(&[]).is_err());
    }

    #[test]
    fn catalog_wire_contract_is_strict_and_serializes_camel_case() {
        let mut value = document();
        let tool = value["tools"][0].as_object_mut().unwrap();
        let schema = tool.remove("inputSchema").unwrap();
        tool.insert("input_schema".into(), schema);
        let parsed = CapabilityCatalog::from_json(value.to_string().as_bytes()).unwrap();
        let encoded = serde_json::to_value(CapabilityCatalog::new(parsed.tools)).unwrap();
        assert_eq!(encoded["schema"], "flr.catalog.v1");
        assert_eq!(
            encoded["tools"][0]["inputSchema"],
            document()["tools"][0]["inputSchema"]
        );
        assert_eq!(encoded["tools"][0]["control"], false);
        assert!(encoded["tools"][0].get("input_schema").is_none());

        for (key, invalid) in [
            ("schema", json!("other")),
            ("schema", json!({"flr.catalog.v1":null})),
            ("extra", json!(false)),
        ] {
            let mut value = document();
            value[key] = invalid;
            assert!(CapabilityCatalog::from_json(value.to_string().as_bytes()).is_err());
        }
        for (key, invalid) in [
            ("extra", json!(true)),
            ("input_schema", json!({})),
            ("effect", json!(1)),
            ("control", json!("false")),
            ("description", Value::Null),
            ("description", json!(" ")),
        ] {
            let mut value = document();
            value["tools"][0][key] = invalid;
            assert!(CapabilityCatalog::from_json(value.to_string().as_bytes()).is_err());
        }
        let mut missing = document();
        missing["tools"][0]
            .as_object_mut()
            .unwrap()
            .remove("effect");
        assert!(CapabilityCatalog::from_json(missing.to_string().as_bytes()).is_err());
        assert!(CapabilityCatalog::from_json(&vec![b' '; MAX_MCP_FRAME_BYTES + 1]).is_err());
    }

    #[test]
    fn invalid_or_ambiguous_discovery_settings_are_rejected_before_spawn() {
        let backend = crate::NativeSpec::new("absent", vec![], "jsonrpc.stdio.v2", vec![]).unwrap();
        for settings in [
            "",
            "args=[]\nmethod='test'",
            "args=[]\nparams={}",
            "method='test'\nstdin='x'",
            "method=' '",
            "method='test'\nparams=5",
            "args=[]\ntimeout_ms=0",
            "args=[]\ntimeout_ms=60001",
            "args=[]\ncatalog_pointer='bad'",
            "args=[]\ncatalog_pointer='/~2'",
        ] {
            let source = toml::from_str(settings).unwrap();
            let error = backend.discover_catalog(&source).err().unwrap();
            assert_eq!(
                error.to_string(),
                "flr_catalog_source_invalid",
                "{settings}"
            );
        }
    }
}
