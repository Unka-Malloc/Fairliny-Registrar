# Integration modes

Fairliny-Registrar serves one union catalog three ways. All modes share the
same engine, the same admission rules and the same collision-fails-closed
registration semantics; they differ only in who builds the registrations
and which transport faces the caller.

## 1. Embedded Rust SDK

A Rust host links `fairliny-registrar`, builds `Registration`s in code and
serves them directly — no TOML, no child config parsing.

```rust,no_run
use fairliny_registrar::{
    CallerContext, COMPATIBLE_PROTOCOL_REVISIONS, Dispatcher, InProcessBackend,
    MAX_MCP_FRAME_BYTES, McpServerDefinition, McpServerEngine, PROTOCOL_REVISION,
    Registration, ToolSpec, serve_stdio,
};

fn main() -> anyhow::Result<()> {
    let tools = vec![ToolSpec::declared(
        "my_tool",
        Some("does one thing"),
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"text": {"type": "string"}},
            "required": ["text"]
        }),
        false, // control-channel reservation
        false, // effect-bearing
    )?];

    let registration = Registration::new(
        "my-service",
        "1.0.0",
        tools,
        vec!["my-caller".to_owned()],
        InProcessBackend::new(|request| {
            // request.tool, request.arguments, request.caller, request.channel,
            // request.effect, request.cancelled (cooperative cancellation flag)
            Ok(serde_json::json!({"echo": request.arguments}))
        }),
    )?;

    let dispatcher = Dispatcher::from_registrations(vec![registration])?;
    let engine = McpServerEngine::new(
        McpServerDefinition {
            protocol_revision: PROTOCOL_REVISION,
            compatible_protocol_revisions: COMPATIBLE_PROTOCOL_REVISIONS,
            server_name: "my-dispatcher",
            server_version: env!("CARGO_PKG_VERSION"),
            max_message_bytes: MAX_MCP_FRAME_BYTES,
        },
        dispatcher,
    )?;
    let caller = CallerContext {
        provider_id: "my-caller".to_owned(),
        attributes: Default::default(),
        authenticated: true,
    };
    let stdin = std::io::stdin();
    // The writer must be Send: tool calls execute on bounded worker slots
    // and write their serialized frames through it. `Stdout` is a Send
    // handle with its own internal lock — `StdoutLock` is not Send.
    serve_stdio(&engine, &caller, stdin.lock(), std::io::stdout())?;
    Ok(())
}
```

- Use `InProcessBackend` when the handler is Rust code in the same process.
- Use `NativeBackend` with a `NativeSpec` when the handler is a child
  program speaking the bounded framed protocol over its own stdio.
- `serve_stdio` is the raw engine loop. For an in-process authenticated HTTP
  listener use `transport::HttpService::start(dispatcher, definition, context_headers)`.
  A custom `McpApplication` instead uses `HttpService::start_embedded(spec)`.
  The returned handle owns the listener and drains it on drop. Use a dedicated
  state root; do not start a second supervisor against a live deployment.

### A host-owned executable

Install `private_state::set_state_root_override(root)` in every participating
process. If discovery needs a different basename, install
`private_state::set_state_layout(StateLayout { root, discovery_filename })`
instead. Root and filename must agree across invocations. Only nonsecret
metadata is exposed by `ConnectorDiscovery` accessors: never copy credentials
out of discovery to build an HTTP client.

```rust,no_run
use fairliny_registrar::{CallerContext, McpApplication, McpServerDefinition,
    ContextField, lifecycle::EmbeddedLifecycleConfig, transport::EmbeddedServiceSpec};

fn service<A>(action: &str, approved_digest: Option<&str>, build: impl FnOnce() -> anyhow::Result<A>,
              definition: McpServerDefinition) -> anyhow::Result<serde_json::Value>
where A: McpApplication + 'static, A::CallerContext: From<CallerContext> {
    let lifecycle = EmbeddedLifecycleConfig {
        serve_args: vec!["service".into(), "serve".into()],
    };
    lifecycle.execute(action, approved_digest, || {
        let mut spec = EmbeddedServiceSpec::new(build()?, definition, vec!["caller-a".into()]);
        spec.context_headers.push(ContextField::new("scope", "x-example-scope", "EXAMPLE_SCOPE")?);
        // These must name actual catalog entries; mark every effect-bearing tool.
        spec.effect_tools.push("apply".into());
        spec.control_tools.push("cancel".into());
        Ok(spec)
    })
}
```

When using registrations, return
`EmbeddedServiceSpec::from_dispatcher(dispatcher, definition, context_headers)`
from the builder instead. The custom-application path requires a closed
catalog and owns any per-tool authorization. The service supplies the verified
provider, authenticated flag and declared attributes as `CallerContext`.

Embedded `start` and `reload` launch the same executable with literal `serve_args`
and append `--approved-digest sha256:<lowercase hex>` using its measured bytes.
The host must parse that argument in the child and pass it to `execute`; never
store it in `serve_args` or registration data. Pass a trusted launcher's approval
on each supervised invocation. A mismatch refuses reload before stopping the
current generation. `serve` checks approval before invoking the builder.
Only the child builds the
application; `status` and `stop` need neither the catalog nor a backend.
For example, a successful stop returns `{"ok":true,"status":"stopped","endpoint":null}`.

Call `connector::run_with_options(args, &ConnectorOptions { diagnostic_prefix,
definition })` on the connector path. `args` includes `--caller <provider>` but
excludes the executable and any host subcommand. Use the service's wire definition if its
revisions or frame bound differ from `flr`. `ConnectorOptions::default()`
uses `flr` diagnostics. In all cases the connector takes its
context, effect and control policy from owner-only discovery, and proves
the serving peer before sending credentials or the request.

## 2. `flr serve` sidecar

A host that is not Rust — or that wants process isolation — declares its
services in TOML and runs the binary:

```toml
[server]
name = "my-dispatcher"
version = "1.0.0"

# Optional caller-context fields: session header -> caller attribute.
[[context]]
attribute = "scope"
header = "x-example-scope"
env = "EXAMPLE_SCOPE"

[[service]]
name = "alpha"
callers = ["caller-a", "caller-b"]
control = ["alpha_cancel"]            # must name declared tools

[service.backend]
program = "/usr/local/bin/my-backend"
args = ["--serve"]
protocol = "myhost.stdio.v1"
invoke = ["tool", "run", "{request}"]  # {request} = the JSON request
env = { MY_FLAG = "1" }               # overrides on the inherited env

[[service.tools]]
name = "alpha_ping"
input_schema_json = '''
{"type":"object","additionalProperties":false,"properties":{},"required":[]}
'''

[[service.tools]]
name = "alpha_act"
effect = true                          # never replayed on uncertain outcome
input_schema_json = '''
{"type":"object","additionalProperties":false,
 "properties":{"id":{"type":"string","minLength":1}},
 "required":["id"]}
'''

[[service.tools]]
name = "alpha_cancel"
effect = true
input_schema_json = '''
{"type":"object","additionalProperties":false,
 "properties":{"id":{"type":"string"}},"required":[]}
'''
```

Then:

```sh
flr service start --config services.toml --home ./state
flr service status --home ./state    # {"service":"flr","state":"running"}
flr service reload --config services.toml --home ./state
flr service stop --home ./state
```

Direct developer launches may omit approval. For a supervised `serve`,
`service start` or `service reload`, supply the launcher's `--approved-digest`
on the command line. The detached child checks the same digest again.

Each admitted caller connects through its own connector process:

```sh
flr connector --caller caller-a --home ./state
```

The caller's MCP client talks ordinary stdio JSON-RPC to the connector;
the connector authenticates to the loopback service with that caller's
published bearer token. A caller absent from every `callers` list is
refused before the first frame.

Config is validated before anything serves: unknown control tools,
duplicate tool names across `[[service]]` blocks, non-object or
non-closed schemas, empty caller lists and malformed backend specs all
fail startup.

For a standard JSON-RPC 2.0 NDJSON child, this replaces just the backend table:

```toml
[service.backend]
program = "example-backend"
args = ["serve", "--stdio"]
protocol = "jsonrpc.stdio.v2"
method = "commands.execute"
invoke = ["run", "{request}"]
result_pointer = "/result/json"
```

The child receives `{"jsonrpc":"2.0","id":"1","method":"commands.execute","params":{"args":[...]}}`.
Omit `invoke` to send `{name, arguments, caller}` directly as `params`;
omit `result_pointer` to return `/result` without unwrapping it. A reply
must echo the string ID; progress notifications do not settle a call.

## Automatic catalog sync

Use one descriptor table for CLI commands or RPC methods and MCP tools.
The backend exports this JSON document, either directly or in an envelope:

```json
{
  "schema": "flr.catalog.v1",
  "tools": [{
    "name": "sample",
    "description": "Return a sample",
    "inputSchema": {
      "type": "object", "additionalProperties": false,
      "properties": {"text": {"type": "string"}}, "required": ["text"]
    },
    "effect": false,
    "control": false
  }]
}
```

The document and descriptors reject unknown fields. Names are 1–64 ASCII
letters, digits, `_` or `-`. Omit `description` to use the name; otherwise
provide nonblank text. `inputSchema` (also accepted as `input_schema`) must
have the same closed object shape as a static tool, including a `properties`
object. Every entry **requires a boolean `effect`**. Mark any operation
whose replay could repeat a side effect `true`: a lost reply after sending
then yields `mcp_outcome_unknown`, never a retry. `control` defaults to
`false`; either `control: true` or the service's `control` list reserves
the control channel.

### Discover with a CLI command

```toml
[[service]]
name = "sample-service"
callers = ["caller-a"]

[service.backend]
program = "example-backend"
args = ["serve"]
protocol = "flr.stdio.v1"
invoke = ["run", "{request}"]

[service.catalog]
args = ["catalog", "--json"]
timeout_ms = 5000
```

Discovery runs the same `program` with the catalog `args` **instead of**
the serving arguments, without a shell. For a command that reads stdin,
use `args = []` or its required switches and set `stdin` to the literal
payload, for example `stdin = '{"format":"json"}'`. No newline is added.
The child receives EOF and must write one JSON document to stdout and exit
successfully. The invocation backend still handles calls by tool name.

### Discover with JSON-RPC

Replace both tables above with:

```toml
[service.backend]
program = "example-backend"
args = ["serve", "--stdio"]
protocol = "jsonrpc.stdio.v2"
method = "commands.execute"

[service.catalog]
method = "rpc.discover"
params = { format = "json" }
catalog_pointer = "/data"
```

Discovery starts a separate child with the backend `args` and sends one
NDJSON JSON-RPC 2.0 request with a string ID and `params` (object or array,
default `{}`). It ignores progress notifications, requires the matching
successful reply, then closes stdin. The child must exit successfully.
The backend's `method`, `invoke` and `result_pointer` apply only to tool
calls, never to discovery.

In either mode, `catalog_pointer` is an optional RFC 6901 JSON Pointer
relative to the CLI output or the JSON-RPC **result**. Omit it for a raw
catalog. `"/data"` selects the catalog in `{"data": ...}` or
`{"jsonrpc":"2.0","id":"1","result":{"data": ...}}`. An invalid or
missing pointer target fails startup.

### Snapshot and limits

Configure exactly one `args` or `method` source per `[service.catalog]`.
Both inherit the full environment plus `[service.backend.env]` overrides.
Use a trusted, read-only discovery operation. Each discovery has a
`timeout_ms` of 1–60,000 (default 5,000) through child exit. Stdin and
stdout are each bounded to 1 MiB, including RPC framing and progress.
Discovery never imposes a tool execution deadline.

The default MCP frame limit is 1 MiB per encoded message. A tool reply
includes both `content[0].text` and `structuredContent`, so the serialized
payload must fit twice, including JSON escaping and the response envelope.
Larger replies return `mcp_result_too_large` with the original request ID.

Each serving generation discovers once before binding. Static
`[[service.tools]]` entries come first, followed by the returned tools in
order. The combined service cannot be empty. Unknown control names, any
duplicate tool name within or across services, invalid schemas, malformed
replies and a merged full list exceeding the MCP frame bound all refuse
startup. `tools/list`, `tools/search`, Top-K and `tools/call` use this one
snapshot and the existing caller policy. `flr service reload` stops the
previous generation and discovers again; a failed reload leaves the
service stopped. `status` and `stop` do not run discovery.

### Rust SDK

Use `Registration::from_capabilities` with a `&[CapabilityDescriptor]`
and either backend. `CapabilityCatalog::new` wraps an owned descriptor
table for serialization. `CapabilityCatalog::from_json` decodes a raw
document; `NativeSpec::discover_catalog` runs the same discovery as TOML:

```rust,no_run
use fairliny_registrar::{CatalogSource, NativeBackend, NativeSpec, Registration};

fn registration() -> anyhow::Result<Registration> {
    let spec = NativeSpec::new("example-backend", vec!["serve".into()],
                               "jsonrpc.stdio.v2", vec![])?;
    let catalog = spec.discover_catalog(&CatalogSource {
        method: Some("rpc.discover".into()),
        ..Default::default()
    })?;
    Registration::from_capabilities("sample-service", "1", &catalog.tools,
        vec!["caller-a".into()], NativeBackend::new(spec)?)
}
```

## 3. Presets

`presets/example.toml` is a synthetic registration for `caller-a` and
`caller-b`. The connector forwards `EXAMPLE_SCOPE` as the `scope` caller
attribute when set. `item_list` and `item_inspect` are read-only.
`item_apply` and `item_cancel` are effect-bearing, and `item_cancel` uses
the reserved control channel.

Copy the preset and replace `example-backend` with a program on `PATH`
or an absolute path. The program must speak `flr.stdio.v1`. For an echo
test use `flr-stub-backend`. Start `flr serve --config <copy>` and run
`flr connector --caller caller-a` with the same `--home`. Supply your
own caller allowlist, schemas and effect flags before deployment.

## Tool search (all modes)

Every mode serves the same local `tools/search` extension over the served
catalog, so a caller can start from natural language instead of listing the
whole union first:

```json
{"jsonrpc":"2.0","id":2,"method":"tools/search",
 "params":{"query":"delete a collection","limit":5}}
```

The engine tokenizes tool names, descriptions and declared schema prose,
ranks them with Okapi BM25, then reranks the candidates with a lightweight
local semantic pass: cosine similarity over padded character trigrams, which
bridges morphology (`delete`/`deletion`) and small typos (`subscripton`) with
no model, network call or host vocabulary. It returns complete, callable
catalog entries for the best `limit` matches (default 10, max 100), each
blended score, `semanticRerank: true`, and the total number of BM25-matching
tools. The index is built once from the catalog snapshot because the
advertised capability is `listChanged: false`.

## On-demand Top-K projection (all modes)

With 100+ mounted tools, listing every schema is the expensive cold-start
path. A deployment opts into projection explicitly:

```toml
[server]
projection = "top_k"   # omit (or "full") for the traditional complete list
top_k = 8              # default 10, 1..100
```

Then `tools/list` accepts the same natural-language intent:

```json
{"jsonrpc":"2.0","id":2,"method":"tools/list",
 "params":{"query":"delete a collection","limit":5}}
```

It returns only the ranked schemas (`limit` may be smaller than, but not
larger than, the configured `top_k`), complete and callable as-is, plus a
`projection` block with `mode`, `query`, `limit`, `total` positive matches,
`catalogSize` and `semanticRerank`. The projection is advertised in
`initialize` under `capabilities.tools.projection`.

Compatibility is explicit in both directions:

- `projection = "full"` (the default) serves the traditional full catalog
  and refuses a query-bearing `tools/list` rather than silently ignoring it.
- In `top_k` mode, a `tools/list` without a `query` still returns the full
  catalog, so an unaware client is unaffected.
- Projection shapes only `tools/list`. Every catalog entry remains callable
  through `tools/call`, whether or not it appeared in a projection.

The retrieval core underneath is generic: `TextIndex` scores any
caller-supplied text-slice collection — BM25 plus cosine similarity over
padded character trigrams — so knowledge dedup, code indexing, context
selection and catalog search share one deterministic, model-free kernel.
Embedding hosts can mount it for their own admitted callers with
`retrieval_registration(name, version, callers)`, which declares two
non-effect tools: `text_search` (`{documents, query, limit?, mode?}` →
ranked `{index, score}` matches; `mode` is `keyword` or `hybrid`) and
`text_similarity` (`{left, right}` for one pair, or `{documents}` for the
whole upper triangle of a ≤64-slice collection). The triangle is ranked by
descending score and paged with `limit` (≤256 per call) and `offset` —
a 64-slice collection yields all 2,016 pairs over consecutive pages while
`total` always reports the full count. Collection sizes and byte
volumes are bounded in the declared schemas and enforced fail-closed.

## Choosing

| You are...                          | Mode |
|-------------------------------------|------|
| A Rust host owning the process      | Embedded SDK (`InProcessBackend` or `NativeBackend`) |
| Any host wanting a managed sidecar  | `flr` + `services.toml` |
| Reusing an existing admitted surface | Copy a preset, adjust callers/backends |
