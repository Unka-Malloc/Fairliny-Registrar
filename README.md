# Fairliny-Registrar

A controlled internal-capability → MCP service boundary. A host registers
named tool services — an ordered catalog of closed input schemas plus a
handler backend — and the dispatcher serves their union catalog over
authenticated MCP: stdio for embedding, numeric-loopback HTTP for local
callers behind per-caller ephemeral bearer tokens.

The machinery is a service-neutral dispatcher core, generalized so it
carries no host or agent semantics of its own. Internal Rust handlers,
standard MCP stdio subservices and host channel primitives all converge on
the same registration contract. `flr` is the standalone binary that serves
declaratively-registered services from a TOML file. See
[docs/POSITIONING.md](docs/POSITIONING.md) for the boundary contract and
non-goals.

```text
flr serve --config services.toml [--home <dir>]   # foreground
flr service start --config services.toml          # detached
flr service status|stop|reload
flr connector --caller <provider>                 # stdio bridge for a caller
```

## The model

- **Registration** — a service name + version, an ordered tool catalog, a
  caller allowlist, a handler backend, and an optional control-channel
  reservation for cancellation-class tools.
- **Union catalog** — `tools/list` returns every registration's tools in
  declaration order. `tools/call` routes to the owning registration and
  enforces that registration's caller allowlist.
- **Tool search** — `tools/search` is a local extension over that same
  catalog. It scores each tool's name, description and declared schema
  prose with Okapi BM25, reranks the candidate set with a lightweight
  character-trigram semantic pass (morphology and typo proximity, no model
  or network), then returns the top-K complete catalog entries for a
  natural-language intent (`{"query":"delete a conversation", "limit":5}`
  → `{query, limit, total, semanticRerank, tools, matches}`; default 10,
  max 100). A caller can project only the matching subset into its context
  instead of listing the whole union first. The index is built once from
  the served catalog, matching `listChanged: false`.
- **On-demand projection** — a `[server] projection = "top_k"` deployment
  (with `top_k = <1..100>`) accepts an intent on `tools/list` itself:
  `{"query":"delete a conversation","limit":5}` returns only the ranked
  schemas plus a `projection` block. Omitting the query — or keeping the
  traditional `projection = "full"` default — still returns the complete
  catalog, and every omitted entry remains callable. 100+ mounted tools can
  therefore cost a handful of schemas at cold start instead of the whole
  union.
- **Capability conversion** — `in_process_registration` exposes an
  in-process Rust handler as a controlled registration;
  `McpStdioBackend::discover_registration` initializes a standard MCP stdio
  subservice, validates its discovered closed catalog and forwards
  `tools/call`; `channel_primitive_registration` converts host-owned
  send/receive primitives (for example an A4MC-style normalized channel
  adapter or test double) into two admitted tools while the host keeps the
  channel semantics. Every path converges on the same collision, schema,
  allowlist and effect rules.
- **Catalog-scoped MCP retrieval** — at the service boundary, retrieval is
  `tools/search` and projection over registered tools. The former generic
  `text_search`/`text_similarity` document-retrieval tool binding is not
  part of this boundary.
- **Dependency-free stats snapshot** — `Registry::stats_snapshot()` and
  `Dispatcher::stats_snapshot()` return serializable
  `REGISTRY_STATS_SCHEMA` (`flr.registry-stats.v1`) data assembled from in-memory atomics: registration
  shape plus per-tool/per-registration/registry `total`, `admitted`,
  `refused`, `succeeded` and `failed` invocation counts. It performs no I/O
  and carries no tokens, caller rosters, attributes, arguments or results,
  so a Metera-style probe can collect it without a metrics-service
  dependency.
- **Collision = startup error** — two registrations declaring the same tool
  name refuse the whole config before anything serves. Never first-come-wins.
- **Backends** — `NativeBackend` pools child processes speaking a bounded
  newline-framed JSON protocol (`NativeSpec.program + args`, `{request}`
  placeholder in `invoke`, separate control pool); `InProcessBackend` takes a
  Rust trait-object handler for embedding hosts; `McpStdioBackend` pools
  standards-speaking MCP stdio subservice sessions.
- **Callers** — each admitted caller gets a fresh bearer token per service
  generation, published through owner-only private discovery; the connector
  reads it and bridges the caller's stdio frames to the loopback service.

## Security boundary

- HTTP binds numeric loopback only (`127.0.0.1`, random port); exact `Host`
  check, `Origin` must be absent, bounded headers/connections/sessions.
- Bearer tokens are per-caller, per-generation, never logged.
- Discovery lives under the state root (`--home`, `FLR_HOME`, else the
  platform user-data dir) with owner-only permissions and atomic writes.
  Caller, control and peer-proof credentials resolve through a process-bound
  `credential-lease`; lease expiry or generation rotation closes the next
  authenticated request, and stale publications are never trusted without a
  fresh peer proof.
- Tool input schemas are closed (`additionalProperties: false`, object
  schemas only) and validated before the call reaches a backend.
- Sessions idle for an hour are reaped — never mid-request, since an
  in-flight call pins its session. The TTL bounds only how long a dead
  session holds its slot: a live connector replays the client's own
  `initialize` to mint a replacement and retries the frame once,
  invisibly to the caller, so a connector may idle as long as its caller
  process lives (an overnight IDE or agent session is the normal case).
- An effect-bearing call (`effect = true`) whose transport fails mid-flight
  is reported `mcp_outcome_unknown` and is never replayed by a connector.
- Backend children inherit the real environment plus explicit `env`
  overrides — never a stripped environment.

## Repository layout

```text
src/wire.rs            JSON-RPC/MCP framing, stdio lines, HTTP bodies
src/server.rs          the service-neutral engine: initialize, tools/list,
                       tools/search, tools/call, cancellation, bounded frames
src/search.rs          local BM25 + trigram-semantic retrieval core and the
                       catalog-scoped ToolSearchIndex/projection adapters
src/registry.rs        Registration/Registry/ToolSpec/CallerContext/Channel
                       plus the dependency-free invocation-stats snapshot
src/application.rs     Dispatcher = McpApplication over the Registry
src/capability.rs      explicit conversion helpers for Rust handlers and
                       host channel send/receive primitives
src/backend/           NativeBackend (pooled framed child), InProcessBackend
                       and McpStdioBackend (standard MCP stdio subservice)
src/transport.rs       authenticated loopback HTTP + discovery + health
src/credentials.rs     credential-lease kinds, handoff intake and validation
src/state.rs           owner-only state-root and discovery-file publication
src/lifecycle.rs       serve/service start|stop|status|reload custody
src/connector.rs       stdio→HTTP caller bridge
src/config.rs          services.toml composition root
src/bin/flr.rs        the binary
src/bin/stub_backend.rs  synthetic framed + standard-MCP fixture for tests
presets/               declarative service files (incl. subagents)
docs/POSITIONING.md    boundary, conversion inputs, stats contract, non-goals
docs/integration-modes.md
skills/                sdk + sidecar host skills
tests/conversion.rs    end-to-end conversion proof: Rust handler, standard
                       MCP subservice and mock A4MC-style channel primitives
tests/serve.rs         end-to-end contract proof over the stub backend
```

## Verify

```sh
scripts/verify.sh   # fmt --check, clippy -D warnings, workspace tests
```

License: AGPL-3.0-or-later.
