# Fairliny-Registrar

Fairliny-Registrar is a registration-based MCP service dispatcher. Each
host declares named services with a catalog of closed tool input schemas,
a caller allowlist, and a handler backend. The dispatcher serves the combined
catalog over stdio or loopback HTTP with per-caller ephemeral bearer tokens.

## Quick Usage

```sh
flr serve --config services.toml          # foreground
flr service start --config services.toml  # detached
flr service status
flr service reload --config services.toml
flr service stop
flr connector --caller caller-a           # stdio bridge for an admitted caller
```

The service and connector must use the same state directory. To override
the default, pass `--home` to each command. The connector requires an
explicit `--caller`; discovery still decides whether the caller is admitted.

A trusted launcher passes `--approved-digest sha256:<lowercase hex>` to
`serve`, `service start` or `service reload`. The running executable measures
itself before serving. Detached launches forward the approval to the child;
a mismatch refuses reload before stopping the existing service. The approval
is not a `services.toml` setting. Direct developer launches may omit it.

The [integration guide](docs/integration-modes.md) covers the Rust SDK,
`services.toml`, and service presets.

## Key Capabilities

- **Registration** — a service name + version, an ordered tool catalog, a
  caller allowlist, a handler backend, and an optional control-channel
  reservation for cancellation-class tools.
- **Automatic catalog sync** — use `[service.catalog]` with
  `args = ["catalog", "--json"]` or `method = "rpc.discover"` for a
  `jsonrpc.stdio.v2` backend. Startup and `flr service reload` import one
  `flr.catalog.v1` snapshot per configured service, after any static tools.
  Every descriptor requires an explicit `effect` boolean. Discovery errors,
  invalid schemas and collisions stop startup before anything binds.
  Rust hosts can use `Registration::from_capabilities` directly.
  See [catalog sync](docs/integration-modes.md#automatic-catalog-sync)
  for the wire format, envelope pointers and discovery limits.
- **Union catalog** — `tools/list` returns every registration's tools in
  declaration order. `tools/call` routes to the owning registration and
  enforces that registration's caller allowlist.
- **Tool search** — `tools/search` is a local extension over that same
  catalog. It scores each tool's name, description and declared schema
  prose with Okapi BM25, reranks the candidate set with a lightweight
  character-trigram semantic pass (morphology and typo proximity, no model
  or network), then returns the top-K complete catalog entries for a
  natural-language intent (`{"query":"delete a collection", "limit":5}`
  → `{query, limit, total, semanticRerank, tools, matches}`; default 10,
  max 100). A caller can project only the matching subset into its context
  instead of listing the whole union first. The index is built once from
  the served catalog, matching `listChanged: false`.
- **On-demand projection** — a `[server] projection = "top_k"` deployment
  (with `top_k = <1..100>`) accepts an intent on `tools/list` itself:
  `{"query":"delete a collection","limit":5}` returns only the ranked
  schemas plus a `projection` block. Omitting the query — or keeping the
  traditional `projection = "full"` default — still returns the complete
  catalog, and every omitted entry remains callable. 100+ mounted tools can
  therefore cost a handful of schemas at cold start instead of the whole
  union.
- **Generic text retrieval** — the same core is a business-free primitive:
  `TextIndex` scores any caller-supplied text-slice collection with BM25
  plus a lightweight semantic layer (cosine over padded character
  trigrams — `deletion` ≈ `delete` across inflections and scripts, no
  model, no dictionary), and `similarity`/`semantic_similarity` score
  pairs for deduplication. `retrieval_registration(name, version,
  callers)` mounts it as an ordinary registration — `text_search` ranks
  a per-call `documents` collection (`keyword` or `hybrid` mode),
  `text_similarity` scores a `left`/`right` pair or the ranked pair
  triangle of a ≤64-slice collection, paged with `limit`/`offset` —
  pure functions over the call payload, bounded and non-effect, admitted
  under the host's own caller allowlist.
- **Collision = startup error** — two registrations declaring the same tool
  name refuse the whole config before anything serves. Never first-come-wins.
- **Backends** — `NativeBackend` pools child processes speaking a bounded
  newline-framed JSON protocol (`NativeSpec.program + args`, `{request}`
  placeholder in `invoke`, separate control pool); `InProcessBackend` takes a
  Rust trait-object handler for embedding hosts.
- **Callers** — each admitted caller gets a fresh bearer token per service
  generation, published through owner-only private discovery; the connector
  reads it and bridges the caller's stdio frames to the loopback service.

## Security boundary

- HTTP binds numeric loopback only (`127.0.0.1`, random port); exact `Host`
  check, `Origin` must be absent, bounded headers/connections/sessions.
- Bearer tokens are per-caller, per-generation, never logged.
- Discovery lives under the state root (`--home`, else the
  platform user-data dir) with owner-only permissions, atomic writes and
  OS-lease liveness cleanup of stale publications.
- Tool input schemas are closed (`additionalProperties: false`, object
  schemas only) and validated before the call reaches a backend.
- Sessions idle for an hour are reaped — never mid-request, since an
  in-flight call pins its session. The TTL bounds only how long a dead
  session holds its slot: a live connector replays the client's own
  `initialize` to mint a replacement and retries the frame once,
  invisibly to the caller, so a connector may idle as long as its caller
  process lives, including across overnight idle periods.
- An effect-bearing call (`effect = true`) whose transport fails mid-flight
  is reported `mcp_outcome_unknown` and is never replayed by a connector.
- Backend children inherit the real environment plus explicit `env`
  overrides — never a stripped environment.

## Repository layout

```text
src/wire.rs            JSON-RPC/MCP framing, stdio lines, HTTP bodies
src/server.rs          the service-neutral engine: initialize, tools/list,
                       tools/search, tools/call, cancellation, bounded frames
src/search.rs          generic BM25 + trigram-semantic retrieval core;
                       ToolSearchIndex adapter for tools/search, Top-K
                       projection and the host-mountable
                       text_search/text_similarity tools
src/registry.rs        Registration/Registry/ToolSpec/CallerContext/Channel
src/catalog_sync.rs    versioned capability descriptors and SDK registration
src/application.rs     Dispatcher = McpApplication over the Registry
src/backend/           NativeBackend (pooled child) + InProcessBackend
src/transport.rs       authenticated loopback HTTP + discovery + health
src/private_state.rs   owner-only state root custody (Unix)
src/windows_private_state.rs  Windows ACL policy (cfg-gated)
src/lifecycle.rs       serve/service start|stop|status|reload, OS lease
src/connector.rs       stdio→HTTP caller bridge
src/config.rs          services.toml composition root
src/bin/flr.rs        the binary
src/bin/stub_backend.rs  synthetic framed-protocol fixture for tests
presets/example.toml   synthetic service with a reserved control tool
docs/integration-modes.md
skills/                sdk + sidecar host skills
tests/serve.rs         end-to-end contract proof over the stub backend
```

## Verify

```sh
scripts/verify.sh   # fmt --check, clippy -D warnings, workspace tests
```

License: AGPL-3.0-or-later.
