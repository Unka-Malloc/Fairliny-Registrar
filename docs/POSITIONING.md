# Fairliny-Registrar positioning

Fairliny-Registrar is the controlled boundary from host-owned internal
capabilities to MCP services. It is not an agent runtime, a tool marketplace,
a document database, a messenger channel implementation or a Metera agent.

A host brings capabilities it already owns. The registrar converts them into
ordinary registrations, validates their catalogs before serving, and exposes
one governed MCP surface: `tools/list`, the local catalog-scoped
`tools/search` extension and ownership-routed `tools/call` over embedded
stdio or authenticated numeric-loopback HTTP.

## Conversion inputs

All conversion paths end in the same registration contract: service name and
version, ordered closed tool schemas, caller allowlist, effect/control
classification and one backend.

| Capability source | Conversion surface | Boundary property |
| --- | --- | --- |
| In-process Rust handler | `in_process_registration`, or `Registration::new` with `InProcessBackend` | The host's closure or trait object runs in-process; the registry still owns schema validation, routing, admission and invocation accounting. |
| Standard MCP subservice | `McpStdioBackend::discover_registration` with `McpStdioSpec` | The child is initialized as a standard MCP stdio peer, its `tools/list` catalog is discovered once, open or malformed schemas fail startup, and calls are forwarded as standard `tools/call` frames. |
| A4MC-style channel primitives | `channel_primitive_registration` with `ChannelPrimitivesBackend` | Host-supplied send/receive closures become two declared MCP tools. The registrar supplies the controlled boundary; the host keeps the channel semantics, schemas and adapter implementation. |
| Existing framed child backend | `NativeBackend` / `services.toml` | The original declarative sidecar path remains available for hosts using the bounded framed protocol. |

No path is a trust shortcut. Converted tools share the same rules as hand-
written registrations:

- duplicate tool names are startup errors, never first-come-wins merges;
- input schemas must be closed object schemas;
- a caller outside the owning registration's allowlist is refused before the
  handler runs, even if it is authenticated for another registration;
- an effect-bearing call whose post-write outcome is uncertain is reported
  `mcp_outcome_unknown` and is never replayed;
- child processes inherit the real environment plus explicit overrides.

## MCP boundary scope

`tools/search` and optional Top-K `tools/list` projection are catalog
projections only. Their BM25 + character-trigram implementation exists to
select among registered tools. The former general-purpose
`text_search`/`text_similarity` document-retrieval tool binding is
intentionally removed: arbitrary knowledge notes, code fragments and document
collections are host data problems, not part of this MCP service boundary.

## Observability snapshot

`Registry::stats_snapshot()` and `Dispatcher::stats_snapshot()` expose a
serializable `REGISTRY_STATS_SCHEMA` (`flr.registry-stats.v1`) value for Metera-style probes. The
snapshot is assembled synchronously from in-memory atomics: it performs no
I/O, contacts no metrics service and requires no probe-specific dependency.

It contains:

- registration names, versions, caller cardinality and tool cardinality;
- tool names plus their control/effect classification;
- per-tool, per-registration and whole-registry invocation counts:
  `total`, `admitted`, `refused`, `succeeded` and `failed`;
- whole-registry registration/tool/caller/control/effect cardinality.

It deliberately does not contain bearer tokens, caller rosters, caller
attributes, arguments, results, timestamps or backend payloads. The probe
owns collection time, transport, aggregation and retention. Concurrent reads
are approximate in the usual atomic-counter sense, but `total` is always the
sum of the snapshot's admitted and refused counts. In-flight calls are
visible in `admitted` before they appear in either `succeeded` or `failed`;
the two settlement counters partition only calls whose handler has already
settled.

## Non-goals

- deciding what a host tool means;
- admitting callers outside declarative allowlists;
- storing conversations, documents, channel messages or credentials;
- implementing A4MC platform adapters;
- implementing Metera collection or upload;
- silently widening a discovered standard MCP catalog whose schemas are not
  closed.
