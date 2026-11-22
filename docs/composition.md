# Composition: one registry, two serving shapes

Fairliny-Registrar embeds cleanly as a host's tool registration engine. A host registers its named services—CLI-backed tools, catalogs, control surfaces—and the engine serves their union `tools/list`, ownership-routed `tools/call`, caller allowlists, and authenticated loopback boundary.

## Two serving shapes, one registry

- **Standalone** — the `flr` binary or library serving a host's own boundary over stdio or loopback HTTP with per-caller ephemeral bearer tokens.
- **Composed** — embedded inside a host face such as Fairliny-Gateway, serving MCP alongside model forwarding.

Both shapes share one `Registry` constructed at the composition root so auth domains, catalogs, and token issuers stay unified across every exposed face.

## Generic core, declarative presets

The core handles registration, catalog union, ownership routing, and the loopback boundary, while host-specific tools, admitted callers, and child-protocol choices live in declarative presets (`presets/`). The `Dispatcher` type name reflects internal ownership routing across registrations.
