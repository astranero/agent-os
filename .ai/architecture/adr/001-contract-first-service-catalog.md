# ADR-001 — Adopt a contract-first, Backstage-compatible service catalog

<!--
Accepted ADRs are immutable: supersede with a new ADR rather than rewriting.
This file is project-specific and is excluded from shipped package data
(`resources.EXCLUDED_AI_PREFIXES`).
-->

- Status: accepted
- Date: 2026-12-29
- Owner: architect
- Supersedes: None
- Approved by: astranero (project manager), via approval of the v0.5 contract-first services plan

## Context

Agent OS v0.4 governs single repositories but has no machine-readable map of
services, their owned data, or the contracts between them. Measured
Antigravity sessions peak at a median of ~206K tokens (Gemini Neon), well past
the point where context rot degrades reasoning. Agents working on one service
currently read neighbouring service code instead of a bounded contract,
because nothing tells them where the boundary is or which contract to load.
Later slices (Context Pack retrieval, the context-fit gate, service scaffold,
the parallel build loop) all need one deterministic source of truth for
service boundaries and contract locations.

## Decision

1. Every application with a network backend is described by a service catalog
   using Backstage descriptor format (`apiVersion: backstage.io/v1alpha1`) with
   the kinds `Domain`, `System`, `Component`, `API`, and `Location`.
2. Layout: a root `catalog-info.yaml` (System + Location targets) and one
   `services/<svc>/` directory per service containing `catalog-info.yaml`
   (Component + API), `README.md`, `PROGRESS.md`, `contracts/` (OpenAPI 3.1,
   AsyncAPI 3, or `.proto`; the source of truth), and `tests/contract/`.
3. API definitions are linked with `definition: {$text: ./contracts/<file>}`,
   never inlined. Consumers declare `consumesApis`; providers `providesApis`.
4. Each service `README.md` has the fixed sections Purpose, Owns data,
   Provides, Consumes, Invariants, Failure modes, and Run/Test.
5. Cross-service base URLs are injected through an env var named by the
   `agent-os.dev/base-url-env` annotation on the consuming Component.
6. `modular-monolith` and `microservices` (one container per service) are
   co-equal, first-class topologies recorded in the System annotation
   `agent-os.dev/topology`. `modular-monolith` is the documented solo and
   early-stage default. Both use the same catalog, contracts, boundary checks,
   and size gate, so extracting a container later needs no rewrite.
7. `.ai/policies/service-catalog.schema.json` is the published schema.
   `agent_os.service_catalog.validate_catalog()` enforces it with hand-coded
   checks so that PyYAML stays the only runtime dependency; tests cross-check
   fixtures against the schema with `jsonschema` (dev-only).
8. Context budgets (`.ai/policies/context-budget.yaml`) are counted with
   file-type-weighted divisors or a BPE tokenizer, never `chars/4`.

## Alternatives considered

- **Existing:** `.ai/contracts/` plus `templates/contract.md` describes single
  contracts but not ownership, consumers, or topology; kept for module/CLI
  contracts.
- **Open source, Backstage descriptor format (chosen):** widely understood,
  tool-compatible (Backstage, Roadie, Port importers), and YAML-only, so no
  server is needed.
- **Open source, OpenAPI-only folder convention:** no ownership or consumer
  graph; cannot express events or fan-in.
- **Open source, Compass / OpsLevel / Cortex YAML:** vendor-specific formats
  tied to paid platforms.
- **Build a bespoke schema:** more freedom but no ecosystem; rejected.

## Reuse and cost

Decision: open-source
Alternatives checked: existing `.ai/contracts/` (insufficient graph), Backstage
descriptor format (free, Apache-2.0 spec, no runtime server), vendor catalogs
(paid, rejected), bespoke schema (higher maintenance). Runtime cost is zero:
PyYAML only, `jsonschema` stays a dev dependency.
Approved by: None

## Consequences

- **Positive:** agents load a bounded public surface (contract + README) for
  neighbours instead of their code; deterministic catalog validation enables
  Context Packs, the context-fit gate, scaffolding, and parallel scheduling.
- **Negative / tradeoffs:** hand-coded validation must be kept in sync with the
  JSON Schema (mitigated by schema cross-check tests); projects must maintain
  catalog files alongside code.
- **Affected components:** constitution Rules 17 and 18, `architecture.md`,
  `templates/contract.md`, `templates/implementation-card.md`, new
  `templates/catalog-info.yaml`, `templates/service-readme.md`,
  `policies/service-catalog.schema.json`, `policies/context-budget.yaml`, and
  `src/agent_os/service_catalog.py`.

## Reversibility

The catalog is additive metadata: removing `catalog-info.yaml` files returns a
project to v0.4 behaviour. Descriptor files are standard Backstage YAML and can
be imported into Backstage or migrated to another catalog format by script. A
future ADR can supersede the topology default without touching contracts.
