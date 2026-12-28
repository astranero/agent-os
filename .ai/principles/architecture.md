---
version: 0.3.0
status: accepted
owner: architect
---

# Architecture principles

## Decisions are recorded

- Any change to system boundaries, a published contract, the data model, a
  runtime dependency, or a cross-cutting pattern requires an architecture
  decision record in `.ai/architecture/adr/` authored from `.ai/templates/adr.md`.
- An ADR states context, decision, alternatives considered, reuse and cost,
  consequences (including explicit tradeoffs), and how the decision can be
  reversed. Status is `proposed`, `accepted`, `superseded`, or `rejected`.
- Accepted ADRs are immutable: to change direction, author a new ADR that
  supersedes the previous one and update the old ADR's status link only.
- An ADR that introduces a component, library, or service lists the existing
  and open-source alternatives considered and the total cost of each, and
  follows the order of preference in `engineering.md` (existing,
  open source, build, paid).

## Contracts first

- HTTP APIs are described in OpenAPI under `.ai/contracts/openapi/`; data
  shapes in JSON Schema under `.ai/contracts/schemas/`; cross-module or CLI
  contracts follow `.ai/templates/contract.md`.
- A contract is reviewed and merged before or together with the first code
  that implements it, never after.
- Contract changes are classified as additive, deprecating, or breaking.
  Breaking changes need an ADR, a new version, and a migration plan.

## Boundaries and modularity

- Each module has one clear responsibility (`<= 600` lines), cohesive classes
  (`LCOM4 == 1`), and a documented public surface. Callers depend on that
  surface, not on private internals (`_helper` imports across modules are
  forbidden).
- Trust boundaries (user input, network, third-party services, file uploads,
  inter-service calls, and external MCP/tool surfaces) are named in the design
  and in the threat model (`.ai/templates/threat-model.md`).
- Business rules live in pure code that can be tested without network,
  database, or UI.
- Governance vs. analysis state: `.ai/` holds committed Agent OS governance
  (principles, roles, policies, templates, workflows); `.repo-guard/` holds
  machine-managed static-analysis state (baselines, VEX attestations, config,
  and append-only metrics/feedback logs). Neither tool overwrites the other's
  directory.

## Non-functional requirements

- Every story that touches performance, availability, privacy, or cost names
  a measurable target on the card, or states explicitly that none applies.
- Data migrations are additive first (expand, migrate, contract) so that
  each step can be rolled back.

## Change control

- The architect does not change acceptance criteria after a card enters In
  Progress. If the criteria are wrong, the card returns to Ready with a
  recorded reason.
- Developer agents may not change architecture. They escalate with a short
  proposal and wait for an ADR.
