# Contract — <interface, API, CLI, or schema name>

<!--
Canonical Contract template.
Store OpenAPI contracts under `.ai/contracts/openapi/`, JSON Schemas under
`.ai/contracts/schemas/`, and cross-module or CLI contracts under `.ai/contracts/`.
Service contracts in a service catalog (ADR-001) live in
`services/<svc>/contracts/` and are linked from that service's
`catalog-info.yaml` API entity via `definition: {$text: ./contracts/<file>}`.
Review contracts before or alongside the first implementing code.
-->

- Version: <MAJOR.MINOR.PATCH>
- Compatibility: <additive | deprecating | breaking>
- Owner: <architect>
- Related ADR: <ADR-NNN or None>

## Purpose

<What callers rely on this contract for, and which boundary it defines.>

## Interface specification

<Endpoints, CLI flags/exit codes, function signatures, event payloads, or
links to OpenAPI / JSON Schema files, including required vs. optional fields
and strict validation rules.>

## Error schema

<Explicit error codes, HTTP statuses or exit codes, error payload structure,
and guarantees that stack traces or secrets are never exposed.>

## Compatibility and migration

<Backward-compatibility guarantees. For breaking or deprecating changes, link
the ADR, version bump, deprecation window, and rollback or migration steps.>

## Verification and contract tests

<Exact schema validators, contract tests, or golden fixtures that enforce this
contract in local verification and CI.>
