---
name: service-contracts
description: >-
  Authors and evolves spec-first API contracts (OpenAPI 3.1, AsyncAPI 3,
  protobuf) using non-breaking expand-migrate-remove steps for consumers,
  generated clients, Schemathesis conformance, and drift gates. Do not use
  for initial system decomposition (use service-decomposition) or fetching
  consumed contracts (use contract-retrieval).
---

<!-- Generated from .ai/workflows/service-contracts.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Service Contracts

Author, evolve, and verify machine-readable service contracts so providers and
consumers stay decoupled, buildable in parallel against contract mocks, and
protected from breaking drift.

## Step 1: Author spec-first contracts

1. Treat `services/<svc>/contracts/` as the source of truth before writing
   provider or consumer code:
   - HTTP APIs: `openapi.yaml` (OpenAPI 3.1)
   - Event streams: `asyncapi.yaml` (AsyncAPI 3)
   - RPC interfaces: `*.proto` (protobuf)
2. Link every contract from the service's Backstage `API` entity via
   `definition: {$text: ./contracts/<file>}` — never inline specs inside
   `catalog-info.yaml`.
3. Declare `consumesApis` and `agent-os.dev/base-url-env` on every consuming
   `Component`. Never import another service's internal modules or share its
   database.

## Step 2: Evolve contracts via expand -> migrate -> remove

Never ship an in-place breaking change. Follow the three-phase protocol:
1. **Expand:** Add the new field, endpoint, or event alongside the existing
   surface (additive MINOR version bump), mark the legacy surface deprecated
   (`deprecated: true` / `x-sunset`), and keep both paths working.
2. **Migrate consumers card by card:** Update each consuming service in its
   own small card (`depends_on` the expanded contract), verifying consumer
   tests and optional-field usage against the new contract.
3. **Remove:** Only after zero consumers depend on the deprecated surface,
   remove it with a MAJOR `info.version` bump and an accepted ADR.

## Step 3: Generate clients and run conformance tests

1. Generate typed clients/models from the validated spec instead of hand-coding
   DTOs; let consumers build concurrently against Prism mocks generated from
   the provider's contract.
2. Maintain provider verification and consumer expectations under
   `services/<svc>/tests/contract/`.
3. Verify live implementation-to-spec conformance with **Schemathesis** (and
   optional Arazzo 1.1.0 multi-service flows during integration).

## Stop-and-Ask boundaries

- **Breaking contract change:** Stop for an ADR, MAJOR `info.version` bump,
  migration plan, and human sign-off before removing any published surface.
- **New service or boundary shift:** Escalate and run `service-decomposition`
  with an ADR instead of silently adding services inside a contract edit.
- **Shared data store:** Never share tables or databases across services;
  escalate if a boundary appears to require shared storage.
- **Paid contract broker:** Use OSS self-hosted verification only; any paid
  broker (e.g. PactFlow) requires explicit human approval (Rule 13).

## Verification gate

Before marking a contract change Ready or Done:
1. `agent-os catalog validate --fit` exits `0` (valid `$text` refs, fan-out,
   and context budgets).
2. `repo-guard contracts . --catalog --base <ref>` exits `0` (strict
   `oasdiff`/`buf` + AsyncAPI diff + consumer optional-field checks).
3. Contract tests under `services/<svc>/tests/contract/` and Schemathesis
   conformance pass (or record any unrun live check as an Unverified Surface).
