# <service-name>

<!--
Canonical service README template (ADR-001, constitution Rule 17).
Save as `services/<svc>/README.md`. Keep every section; write "None" with a
reason when a section does not apply. This README plus the contract excerpt is
the public surface other services' agents load, so keep it within the
`public_surface_tokens` budget in `.ai/policies/context-budget.yaml`.
-->

## Purpose

<One or two sentences: the business capability this service owns and why it
is a separate boundary.>

## Owns data

<Tables, collections, or stores this service alone writes. No other service
reads or writes them directly.>

## Provides

<APIs from `providesApis` with links to `contracts/<file>` and the main
operations or events.>

## Consumes

<APIs from `consumesApis`, why each is needed, and the env var named by the
`agent-os.dev/base-url-env` annotation that injects the provider base URL.>

## Invariants

<Rules that must always hold, such as idempotency keys, ordering, or
monotonic states. Each invariant is covered by a test.>

## Failure modes

<How the service behaves when dependencies are slow, down, or return errors:
timeouts, retries, fallbacks, and the errors callers see.>

## Run/Test

```bash
<exact commands to run the service locally and run its unit and contract tests>
```
