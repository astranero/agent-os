---
name: contract-retrieval
description: >-
  Fetches consumed API contracts and service READMEs via the read-only
  contract-retriever subagent (or CLI fallback) before cross-service edits,
  returning a budgeted static-first Context Pack with a Gaps section. Do not
  use for authoring or evolving API specs (use service-contracts) or initial
  system design (use service-decomposition).
---

<!-- Generated from .ai/workflows/contract-retrieval.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Contract Retrieval

Load only the bounded public contracts and service READMEs needed for a
cross-service task — never neighboring services' internal source code — so
agent context stays lean, accurate, and cache-prefix stable.

## Step 1: Invoke `contract-retriever` before cross-service edits

Before changing any handler, client, or test that touches a consumed API or
crosses a service boundary, delegate retrieval to the strictly read-only
`contract-retriever` subagent with:
- Target service name (`services/<svc>`) and card scope
- Specific consumed APIs (`consumesApis`) or endpoints relevant to the card

## Step 2: Enforce static-first Context Pack layout

Require a concise Markdown Context Pack (never pretty-printed JSON) ordered so
shared static context precedes dynamic per-card details:
1. **Target Service & Provided Contracts** (sorted by path/API name)
2. **Target Service README Public Surface** (`Purpose`, `Provides`, `Consumes`,
   `Invariants`, `Failure modes`)
3. **Consumed Contract Excerpts** (sorted by API name, citing exact file paths
   and `agent-os.dev/base-url-env` variables — contracts only, zero sibling
   source code, zero lockfiles/build outputs)
4. **`## Gaps`** — explicit list of any missing contracts, broken `$text`
   links, or undocumented fields/errors (`None` when complete)

## Step 3: CLI fallback when subagent is unavailable

If `contract-retriever` cannot be invoked in the current harness, assemble the
exact same static-first Markdown Context Pack locally via read-only commands:
- `agent-os catalog query <service>`
- `agent-os catalog graph` (when inspecting fan-in/fan-out)
- `repo-guard jit-context` (when locating targeted symbols inside the target
  service only)

## Step 4: Apply the strict Gaps rule

Never guess or invent undocumented endpoints, request/response fields, status
codes, or event payloads. When `## Gaps` lists any missing contract detail
required by the current card, pause coding and author or clarify the contract
first using `service-contracts`.

## Stop-and-Ask boundaries

- **Blocking `Gaps`:** Escalate whenever a consumed contract is missing,
  ambiguous, or unlinked from `catalog-info.yaml`.
- **Internal coupling requests:** Refuse requests to import or read another
  service's private internals or database tables; escalate to define a contract.
- **Public surface budget overrun:** Flag any public surface exceeding the
  budget in `.ai/policies/context-budget.yaml` (`<= 3K` default, `5K` max).

## Verification gate

Before starting implementation on a cross-service card:
1. Context Pack is concise Markdown ordered static-first (sorted contracts
   above per-card instructions) and ends with an explicit `## Gaps` section.
2. Zero internal source files from neighboring services were loaded.
3. Every consumed API referenced in the card exists in `consumesApis` and has
   a resolved contract path or an escalated `Gaps` entry.
