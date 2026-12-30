---
name: service-decomposition
description: >-
  Splits a product goal or new backend into bounded Domain/System services
  (modular-monolith or microservices) with clear boundaries, ADRs, contract
  stubs, Ready cards with file leases, and hidden holdout tests. Do not use
  for standalone CLIs, static sites, games, bug fixes, or editing existing
  contracts (use service-contracts).
---

<!-- Generated from .ai/workflows/service-decomposition.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Service Decomposition

Turn a product goal for a network-backed application into small, contract-first
services that stay within context budgets, compile cleanly into Backstage
`catalog-info.yaml` descriptors (ADR-001), and slice into parallelizable Ready
cards backed by hidden holdout acceptance tests.

## Step 1: Map Domain, System, and bounded contexts

1. Group capabilities into `Domain -> System -> Component` entities with clear
   data ownership: every table, collection, or store has exactly **one**
   owning service (no shared databases).
2. Enforce context-rot limits from `.ai/policies/context-budget.yaml`
   (constitution Rule 18, counted with weighted/BPE tokens — never `chars/4`):
   - **<= 15 services per System** (split into multiple Systems if larger).
   - **<= 25K tokens per whole service** (`src` + `tests` + `contracts` +
     `README.md`; 25K–50K warns amber, > 50K must be split).
   - **<= 3K tokens public surface** (5K max) and **`consumesApis` <= 5**
     (warn when fan-in `consumedBy` exceeds 5–8).
3. Select topology explicitly as a first-class, co-equal choice recorded on the
   `System` annotation `agent-os.dev/topology`:
   - `modular-monolith` (default for solo and early-stage builds), or
   - `microservices` (one container per service when runtime isolation is
     needed).
   Both topologies use identical catalog descriptors, contracts, boundary
   checks, and context-fit gates so extracting containers requires no rewrite.

## Step 2: Record an ADR and obtain boundary approval

1. Author an ADR in `.ai/architecture/adr/` from `.ai/templates/adr.md`
   documenting bounded contexts, topology choice, data ownership, reuse-first
   tradeoffs (Rule 13), and reversibility.
2. Pause at the human boundary gate: obtain project-manager approval of the
   service boundaries and ADR before generating service code.

## Step 3: Scaffold service stubs and author contracts first

1. Generate each service skeleton via:
   `agent-os service new <name> --kind http|events --lang py|ts --topology modular-monolith|microservices`
   This creates `services/<svc>/catalog-info.yaml`, `contracts/`, fixed-section
   `README.md`, `PROGRESS.md`, `tests/contract/`, and (for `microservices`)
   `Dockerfile` plus a `compose.yaml` entry.
2. Author machine-readable contracts (`openapi.yaml` OpenAPI 3.1,
   `asyncapi.yaml` AsyncAPI 3, or `*.proto`) linked via
   `definition: {$text: ./contracts/<file>}`, and declare
   `agent-os.dev/base-url-env` on every consuming Component.
3. Run a cross-contract consistency check (unique entity names, resolved API
   references, fan-out <= 5, and `agent-os catalog validate --fit`).

## Step 4: Slice into Ready cards and hidden holdout tests (V1)

1. For each service, write Ready cards from `.ai/templates/implementation-card.md`
   sized to **<= 30 human-minutes** (`<= 300` net LOC soft / `<= 5` files;
   `<= 400` hard PR ceiling):
   - Machine-readable `depends_on: [...]` and `touches: [...]` file leases so
     independent cards and consumers (built against Prism contract mocks) can
     run in parallel without merge conflicts.
   - Observable Gherkin acceptance criteria including `@failure` scenarios.
   - Exact verification commands and reuse-first rationale.
2. **Write 1–3 hidden holdout acceptance tests per card (V1):**
   - Derive tests strictly from the card's Gherkin acceptance criteria.
   - Store them **outside the coder's worktree** under
     `~/.local/state/agent-os/holdout/<project>/<card>/`; never reference or
     copy them into the card prompt or Context Pack.
   - The build orchestrator runs holdout tests after the verifier passes and
     commits them as regression tests upon card completion.

## Stop-and-Ask boundaries

- **Boundary & ADR sign-off:** Never start service implementation before a
  human approves the bounded contexts, topology choice, and ADR.
- **Budget or coupling overruns:** Stop and escalate if a System exceeds 15
  services, a service cannot fit `<= 25K` tokens, or two services appear to
  require a shared database.
- **Paid dependencies:** Escalate any paid broker, managed service, or licence
  per constitution Rule 13 (`commit_to_paid_service` is human-only).

## Verification gate

Before handing off decomposed services to the build loop:
1. `agent-os catalog validate --fit` exits `0` with zero red services, valid
   `$text` links, and all fixed `README.md` sections populated.
2. Every Ready card passes `agent-os card validate <card>.md` (or
   `python3 tools/validate_card.py <card>.md`) with explicit `depends_on`,
   `touches`, Gherkin `@failure` scenarios, and verification commands.
3. 1–3 hidden holdout acceptance tests exist outside the coder worktree for
   each Ready card.
