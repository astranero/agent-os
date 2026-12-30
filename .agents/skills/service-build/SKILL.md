---
name: service-build
description: >-
  Runs the contract-first service build loop over Ready cards via agent-os
  build plan, run, next, integrate, and report with parallel DAG scheduling,
  fail-fast gates, diversified 3-strike retries, and strict cost mode. Do
  not use for splitting new goals (use service-decomposition) or evolving
  specs (use service-contracts).
---

<!-- Generated from .ai/workflows/service-build.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Service Build

Execute contract-first Ready implementation cards through the deterministic,
context-rot-resistant build orchestrator (`agent-os build`), keeping every card
inside one fresh agent, one isolated local-disk worktree, stacked fail-fast
gates, and cross-family transcript-isolated verification.

## Step 1: Plan the parallel DAG and verify pre-flight invariants

1. Inspect the build graph, context-fit status, and pre-flight warnings:
   `agent-os build plan [--cards-dir <dir>] [--parallel 4]`
2. Confirm `catalog-info.yaml` passes validation and zero services are red
   (`> 50K` weighted/BPE tokens). Review any disabled-MCP pre-flight warnings
   (`~/.gemini/config/mcp_config.json` stdio entries require `inheritMcp: false`
   on build agents).
3. Keep runtime ledgers, locks, and git worktrees strictly on local disk under
   `~/.local/state/agent-os/` (never inside Google Drive or `/tmp/`).

## Step 2: Execute cards (parallel by default, `--parallel 1` deterministic)

1. Run the full ready DAG concurrently with automatic file-lease conflict
   serialization, quota-aware concurrency scaling (`4 -> 2 -> 1 -> quota_pause`),
   and a serial `MergeQueue` (rebase -> re-run gates -> fast-forward):
   `agent-os build run [--cards-dir <dir>] [--parallel 4]`
2. Use `--parallel 1` when debugging or verifying deterministic sequential
   equivalence, or run/resume a single card with:
   `agent-os build next [--cards-dir <dir>]`
   `build next` always resumes an existing `in_progress` or `quota_pause` card
   from the local-disk ledger before claiming a new card (zero duplicate claims).
3. Use `agent-os build emit-workflow` only when emitting the secondary
   `run_workflow` script fallback (`with_budget` sized in millions of tokens).

## Step 3: Enforce strict cost mode, 3-strike ladder, and stacked gates

1. **Strict cost mode (`mode: strict`, default):** allow only Tier 0 and Tier 1
   levers (static-first byte-identical cache prefix above
   `--- [CACHE BREAKPOINT] ---`, structured gate digests with `Full log:` paths,
   and terse schema-validated `<= 1.5K` token returns). Refuse any Tier 2 or
   rejected lever immediately.
2. **Concurrent fail-fast deterministic gates:** after each `service-coder`
   attempt, run `gate.tests`, `gate.test_tampering`, `gate.contract_drift`,
   `gate.repo_guard_diff`, `gate.context_fit`, and `gate.mutation` concurrently.
   A red deterministic gate records a strike immediately without invoking the
   LLM verifier.
3. **Concurrent independent review:** once all deterministic gates pass, run
   the strictly read-only, cross-family `service-verifier` (with target service
   files, contracts, `git diff`, tampering flags, and raw gate log paths — zero
   coder reasoning transcript) in parallel with hidden V1 `gate.holdout` tests.
4. **Diversified 3-strike ladder:**
   - Attempt 1: fresh primary `service-coder` with static-first Context Pack.
   - Attempt 2: fresh primary `service-coder` with stripped deterministic
     failure digest (`Full log:` pointer) and contrarian prompt (never prior
     reasoning trace or failed patch).
   - Attempt 3: fresh cross-family `service-coder` with the stripped digest.
   - Strike 3 failure: mark ledger `escalated` and halt cleanly with
     `needs_human` and full provenance escalation packet.
5. **Completion:** merge through the serial `MergeQueue` (merge conflicts or
   red post-rebase gates become strikes; `main` stays clean), promote V1
   holdout tests into permanent regression tests, append a 1-line note to
   `services/<svc>/PROGRESS.md`, and complete the run with a Verification
   Receipt.

## Step 4: Integrate and calibrate telemetry

1. Run live cross-service conformance and multi-service flows:
   `agent-os build integrate [--otel-lgtm]`
2. Inspect failures, waiting bottlenecks, and calibrated pass rates:
   - `agent-os telemetry trace <run|card>`
   - `agent-os telemetry where [--since 7d] [--by stage|lever]`
   - `agent-os build report [--since 30d]`

## Stop-and-Ask boundaries

- **Strike 3 or `needs_human`:** Halt immediately whenever a card reaches its
  3-strike retry cap or a coder returns `needs_human`; hand the escalation
  packet (`git diff --stat`, attempts, failure digests, log paths) to a human.
- **Quota exhaustion (`quota_pause`):** Pause cleanly with the reset timestamp
  when 5-hour quota falls below policy threshold or the cross-family model
  bucket is exhausted; resume later via `agent-os build next`.
- **Policy or security boundaries:** Never enable Tier 2 levers in strict mode,
  never bypass test-tampering or contract-drift gates, and never commit
  generated provider artifacts from card workers.

## Verification gate

Before declaring a service build complete:
1. Every card in scope has ledger status `completed` with a non-empty
   Verification Receipt and promoted V1 holdout regression tests.
2. `agent-os build integrate` passes (or explicitly lists any missing tool such
   as `mutmut`, `schemathesis`, or Arazzo runner under Unverified Surface).
3. `agent-os telemetry trace latest` and `agent-os build report` show zero
   unresolved failing spans and record active `agent_os.levers`.
