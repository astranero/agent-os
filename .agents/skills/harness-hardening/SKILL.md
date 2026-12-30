---
name: harness-hardening
description: >-
  Buffers recurring antipatterns and agent mistakes, clusters root causes,
  promotes systemic fixes up the deterministic constraint ladder (types,
  linters, repo-guard rules, scripts, hooks), and prunes mechanical prose
  rules into code. Use when hardening a repo or fixing repeated failures. Do
  not use for one-off bugs (use systematic-debugging).
---

<!-- Generated from .ai/workflows/harness-hardening.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Harness Hardening

Turn recurring bugs, tech-debt smells, and repeated agent corrections into
deterministic repository constraints — instead of playing whack-a-mole with
isolated patches or adding ever-longer prose instructions.

## Stage 1: Buffer patterns before patching

When scanning a repo for smells, triaging related bugs, or noticing a repeated
agent mistake, **log before mass-patching** using `agent-os patterns`:

```bash
# Repo-local buffer (.agents/pattern-buffer.md by default):
agent-os patterns add \
  --pattern "Raw SQL string interpolation" \
  --severity high \
  --example "src/api/users.py:42"

# Cross-repo agent habits (~/.gemini/config/pattern-buffer.md):
agent-os patterns add --global \
  --pattern "Forgot to re-run typecheck after cleanup edit" \
  --severity medium

# Inspect open clusters ready for promotion:
agent-os patterns clusters
```

- **Anti-whack-a-mole rule:** If an audit finds 3+ instances of the same smell,
  buffer them first and run `clusters` before firing isolated symptom patches.
- **Promotion threshold:** Promote an open cluster to Stage 2 once `count >= 2`,
  or at `count == 1` when `severity` is `high` or `critical`.

## Stage 2: Escalate up the constraint ladder

For each promoted cluster, choose the **highest feasible deterministic layer**.
Reserve LLM judgment for non-deterministic decisions; never default to markdown
when executable guardrails can enforce the invariant:

| Priority | Layer | Mechanism | Use When |
|---|---|---|---|
| **1 (Strongest)** | **Type / Schema / Compiler** | Strict `tsconfig`/`mypy`, branded types, unions, DB constraints | Invalid state can be made unrepresentable |
| **2** | **Linter / AST / `repo-guard`** | ESLint/Ruff/Clippy, `repo-guard rule add` custom rules | Pattern is statically detectable in source code |
| **3** | **Script / Codemod / Hook** | Repo verify script, AST codemod, `agent-os hook` lifecycle gate | Workflow is mechanical or lifecycle-gated |
| **4** | **Contract / Fitness Test** | Architecture fitness test, schema snapshot, regression test | Invariant requires runtime execution |
| **5 (Last Resort)** | **Concise Prose (`AGENTS.md`)** | Short decision heuristic or trade-off boundary | Genuinely requires non-deterministic judgment |

## Stage 3: Prose-to-code audit

When reviewing `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, or `.ai/workflows/`:
1. Run `repo-guard health .` (or scan manually) for imperative mechanical rules
   ("ban `console.log`", "no bare `except: pass`", "never use `@ts-ignore`").
2. Promote each mechanical rule into Tier 1–4 (linter, `repo-guard rule add`,
   script, or hook).
3. Delete the redundant prose once the deterministic check is active and green.

## Stage 4: Mine past corrections (read-only)

Extract candidate repeated user corrections from recent local transcripts
without relying on memory:

```bash
agent-os patterns mine-transcripts --limit 15
```

Filter out one-off task pivots and log genuinely recurring friction with
`agent-os patterns add` before promoting it up Stage 2.

## Stop-and-Ask boundaries

- **New dependencies:** Confirm before installing new linter/compiler packages
  and verify any new dependency with `repo-guard malware` / `rg_verify_package`.
- **Noisy strict migrations:** Ask before enabling a rule that breaks dozens of
  pre-existing files without an agreed baseline or incremental slice.
- **Global config changes:** Confirm before modifying global hooks or skills.
- **Never weaken guardrails:** Never silence existing rules or delete failing
  tests to force a green gate.

## Verification gate

Before resolving a buffered cluster:
1. **RED:** Trigger the bad pattern on a minimal fixture or temp edit and verify
   the new typecheck, linter, `repo-guard` rule, hook, or test rejects it.
2. **GREEN:** Fix or remove the trigger and verify the guardrail and existing
   test suite pass cleanly after the final edit.
3. Close the cluster with its permanent enforcement reference:
   ```bash
   agent-os patterns resolve <id> --constraint "Tier 2 (repo-guard): custom rule no-raw-sql"
   ```
