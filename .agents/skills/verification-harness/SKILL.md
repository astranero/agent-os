---
name: verification-harness
description: >-
  Enforces two-tier Generator-not-equal-Verifier discipline: deterministic
  runtime/UI/perf oracles, fresh-context adversarial verifier subagents,
  diff-quality auditing, and 3-strike self-healing before handoff. Do not
  use for repo-wide spec sweeps (use review-sweep) or repo hardening (use
  harness-hardening).
---

<!-- Generated from .ai/workflows/verification-harness.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Verification Harness

Code generation increases instability and rework whenever verification feedback
is weak. Follow one invariant: **Generator ≠ Verifier** — never grade your own
code with prose confidence.

## Hard rules

### 1. Enforce Two-Tier Verification (Generator ≠ Verifier)
- **Tier A — Deterministic Oracle (Mandatory after the final edit):** Run the
  tightest machine-checkable oracle matching the change surface:

| Change surface | Minimum required oracle |
|---|---|
| Bugfix (any layer) | Reproducing test failing before the fix and passing after |
| Pure logic / library | Linter/typecheck + targeted unit tests + affected suite |
| API / DB / schema | Contract/schema check + integration or migration dry-run |
| Frontend / UI | Typecheck + build + live browser click-through (DOM, console, network) |
| Performance / hot path | Repeatable before/after benchmark or profiler trace on the same input |
| CLI / script / hook | Real invocation on temp fixtures asserting exit codes & output |
| Config / CI / `.ai/` | Schema/constitution validator + `--check` drift check |

Always run the repository's canonical verify commands verbatim so local runs
match CI. Re-run after even a one-line cleanup edit. For live browser
verification, default to an isolated or ephemeral browser profile (`--isolated`
or a dedicated test profile — never a personal authenticated browser) and keep
page JS inspection read-only without reading cookies or storage tokens.

- **Tier B — Independent Fresh-Context Verifier (Required for high-risk or
  multi-file changes):** Whenever a change touches `> 3` source files or
  `> 100` changed lines (`ins + del`), modifies security/auth/DB/CI paths, or
  alters user-facing UI flows, hand verification to a fresh, read-only verifier
  (`reviewer` / `security-reviewer` / `browser`) given **only** the task goal,
  acceptance criteria, exact diff range or target URL, and verification
  commands — never the writer's self-justifications.

### 2. Audit the diff before handoff
Inspect `git status --short`, `git diff --stat`, and `git diff --check`, and
scan added hunks for seven recurring AI failure modes:
1. Copy-pasted logic instead of reusing existing helpers.
2. Silent error swallowing (single- or multi-line `except: pass`, empty `catch {}`).
3. Weakened or tautological tests (`.skip`, `.only`, `assert True`, `assert x == x`, `expect(true).toBe(true)`).
4. Blanket guardrail suppressions (`@ts-ignore`, `@ts-nocheck`, rule-less `eslint-disable`, `# noqa`, `# type: ignore`).
5. Scope creep or unrelated formatting edits outside the card.
6. Unverified imports, CLI flags, or hallucinated dependencies.
7. New conditionals or error paths with zero test coverage.

### 3. Enforce the 3-strike self-healing cap
1. Read the full failure trace before editing.
2. Apply at most **3 distinct hypotheses** for a failing check (never repeat an
   unchanged command or patch).
3. After 3 failed attempts, stop editing and escalate with the command, raw
   error output, hypotheses ruled out, and `git diff --stat`.
4. If the same failure class recurs across sessions, log it with
   `agent-os patterns add` (`harness-hardening`) instead of patching symptoms repeatedly.

### 4. Emit a Verification Receipt
Every completed coding change ends with a concise receipt:

```text
Verification Receipt
- Oracles run: `<cmd 1>` (pass), `<cmd 2>` (pass)
- Independent verifier: `<fresh reviewer/browser result, or "n/a (scoped <=3 files / <=100 LOC)">`
- Diff audit: <N files>, +<ins>/-<del> lines (within budget / waiver: <reason>)
- Unverified surface: <exact list, or "none">
```

## Stop-and-Ask boundaries

- **Missing oracle:** If no automated check can cover a change (live external
  API, hardware, credentials), disclose it under `Unverified surface` instead
  of implying verification happened.
- **3-strike cap reached:** Escalate rather than looping or weakening checks.
- **Broken existing test or linter:** Stop and confirm if a specification
  changed; never silence a failing test or add blanket suppressions.

## Verification gate

Before handoff:
1. Every applicable deterministic oracle exited `0` after the **last** edit.
2. Tier B independent verification passed for multi-file, risky, or UI changes.
3. Diff audit found zero conflict markers, debug leftovers, tautological tests,
   or blanket guardrail suppressions.
4. Verification Receipt is attached with exact commands and `Unverified surface`.
