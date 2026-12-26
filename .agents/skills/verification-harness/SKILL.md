---
name: verification-harness
description: >-
  Enforces Generator-not-equal-Verifier discipline, deterministic verification
  oracles, diff-quality auditing, bounded 3-strike self-healing loops, and
  machine-generated Verification Receipts before handoff. Do not use for
  repo-wide spec or documentation drift sweeps (use review-sweep).
---

<!-- Generated from .ai/workflows/verification-harness.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Verification Harness

Code generation increases instability and rework whenever verification feedback
is weak. Follow one invariant: **Generator ≠ Verifier** — never grade your own
code with prose confidence.

## Hard rules

### 1. Execute deterministic oracles after the final edit
Run the tightest machine-checkable oracle matching the change surface:

| Change surface | Minimum required oracle |
|---|---|
| Bugfix (any layer) | Reproducing test failing before the fix and passing after |
| Pure logic / library | Linter/typecheck + targeted unit tests + affected suite |
| API / DB / schema | Contract/schema check + integration or migration dry-run |
| Frontend / UI | Typecheck + build + real browser/interaction & a11y check |
| CLI / script / hook | Real invocation on temp fixtures asserting exit codes & output |
| Config / CI / `.ai/` | Schema/constitution validator + `--check` drift check |

Always run the repository's canonical verify commands verbatim so local runs
match CI. Re-run after even a one-line cleanup edit.

### 2. Audit the diff before handoff
Inspect `git status --short`, `git diff --stat`, and `git diff --check`, and
scan added hunks for six recurring AI failure modes:
1. Copy-pasted logic instead of reusing existing helpers.
2. Silent error swallowing (`except: pass`, empty `catch {}`).
3. Weakened or skipped tests (`.skip`, `.only`, `@unittest.skip`, loosened
   assertions).
4. Scope creep or unrelated formatting edits outside the card.
5. Unverified imports, CLI flags, or hallucinated dependencies.
6. New conditionals or error paths with zero test coverage.

### 3. Enforce the 3-strike self-healing cap
1. Read the full failure trace before editing.
2. Apply at most **3 distinct hypotheses** for a failing check (never repeat an
   unchanged command or patch).
3. After 3 failed attempts, stop editing and escalate with the command, raw
   error output, hypotheses ruled out, and `git diff --stat`.

### 4. Emit a Verification Receipt
Every completed coding change ends with a concise receipt:

```text
Verification Receipt
- Oracles run: `<cmd 1>` (pass), `<cmd 2>` (pass)
- Diff audit: <N files>, +<ins>/-<del> lines (within budget / waiver: <reason>)
- Unverified surface: <exact list, or "none">
```

## Stop-and-Ask boundaries

- **Missing oracle:** If no automated check can cover a change (live external
  API, hardware, credentials), disclose it under `Unverified surface` instead
  of implying verification happened.
- **3-strike cap reached:** Escalate rather than looping or weakening checks.
- **Broken existing test:** Stop and confirm if a specification changed; never
  silence a failing test.

## Verification gate

Before handoff:
1. Every applicable deterministic oracle exited `0` after the **last** edit.
2. Diff audit found zero conflict markers, debug leftovers, or weakened tests.
3. Verification Receipt is attached with exact commands and `Unverified surface`.
