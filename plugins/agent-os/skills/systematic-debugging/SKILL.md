---
name: systematic-debugging
description: >-
  Enforces a 4-phase root-cause debugging protocol: read full error traces,
  build a minimal reliable reproducer, trace data flow to the root cause,
  and test one minimal hypothesis at a time with a failing regression test
  and a 3-strike cap. Do not use for greenfield feature builds (use test-
  driven-development).
---

<!-- Generated from .ai/workflows/systematic-debugging.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Systematic Debugging

Eliminate shotgun edits and guesswork. Every defect fix traces back to an
observed root cause and is locked down by a regression test that fails before
the fix and passes after.

## 4-phase protocol

### Phase 1: Capture complete evidence
1. Read the **full** error message, stack trace, exit code, and relevant logs
   verbatim — never diagnose from a truncated summary.
2. Inspect recent repository changes (`git status --short`,
   `git log -n 5 --oneline`, `git diff`), and use `git bisect` to isolate
   regressions across commits deterministically instead of guessing.
3. Confirm runtime versions, working directory, environment variables, and
   config files where the failure occurs. In multi-component pipelines, log
   data entering and exiting each boundary once to pinpoint which layer fails.

### Phase 2: Build a minimal reliable reproducer
1. Isolate the smallest command, fixture, or unit test that reproduces the
   exact failure deterministically.
2. Run the reproducer and confirm the observed failure mode matches the report.
3. For intermittent issues, document the concurrency, ordering, or environment
   trigger before modifying production code. If an unknown test leaks files or
   global state, bisect test files one-by-one to isolate the exact polluter.

### Phase 3: Trace data and state flow to the root cause
1. Trace the failing value or event backward across module boundaries, parsing,
   serialization, and state transitions.
2. Separate **symptom** (where execution crashes) from **root cause** (where
   the invariant was first violated).
3. Write one falsifiable hypothesis: *"If X is the root cause, then inspecting
   or changing Y will produce Z."*

### Phase 4: Minimal fix and regression lock
1. Promote the reproducer into a focused failing regression test and verify it
   fails for the expected reason before editing production code.
2. Test **one minimal hypothesis at a time** without bundling unrelated
   refactors or multi-variable guesses.
3. Apply the smallest root-cause fix preserving surrounding architecture and
   error handling, and add defense-in-depth validation at critical boundaries
   (entry, domain logic, and test-environment guards) so the bug cannot recur.
4. For async or flaky failures, replace arbitrary `sleep`/`setTimeout` waits
   with condition-based polling and a bounded timeout.
5. Re-run the regression test, affected test suite, and repo validators after
   the final edit.

## Stop-and-Ask boundaries

- **3-strike hypothesis cap:** After 3 distinct failed hypotheses, **stop
  editing** and escalate with: the exact reproducer command, raw error output,
  what each of the 3 hypotheses ruled out, and `git diff --stat`. When 3+
  fixes surface new failures in other modules, treat it as an architectural
  problem and discuss design fundamentals before attempting Fix #4.
- **Contract or security impact:** Stop and confirm before altering public API
  contracts, schemas, authz/security checks, or existing test assertions.
- **Unreproducible defect:** If reproduction fails after inspecting evidence,
  report plainly and propose targeted instrumentation instead of a speculative
  patch.

## Verification gate

Do not declare a defect fixed until all checks hold after the **final** edit:
1. Root cause is stated in one concrete sentence backed by code/log evidence.
2. A regression test (or deterministic CLI reproducer) failed before the fix
   and passes after.
3. Existing tests in the affected area pass with zero skipped or weakened cases.
4. Temporary debug probes (`print`, `breakpoint()`, `pdb`, `console.log`) are
   removed (`git diff` inspected).
