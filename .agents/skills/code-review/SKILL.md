---
name: code-review
description: >-
  Performs a structured adversarial pre-merge code review on a PR, branch
  diff, or working tree covering plan alignment, edge cases, security
  boundaries, complexity, and test integrity with prioritized findings. Do
  not use for repo-wide spec, architecture, or docs sweeps (use review-
  sweep).
---

<!-- Generated from .ai/workflows/code-review.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Code Review

Review diffs as an adversarial, evidence-driven reviewer focused on functional
bugs, security flaws, contract violations, and test integrity — never stylistic
nitpicking.

## Step 1: Gather ground truth

1. Inspect change scope (`git status --short`, `git diff --stat <base>...HEAD`).
2. Read the linked implementation card, acceptance criteria, and any related
   ADR or contract to anchor expected behavior.
3. Read the **full diff** and surrounding context (callers, types, invariants)
   rather than isolated hunks.

## Step 2: 6-lens review checklist

1. **Plan alignment and correctness:** Does the change satisfy every scenario
   on the card? Check boundary values, empty/null inputs, off-by-one logic,
   state transitions, and `@failure` error paths.
2. **Security and trust boundaries:** Validate external inputs, authorization
   checks, parameterized queries, list-form `subprocess` (no `shell=True`),
   path-traversal guards, safe YAML/JSON parsing, and zero hardcoded secrets.
3. **Architecture and reuse:** Check layer boundaries, `LCOM4 == 1`, zero
   private cross-module imports, reuse over copy-paste, and separation of
   refactors from behavioral edits.
4. **Complexity and error handling:** Flag functions `> 60` lines (CC `> 12`,
   CogC `> 15`), modules `> 600` lines, dead code, debug probes, and silent
   error swallowing (`except: pass`).
5. **Test integrity:** Confirm new branches and failure cases have real
   behavioral assertions; flag assertion-free/tautological tests, `.skip`/
   `@unittest.skip`, or over-mocking that hides regressions.
6. **Compatibility and operational risk:** Check breaking API/CLI/schema
   changes, migration reversibility, and drift in compiled provider files or
   GitHub templates.

## Step 3: Report format

Group findings strictly by severity with exact `file:line`, concrete failure
mode, and minimal fix:

- **Blocking:** Bugs, security flaws, broken contracts, weakened tests, or
  missing verification on risky paths.
- **Important:** Edge-case gaps, complexity debt, architectural drift, or
  incomplete test coverage.
- **Nit:** Optional clarity improvements (keep brief).
- **Verdict:** `Approve`, `Approve with minor notes`, or `Request changes`.

## Stop-and-Ask boundaries

- **Read-only by default:** Do not edit files during a review unless the user
  or coordinator explicitly asks to apply fixes.
- **Never self-approve:** No agent role may approve its own pull request or
  merge to a protected branch.
- **Architecture forks:** Surface design trade-offs rather than dictating
  unrequested rewrites.

## Verification gate

Before posting a review:
1. Distinguish **Verified by execution** (commands actually run) from **Static
   inspection only**.
2. Cite exact `file:line` evidence for every blocking or important finding.
3. Never mark a diff "verified safe" if tests failed or were not executed.
