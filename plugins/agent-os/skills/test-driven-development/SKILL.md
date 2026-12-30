---
name: test-driven-development
description: >-
  Guides feature implementation and behavioral changes through a strict RED-
  GREEN-REFACTOR loop: write a failing behavioral test first, verify it
  fails for the expected reason, implement minimal passing code, and
  refactor while green. Do not use for investigating unknown bugs first (use
  systematic-debugging).
---

<!-- Generated from .ai/workflows/test-driven-development.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Test-Driven Development (RED-GREEN-REFACTOR)

Turn implementation card criteria into executable specifications before writing
production code. Tests define observable behavior, prevent speculative scope
creep, and prove every new branch works.

## When to use vs. skip

- **Use:** New features, behavioral changes, parsers, validators, API handlers,
  CLI tools, and locking in a known bugfix.
- **Skip:** Pure documentation edits or throwaway spikes (wrap any promoted
  spike in behavioral TDD tests before shipping).

## Protocol (repeat per small behavior slice)

### 1. RED — Write one failing behavioral test
1. Select the next smallest observable behavior (happy path first, then
   boundary values, empty/invalid inputs, and `@failure` error paths).
2. Write a test using the repository's existing test framework and conventions.
3. Run the targeted test and confirm it **fails for the expected reason**
   (assertion mismatch or missing symbol, never a typo or broken fixture). If it
   passes immediately, the test is tautological or the behavior already exists.

### 2. GREEN — Implement minimal passing code
1. Write the smallest clean implementation that makes the failing test pass.
2. Keep functions `<= 60` lines (cyclomatic `<= 12`, cognitive `<= 15`) and
   avoid speculative flags or unrequested abstractions.
3. Run the targeted test and neighboring suite to confirm green.

### 3. REFACTOR — Clean while green
1. Remove duplication, clarify naming, and preserve cohesive module boundaries
   without altering observable behavior.
2. Re-run tests immediately after refactoring to confirm zero regressions.
3. Advance to the next edge case and repeat RED-GREEN-REFACTOR.

## Test quality bar

- Assert real observable outcomes (return values, persisted state, exit codes,
  raised errors) — never write assertion-free or tautological (`assert True`,
  `assert x == x`) tests.
- Mock only external boundaries (network, clock, third-party APIs), never the
  unit under test.
- Never weaken, skip (`.skip`, `@unittest.skip`), or delete an existing passing
  test to force a green run.

## Stop-and-Ask boundaries

- **Ambiguous criteria:** If expected behavior for an edge case or error path
  is unspecified on the card, stop and escalate before encoding assumptions.
- **Conflicting existing tests:** If new requirements break an existing passing
  test, stop and confirm whether the contract changed before updating it.
- **New test dependency:** Escalate before introducing any new test package and
  verify licence and supply-chain safety first.

## Verification gate

Before marking implementation complete:
1. Confirm every new behavioral branch and `@failure` scenario went through
   RED -> GREEN and is mapped in the card's Traceability table.
2. Run the repository's full affected test suite and drift checks **after** the
   final edit.
3. Emit a Verification Receipt listing exact commands, test counts, and any
   Unverified Surface (paired with `verification-harness`).
