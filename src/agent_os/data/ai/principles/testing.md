---
version: 0.3.0
status: accepted
owner: test-engineer
---

# Testing principles

## RED-GREEN-REFACTOR test-driven development

For each implementation card and behavioral slice:

1. The architect defines behavior and contracts.
2. The test engineer writes or confirms the acceptance scenarios.
3. **RED:** The developer writes a failing behavioral test and proves it fails
   for the expected reason (not a broken import or syntax typo).
4. **GREEN:** The developer implements the smallest clean change that makes
   the test pass without speculative abstractions.
5. **REFACTOR:** The developer simplifies structure while keeping all tests
   green, re-running tests after the final edit.
6. The test engineer verifies boundary values, empty/invalid inputs, and error
   paths.
7. CI repeats every check independently of the developer's environment.
8. The review packet records the verified JUnit traceability and Verification
   Receipt.

The failing-test run is evidence and is recorded on the pull request.

## Acceptance criteria

- Behavior-level criteria are written as Given/When/Then scenarios.
- Each scenario has at least one Given, exactly one When, and at least one
  Then. Each Then describes an observable result, not an internal call.
- Every story has at least one failure or rejection scenario tagged `@failure`.
- Every acceptance criterion maps to one or more tests in a traceability
  table on the card:

  | Acceptance criterion | Test | Result |
  |---|---|---|
  | Example: duplicate email is rejected | invite-user.feature:24 | Passed |

- A card cannot move to Review while any criterion lacks a passing test.

## Oracle tier matrix

Match verification rigor to the change surface (Generator ≠ Verifier):

| Change surface | Minimum required deterministic oracle |
|---|---|
| Bugfix (any layer) | Regression test failing before the fix and passing after |
| Pure logic / library code | Linter/typecheck + targeted unit tests + affected suite |
| API / backend / DB / schema | Contract validator + integration test or migration check |
| Frontend / UI | Typecheck + build + browser/interaction & accessibility check |
| CLI / script / hook | Real invocation against temp fixtures asserting exit codes & output |
| Config / CI / governance | Schema & drift validator (`--check`) + rules validation |

## Test quality and anti-theater integrity

- Every test must assert **real observable outcomes** (return values,
  persisted state, exit codes, rendered output, raised errors).
- **Zero test theater:** Assertion-free tests and tautological assertions
  (`assert True`, `assert x == x`) are review blockers.
- **Zero test weakening:** Never add `.skip`, `.only`, `@unittest.skip`,
  loosen thresholds, or delete a failing test to force a green run. If an
  existing test fails, treat it as a signal about the change or confirm a
  recorded specification update first.
- Include boundary values, empty and maximum inputs, invalid input, and
  authorization failures.
- Every bug fix starts with a regression test that reproduces the bug.
- Tests are deterministic: no reliance on wall-clock time, test order,
  shared mutable state, or the public network.
- Avoid arbitrary `sleep`/`setTimeout` timing guesses in async tests; poll the
  observable condition with a bounded timeout (document why only when testing
  real timing intervals such as debounce or throttle behavior).

## Levels

| Level | Purpose | Typical tools |
|---|---|---|
| Unit | Business rules in isolation | Project's unit framework |
| Integration | Real database, queue, or adapter | Project's framework plus containers |
| Contract | Implementation matches OpenAPI/JSON Schema | Contract validators |
| Acceptance | Given/When/Then scenarios | Gherkin/Cucumber |
| Browser | User journeys in a real browser | Playwright |
| Component | UI component states and interactions | Storybook interaction tests |

Coverage is reported but is not a target by itself; untested criteria and
untested error paths are what block review. Mutation testing is used where
the test engineer judges that business-rule risk justifies it.
