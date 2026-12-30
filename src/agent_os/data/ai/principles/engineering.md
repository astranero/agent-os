---
version: 0.3.0
status: accepted
owner: architect
---

# Engineering principles

## Small-batch vertical slices and scope

- Target vertical slices of **300 net changed lines or fewer** and **5 touched
  source files or fewer** per commit or pull request.
- Hard PR ceiling: **400 changed lines or fewer**, excluding lockfiles
  (`uv.lock`, `package-lock.json`, `Cargo.lock`) and generated provider or
  template files (`.github/ISSUE_TEMPLATE/*`, `.github/agents/*`,
  `.agents/skills/*`, `.cursor/rules/*`). Larger legitimate changes require an
  explicit `size/waived` label paired with a recorded rationale.
- Separate structural prep refactors (moves, renames, helper extractions with
  zero behavior change) from behavioral commits (features or bugfixes). Never
  hide logic edits inside mechanical diffs.
- A pull request changes only what its card names. Unrelated refactoring,
  formatting sweeps, and dependency bumps are separate cards.
- If work reveals the card is wrong or too large, stop, record what was
  learned on the card, and escalate. Do not silently widen the change.

## Readable, bounded code

- Identifiers, comments, and maintainer-facing text are in clear, plain
  English unless a domain convention requires otherwise.
- Keep functions `<= 60` lines, cyclomatic complexity `<= 12`, cognitive
  complexity `<= 15`, and source modules `<= 600` lines.
- Prefer specific names, small single-purpose units, visible contracts, and
  linear control flow over clever compression.
- Comments explain why: a constraint, trade-off, invariant, or surprising
  edge case. They do not restate the next line. Stale comments are removed
  in the same change that makes them stale. Tag intentional MVP bounds with
  `shortcut: <limit>, <when to upgrade>`.
- **Chesterton's Fence:** Before simplifying or deleting unusual code, check
  `git blame` or `git log -S` to understand why it exists; prefer codemods or
  AST transforms over hand-editing mechanical cleanups exceeding 500 lines.

## Errors and input

- Validate all external input at the boundary where it enters the system.
- Every error is either handled with a defined behavior or propagated with
  context. Swallowed exceptions (`except: pass`, empty `catch {}`) are review
  blockers.
- Error responses follow the contract's error schema and never leak stack
  traces, secrets, or internal identifiers.

## Reuse before generating (reuse and cost)

Search the repository for existing helpers, modules, or components before
writing new code. Choose the first viable option in this order:

1. **Existing:** code, components, or dependencies already in the project,
   including the standard library.
2. **Open source:** a viable open-source project.
3. **Build:** write it ourselves, only when no viable existing or
   open-source option fits.
4. **Paid:** a commercial product, hosted service, or paid licence, only
   when nothing else is possible, and only with a named human approver.

An option is viable when its licence is compatible with the project, it is
actively maintained, its security record is acceptable, and it meets the
card's need without heavy modification.

Among viable options, choose the cheapest by total cost: licence and usage
fees, hosting, and the ongoing effort to integrate and maintain it. Building
something ourselves is not free; it is chosen over a viable open-source
option only when the card records why.

Every card records the result in its `Reuse and cost` section with
`Decision:` (existing, open-source, build, or paid) and `Alternatives
checked:`. A paid decision also needs `Approved by:`. The card validator
enforces this, and no agent role may commit to a paid service.

## Dependencies

- Keep trivial glue (`<= 50` LOC) in-house rather than adding obscure
  micro-packages that expand slopsquatting and supply-chain surface.
- A new runtime dependency requires the architect's approval on the card, a
  supply-chain check (slopsquatting, maintenance, bus factor, transitive
  footprint, OSV/OpenSSF Scorecard vulnerabilities), and a licence check.
- **Version-grounded APIs:** Before writing code against fast-moving libraries
  or SDKs, check the exact installed version in lockfiles/manifests and verify
  unfamiliar APIs against local type definitions or official docs/MCP; flag
  unverified signatures explicitly instead of guessing from memory.
- Lockfiles are committed (`uv.lock`, etc.) and direct dependencies are pinned
  to exact versions for applications.

## Documentation

- When behavior, a contract, or an operational procedure changes, the
  matching documentation changes in the same pull request.
- Each repository keeps its real test, lint, and verify commands in canonical
  `.ai/` sources compiled into `AGENTS.md` so agents and CI run the exact same
  commands.

## Evidence and verification receipt

- "It works" or prose self-certification is not evidence (Generator ≠ Verifier).
- Every completed coding change includes a **Verification Receipt** naming the
  exact deterministic commands run after the final edit, exit statuses, diff
  audit metrics, and an explicit **Unverified surface** (or `none`).
