---
name: documentation-and-adrs
description: >-
  Authors and updates immutable Architecture Decision Records (ADRs),
  interface contracts, READMEs, and compiled agent instructions so
  documentation stays synchronized with code and architectural invariants.
  Do not use for repo-wide multi-pass drift audits (use review-sweep
  instead).
---

<!-- Generated from .ai/workflows/documentation-and-adrs.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Documentation, Contracts & Architecture Decision Records

Keep architectural decisions durable and project documentation truthful. Both
humans and coding agents rely on ADRs, contracts, and compiled `AGENTS.md`
instructions as ground truth — stale docs corrupt every downstream change.

## Decide what needs an ADR vs. standard docs

- **Author an ADR (`.ai/templates/adr.md`):** New dependency direction, trust
  or security boundary change, storage/protocol/identity choice, breaking
  contract change, or exception to a repo-wide invariant.
- **Author or update a Contract (`.ai/templates/contract.md`):** New or modified
  API endpoint, CLI contract, JSON Schema, or cross-module data shape.
- **Update `README.md` or `.ai/` + recompile `AGENTS.md`:** Command updates,
  setup instructions, layout changes, or operational procedures.

## ADR authoring rules

1. Store ADRs under `.ai/architecture/adr/NNN-kebab-title.md` with statuses
   `proposed`, `accepted`, `superseded`, or `rejected`.
2. **Immutable once `accepted`:** Never rewrite an accepted ADR's decision.
   Author a new ADR that supersedes it, and update only the old ADR's status
   field to link the replacement.
3. **Enforceable quality bar:**
   - State concrete rules reviewers and validators can verify, not slogans.
   - Include `Reuse and cost` (`existing` -> `open-source` -> `build` ->
     `paid`) and at least one real negative tradeoff under `Consequences`.
   - Document `Reversibility` and cross-reference affected ADRs by number.

## Syncing docs and compiled provider files

1. Update canonical docs in `.ai/` and `README.md` in the same pull request as
   the code change that alters behavior or commands.
2. Re-run `tools/compile_providers.py` and `tools/generate_github_templates.py`
   whenever `.ai/` changes so `AGENTS.md`, `CLAUDE.md`, `.agents/`, `.github/`,
   and `.cursor/rules/` stay deterministically synchronized.
3. Keep `AGENTS.md` concise (`<= 120` lines / `< 8 KB`) with verified commands
   and pointers to canonical `.ai/` specs.

## Stop-and-Ask boundaries

- Draft non-trivial ADRs as `proposed` unless the architect or human approver
  explicitly approved moving them to `accepted`.
- Never silently delete, rewrite, or loosen an `accepted` ADR or published
  contract without explicit approval.

## Verification gate

Before finishing any documentation, contract, or ADR change:
1. Confirm every relative file link resolves on disk.
2. Confirm every documented test, lint, and CLI command matches live scripts
   and CI.
3. Run `tools/validate_constitution.py`, `tools/compile_providers.py --check`,
   and `tools/generate_github_templates.py --check` with exit code `0`.
