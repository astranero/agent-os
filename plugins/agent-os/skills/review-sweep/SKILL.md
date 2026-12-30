---
name: review-sweep
description: >-
  Runs an autonomous multi-pass security, database, architecture,
  documentation, and AI-context drift review across a repository, applying
  mechanical fixes per pass while surfacing decision forks. Do not use for
  single-PR code diff reviews (use code-review or verification-harness
  instead).
---

<!-- Generated from .ai/workflows/review-sweep.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Review Sweep

Run a repeatable multi-pass repository audit across security, data/schema,
architecture, documentation, and AI-context drift as a phase, migration, or
release gate.

## Autonomy boundary

- **Auto-apply (mechanical fixes only):** Broken relative links, stale cross-
  references, index/table staleness, drift between `.ai/` sources and compiled
  provider files (`tools/compile_providers.py`) or GitHub templates
  (`tools/generate_github_templates.py`), and text that plainly contradicts an
  accepted ADR.
- **Collect for human decision (never invent silently):** Any finding requiring
  a new ADR, trust-boundary decision, schema/identity change, or product fork.
  Record it with options and recommendation; fail toward surfacing.

## Applicable passes (detect first, skip unused passes)

Run only passes whose preconditions exist in the repository, in order:

| Pass | Precondition |
|---|---|
| 1. Security | Any source, workflow, hook, or trust/authz/secret surface |
| 2. Database / schema | Migrations, SQL, JSON Schema, or ORM definitions |
| 3. System design | Performance, concurrency, or hot-path invariants |
| 4. Architecture | `.ai/architecture/`, ADRs, module/layer boundaries |
| 5. Documentation | `README.md`, `docs/`, templates, or ADR index |
| 6. AI-context & skill drift | `.ai/`, `AGENTS.md`, `.agents/skills/`, `.github/agents/`, `.cursor/rules/` |

For Pass 6, verify: (a) documented verify/test commands match live scripts and
CI, (b) every referenced file/path/ADR exists, and (c) compiled provider files
pass `--check` with zero drift.

## Per-pass loop

1. Inspect the current repository state through the pass's lens.
2. Apply safe mechanical consistency fixes only; record decision-shaped
   findings without modifying architecture or product specs.
3. Commit at most one focused commit per pass that made changes (skip commit
   if clean).
4. Proceed to the next applicable pass.

## Stop-and-Ask boundaries

- **Dirty working tree:** Stop before Pass 1 if unrelated uncommitted WIP
  exists so mechanical commits do not tangle active work.
- **Decision-shaped findings:** Never author an `accepted` ADR, waive a
  security finding, or alter acceptance criteria without human approval.
- **Destructive cleanup:** Stop before deleting files or rewriting history.

## Verification gate

Before concluding the sweep:
1. Run the repository's full validator and drift checks (`validate_constitution`,
   `generate_github_templates --check`, `compile_providers --check`,
   `validate_repository_rules`, and unit tests) after the final pass.
2. Report passes run vs. skipped, commits made (or `clean`), all surfaced
   decision-shaped findings, and the release-gate verdict.
