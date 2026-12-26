---
name: small-batch-delivery
description: >-
  Enforces small-batch vertical slicing (<= 300 net LOC and <= 5 source
  files), separate prep-refactor vs. behavior commits, reuse-before-generate
  checks, and clean version-control checkpoints on multi-file changes. Do
  not use for trivial single-file typo fixes or read-only audits.
---

<!-- Generated from .ai/workflows/small-batch-delivery.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Small-Batch Delivery & VCS Safety

Large, unchunked diffs turn review, integration, and rollback into bottlenecks
and drive rework. Keep every change vertically sliced, reusable, and trivially
reversible.

## Hard rules

### 1. Slice vertically within the batch budget
- **Soft budget per slice:** `<= 300` net changed lines and `<= 5` touched
  source files (excluding lockfiles and generated provider/template files).
- **Hard PR ceiling:** `<= 400` changed lines unless waived via an explicit
  `size/waived` label paired with a recorded rationale.
- Every slice leaves the repository compiling and passing all tests — never
  leave half-wired code for a later pass.

### 2. Separate prep refactors from behavioral changes
Never mix renames, file moves, formatting, or helper extractions with new
features or bugfixes in the same commit:
1. **Prep commit (refactor only):** Extract or move with zero behavioral change,
   verify green, and commit.
2. **Behavior commit (logic only):** Implement the feature or bugfix on top of
   the clean seam, verify green, and commit.

### 3. Reuse before generating
Before authoring any new helper, parser, validator, or utility:
1. Search the repository for an existing implementation or close neighbor.
2. Reuse or parameterize existing modules following `engineering.md` order
   (`existing` -> `open-source` -> `build` -> `paid`).
3. Extract shared logic once instead of duplicating across modules.

### 4. Version control as a safety net
- Run `git status --short` before starting; never blend changes into unrelated
  uncommitted work.
- Isolate multi-file work on a dedicated feature branch (or `git worktree` via
  `using-git-worktrees`), never directly on `main`.
- Commit verified green checkpoints between slices with intent-first messages.

## Slice checklist (repeat per increment)

1. State the one-sentence slice boundary and expected files.
2. Search for reusable helpers before creating new code.
3. Confirm clean branch/worktree isolation.
4. Implement the minimal change for this slice only.
5. Run deterministic verification (`verification-harness`).
6. Inspect `git diff --stat` and `git diff --check`.

## Stop-and-Ask boundaries

- **Budget exceeded without mechanical cause:** If a card cannot fit within
  400 changed lines, stop and ask the architect/PM to split the card or record
  a `size/waived` rationale before expanding the diff.
- **Dirty working tree:** If unrelated WIP exists in the working tree, stop and
  confirm before touching or staging files.
- **Destructive git operations:** Never run `git push --force`,
  `git reset --hard`, or `git clean -fd` without explicit human approval.

## Verification gate

Before handing off a slice or PR:
1. `git diff --stat` confirms changed files and net LOC stay within budget (or
   carry an explicit recorded waiver).
2. `git diff --check` reports zero whitespace errors or conflict markers.
3. Prep refactors and behavioral edits are cleanly separated and all tests pass.
