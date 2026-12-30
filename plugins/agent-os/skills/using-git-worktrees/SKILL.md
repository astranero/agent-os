---
name: using-git-worktrees
description: >-
  Creates, bootstraps, verifies, and safely cleans up isolated git worktrees
  outside cloud-synced folders for parallel agent tasks, risky refactors, or
  side-by-side branch reviews. Do not use for trivial single-file edits on
  the current branch or when a dedicated branch suffices.
---

<!-- Generated from .ai/workflows/using-git-worktrees.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Git Worktree Isolation

Use git worktrees to isolate parallel agent runs, risky refactors, or
side-by-side branch reviews without disturbing the primary checkout or
polluting cloud-synced folders with build caches.

## Step 1: Pre-flight inspection

Run inside the primary repository before creating a worktree:

```bash
git rev-parse --show-toplevel
git status --short
git worktree list
```

Confirm the exact base ref (`main`, `HEAD`, or remote branch) and verify the
new branch name does not already exist (`git branch --list <name>`).

## Step 2: Choose a cloud-sync-safe path

- Always place worktrees **outside cloud-synced directories** (such as Google
  Drive or iCloud) so virtualenvs, `node_modules/`, and build artifacts never
  trigger sync bloat or file-lock conflicts.
- Default path convention: `/tmp/agent-os-worktrees/<repo>-<slug>`.
- Never place a worktree inside a tracked directory of the main checkout.

## Step 3: Create and verify context

```bash
git worktree add -b <branch-name> /tmp/agent-os-worktrees/<repo>-<slug> <base-ref>
```

Inside the new worktree:
1. Confirm `pwd` and `git rev-parse --abbrev-ref HEAD` point to the isolated
   worktree before editing any file.
2. Run Python with `PYTHONDONTWRITEBYTECODE=1` and never commit copied `.env`
   files or local credentials.

## Step 4: Verify inside the worktree

Run the repository's full verification harness inside the worktree, then check
`git status --short` and `git diff --stat <base>...HEAD` to confirm a clean
small-batch slice before pushing or opening a pull request.

## Step 5: Safe cleanup

Only remove a worktree after its branch is merged, pushed, or explicitly
discarded:

```bash
git -C /tmp/agent-os-worktrees/<repo>-<slug> status --short
git worktree remove /tmp/agent-os-worktrees/<repo>-<slug>
git worktree prune
```

## Stop-and-Ask boundaries

- **Never** run `git worktree remove --force` on a worktree containing
  uncommitted changes or untracked user files without explicit confirmation.
- **Never** delete an unmerged branch (`git branch -D`) or rewrite shared
  history without human approval.
- Stop and ask if the project depends on local secret fixtures that cannot be
  recreated safely inside the worktree.

## Verification gate

Confirm state explicitly after both creation and cleanup:
1. After creation: `git worktree list` shows the new worktree on the expected
   branch and `git -C <worktree> status --short` is clean.
2. After cleanup: `git worktree list` no longer lists the removed path and the
   primary working tree remains intact.
