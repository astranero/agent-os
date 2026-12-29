#!/usr/bin/env python3
"""Serial git rebase, post-rebase gate re-verification, and fast-forward merge queue (A11c)."""

from __future__ import annotations

import contextlib
import math
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

from agent_os import run_ledger, telemetry

_MERGE_LOCK_GUARD = threading.Lock()
_MERGE_THREAD_LOCKS: dict[str, threading.Lock] = {}


@dataclass(frozen=True)
class MergeOptions:
    """Optional branch, telemetry, and post-rebase hooks for `merge_completed_worktree()`."""

    base_branch: str = "main"
    branch: str | None = None
    service: str | None = None
    reverify_fn: Callable[[Path], Any] | None = None
    regenerate_fn: Callable[[Path], Any] | None = None


@dataclass(frozen=True)
class MergeResult:
    """Outcome of one serial rebase + re-verify + fast-forward merge attempt."""

    card_id: str
    branch: str
    merged: bool
    reason: str
    detail: str = ""
    merged_sha: str | None = None
    regenerated: bool = False
    lock_wait_ms: int = 0


@dataclass(frozen=True)
class _MergeContext:
    card_id: str
    branch: str
    lock_wait_ms: int


def _ns_to_ms(ns: int) -> int:
    return int(math.ceil(ns / 1_000_000)) if ns > 0 else 0


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=False)


@contextlib.contextmanager
def _merge_lock(repo_root: Path) -> Iterator[int]:
    lock_file = run_ledger.runs_dir(repo_root) / ".merge-queue.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with _MERGE_LOCK_GUARD:
        tlock = _MERGE_THREAD_LOCKS.setdefault(lock_file.as_posix(), threading.Lock())
    t0 = time.monotonic_ns()
    with tlock, open(lock_file, "a+", encoding="utf-8") as handle:
        if _fcntl is not None:
            _fcntl.flock(handle.fileno(), _fcntl.LOCK_EX)
        try:
            yield _ns_to_ms(time.monotonic_ns() - t0)
        finally:
            if _fcntl is not None:
                _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)


def _eval_reverify(reverify_fn: Callable[[Path], Any] | None, wt: Path) -> tuple[bool, str]:
    if reverify_fn is None:
        return True, ""
    try:
        res = reverify_fn(wt)
    except Exception as exc:  # noqa: BLE001 - worker gate callback may raise arbitrary errors
        return False, str(exc)
    if isinstance(res, tuple) and len(res) >= 2:
        return bool(res[0]), str(res[1])
    if isinstance(res, Mapping):
        return bool(res.get("passed", False)), str(res.get("detail", ""))
    return bool(res), ""


def _untracked_paths(repo: Path) -> set[str]:
    return {
        ln[3:] for ln in _run_git(repo, "status", "--porcelain").stdout.splitlines() if ln.startswith("?? ")
    }


def _cleanup_new_untracked(repo: Path, before: set[str]) -> None:
    for rel in _untracked_paths(repo) - before:
        with contextlib.suppress(OSError):
            (repo / rel).unlink()


def _stage_and_commit_regen(repo: Path, card_id: str, returned: Any) -> tuple[bool, str, str | None]:
    has_paths = isinstance(returned, Sequence) and not isinstance(returned, (str, bytes)) and bool(returned)
    add_args = ["add", "--", *[str(p) for p in returned]] if has_paths else ["add", "-A"]
    if _run_git(repo, *add_args).returncode != 0:
        return False, "failed to stage regenerated artifacts", None
    commit = _run_git(repo, "commit", "-m", f"chore: regenerate compiled artifacts after {card_id}")
    if commit.returncode != 0:
        return False, commit.stderr.strip() or commit.stdout.strip(), None
    return True, "", _run_git(repo, "rev-parse", "HEAD").stdout.strip()


def _apply_regenerate(repo: Path, card_id: str, fn: Callable[[Path], Any]) -> tuple[bool, bool, str, str | None]:
    before = _untracked_paths(repo)
    try:
        returned = fn(repo)
    except Exception as exc:  # noqa: BLE001 - regeneration failure must roll back cleanly
        _cleanup_new_untracked(repo, before)
        return False, False, f"regenerate failed: {exc}", None
    if not _run_git(repo, "status", "--porcelain").stdout.strip():
        return True, False, "", _run_git(repo, "rev-parse", "HEAD").stdout.strip()
    ok, detail, sha = _stage_and_commit_regen(repo, card_id, returned)
    return ok, ok, detail, sha


def _ff_or_rollback(
    repo: Path, base_branch: str, target_sha: str, old_sha: str, *, rollback: bool = False
) -> tuple[bool, str]:
    on_base = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == base_branch
    if rollback:
        cmd = ["reset", "--hard", old_sha] if on_base else ["update-ref", f"refs/heads/{base_branch}", old_sha]
    else:
        cmd = (
            ["merge", "--ff-only", target_sha]
            if on_base
            else ["update-ref", f"refs/heads/{base_branch}", target_sha, old_sha]
        )
    proc = _run_git(repo, *cmd)
    return proc.returncode == 0, (proc.stderr.strip() or proc.stdout.strip())


def _fail_result(
    sp: telemetry.Span, ctx: _MergeContext, reason: str, err_type: str, detail: str
) -> MergeResult:
    category = "test_fail" if reason == "gate_failed" and err_type == "PostRebaseGateFailed" else "infra"
    sp.fail(category, error_type=err_type, message=detail or reason)
    return MergeResult(ctx.card_id, ctx.branch, False, reason, detail, None, False, ctx.lock_wait_ms)


def _merge_steps(
    repo: Path, wt: Path, ctx: _MergeContext, opts: MergeOptions, sp: telemetry.Span
) -> MergeResult:
    base_p = _run_git(repo, "rev-parse", f"refs/heads/{opts.base_branch}")
    orig_p = _run_git(wt, "rev-parse", "HEAD")
    if base_p.returncode != 0 or orig_p.returncode != 0:
        err = base_p.stderr.strip() or orig_p.stderr.strip()
        return _fail_result(sp, ctx, "merge_conflict", "InvalidGitRef", err)
    base_sha, orig_sha = base_p.stdout.strip(), orig_p.stdout.strip()
    rebase = _run_git(wt, "rebase", opts.base_branch)
    if rebase.returncode != 0:
        _run_git(wt, "rebase", "--abort")
        return _fail_result(sp, ctx, "merge_conflict", "MergeConflict", rebase.stderr.strip() or rebase.stdout.strip())
    ok, detail = _eval_reverify(opts.reverify_fn, wt)
    if not ok:
        _run_git(wt, "reset", "--hard", orig_sha)
        return _fail_result(sp, ctx, "gate_failed", "PostRebaseGateFailed", detail)
    rebased_sha = _run_git(wt, "rev-parse", "HEAD").stdout.strip()
    ff_ok, ff_detail = _ff_or_rollback(repo, opts.base_branch, rebased_sha, base_sha)
    if not ff_ok:
        _run_git(wt, "reset", "--hard", orig_sha)
        return _fail_result(sp, ctx, "merge_conflict", "FastForwardFailed", ff_detail)
    final_sha, regen = rebased_sha, False
    if opts.regenerate_fn is not None:
        reg_ok, regen, reg_detail, reg_sha = _apply_regenerate(repo, ctx.card_id, opts.regenerate_fn)
        if not reg_ok:
            _ff_or_rollback(repo, opts.base_branch, rebased_sha, base_sha, rollback=True)
            _run_git(wt, "reset", "--hard", orig_sha)
            return _fail_result(sp, ctx, "gate_failed", "RegenerateFailed", reg_detail)
        final_sha = reg_sha or final_sha
    sp.set("agent_os.regenerated", regen)
    return MergeResult(ctx.card_id, ctx.branch, True, "merged", "", final_sha, regen, ctx.lock_wait_ms)


def merge_completed_worktree(
    repo_root: Path,
    worktree_path: Path,
    *,
    card_id: str,
    base_branch: str = "main",
    options: MergeOptions | None = None,
) -> MergeResult:
    """Serially rebase `worktree_path` onto `base_branch`, re-verify gates, and fast-forward."""
    opts = options if options is not None else MergeOptions(base_branch=base_branch)
    repo, wt = Path(repo_root).resolve(), Path(worktree_path).resolve()
    with _merge_lock(repo) as wait_ms, telemetry.span("scheduler.merge", card_id=card_id, service=opts.service) as sp:
        sp.set("agent_os.lock_wait_ms", wait_ms)
        br = opts.branch or _run_git(wt, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        return _merge_steps(repo, wt, _MergeContext(card_id, br, wait_ms), opts, sp)


class MergeQueue:
    """Cohesive serial merge queue bound to one repository and post-rebase gate hooks."""

    def __init__(
        self,
        repo_root: Path,
        *,
        base_branch: str = "main",
        reverify_fn: Callable[[Path], Any] | None = None,
        regenerate_fn: Callable[[Path], Any] | None = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.base_branch = base_branch
        self.reverify_fn = reverify_fn
        self.regenerate_fn = regenerate_fn

    def merge(
        self,
        worktree_path: Path,
        *,
        card_id: str,
        branch: str | None = None,
        service: str | None = None,
    ) -> MergeResult:
        """Rebase, re-verify, regenerate, and fast-forward one completed card worktree."""
        opts = MergeOptions(
            base_branch=self.base_branch,
            branch=branch,
            service=service,
            reverify_fn=self.reverify_fn,
            regenerate_fn=self.regenerate_fn,
        )
        return merge_completed_worktree(self.repo_root, worktree_path, card_id=card_id, options=opts)
