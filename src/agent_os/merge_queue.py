#!/usr/bin/env python3
"""Serial git rebase, post-rebase gate re-verification, and fast-forward merge queue (A11c)."""

from __future__ import annotations

import contextlib
import dataclasses
import math
import shutil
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

from agent_os import hook_policy, repo_guard_gates, run_ledger, telemetry
from agent_os.paths import is_within_root

SAFE_GIT_PREFIX: tuple[str, ...] = (
    "git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.ext.allow=never", "-c", "diff.external=", "-c", "core.sshCommand=false",
)
_MERGE_LOCK_GUARD = threading.Lock()
_MERGE_THREAD_LOCKS: dict[str, threading.Lock] = {}


@dataclass(frozen=True)
class MergeOptions:
    """Optional branch, telemetry, lease, and post-rebase hooks for `merge_completed_worktree()`."""

    base_branch: str = "main"
    branch: str | None = None
    service: str | None = None
    touches: tuple[str, ...] = ()
    reverify_fn: Callable[[Path], Any] | None = None
    regenerate_fn: Callable[[Path], Any] | None = None
    enforce_leases: bool | None = None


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
    failure_category: str | None = None


@dataclass(frozen=True)
class _MergeContext:
    card_id: str
    branch: str
    lock_wait_ms: int


def _ns_to_ms(ns: int) -> int:
    return int(math.ceil(ns / 1_000_000)) if ns > 0 else 0


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([*SAFE_GIT_PREFIX, *args], cwd=str(cwd), capture_output=True, text=True, check=False)


def _acquire_thread_lock(tlock: threading.Lock) -> tuple[bool, int]:
    if tlock.acquire(blocking=False):
        return False, 0
    t0 = time.monotonic_ns()
    tlock.acquire()
    return True, t0


def _acquire_flock(fd: int, contended: bool, t0: int) -> tuple[bool, int]:
    if _fcntl is None:
        return contended, t0
    if not contended:
        try:
            _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            return False, 0
        except BlockingIOError:
            contended, t0 = True, time.monotonic_ns()
    _fcntl.flock(fd, _fcntl.LOCK_EX)
    return contended, t0


@contextlib.contextmanager
def _merge_lock(repo_root: Path) -> Iterator[int]:
    lock_file = run_ledger.runs_dir(repo_root) / ".merge-queue.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with _MERGE_LOCK_GUARD:
        tlock = _MERGE_THREAD_LOCKS.setdefault(lock_file.as_posix(), threading.Lock())
    contended, t0 = _acquire_thread_lock(tlock)
    try:
        with open(lock_file, "a+", encoding="utf-8") as handle:
            contended, t0 = _acquire_flock(handle.fileno(), contended, t0)
            wait_ms = _ns_to_ms(time.monotonic_ns() - t0) if contended else 0
            try:
                yield wait_ms
            finally:
                if _fcntl is not None:
                    _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)
    finally:
        tlock.release()


def _eval_reverify(reverify_fn: Callable[[Path], Any] | None, wt: Path) -> tuple[bool, str]:
    if reverify_fn is None:
        return True, ""
    try:
        res = reverify_fn(wt)
    except Exception as exc:  # noqa: BLE001 - worker gate callback may raise arbitrary errors
        res = (False, str(exc))
    if isinstance(res, tuple) and len(res) >= 2:
        return bool(res[0]), str(res[1])
    if isinstance(res, Mapping):
        return bool(res.get("passed", False)), str(res.get("detail", ""))
    return bool(res), ""


def _untracked_paths(target: Path) -> set[str]:
    proc = _run_git(target, "status", "--porcelain", "-z", "-uall")
    return {entry[3:] for entry in proc.stdout.split("\0") if entry.startswith("?? ")}


def _prune_empty_parents(path: Path, stop_root: Path) -> None:
    cur = path.parent
    while cur != stop_root and is_within_root(cur, stop_root):
        try:
            cur.rmdir()
        except OSError:
            break
        cur = cur.parent


def _cleanup_new_untracked(target: Path, before: set[str]) -> None:
    resolved_root = target.resolve()
    for rel in sorted(_untracked_paths(target) - before, reverse=True):
        candidate = target / rel
        if not is_within_root(candidate, resolved_root):
            continue
        with contextlib.suppress(OSError):
            if candidate.is_dir() and not candidate.is_symlink():
                shutil.rmtree(candidate)
            else:
                candidate.unlink(missing_ok=True)
            _prune_empty_parents(candidate, resolved_root)


def _stage_regen_paths(target: Path, returned: Any, new_untracked: set[str]) -> bool:
    has_paths = isinstance(returned, Sequence) and not isinstance(returned, (str, bytes)) and bool(returned)
    if has_paths:
        return _run_git(target, "add", "--", *[str(p) for p in returned]).returncode == 0
    if _run_git(target, "add", "-u").returncode != 0:
        return False
    if new_untracked and _run_git(target, "add", "--", *sorted(new_untracked)).returncode != 0:
        return False
    return True


def _stage_and_commit_regen(
    target: Path, card_id: str, returned: Any, before: set[str]
) -> tuple[bool, bool, str, str | None]:
    new_untracked = _untracked_paths(target) - before
    if not _stage_regen_paths(target, returned, new_untracked):
        return False, False, "failed to stage regenerated artifacts", None
    if not _run_git(target, "diff", "--cached", "--name-only").stdout.strip():
        return True, False, "", _run_git(target, "rev-parse", "HEAD").stdout.strip()
    commit = _run_git(target, "commit", "-m", f"chore: regenerate compiled artifacts after {card_id}")
    if commit.returncode != 0:
        return False, False, commit.stderr.strip() or commit.stdout.strip(), None
    return True, True, "", _run_git(target, "rev-parse", "HEAD").stdout.strip()


def _apply_regenerate(target: Path, card_id: str, fn: Callable[[Path], Any]) -> tuple[bool, bool, str, str | None]:
    before = _untracked_paths(target)
    try:
        returned = fn(target)
    except Exception as exc:  # noqa: BLE001 - regeneration failure must roll back cleanly
        _cleanup_new_untracked(target, before)
        return False, False, f"regenerate failed: {exc}", None
    new_untracked = _untracked_paths(target) - before
    tracked_dirty = bool(_run_git(target, "status", "--porcelain", "--untracked-files=no").stdout.strip())
    if not tracked_dirty and not new_untracked:
        return True, False, "", _run_git(target, "rev-parse", "HEAD").stdout.strip()
    ok, committed, detail, sha = _stage_and_commit_regen(target, card_id, returned, before)
    if not ok:
        _cleanup_new_untracked(target, before)
    return ok, committed, detail, sha


def _fail_result(
    sp: telemetry.Span, ctx: _MergeContext, reason: str, err_type: str, detail: str
) -> MergeResult:
    if reason == "lease_violation":
        category = "boundary"
    elif reason == "gate_failed" and err_type == "PostRebaseGateFailed":
        category = "test_fail"
    else:
        category = "infra"
    sp.fail(category, error_type=err_type, message=detail or reason)
    return MergeResult(ctx.card_id, ctx.branch, False, reason, detail, None, False, ctx.lock_wait_ms, category)


def _should_enforce_leases(repo: Path, wt: Path, opts: MergeOptions) -> bool:
    if opts.enforce_leases is not None:
        return opts.enforce_leases
    if opts.touches:
        return True
    if not opts.service:
        return False
    return (wt / "services" / opts.service).is_dir() or (repo / "catalog-info.yaml").is_file()


def _check_merge_file_leases(repo: Path, wt: Path, base_sha: str, opts: MergeOptions) -> list[str]:
    if not _should_enforce_leases(repo, wt, opts):
        return []
    diff = _run_git(wt, "diff", "--name-only", f"{base_sha}..HEAD")
    changed = [ln.strip() for ln in diff.stdout.splitlines() if ln.strip()] if diff.returncode == 0 else []
    untracked = [p for p in _untracked_paths(wt) if not p.startswith(".agent-os/") and p != "node_modules"]
    violations = [
        rel for rel in sorted(set(changed) | set(untracked))
        if hook_policy.check_file_lease(rel, opts.touches, opts.service) is not None
    ]
    return violations


def _ff_on_checked_out_base(
    repo: Path, wt: Path, shas: tuple[str, str, str], ctx: _MergeContext, opts: MergeOptions, sp: telemetry.Span
) -> MergeResult:
    base_sha, orig_sha, rebased_sha = shas
    if _run_git(repo, "status", "--porcelain", "--untracked-files=no").stdout.strip():
        _run_git(wt, "reset", "--hard", orig_sha)
        return _fail_result(sp, ctx, "merge_conflict", "DirtyBaseRepo", "base repository has uncommitted changes")
    ff = _run_git(repo, "merge", "--ff-only", rebased_sha)
    if ff.returncode != 0:
        _run_git(wt, "reset", "--hard", orig_sha)
        return _fail_result(sp, ctx, "merge_conflict", "FastForwardFailed", ff.stderr.strip() or ff.stdout.strip())
    final_sha, regen = rebased_sha, False
    if opts.regenerate_fn is not None:
        reg_ok, regen, reg_detail, reg_sha = _apply_regenerate(repo, ctx.card_id, opts.regenerate_fn)
        if not reg_ok:
            _run_git(repo, "reset", "--hard", base_sha)
            _run_git(wt, "reset", "--hard", orig_sha)
            return _fail_result(sp, ctx, "gate_failed", "RegenerateFailed", reg_detail)
        final_sha = reg_sha or final_sha
    sp.set("agent_os.regenerated", regen)
    return MergeResult(ctx.card_id, ctx.branch, True, "merged", "", final_sha, regen, ctx.lock_wait_ms)


def _ff_detached_base(
    repo: Path, wt: Path, shas: tuple[str, str, str], ctx: _MergeContext, opts: MergeOptions, sp: telemetry.Span
) -> MergeResult:
    base_sha, orig_sha, rebased_sha = shas
    target_sha, regen = rebased_sha, False
    if opts.regenerate_fn is not None:
        reg_ok, regen, reg_detail, reg_sha = _apply_regenerate(wt, ctx.card_id, opts.regenerate_fn)
        if not reg_ok:
            _run_git(wt, "reset", "--hard", orig_sha)
            return _fail_result(sp, ctx, "gate_failed", "RegenerateFailed", reg_detail)
        target_sha = reg_sha or target_sha
    upd = _run_git(repo, "update-ref", f"refs/heads/{opts.base_branch}", target_sha, base_sha)
    if upd.returncode != 0:
        _run_git(wt, "reset", "--hard", orig_sha)
        return _fail_result(sp, ctx, "merge_conflict", "FastForwardFailed", upd.stderr.strip() or upd.stdout.strip())
    sp.set("agent_os.regenerated", regen)
    return MergeResult(ctx.card_id, ctx.branch, True, "merged", "", target_sha, regen, ctx.lock_wait_ms)


def _merge_steps(
    repo: Path, wt: Path, ctx: _MergeContext, opts: MergeOptions, sp: telemetry.Span
) -> MergeResult:
    if not repo.is_dir() or not wt.is_dir():
        return _fail_result(sp, ctx, "merge_conflict", "InvalidGitPath", f"missing repo or worktree: {wt}")
    base_p = _run_git(repo, "rev-parse", "--verify", f"refs/heads/{opts.base_branch}")
    orig_p = _run_git(wt, "rev-parse", "HEAD")
    if base_p.returncode != 0 or orig_p.returncode != 0:
        err = base_p.stderr.strip() or orig_p.stderr.strip()
        return _fail_result(sp, ctx, "merge_conflict", "InvalidGitRef", err)
    base_sha, orig_sha = base_p.stdout.strip(), orig_p.stdout.strip()
    rebase = _run_git(wt, "rebase", base_sha)
    if rebase.returncode != 0:
        _run_git(wt, "rebase", "--abort")
        return _fail_result(sp, ctx, "merge_conflict", "MergeConflict", rebase.stderr.strip() or rebase.stdout.strip())
    if violations := _check_merge_file_leases(repo, wt, base_sha, opts):
        _run_git(wt, "reset", "--hard", orig_sha)
        detail = f"file lease violation outside card scope: {', '.join(violations[:10])}"
        return _fail_result(sp, ctx, "lease_violation", "FileLeaseViolation", detail)
    ok, detail = _eval_reverify(opts.reverify_fn, wt)
    if not ok:
        _run_git(wt, "reset", "--hard", orig_sha)
        return _fail_result(sp, ctx, "gate_failed", "PostRebaseGateFailed", detail)
    rebased_sha = _run_git(wt, "rev-parse", "HEAD").stdout.strip()
    on_base = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == opts.base_branch
    shas = (base_sha, orig_sha, rebased_sha)
    if on_base:
        return _ff_on_checked_out_base(repo, wt, shas, ctx, opts, sp)
    return _ff_detached_base(repo, wt, shas, ctx, opts, sp)


def _validate_branch_ref(ref: str) -> str:
    safe = repo_guard_gates.validate_diff_base(ref)
    if not safe or ".." in safe or safe.startswith("/"):
        raise ValueError(f"invalid git branch ref: {ref!r}")
    return safe


def _resolve_merge_options(base_branch: str | None, options: MergeOptions | None) -> MergeOptions:
    resolved = MergeOptions(base_branch=base_branch or "main") if options is None else (
        dataclasses.replace(options, base_branch=base_branch) if base_branch is not None else options
    )
    _validate_branch_ref(resolved.base_branch)
    if resolved.branch is not None:
        _validate_branch_ref(resolved.branch)
    return resolved


def merge_completed_worktree(
    repo_root: Path,
    worktree_path: Path,
    *,
    card_id: str,
    base_branch: str | None = None,
    options: MergeOptions | None = None,
) -> MergeResult:
    """Serially rebase `worktree_path` onto `base_branch`, re-verify gates, and fast-forward."""
    opts = _resolve_merge_options(base_branch, options)
    repo, wt = Path(repo_root).resolve(), Path(worktree_path).resolve()
    with _merge_lock(repo) as wait_ms, telemetry.span("scheduler.merge", card_id=card_id, service=opts.service) as sp:
        sp.update({"agent_os.queue_wait_ms": 0, "agent_os.lock_wait_ms": wait_ms, "agent_os.quota_wait_ms": 0})
        br = opts.branch or (_run_git(wt, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() if wt.is_dir() else "")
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
        self.base_branch = _validate_branch_ref(base_branch)
        self.reverify_fn = reverify_fn
        self.regenerate_fn = regenerate_fn

    def merge(
        self,
        worktree_path: Path,
        *,
        card_id: str,
        branch: str | None = None,
        service: str | None = None,
        touches: Sequence[str] = (),
    ) -> MergeResult:
        """Rebase, verify file leases, re-verify gates, regenerate, and fast-forward one worktree."""
        opts = MergeOptions(
            base_branch=self.base_branch,
            branch=branch,
            service=service,
            touches=tuple(touches),
            reverify_fn=self.reverify_fn,
            regenerate_fn=self.regenerate_fn,
        )
        return merge_completed_worktree(self.repo_root, worktree_path, card_id=card_id, options=opts)
