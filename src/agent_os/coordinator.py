#!/usr/bin/env python3
"""Git-native coordinator for Agent OS card claiming, worktrees, and run ledgers.

Enforces card readiness, role capability (`claim_ready_card`), single active
owner per card, 3-strike self-healing retry cap, atomic local-disk run ledgers,
and isolated git worktrees under `~/.local/state/agent-os/worktrees/`.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_os import paths, repo_guard_gates, resources, run_ledger, telemetry, validate_card
from agent_os import validate_constitution as constitution
from agent_os.paths import resolve_project_root

DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_WORKTREE_BASE = run_ledger.default_worktree_root()
SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
SAFE_GIT_PREFIX: tuple[str, ...] = (
    "git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.ext.allow=never", "-c", "diff.external=", "-c", "core.sshCommand=false",
)


class CoordinatorError(run_ledger.LedgerError):
    """Raised when a card claim, role policy, worktree, or run transition fails."""


class RetryCapError(CoordinatorError):
    """Raised when a run hits the 3-strike self-healing retry cap."""


@dataclass(frozen=True)
class ClaimOptions:
    """Optional parameters controlling card claiming, lease metadata, and worktree creation."""

    use_worktree: bool = False
    branch: str | None = None
    base_ref: str = "HEAD"
    worktree_base: Path | None = None
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    claim_id: str | None = None
    service: str | None = None
    touches: tuple[str, ...] = ()


def _sanitize_id(raw: str) -> str:
    """Convert an arbitrary card stem or branch into a safe filename token."""
    try:
        return run_ledger.sanitize_id(raw)
    except run_ledger.LedgerError as exc:
        raise CoordinatorError(str(exc)) from exc


def _load_run_or_raise(root: Path, card_id: str) -> dict[str, Any]:
    """Load an existing run ledger or raise CoordinatorError if missing or corrupt."""
    try:
        run = run_ledger.load_run(root, card_id)
    except run_ledger.LedgerError as exc:
        raise CoordinatorError(str(exc)) from exc
    if run is None:
        raise CoordinatorError(f"no run ledger found for card '{card_id}'")
    return run


def _run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Execute a trust-handoff-safe list-form git command without shell interpolation."""
    return subprocess.run([*SAFE_GIT_PREFIX, *args], cwd=str(cwd), capture_output=True, text=True, check=False)


def _resolve_card_path(root: Path, card_ref: str) -> Path:
    """Resolve a card path or ID to a Markdown card file."""
    direct = Path(card_ref)
    if direct.is_file():
        return direct.resolve()
    relative = Path(root) / card_ref
    if relative.is_file():
        return relative.resolve()
    for base in (Path(root) / ".ai" / "templates" / "examples", Path(root) / ".ai"):
        if not base.is_dir():
            continue
        for candidate in sorted(base.rglob("*.md")):
            if candidate.stem.lower() == card_ref.lower():
                return candidate.resolve()
    raise CoordinatorError(f"card not found: {card_ref}")


def _verify_role_can_claim(root: Path, role: str) -> None:
    """Verify `role` exists in `role-permissions.yaml` and holds `claim_ready_card`."""
    manifest_path = Path(root) / ".ai" / constitution.MANIFEST_RELATIVE_PATH
    if not manifest_path.is_file() and (Path(root) / "catalog-info.yaml").is_file():
        manifest_path = resources.bundled_data_root() / "ai" / constitution.MANIFEST_RELATIVE_PATH
    manifest, errors = constitution.load_manifest(manifest_path)
    if manifest is None:
        raise CoordinatorError("; ".join(errors))
    roles = manifest.get("roles") or {}
    entry = roles.get(role)
    if not isinstance(entry, dict):
        raise CoordinatorError(f"unknown role '{role}'")
    if "claim_ready_card" not in (entry.get("can") or []):
        raise CoordinatorError(f"role '{role}' lacks required capability 'claim_ready_card'")


def _link_worktree_node_modules(repo_root: Path, target: Path) -> None:
    """Symlink `<repo_root>/node_modules` into `target` and lock-safely exclude it from git."""
    src_nm, dst_nm = repo_root / "node_modules", target / "node_modules"
    if not src_nm.is_dir() or dst_nm.exists() or dst_nm.is_symlink():
        return
    with contextlib.suppress(OSError):
        dst_nm.symlink_to(src_nm.resolve(), target_is_directory=True)
        excl_proc = _run_git(["rev-parse", "--git-path", "info/exclude"], target)
        if excl_proc.returncode == 0 and excl_proc.stdout.strip():
            excl = Path(excl_proc.stdout.strip())
            excl = excl if excl.is_absolute() else (target / excl)
            with run_ledger.card_lock(repo_root, "__git_info_exclude__"):
                existing = excl.read_text(encoding="utf-8", errors="replace").splitlines() if excl.is_file() else []
                if "/node_modules" not in existing:
                    excl.parent.mkdir(parents=True, exist_ok=True)
                    excl.write_text("\n".join([*existing, "/node_modules"]) + "\n", encoding="utf-8")


def worktree_target_path(root: Path, branch: str, *, worktree_base: Path | None = None) -> Path:
    """Compute canonical worktree directory path for `(root, branch)`."""
    repo_root = Path(root).resolve()
    safe_branch = _sanitize_id(branch.replace("/", "-"))
    resolved_base = Path(worktree_base).resolve() if worktree_base is not None else run_ledger.default_worktree_root()
    return resolved_base / f"{repo_root.name}-{safe_branch}"


def cleanup_orphaned_worktree(
    root: Path, target: Path | str | None, *, force: bool = True, worktree_base: Path | None = None,
) -> None:
    """Remove a linked or unregistered orphaned worktree directory if present, suppressing non-fatal errors."""
    if not target:
        return
    repo_root, wt_str = Path(root).resolve(), str(target)
    with contextlib.suppress(CoordinatorError, OSError):
        clean_worktree(repo_root, wt_str, force=force)
    _run_git(["worktree", "prune"], repo_root)
    cand = Path(wt_str)
    if not cand.exists() or cand.is_symlink():
        return
    wt_root = Path(worktree_base).resolve() if worktree_base is not None else run_ledger.default_worktree_root().resolve()
    resolved = cand.resolve()
    if resolved not in (repo_root, wt_root) and paths.is_within_root(resolved, wt_root):
        with contextlib.suppress(OSError):
            shutil.rmtree(resolved)


def create_worktree(
    root: Path,
    branch: str,
    *,
    base_ref: str = "HEAD",
    worktree_base: Path | None = None,
) -> Path:
    """Create an isolated git worktree under `worktree_base` for `branch`."""
    repo_root = Path(root).resolve()
    if not SAFE_BRANCH_RE.match(branch) or ".." in branch or branch.startswith(("/", "-")):
        raise CoordinatorError(f"invalid branch name '{branch}'")
    try:
        safe_base = repo_guard_gates.validate_diff_base(base_ref) or "HEAD"
    except ValueError as exc:
        raise CoordinatorError(str(exc)) from exc
    safe_branch = _sanitize_id(branch.replace("/", "-"))
    resolved_base = Path(worktree_base).resolve() if worktree_base is not None else run_ledger.default_worktree_root()
    target = resolved_base / f"{repo_root.name}-{safe_branch}"
    if target.exists():
        raise CoordinatorError(f"worktree directory already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)

    branch_exists = _run_git(["rev-parse", "--verify", f"refs/heads/{branch}"], repo_root).returncode == 0
    cmd = ["worktree", "add", "--", str(target), branch] if branch_exists else ["worktree", "add", "-b", branch, "--", str(target), safe_base]
    proc = _run_git(cmd, repo_root)
    if proc.returncode != 0:
        raise CoordinatorError(f"git worktree add failed: {proc.stderr.strip() or proc.stdout.strip()}")
    _link_worktree_node_modules(repo_root, target)
    return target


def list_worktrees(root: Path) -> list[dict[str, str]]:
    """Return structured metadata for all git worktrees attached to `root`."""
    proc = _run_git(["worktree", "list", "--porcelain"], Path(root).resolve())
    if proc.returncode != 0:
        raise CoordinatorError(f"git worktree list failed: {proc.stderr.strip()}")
    worktrees: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if not line.strip():
            if current:
                worktrees.append(current)
                current = {}
            continue
        key, _, value = line.partition(" ")
        current[key] = value.strip()
    if current:
        worktrees.append(current)
    return worktrees


def _find_worktree_entry(root: Path, target: str) -> Path:
    """Resolve a worktree path or branch ref to its worktree filesystem path."""
    entries = list_worktrees(root)
    target_path = Path(target).resolve() if Path(target).exists() else None
    for entry in entries:
        wt_path = Path(entry.get("worktree", "")).resolve()
        branch = entry.get("branch", "").removeprefix("refs/heads/")
        if (target_path and wt_path == target_path) or target == entry.get("worktree") or target == branch:
            return wt_path
    raise CoordinatorError(f"no matching worktree found for '{target}'")


def clean_worktree(root: Path, target: str, *, force: bool = False) -> Path:
    """Safely remove a git worktree after verifying it has no uncommitted changes."""
    repo_root = Path(root).resolve()
    wt_path = _find_worktree_entry(repo_root, target)
    if wt_path == repo_root:
        raise CoordinatorError("refusing to remove the primary repository worktree")
    if not force:
        status = _run_git(["status", "--porcelain"], wt_path)
        if status.stdout.strip():
            raise CoordinatorError(f"worktree '{wt_path}' has uncommitted changes (commit/stash or pass --force)")
    cmd = ["worktree", "remove", "--force", str(wt_path)] if force else ["worktree", "remove", str(wt_path)]
    proc = _run_git(cmd, repo_root)
    if proc.returncode != 0:
        raise CoordinatorError(f"git worktree remove failed: {proc.stderr.strip()}")
    return wt_path


def _claim_failure_category(error: CoordinatorError) -> str:
    msg = str(error).lower()
    if "unknown role" in msg or "lacks required capability" in msg:
        return "boundary"
    return "infra"


def _check_existing_claim(
    existing: dict[str, Any] | None, card_id: str, role: str, opts: ClaimOptions
) -> dict[str, Any] | None:
    """Return existing run on idempotent claim_id match, or raise on active/paused conflict."""
    if existing is None:
        return None
    status = existing.get("status")
    if status == "in_progress":
        if opts.claim_id and existing.get("claim_id") == opts.claim_id and existing.get("role") == role:
            return existing
        raise CoordinatorError(
            f"card '{card_id}' is already claimed by active role '{existing.get('role')}' (one owner enforced)"
        )
    if status == "quota_pause":
        raise CoordinatorError(
            f"card '{card_id}' is paused (quota_pause, reset_at={existing.get('reset_at')}); "
            "resume or abort before re-claiming"
        )
    return None


def _rollback_failed_claim(
    repo_root: Path,
    card_id: str,
    existing: dict[str, Any] | None,
    worktree_path: str | None,
    created_branch: str | None,
) -> None:
    """Clean up freshly created worktree/branch and restore prior ledger after partial claim failure."""
    with contextlib.suppress(OSError, run_ledger.LedgerError):
        if existing is not None:
            run_ledger.save_run(repo_root, existing)
        else:
            run_ledger.run_path(repo_root, card_id).unlink(missing_ok=True)
    if worktree_path:
        _run_git(["worktree", "remove", "--force", worktree_path], repo_root)
    if created_branch:
        _run_git(["branch", "-D", created_branch], repo_root)


def _claim_card_impl(
    root: Path,
    card_ref: str,
    role: str,
    options: ClaimOptions | None,
    sp: telemetry.Span,
) -> dict[str, Any]:
    opts = options or ClaimOptions()
    if isinstance(opts.max_attempts, bool) or not isinstance(opts.max_attempts, int) or opts.max_attempts < 1:
        raise CoordinatorError("max_attempts must be a positive integer")
    repo_root = Path(root).resolve()
    card_path = _resolve_card_path(repo_root, card_ref)
    card_id = _sanitize_id(card_path.stem)
    sp.set("agent_os.card_id", card_id)
    card_errors = validate_card.validate_card(card_path.read_text(encoding="utf-8"), stage="ready")
    if card_errors:
        raise CoordinatorError("card failed Ready validation: " + "; ".join(card_errors))
    _verify_role_can_claim(repo_root, role)

    with run_ledger.card_lock(repo_root, card_id):
        existing = run_ledger.load_run(repo_root, card_id)
        reused = _check_existing_claim(existing, card_id, role, opts)
        if reused is not None:
            return reused

        branch_name = opts.branch or f"card/{card_id}"
        worktree_path: str | None = None
        created_branch: str | None = None
        if opts.use_worktree:
            cand_wt = worktree_target_path(repo_root, branch_name, worktree_base=opts.worktree_base)
            if cand_wt.exists():
                cleanup_orphaned_worktree(repo_root, cand_wt, force=True, worktree_base=opts.worktree_base)
            existed = _run_git(["rev-parse", "--verify", f"refs/heads/{branch_name}"], repo_root).returncode == 0
            worktree_path = str(create_worktree(repo_root, branch_name, base_ref=opts.base_ref, worktree_base=opts.worktree_base))
            created_branch = None if existed else branch_name

        now = run_ledger.utc_now()
        run: dict[str, Any] = {
            "card_id": card_id, "card_path": str(card_path), "role": role, "status": "in_progress",
            "branch": branch_name, "worktree_path": worktree_path, "claim_id": opts.claim_id,
            "service": opts.service, "touches": list(opts.touches),
            "started_at": now, "last_heartbeat_at": now, "max_attempts": opts.max_attempts,
            "attempts": [], "heartbeats": [], "receipt_path": None,
            **run_ledger.current_owner_metadata(now),
        }
        try:
            run_ledger.save_run(repo_root, run)
            run_ledger.write_run_pointer(repo_root, run)
        except BaseException:
            _rollback_failed_claim(repo_root, card_id, existing, worktree_path, created_branch)
            raise
    run_ledger.emit_ledger_span("claim", run)
    return run


def claim_card(
    root: Path,
    card_ref: str,
    role: str,
    options: ClaimOptions | None = None,
) -> dict[str, Any]:
    """Validate card readiness and role capability, enforce single owner, and record claim."""
    with telemetry.span("card.claim", role=role) as sp:
        try:
            return _claim_card_impl(root, card_ref, role, options, sp)
        except CoordinatorError as error:
            sp.fail(_claim_failure_category(error), error_type=type(error).__name__, message=str(error))
            raise


def record_heartbeat(root: Path, card_id: str, note: str = "") -> dict[str, Any]:
    """Update last heartbeat timestamp and optional progress note on an active run."""
    safe_card = _sanitize_id(card_id)
    with run_ledger.card_lock(root, safe_card):
        run = _load_run_or_raise(root, safe_card)
        if run.get("status") != "in_progress":
            raise CoordinatorError(f"cannot heartbeat card '{card_id}' with status '{run.get('status')}'")
        now = run_ledger.utc_now()
        run["last_heartbeat_at"] = now
        if note:
            run.setdefault("heartbeats", []).append({"timestamp": now, "note": note})
        run_ledger.save_run(root, run)
    run_ledger.emit_ledger_span("heartbeat", run)
    return run


def record_attempt(
    root: Path,
    card_id: str,
    hypothesis: str,
    outcome: str,
    error: str = "",
    *,
    metrics: run_ledger.AttemptTelemetry | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Record a hypothesis test attempt and enforce the 3-strike self-healing cap."""
    if outcome not in ("pass", "fail"):
        raise CoordinatorError(f"invalid attempt outcome '{outcome}' (expected 'pass' or 'fail')")
    safe_card = _sanitize_id(card_id)
    try:
        coerced_metrics = run_ledger.coerce_attempt_telemetry(metrics)
    except run_ledger.LedgerError as exc:
        raise CoordinatorError(str(exc)) from exc
    escalated_msg: str | None = None
    with run_ledger.card_lock(root, safe_card):
        run = _load_run_or_raise(root, safe_card)
        if run.get("status") != "in_progress":
            raise CoordinatorError(f"cannot record attempt on card '{card_id}' with status '{run.get('status')}'")
        now = run_ledger.utc_now()
        attempts = run.setdefault("attempts", [])
        entry = run_ledger.build_attempt_entry(len(attempts) + 1, now, hypothesis, outcome, error, coerced_metrics)
        attempts.append(entry)
        run["last_heartbeat_at"] = now
        failed_count = sum(1 for item in attempts if item.get("outcome") == "fail")
        max_attempts = int(run.get("max_attempts") or DEFAULT_MAX_ATTEMPTS)
        if outcome == "fail" and failed_count >= max_attempts:
            run["status"] = "escalated"
            run_ledger.save_run(root, run)
            run_ledger.clear_run_pointers(root, run)
            escalated_msg = (
                f"3-strike retry cap reached for '{card_id}' ({failed_count}/{max_attempts} failed attempts); run escalated"
            )
        else:
            run_ledger.save_run(root, run)
    if escalated_msg is not None:
        run_ledger.emit_ledger_span("attempt", run, attempt_entry=entry, error_type="RetryCapError", message=escalated_msg)
        raise RetryCapError(escalated_msg)
    run_ledger.emit_ledger_span("attempt", run, attempt_entry=entry)
    return run


def _cleanup_card_worktree_and_branch(root: Path, run: dict[str, Any]) -> None:
    cleanup_orphaned_worktree(root, run.get("worktree_path"), force=True)
    branch = str(run.get("branch") or "")
    if branch.startswith("card/") and SAFE_BRANCH_RE.match(branch):
        _run_git(["branch", "-D", branch], Path(root).resolve())


def complete_run(root: Path, card_id: str, receipt_path: Path, *, clean_wt: bool = True) -> dict[str, Any]:
    """Mark an active run completed after verifying a non-empty Verification Receipt exists."""
    safe_card = _sanitize_id(card_id)
    resolved = Path(receipt_path).resolve()
    if not resolved.is_file() or not resolved.read_text(encoding="utf-8").strip():
        raise CoordinatorError(f"verification receipt is missing or empty: {receipt_path}")
    with run_ledger.card_lock(root, safe_card):
        run = _load_run_or_raise(root, safe_card)
        if run.get("status") != "in_progress":
            raise CoordinatorError(f"cannot complete card '{card_id}' with status '{run.get('status')}'")
        run["status"] = "completed"
        run["completed_at"] = run_ledger.utc_now()
        run["receipt_path"] = str(resolved)
        run_ledger.save_run(root, run)
        run_ledger.clear_run_pointers(root, run)
    if clean_wt:
        _cleanup_card_worktree_and_branch(root, run)
    run_ledger.emit_ledger_span("complete", run)
    return run


def abort_run(root: Path, card_id: str, reason: str, *, clean_wt: bool = True) -> dict[str, Any]:
    """Abort an active run with a recorded reason and release active ownership."""
    safe_card = _sanitize_id(card_id)
    with run_ledger.card_lock(root, safe_card):
        run = _load_run_or_raise(root, safe_card)
        if run.get("status") not in ("in_progress", "escalated", "quota_pause"):
            raise CoordinatorError(f"cannot abort card '{card_id}' with status '{run.get('status')}'")
        run["status"] = "aborted"
        run["aborted_at"] = run_ledger.utc_now()
        run["abort_reason"] = reason
        run_ledger.save_run(root, run)
        run_ledger.clear_run_pointers(root, run)
    if clean_wt:
        _cleanup_card_worktree_and_branch(root, run)
    run_ledger.emit_ledger_span("abort", run)
    return run


def get_status(root: Path, card_id: str | None = None) -> list[dict[str, Any]]:
    """Return run ledger dictionaries for one card or all tracked runs."""
    if card_id is not None:
        return [_load_run_or_raise(root, _sanitize_id(card_id))]
    try:
        return run_ledger.list_runs(root)
    except run_ledger.LedgerError as exc:
        raise CoordinatorError(str(exc)) from exc


def _add_worktree_subparser(subparsers: Any) -> None:
    """Register `worktree create|list|clean` subcommands."""
    wt = subparsers.add_parser("worktree", help="manage isolated git worktrees")
    wt_cmds = wt.add_subparsers(dest="wt_command", required=True)
    wt_create = wt_cmds.add_parser("create", help="create an isolated worktree")
    wt_create.add_argument("branch")
    wt_create.add_argument("--base", default="HEAD")
    wt_create.add_argument("--worktree-root", "--worktree-base", dest="worktree_base", type=Path, default=None)
    wt_create.add_argument("--root", type=Path, default=None)
    wt_cmds.add_parser("list", help="list attached worktrees").add_argument("--root", type=Path, default=None)
    wt_clean = wt_cmds.add_parser("clean", help="safely remove a worktree")
    wt_clean.add_argument("target")
    wt_clean.add_argument("--force", action="store_true")
    wt_clean.add_argument("--root", type=Path, default=None)


def build_coordinator_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for the git-native coordinator."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    cmds = parser.add_subparsers(dest="command", required=True)
    claim = cmds.add_parser("claim", help="claim a Ready card for a permitted role")
    claim.add_argument("card")
    claim.add_argument("--role", required=True)
    claim.add_argument("--worktree", action="store_true")
    claim.add_argument("--branch", default=None)
    claim.add_argument("--worktree-root", "--worktree-base", dest="worktree_base", type=Path, default=None)
    claim.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS)
    claim.add_argument("--claim-id", default=None)
    claim.add_argument("--root", type=Path, default=None)
    _add_worktree_subparser(cmds)
    hb = cmds.add_parser("heartbeat", help="record a liveness heartbeat")
    hb.add_argument("card_id")
    hb.add_argument("--note", default="")
    hb.add_argument("--root", type=Path, default=None)
    att = cmds.add_parser("attempt", help="record a hypothesis attempt (3-strike cap)")
    att.add_argument("card_id")
    att.add_argument("--hypothesis", required=True)
    att.add_argument("--outcome", choices=("pass", "fail"), required=True)
    att.add_argument("--error", default="")
    for flag in ("--initial-context-tokens", "--peak-context-tokens", "--cache-read-tokens", "--cache-write-tokens"):
        att.add_argument(flag, type=int, default=None)
    for flag in ("--request-model", "--response-model", "--levers", "--failure-category"):
        att.add_argument(flag, default=None)
    att.add_argument("--root", type=Path, default=None)
    comp = cmds.add_parser("complete", help="complete an active run with a receipt")
    comp.add_argument("card_id")
    comp.add_argument("--receipt", type=Path, required=True)
    comp.add_argument("--root", type=Path, default=None)
    ab = cmds.add_parser("abort", help="abort an active run")
    ab.add_argument("card_id")
    ab.add_argument("--reason", required=True)
    ab.add_argument("--root", type=Path, default=None)
    st = cmds.add_parser("status", help="display active and historical runs")
    st.add_argument("--card", dest="card_id", default=None)
    st.add_argument("--json", action="store_true", dest="as_json")
    st.add_argument("--root", type=Path, default=None)
    return parser


def _dispatch_worktree(options: argparse.Namespace) -> int:
    """Execute `worktree create|list|clean` CLI actions."""
    if options.wt_command == "create":
        print(f"OK: created worktree at {create_worktree(options.root, options.branch, base_ref=options.base, worktree_base=options.worktree_base)}")
        return 0
    if options.wt_command == "list":
        for entry in list_worktrees(options.root):
            print(f"{entry.get('worktree')}  [{entry.get('branch', 'detached')}]")
        return 0
    print(f"OK: removed worktree {clean_worktree(options.root, options.target, force=options.force)}")
    return 0


def _dispatch_status(options: argparse.Namespace) -> int:
    """Print run status in JSON or compact text summary."""
    runs = get_status(options.root, options.card_id)
    if options.as_json:
        print(json.dumps(runs, indent=2))
        return 0
    if not runs:
        print("No tracked Agent OS runs.")
        return 0
    for run in runs:
        failed = sum(1 for a in run.get("attempts", []) if a.get("outcome") == "fail")
        print(f"{run['card_id']}  status={run['status']}  role={run['role']}  failed_attempts={failed}/{run.get('max_attempts')}")
    return 0


def _dispatch_lifecycle(options: argparse.Namespace) -> int:
    """Execute claim, heartbeat, attempt, complete, or abort subcommands."""
    if options.command == "claim":
        opts = ClaimOptions(use_worktree=options.worktree, branch=options.branch, worktree_base=options.worktree_base, max_attempts=options.max_attempts, claim_id=options.claim_id)
        run = claim_card(options.root, options.card, options.role, opts)
        print(f"OK: claimed '{run['card_id']}' as '{run['role']}' (branch={run['branch']})")
        return 0
    if options.command == "heartbeat":
        run = record_heartbeat(options.root, options.card_id, options.note)
        print(f"OK: heartbeat recorded for '{run['card_id']}' at {run['last_heartbeat_at']}")
        return 0
    if options.command == "attempt":
        keys = ("initial_context_tokens", "peak_context_tokens", "cache_read_tokens", "cache_write_tokens", "request_model", "response_model", "levers", "failure_category")
        run = record_attempt(options.root, options.card_id, options.hypothesis, options.outcome, options.error, metrics=run_ledger.coerce_attempt_telemetry({k: getattr(options, k) for k in keys}))
        print(f"OK: recorded attempt #{len(run['attempts'])} ({options.outcome}) for '{run['card_id']}'")
        return 0
    if options.command == "complete":
        run = complete_run(options.root, options.card_id, options.receipt)
        print(f"OK: completed '{run['card_id']}' with receipt {run['receipt_path']}")
        return 0
    run = abort_run(options.root, options.card_id, options.reason)
    print(f"OK: aborted '{run['card_id']}' ({options.reason})")
    return 0


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for Agent OS git-native coordination."""
    options = build_coordinator_parser().parse_args(list(arguments) if arguments is not None else None)
    options.root = resolve_project_root(options.root)
    try:
        if options.command == "worktree":
            return _dispatch_worktree(options)
        if options.command == "status":
            return _dispatch_status(options)
        return _dispatch_lifecycle(options)
    except (OSError, CoordinatorError, run_ledger.LedgerError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
