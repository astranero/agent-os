#!/usr/bin/env python3
"""Git-native coordinator for Agent OS card claiming, worktrees, and run ledgers.

Enforces card readiness, role capability (`claim_ready_card`), single active
owner per card, 3-strike self-healing retry cap, and isolated git worktrees
under `/tmp/agent-os-worktrees/` (avoiding cloud-drive sync bloat).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_os import telemetry, validate_card
from agent_os import validate_constitution as constitution
from agent_os.paths import resolve_project_root

DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_WORKTREE_BASE = Path("/tmp/agent-os-worktrees")
SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


class CoordinatorError(ValueError):
    """Raised when a card claim, role policy, worktree, or run transition fails."""


class RetryCapError(CoordinatorError):
    """Raised when a run hits the 3-strike self-healing retry cap."""


@dataclass(frozen=True)
class ClaimOptions:
    """Optional parameters controlling card claiming and worktree creation."""

    use_worktree: bool = False
    branch: str | None = None
    worktree_base: Path = DEFAULT_WORKTREE_BASE
    max_attempts: int = DEFAULT_MAX_ATTEMPTS


def _utc_now() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sanitize_id(raw: str) -> str:
    """Convert an arbitrary card stem or branch into a safe filename token."""
    cleaned = SAFE_ID_RE.sub("-", raw.strip()).strip("-.")
    if not cleaned:
        raise CoordinatorError("identifier cannot be empty")
    return cleaned


def _runs_dir(root: Path) -> Path:
    """Return the per-repo `.agent-os/runs` directory."""
    return Path(root).resolve() / ".agent-os" / "runs"


def _active_run_file(root: Path) -> Path:
    """Return the per-repo `.agent-os/active-run.json` pointer file."""
    return Path(root).resolve() / ".agent-os" / "active-run.json"


def _run_path(root: Path, card_id: str) -> Path:
    """Return the JSON ledger file path for `card_id`."""
    return _runs_dir(root) / f"{_sanitize_id(card_id)}.json"


def _load_run(root: Path, card_id: str) -> dict[str, Any]:
    """Load an existing run ledger or raise CoordinatorError if missing."""
    path = _run_path(root, card_id)
    if not path.is_file():
        raise CoordinatorError(f"no run ledger found for card '{card_id}'")
    return json.loads(path.read_text(encoding="utf-8"))


def _save_run(root: Path, run: dict[str, Any]) -> None:
    """Write a run ledger JSON file under `.agent-os/runs/`."""
    path = _run_path(root, run["card_id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(run, indent=2) + "\n", encoding="utf-8")


def _clear_active_if_matches(root: Path, card_id: str) -> None:
    """Remove `.agent-os/active-run.json` when it points to `card_id`."""
    active_file = _active_run_file(root)
    if not active_file.is_file():
        return
    try:
        current = json.loads(active_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if isinstance(current, dict) and current.get("card_id") == card_id:
        active_file.unlink(missing_ok=True)


def _run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Execute a list-form git command safely without shell interpolation."""
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=False)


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
    manifest, errors = constitution.load_manifest(manifest_path)
    if manifest is None:
        raise CoordinatorError("; ".join(errors))
    roles = manifest.get("roles") or {}
    entry = roles.get(role)
    if not isinstance(entry, dict):
        raise CoordinatorError(f"unknown role '{role}'")
    if "claim_ready_card" not in (entry.get("can") or []):
        raise CoordinatorError(f"role '{role}' lacks required capability 'claim_ready_card'")


def create_worktree(
    root: Path,
    branch: str,
    *,
    base_ref: str = "HEAD",
    worktree_base: Path = DEFAULT_WORKTREE_BASE,
) -> Path:
    """Create an isolated git worktree under `worktree_base` for `branch`."""
    repo_root = Path(root).resolve()
    if not SAFE_BRANCH_RE.match(branch) or ".." in branch or branch.startswith(("/", "-")):
        raise CoordinatorError(f"invalid branch name '{branch}'")
    safe_branch = _sanitize_id(branch.replace("/", "-"))
    target = Path(worktree_base).resolve() / f"{repo_root.name}-{safe_branch}"
    if target.exists():
        raise CoordinatorError(f"worktree directory already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)

    branch_exists = _run_git(["rev-parse", "--verify", f"refs/heads/{branch}"], repo_root).returncode == 0
    cmd = ["worktree", "add", str(target), branch] if branch_exists else ["worktree", "add", "-b", branch, str(target), base_ref]
    proc = _run_git(cmd, repo_root)
    if proc.returncode != 0:
        raise CoordinatorError(f"git worktree add failed: {proc.stderr.strip() or proc.stdout.strip()}")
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


def _claim_card_impl(
    root: Path,
    card_ref: str,
    role: str,
    options: ClaimOptions | None,
    sp: telemetry.Span,
) -> dict[str, Any]:
    opts = options or ClaimOptions()
    repo_root = Path(root).resolve()
    card_path = _resolve_card_path(repo_root, card_ref)
    card_id = _sanitize_id(card_path.stem)
    sp.set("agent_os.card_id", card_id)
    card_text = card_path.read_text(encoding="utf-8")

    card_errors = validate_card.validate_card(card_text, stage="ready")
    if card_errors:
        raise CoordinatorError("card failed Ready validation: " + "; ".join(card_errors))
    _verify_role_can_claim(repo_root, role)

    ledger_path = _run_path(repo_root, card_id)
    if ledger_path.is_file():
        existing = json.loads(ledger_path.read_text(encoding="utf-8"))
        if existing.get("status") == "in_progress":
            raise CoordinatorError(
                f"card '{card_id}' is already claimed by active role '{existing.get('role')}' (one owner enforced)"
            )

    branch_name = opts.branch or f"card/{card_id}"
    worktree_path: str | None = None
    if opts.use_worktree:
        worktree_path = str(create_worktree(repo_root, branch_name, worktree_base=opts.worktree_base))

    now = _utc_now()
    run: dict[str, Any] = {
        "card_id": card_id,
        "card_path": str(card_path),
        "role": role,
        "status": "in_progress",
        "branch": branch_name,
        "worktree_path": worktree_path,
        "started_at": now,
        "last_heartbeat_at": now,
        "max_attempts": opts.max_attempts,
        "attempts": [],
        "heartbeats": [],
        "receipt_path": None,
    }
    _save_run(repo_root, run)
    active_file = _active_run_file(repo_root)
    active_file.parent.mkdir(parents=True, exist_ok=True)
    active_file.write_text(
        json.dumps({"card_id": card_id, "role": role, "branch": branch_name, "worktree_path": worktree_path}, indent=2) + "\n",
        encoding="utf-8",
    )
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
    run = _load_run(root, card_id)
    if run.get("status") != "in_progress":
        raise CoordinatorError(f"cannot heartbeat card '{card_id}' with status '{run.get('status')}'")
    now = _utc_now()
    run["last_heartbeat_at"] = now
    if note:
        run.setdefault("heartbeats", []).append({"timestamp": now, "note": note})
    _save_run(root, run)
    return run


def record_attempt(
    root: Path,
    card_id: str,
    hypothesis: str,
    outcome: str,
    error: str = "",
) -> dict[str, Any]:
    """Record a hypothesis test attempt and enforce the 3-strike self-healing cap."""
    run = _load_run(root, card_id)
    if run.get("status") != "in_progress":
        raise CoordinatorError(f"cannot record attempt on card '{card_id}' with status '{run.get('status')}'")
    now = _utc_now()
    attempts = run.setdefault("attempts", [])
    attempts.append(
        {
            "number": len(attempts) + 1,
            "timestamp": now,
            "hypothesis": hypothesis,
            "outcome": outcome,
            "error": error,
        }
    )
    run["last_heartbeat_at"] = now
    failed_count = sum(1 for item in attempts if item.get("outcome") == "fail")
    max_attempts = int(run.get("max_attempts") or DEFAULT_MAX_ATTEMPTS)
    if outcome == "fail" and failed_count >= max_attempts:
        run["status"] = "escalated"
        _save_run(root, run)
        _clear_active_if_matches(root, card_id)
        raise RetryCapError(
            f"3-strike retry cap reached for '{card_id}' ({failed_count}/{max_attempts} failed attempts); run escalated"
        )
    _save_run(root, run)
    return run


def complete_run(root: Path, card_id: str, receipt_path: Path) -> dict[str, Any]:
    """Mark an active run completed after verifying a non-empty Verification Receipt exists."""
    run = _load_run(root, card_id)
    if run.get("status") != "in_progress":
        raise CoordinatorError(f"cannot complete card '{card_id}' with status '{run.get('status')}'")
    resolved = Path(receipt_path).resolve()
    if not resolved.is_file() or not resolved.read_text(encoding="utf-8").strip():
        raise CoordinatorError(f"verification receipt is missing or empty: {receipt_path}")
    run["status"] = "completed"
    run["completed_at"] = _utc_now()
    run["receipt_path"] = str(resolved)
    _save_run(root, run)
    _clear_active_if_matches(root, card_id)
    return run


def abort_run(root: Path, card_id: str, reason: str) -> dict[str, Any]:
    """Abort an active run with a recorded reason and release active ownership."""
    run = _load_run(root, card_id)
    if run.get("status") not in ("in_progress", "escalated"):
        raise CoordinatorError(f"cannot abort card '{card_id}' with status '{run.get('status')}'")
    run["status"] = "aborted"
    run["aborted_at"] = _utc_now()
    run["abort_reason"] = reason
    _save_run(root, run)
    _clear_active_if_matches(root, card_id)
    return run


def get_status(root: Path, card_id: str | None = None) -> list[dict[str, Any]]:
    """Return run ledger dictionaries for one card or all tracked runs."""
    if card_id:
        return [_load_run(root, card_id)]
    runs_folder = _runs_dir(root)
    if not runs_folder.is_dir():
        return []
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(runs_folder.glob("*.json"))]


def _add_worktree_subparser(subparsers: Any) -> None:
    """Register `worktree create|list|clean` subcommands."""
    wt = subparsers.add_parser("worktree", help="manage isolated git worktrees")
    wt_cmds = wt.add_subparsers(dest="wt_command", required=True)
    wt_create = wt_cmds.add_parser("create", help="create an isolated worktree")
    wt_create.add_argument("branch")
    wt_create.add_argument("--base", default="HEAD")
    wt_create.add_argument("--worktree-base", type=Path, default=DEFAULT_WORKTREE_BASE)
    wt_create.add_argument("--root", type=Path, default=None)
    wt_list = wt_cmds.add_parser("list", help="list attached worktrees")
    wt_list.add_argument("--root", type=Path, default=None)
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
    claim.add_argument("--worktree-base", type=Path, default=DEFAULT_WORKTREE_BASE)
    claim.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS)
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
        path = create_worktree(options.root, options.branch, base_ref=options.base, worktree_base=options.worktree_base)
        print(f"OK: created worktree at {path}")
        return 0
    if options.wt_command == "list":
        for entry in list_worktrees(options.root):
            print(f"{entry.get('worktree')}  [{entry.get('branch', 'detached')}]")
        return 0
    removed = clean_worktree(options.root, options.target, force=options.force)
    print(f"OK: removed worktree {removed}")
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
        opts = ClaimOptions(
            use_worktree=options.worktree,
            branch=options.branch,
            worktree_base=options.worktree_base,
            max_attempts=options.max_attempts,
        )
        run = claim_card(options.root, options.card, options.role, opts)
        print(f"OK: claimed '{run['card_id']}' as '{run['role']}' (branch={run['branch']})")
        return 0
    if options.command == "heartbeat":
        run = record_heartbeat(options.root, options.card_id, options.note)
        print(f"OK: heartbeat recorded for '{run['card_id']}' at {run['last_heartbeat_at']}")
        return 0
    if options.command == "attempt":
        run = record_attempt(options.root, options.card_id, options.hypothesis, options.outcome, options.error)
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
    except (OSError, CoordinatorError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
