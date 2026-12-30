#!/usr/bin/env python3
"""Build plan/outcome data models, run budget circuit breaker, and locked card claiming."""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agent_os import coordinator, parallel_scheduler, run_ledger


class RunBudgetTracker:
    """Thread-safe global wall-clock and token circuit breaker for a service build run."""

    def __init__(self, max_wall_seconds: int | None = None, max_tokens: int | None = None) -> None:
        self.max_wall_seconds = max_wall_seconds
        self.max_tokens = max_tokens
        self._start_mono = time.monotonic()
        self._total_tokens = 0
        self._lock = threading.Lock()

    def record_usage(self, usage: Mapping[str, Any] | None) -> None:
        """Accumulate reported token counts from a single coder/verifier turn."""
        if not isinstance(usage, Mapping):
            return
        added = sum(
            int(v)
            for k in ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")
            if isinstance((v := usage.get(k)), int) and not isinstance(v, bool) and v > 0
        )
        if added > 0:
            with self._lock:
                self._total_tokens += added

    def exceeded_reason(self) -> str | None:
        """Return a human-readable reason if wall-clock or token budget is exceeded."""
        if self.max_wall_seconds is not None:
            elapsed = time.monotonic() - self._start_mono
            if elapsed >= self.max_wall_seconds:
                return f"global run wall-clock budget exceeded ({elapsed:.1f}s >= {self.max_wall_seconds}s)"
        if self.max_tokens is not None:
            with self._lock:
                toks = self._total_tokens
            if toks >= self.max_tokens:
                return f"global run token budget exceeded ({toks} >= {self.max_tokens})"
        return None


def _ensure_worktree_locked(
    repo_root: Path, run: dict[str, Any], base_branch: str, worktree_base: Path | None,
) -> Path:
    wt_val = run.get("worktree_path")
    if isinstance(wt_val, str) and wt_val and Path(wt_val).is_dir():
        run_ledger.save_run(repo_root, run)
        run_ledger.write_run_pointer(repo_root, run)
        return Path(wt_val)
    branch = str(run.get("branch") or f"card/{run['card_id']}")
    cand = coordinator.worktree_target_path(repo_root, branch, worktree_base=worktree_base)
    if cand.exists():
        coordinator.cleanup_orphaned_worktree(repo_root, cand, force=True, worktree_base=worktree_base)
    wt = coordinator.create_worktree(repo_root, branch, base_ref=base_branch, worktree_base=worktree_base)
    run["worktree_path"] = str(wt)
    run_ledger.save_run(repo_root, run)
    run_ledger.write_run_pointer(repo_root, run)
    return wt


def _resume_existing_locked(
    repo_root: Path, existing: dict[str, Any], card: Any, base_branch: str, cfg: Any,
) -> tuple[dict[str, Any], Path, str] | None:
    status = existing.get("status")
    now = run_ledger.utc_now()
    if status == "quota_pause":
        existing.update({
            "status": "in_progress", "resumed_at": now, "last_heartbeat_at": now,
            "reset_at": None, "pause_reason": None, "service": card.service, "touches": list(card.touches),
            **run_ledger.current_owner_metadata(now),
        })
        return existing, _ensure_worktree_locked(repo_root, existing, base_branch, cfg.worktree_base), "resume"
    if status == "in_progress":
        if run_ledger.is_owner_active(existing, current_pid=os.getpid()) and not cfg.force_reclaim:
            raise coordinator.CoordinatorError(
                f"card '{card.card_id}' is actively owned by live PID {existing.get('owner_pid')} "
                f"on {existing.get('owner_host')}; pass --force-reclaim to override"
            )
        existing.update({
            "last_heartbeat_at": now, "service": card.service, "touches": list(card.touches),
            **run_ledger.current_owner_metadata(now),
        })
        existing.setdefault("heartbeats", []).append({"timestamp": now, "note": "resumed by service_build"})
        return existing, _ensure_worktree_locked(repo_root, existing, base_branch, cfg.worktree_base), "heartbeat"
    return None


def claim_or_resume_card(
    repo_root: Path, card: Any, ledger_id: str, base_branch: str, cfg: Any,
) -> tuple[dict[str, Any], Path]:
    """Claim or resume a card while holding `card_lock` across ownership check, worktree, and save."""
    resumed: tuple[dict[str, Any], Path, str] | None = None
    with run_ledger.card_lock(repo_root, ledger_id):
        existing = run_ledger.load_run(repo_root, ledger_id)
        if existing is not None:
            resumed = _resume_existing_locked(repo_root, existing, card, base_branch, cfg)
    if resumed is not None:
        claimed_run, wt, emit_action = resumed
        run_ledger.emit_ledger_span(emit_action, claimed_run)
        return claimed_run, wt
    if not card.card_path:
        raise coordinator.CoordinatorError(f"card '{card.card_id}' has no card_path on disk")
    opts = coordinator.ClaimOptions(
        use_worktree=True, base_ref=base_branch, worktree_base=cfg.worktree_base,
        max_attempts=cfg.max_attempts, service=card.service, touches=tuple(card.touches),
    )
    run = coordinator.claim_card(repo_root, card.card_path, cfg.role, opts)
    return run, Path(str(run["worktree_path"]))


@dataclass(frozen=True)
class BuildPlan:
    """Validated build plan with DAG waves, critical path, catalog fit, and pre-flight warnings."""

    root: str
    cards_dir: str
    base_branch: str
    schedule: parallel_scheduler.SchedulePlan
    fit_report: Any
    warnings: tuple[str, ...]
    completed_ids: tuple[str, ...]
    resumable_ids: tuple[str, ...]
    escalated_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize build plan summary to JSON-compatible dictionary."""
        return {
            "root": self.root, "cards_dir": self.cards_dir, "base_branch": self.base_branch,
            "waves": [list(w) for w in self.schedule.waves],
            "critical_path": list(self.schedule.critical_path.card_ids),
            "critical_path_ms": self.schedule.critical_path.total_weight_ms,
            "max_parallel": self.schedule.max_parallel,
            "completed_ids": list(self.completed_ids), "resumable_ids": list(self.resumable_ids),
            "escalated_ids": list(self.escalated_ids),
            "warnings": list(self.warnings),
            "fit": self.fit_report.to_dict() if self.fit_report else None,
        }


@dataclass(frozen=True)
class CardBuildOutcome:
    """Outcome of running the deterministic build lifecycle for one implementation card."""

    card_id: str
    service: str | None
    status: str  # completed | escalated | quota_pause | failed
    attempts: int = 0
    needs_human: bool = False
    worktree_path: str | None = None
    receipt_path: str | None = None
    merged_sha: str | None = None
    prefix_hashes: tuple[str, ...] = ()
    reset_at: str | None = None
    failure_category: str | None = None
    error: str = ""
    escalation_packet: dict[str, Any] | None = None
    unverified_surfaces: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize card build outcome to JSON-compatible dictionary."""
        return asdict(self)


@dataclass(frozen=True)
class BuildRunResult:
    """Aggregated outcome of `run_build` across a card DAG."""

    status: str
    completed: tuple[str, ...]
    escalated: tuple[str, ...]
    paused: tuple[str, ...]
    failed: tuple[str, ...]
    blocked: tuple[str, ...]
    needs_human: bool
    outcomes: dict[str, CardBuildOutcome]
    schedule_result: parallel_scheduler.ScheduleRunResult | None
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize overall build run result to JSON-compatible dictionary."""
        return {
            "status": self.status, "completed": list(self.completed), "escalated": list(self.escalated),
            "paused": list(self.paused), "failed": list(self.failed), "blocked": list(self.blocked),
            "needs_human": self.needs_human, "warnings": list(self.warnings),
            "outcomes": {k: v.to_dict() for k, v in self.outcomes.items()},
        }


def _derive_run_status(paused: tuple[str, ...], escalated: tuple[str, ...], failed: tuple[str, ...]) -> str:
    return "quota_pause" if paused else ("escalated" if escalated else ("failed" if failed else "completed"))


def resolve_budget(cfg: Any, budget_tracker: RunBudgetTracker | None = None) -> RunBudgetTracker | None:
    """Return an explicit budget tracker or build one from `cfg` wall/token limits."""
    if budget_tracker is not None:
        return budget_tracker
    if cfg.max_wall_seconds is None and cfg.max_tokens is None:
        return None
    return RunBudgetTracker(cfg.max_wall_seconds, cfg.max_tokens)


def make_build_run_result(
    outcomes: dict[str, CardBuildOutcome], sched_res: parallel_scheduler.ScheduleRunResult, warnings: tuple[str, ...],
) -> BuildRunResult:
    """Aggregate per-card outcomes and scheduler status into a `BuildRunResult`."""
    by_status = lambda s: tuple(sorted(cid for cid, o in outcomes.items() if o.status == s))
    completed, escalated = by_status("completed"), by_status("escalated")
    paused = tuple(sorted({*by_status("quota_pause"), *sched_res.paused}))
    failed = tuple(sorted({*by_status("failed"), *(c for c in sched_res.failed if c not in escalated and c not in paused)}))
    blocked = tuple(sorted(sched_res.blocked))
    needs_human = bool(escalated) or any(o.needs_human for o in outcomes.values())
    return BuildRunResult(_derive_run_status(paused, escalated, failed), completed, escalated, paused, failed, blocked, needs_human, outcomes, sched_res, warnings)
