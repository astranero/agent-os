#!/usr/bin/env python3
"""Local-disk off-peak job queue gated by spare Antigravity quota near window reset (C3)."""

from __future__ import annotations

import argparse
import contextlib
import inspect
import json
import math
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

from agent_os import quota_scheduler, run_ledger, telemetry

VALID_JOB_TYPES = frozenset({"bench", "mutation_full", "docs_refresh", "custom"})
VALID_STATUSES = frozenset({"pending", "running", "completed", "failed"})
DEFAULT_SPARE_THRESHOLD_PCT = 40.0
DEFAULT_NEAR_RESET_MINUTES = 60
DEFAULT_JOB_COMMANDS: dict[str, tuple[str, ...]] = {
    "bench": ("agent-os", "bench", "run"),
    "mutation_full": ("agent-os", "jittest"),
    "docs_refresh": ("agent-os", "compile"),
}
_LOCK_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}


class QueueError(ValueError):
    """Raised when queue configuration, command validation, or persistence fails."""


def _opt_str(raw: Mapping[str, Any], key: str) -> str | None:
    return str(raw[key]) if raw.get(key) is not None else None


def _opt_int(raw: Mapping[str, Any], key: str) -> int | None:
    return int(raw[key]) if raw.get(key) is not None else None


@dataclass(frozen=True)
class EnqueueOptions:
    """Optional parameters for `enqueue_job()`."""

    cwd: Path | str | None = None
    queue_root: Path | None = None
    now: datetime | None = None


@dataclass(frozen=True)
class QueueRunOptions:
    """Optional execution controls for `run_due_jobs()`."""

    max_jobs: int | None = None
    timeout_s: float = 600.0
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None
    queue_root: Path | None = None
    now: datetime | None = None
    stale_running_seconds: float | None = None


@dataclass(frozen=True)
class QueuedJob:
    job_id: str
    job_type: str
    command: tuple[str, ...]
    status: str = "pending"
    family: str = "gemini"
    cwd: str | None = None
    priority: int = 0
    enqueued_at: str = ""
    started_at: str | None = None
    completed_at: str | None = None
    returncode: int | None = None
    quota_wait_ms: int = 0
    duration_ms: int = 0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["command"] = list(self.command)
        return data

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> QueuedJob:
        cmd = raw.get("command")
        if not isinstance(cmd, list) or not all(isinstance(x, str) for x in cmd):
            raise QueueError("corrupt queue entry: invalid command list")
        return cls(
            job_id=str(raw["job_id"]), job_type=str(raw["job_type"]), command=tuple(cmd),
            status=str(raw.get("status") or "pending"), family=str(raw.get("family") or "gemini"),
            cwd=_opt_str(raw, "cwd"), priority=int(raw.get("priority") or 0),
            enqueued_at=str(raw.get("enqueued_at") or ""), started_at=_opt_str(raw, "started_at"),
            completed_at=_opt_str(raw, "completed_at"), returncode=_opt_int(raw, "returncode"),
            quota_wait_ms=int(raw.get("quota_wait_ms") or 0), duration_ms=int(raw.get("duration_ms") or 0),
            error=str(raw.get("error") or ""),
        )


@dataclass(frozen=True)
class QuotaWindowStatus:
    eligible: bool
    family: str
    remaining_5h_pct: float | None
    minutes_to_reset: float | None
    reset_at: str | None
    reason: str


@dataclass(frozen=True)
class QueueRunReport:
    eligible: bool
    forced: bool
    reason: str
    executed: tuple[QueuedJob, ...]
    deferred: tuple[QueuedJob, ...]
    quota_wait_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "eligible": self.eligible, "forced": self.forced, "reason": self.reason,
            "executed": [j.to_dict() for j in self.executed],
            "deferred": [j.to_dict() for j in self.deferred],
            "quota_wait_ms": self.quota_wait_ms,
        }


def queue_dir(queue_root: Path | None = None) -> Path:
    """Return local-disk off-peak queue directory (`~/.local/state/agent-os/queue/`)."""
    return Path(queue_root).expanduser().resolve() if queue_root is not None else (run_ledger.state_dir() / "queue")


@contextlib.contextmanager
def _queue_lock(qdir: Path) -> Iterator[None]:
    lock_file = qdir / ".queue.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with _LOCK_GUARD:
        tlock = _THREAD_LOCKS.setdefault(lock_file.as_posix(), threading.Lock())
    with tlock, open(lock_file, "a+", encoding="utf-8") as handle:
        if _fcntl is not None:
            _fcntl.flock(handle.fileno(), _fcntl.LOCK_EX)
        try:
            yield
        finally:
            if _fcntl is not None:
                _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)


def _load_jobs(qdir: Path) -> list[QueuedJob]:
    path = qdir / "queue.json"
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise QueueError(f"corrupt queue file '{path}': {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("jobs"), list):
        raise QueueError(f"corrupt queue file '{path}': expected object with 'jobs' list")
    return [QueuedJob.from_dict(item) for item in payload["jobs"]]


def _save_jobs(qdir: Path, jobs: Sequence[QueuedJob]) -> None:
    run_ledger.atomic_write_json(qdir / "queue.json", {"version": 1, "jobs": [j.to_dict() for j in jobs]})


def _utc_now(now: datetime | None = None) -> datetime:
    dt = now if now is not None else datetime.now(timezone.utc)
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _fmt_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso(raw: str | None) -> datetime | None:
    norm = quota_scheduler.parse_reset_timestamp(raw) if raw else None
    if not norm:
        return None
    try:
        parsed = datetime.fromisoformat(norm.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _validate_command(job_type: str, command: Sequence[str] | None) -> tuple[str, ...]:
    if command is None:
        default = DEFAULT_JOB_COMMANDS.get(job_type)
        if default is None:
            raise QueueError("custom job requires a non-empty list-form command")
        return default
    if isinstance(command, (str, bytes, bytearray)):
        raise QueueError("command must be a list of strings, never a raw shell string")
    if not isinstance(command, Sequence) or len(command) == 0:
        raise QueueError("command must be a non-empty list of strings")
    validated: list[str] = []
    for arg in command:
        if not isinstance(arg, str) or not arg or "\x00" in arg:
            raise QueueError("command entries must be non-empty strings without NUL bytes")
        validated.append(arg)
    return tuple(validated)


def _wait_ms(enqueued_at: str, now_dt: datetime) -> int:
    start = _parse_iso(enqueued_at)
    return max(0, int((now_dt - start).total_seconds() * 1000)) if start is not None else 0


def _build_queued_job(
    job_type: str, command: Sequence[str] | None, family: str, priority: int, job_id: str | None, opts: EnqueueOptions
) -> QueuedJob:
    jtype = str(job_type or "").strip().lower()
    if jtype not in VALID_JOB_TYPES:
        raise QueueError(f"unsupported job_type '{job_type}' (allowed: {', '.join(sorted(VALID_JOB_TYPES))})")
    if isinstance(priority, bool) or not isinstance(priority, int):
        raise QueueError("priority must be an integer")
    fam = str(family or "").strip().lower()
    if not fam:
        raise QueueError("family must be a non-empty string")
    cmd, now_dt = _validate_command(jtype, command), _utc_now(opts.now)
    raw_id = job_id or f"{jtype}-{now_dt.strftime('%Y%m%dT%H%M%S')}-{os.urandom(3).hex()}"
    try:
        safe_id = run_ledger.sanitize_id(raw_id)
    except run_ledger.LedgerError as exc:
        raise QueueError(str(exc)) from exc
    resolved_cwd = str(Path(opts.cwd).expanduser().resolve()) if opts.cwd is not None else None
    return QueuedJob(safe_id, jtype, cmd, "pending", fam, resolved_cwd, priority, _fmt_iso(now_dt))


def enqueue_job(
    job_type: str,
    command: Sequence[str] | None = None,
    *,
    family: str = "gemini",
    priority: int = 0,
    job_id: str | None = None,
    options: EnqueueOptions | None = None,
) -> QueuedJob:
    """Validate and atomically append a job to the local-disk off-peak queue."""
    opts = options or EnqueueOptions()
    job = _build_queued_job(job_type, command, family, priority, job_id, opts)
    qdir = queue_dir(opts.queue_root)
    with _queue_lock(qdir):
        jobs = _load_jobs(qdir)
        if any(existing.job_id == job.job_id for existing in jobs):
            raise QueueError(f"job '{job.job_id}' already exists in queue")
        jobs.append(job)
        _save_jobs(qdir, jobs)
    return job


def list_queue(*, status: str | None = None, queue_root: Path | None = None) -> list[QueuedJob]:
    """Return queued jobs sorted by `(priority, enqueued_at, job_id)`."""
    if status is not None and status not in VALID_STATUSES:
        raise QueueError(f"invalid status filter '{status}' (allowed: {', '.join(sorted(VALID_STATUSES))})")
    qdir = queue_dir(queue_root)
    with _queue_lock(qdir):
        jobs = _load_jobs(qdir)
    filtered = [j for j in jobs if status is None or j.status == status]
    return sorted(filtered, key=lambda j: (j.priority, j.enqueued_at, j.job_id))


def _is_finite_num(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(val)


def _validate_window_params(spare_threshold_pct: float, near_reset_minutes: float) -> None:
    if not _is_finite_num(spare_threshold_pct) or not (0.0 <= spare_threshold_pct <= 100.0):
        raise QueueError("spare_threshold_pct must be between 0 and 100")
    if not _is_finite_num(near_reset_minutes) or near_reset_minutes < 0:
        raise QueueError("near_reset_minutes must be non-negative")


def _validate_run_options(opts: QueueRunOptions) -> float:
    if opts.max_jobs is not None and (isinstance(opts.max_jobs, bool) or not isinstance(opts.max_jobs, int) or opts.max_jobs < 1):
        raise QueueError("max_jobs must be a positive integer or None")
    if not _is_finite_num(opts.timeout_s) or opts.timeout_s <= 0:
        raise QueueError("timeout_s must be a positive finite number")
    stale = opts.stale_running_seconds
    if stale is None:
        return max(float(opts.timeout_s) * 2.0, 1800.0)
    if not _is_finite_num(stale) or stale < 0:
        raise QueueError("stale_running_seconds must be a non-negative finite number")
    return float(stale)


def _extract_decision_metrics(
    decision: quota_scheduler.QuotaDecision, family: str
) -> tuple[bool, float | None, str | None, str | None]:
    if decision.snapshot is not None:
        return _extract_quota_metrics(decision.snapshot, family)
    if decision.reason == "probe_failed":
        return True, None, None, "probe_failed"
    if decision.family.strip().lower() != family:
        return True, None, None, "family_mismatch"
    weekly_out = decision.remaining_weekly_pct is not None and decision.remaining_weekly_pct <= 0
    return (decision.action != "allow" or weekly_out), decision.remaining_5h_pct, decision.reset_at, None


def _extract_quota_metrics(
    quota_result: quota_scheduler.QuotaSnapshot | quota_scheduler.QuotaDecision, family: str
) -> tuple[bool, float | None, str | None, str | None]:
    if isinstance(quota_result, quota_scheduler.QuotaDecision):
        return _extract_decision_metrics(quota_result, family)
    if isinstance(quota_result, quota_scheduler.QuotaSnapshot):
        fh = quota_result.bucket(family, "five_hour")
        rem = None if fh is None or fh.disabled else fh.remaining_pct
        return quota_result.is_family_exhausted(family), rem, (fh.reset_at if fh else None), None
    raise QueueError(f"unsupported quota_checker result: {type(quota_result).__name__}")


def evaluate_offpeak_window(
    quota_result: quota_scheduler.QuotaSnapshot | quota_scheduler.QuotaDecision,
    *,
    family: str = "gemini",
    spare_threshold_pct: float = DEFAULT_SPARE_THRESHOLD_PCT,
    near_reset_minutes: float = DEFAULT_NEAR_RESET_MINUTES,
    now: datetime | None = None,
) -> QuotaWindowStatus:
    """Return whether `family` has spare 5-hour quota close enough to its window reset."""
    _validate_window_params(spare_threshold_pct, near_reset_minutes)
    fam = family.strip().lower()
    exhausted, rem_5h, reset_at, override_reason = _extract_quota_metrics(quota_result, fam)
    if override_reason is not None:
        return QuotaWindowStatus(False, fam, rem_5h, None, reset_at, override_reason)
    if exhausted or rem_5h is None:
        return QuotaWindowStatus(False, fam, rem_5h, None, reset_at, "family_exhausted")
    if rem_5h < spare_threshold_pct:
        return QuotaWindowStatus(False, fam, rem_5h, None, reset_at, "below_spare_threshold")
    reset_dt = _parse_iso(reset_at)
    if reset_dt is None:
        return QuotaWindowStatus(False, fam, rem_5h, None, reset_at, "reset_unavailable")
    mins_left = round((reset_dt - _utc_now(now)).total_seconds() / 60.0, 2)
    if mins_left < 0:
        return QuotaWindowStatus(False, fam, rem_5h, mins_left, reset_at, "reset_expired")
    if mins_left > near_reset_minutes:
        return QuotaWindowStatus(False, fam, rem_5h, mins_left, reset_at, "not_near_reset")
    return QuotaWindowStatus(True, fam, rem_5h, mins_left, reset_at, "spare_near_reset")


def _accepts_positional_arg(fn: Callable[..., Any]) -> bool:
    pos_kinds = (
        inspect.Parameter.POSITIONAL_ONLY,
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.VAR_POSITIONAL,
    )
    return any(param.kind in pos_kinds for param in inspect.signature(fn).parameters.values())


def _probe_family_window(
    quota_checker: Callable[..., Any] | None, family: str, spare_pct: float, near_mins: float, now_dt: datetime
) -> QuotaWindowStatus:
    try:
        if quota_checker is None:
            raw = quota_scheduler.check_quota(family)
        else:
            raw = quota_checker(family) if _accepts_positional_arg(quota_checker) else quota_checker()
        return evaluate_offpeak_window(raw, family=family, spare_threshold_pct=spare_pct, near_reset_minutes=near_mins, now=now_dt)
    except QueueError:
        raise
    except Exception as exc:  # noqa: BLE001
        return QuotaWindowStatus(False, family, None, None, None, f"probe_failed: {exc}")


def _reclaim_stale_running(qdir: Path, now_dt: datetime, stale_seconds: float) -> int:
    reclaimed = 0
    with _queue_lock(qdir):
        jobs = _load_jobs(qdir)
        updated: list[QueuedJob] = []
        for job in jobs:
            started = _parse_iso(job.started_at) if job.status == "running" else None
            if job.status == "running" and (started is None or (now_dt - started).total_seconds() >= stale_seconds):
                updated.append(QueuedJob(**{**asdict(job), "status": "pending", "started_at": None}))
                reclaimed += 1
            else:
                updated.append(job)
        if reclaimed:
            _save_jobs(qdir, updated)
    return reclaimed


def _update_job_record(qdir: Path, updated: QueuedJob) -> None:
    with _queue_lock(qdir):
        jobs = [updated if j.job_id == updated.job_id else j for j in _load_jobs(qdir)]
        _save_jobs(qdir, jobs)


def _claim_job(qdir: Path, job_id: str, now_iso: str) -> QueuedJob | None:
    with _queue_lock(qdir):
        jobs = _load_jobs(qdir)
        for idx, job in enumerate(jobs):
            if job.job_id == job_id and job.status == "pending":
                claimed = QueuedJob(**{**asdict(job), "status": "running", "started_at": now_iso})
                jobs[idx] = claimed
                _save_jobs(qdir, jobs)
                return claimed
    return None


def _run_subprocess(
    job: QueuedJob, timeout_s: float, runner: Callable[..., subprocess.CompletedProcess[str]] | None
) -> tuple[int, str, str | None, str | None]:
    exec_fn = runner or subprocess.run
    try:
        proc = exec_fn(
            list(job.command), cwd=job.cwd, env=telemetry.child_env(),
            capture_output=True, text=True, timeout=timeout_s, check=False,
        )
        rc = int(proc.returncode)
        err = (proc.stderr or proc.stdout or "").strip()[:400] if rc != 0 else ""
        return rc, err, ("infra" if rc != 0 else None), ("JobFailed" if rc != 0 else None)
    except subprocess.TimeoutExpired as exc:
        return -1, f"timed out after {timeout_s}s: {exc}", "timeout", "TimeoutExpired"
    except Exception as exc:  # noqa: BLE001 - ensure claimed job is always finalized
        return -1, str(exc)[:400], "infra", type(exc).__name__


def _execute_claimed_job(
    qdir: Path, job: QueuedJob, *, now_dt: datetime, force: bool, opts: QueueRunOptions
) -> QueuedJob:
    q_wait, t0 = _wait_ms(job.enqueued_at, now_dt), time.monotonic_ns()
    with telemetry.span("queue.run", card_id=job.job_id, model_family=job.family) as sp:
        sp.update({
            "agent_os.quota_wait_ms": q_wait, "agent_os.queue_wait_ms": q_wait,
            "agent_os.job_type": job.job_type, "agent_os.forced": force,
        })
        rc, err, cat, err_type = _run_subprocess(job, opts.timeout_s, opts.runner)
        dur_ms = max(0, int((time.monotonic_ns() - t0) / 1_000_000))
        if cat is not None:
            sp.fail(cat, error_type=err_type, message=err or f"exit {rc}")
        done_dt = (now_dt + timedelta(milliseconds=dur_ms)) if opts.now is not None else _utc_now()
        final = QueuedJob(
            **{
                **asdict(job), "status": "completed" if rc == 0 else "failed",
                "completed_at": _fmt_iso(done_dt), "returncode": rc,
                "quota_wait_ms": q_wait, "duration_ms": dur_ms, "error": err,
            }
        )
        _update_job_record(qdir, final)
        return final


def _check_job_eligible(
    job: QueuedJob,
    win_cache: dict[str, QuotaWindowStatus],
    quota_checker: Callable[..., Any] | None,
    thresholds: tuple[float, float],
    now_dt: datetime,
) -> QuotaWindowStatus:
    win = win_cache.get(job.family)
    if win is None:
        win = _probe_family_window(quota_checker, job.family, thresholds[0], thresholds[1], now_dt)
        win_cache[job.family] = win
    return win


def _build_run_report(
    executed: list[QueuedJob], deferred: list[QueuedJob], reasons: list[str], *, force: bool, now_dt: datetime
) -> QueueRunReport:
    total_wait = max((_wait_ms(j.enqueued_at, now_dt) for j in (executed or deferred)), default=0)
    if not executed and deferred:
        reason = reasons[0] if reasons else "quota_window_closed"
        with telemetry.span("queue.run", model_family=deferred[0].family) as sp:
            sp.update({"agent_os.quota_wait_ms": total_wait, "agent_os.deferred_jobs": len(deferred), "agent_os.forced": force})
            sp.fail("quota_pause", error_type="OffPeakWindowClosed", message=reason)
        return QueueRunReport(False, force, reason, (), tuple(deferred), total_wait)
    return QueueRunReport(True, force, "forced" if force else "spare_near_reset", tuple(executed), tuple(deferred), total_wait)


def run_due_jobs(
    *,
    quota_checker: Callable[..., Any] | None = None,
    spare_threshold_pct: float = DEFAULT_SPARE_THRESHOLD_PCT,
    near_reset_minutes: float = DEFAULT_NEAR_RESET_MINUTES,
    force: bool = False,
    options: QueueRunOptions | None = None,
) -> QueueRunReport:
    """Execute pending off-peak jobs only when spare quota is near window reset (or `force=True`)."""
    opts = options or QueueRunOptions()
    _validate_window_params(spare_threshold_pct, near_reset_minutes)
    stale_s = _validate_run_options(opts)
    qdir, now_dt = queue_dir(opts.queue_root), _utc_now(opts.now)
    _reclaim_stale_running(qdir, now_dt, stale_s)
    pending = list_queue(status="pending", queue_root=qdir)
    if not pending:
        with telemetry.span("queue.run") as sp:
            sp.update({"agent_os.quota_wait_ms": 0, "agent_os.executed_jobs": 0, "agent_os.deferred_jobs": 0})
        return QueueRunReport(True, force, "queue_empty", (), (), 0)

    win_cache: dict[str, QuotaWindowStatus] = {}
    executed, deferred, reasons = [], [], []
    for job in pending:
        if opts.max_jobs is not None and len(executed) >= opts.max_jobs:
            deferred.append(job)
            continue
        if not force:
            win = _check_job_eligible(job, win_cache, quota_checker, (spare_threshold_pct, near_reset_minutes), now_dt)
            if not win.eligible:
                deferred.append(job)
                reasons.append(win.reason)
                continue
        if (claimed := _claim_job(qdir, job.job_id, _fmt_iso(now_dt))) is not None:
            executed.append(_execute_claimed_job(qdir, claimed, now_dt=now_dt, force=force, opts=opts))
    return _build_run_report(executed, deferred, reasons, force=force, now_dt=now_dt)


class _QueueArgumentParser(argparse.ArgumentParser):
    """Handle `add ... -- <cmd>` reliably across Python 3.11+ (CPython 3.11 nargs='*' bug)."""

    def parse_known_args(self, args: Sequence[str] | None = None, namespace: argparse.Namespace | None = None) -> tuple[argparse.Namespace, list[str]]:
        raw = list(sys.argv[1:] if args is None else args)
        if raw and raw[0] == "add" and "--" in raw:
            idx = raw.index("--")
            ns, extras = super().parse_known_args(raw[:idx], namespace)
            prior = list(getattr(ns, "command", []) or [])
            ns.command = [*prior, "--", *raw[idx + 1 :]] if prior else raw[idx + 1 :]
            return ns, extras
        return super().parse_known_args(raw, namespace)


def build_queue_parser() -> argparse.ArgumentParser:
    """Build the CLI parser for `agent-os queue add|list|run`."""
    parser = _QueueArgumentParser(prog="agent-os queue", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="subcommand", required=True)
    p_add = sub.add_parser("add", help="enqueue an off-peak job")
    p_add.add_argument("job_type", choices=sorted(VALID_JOB_TYPES))
    p_add.add_argument("--family", default="gemini")
    p_add.add_argument("--cwd", type=Path, default=None)
    p_add.add_argument("--priority", type=int, default=0)
    p_add.add_argument("--id", dest="job_id", default=None)
    p_add.add_argument("--json", action="store_true", dest="as_json")
    p_add.add_argument("command", nargs="*", help="list-form command arguments (use `--` before flags)")
    p_list = sub.add_parser("list", help="list queued jobs")
    p_list.add_argument("--status", choices=sorted(VALID_STATUSES), default=None)
    p_list.add_argument("--json", action="store_true", dest="as_json")
    p_run = sub.add_parser("run", help="run due off-peak jobs when spare quota is near reset")
    p_run.add_argument("--spare-threshold", type=float, default=DEFAULT_SPARE_THRESHOLD_PCT)
    p_run.add_argument("--near-reset-minutes", type=float, default=DEFAULT_NEAR_RESET_MINUTES)
    p_run.add_argument("--force", action="store_true")
    p_run.add_argument("--max-jobs", type=int, default=None)
    p_run.add_argument("--timeout", type=float, default=600.0)
    p_run.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _cmd_add(opts: argparse.Namespace) -> int:
    raw_cmd = list(opts.command or ())
    cmd = (raw_cmd[1:] if raw_cmd and raw_cmd[0] == "--" else raw_cmd) or None
    job = enqueue_job(opts.job_type, cmd, family=opts.family, priority=opts.priority, job_id=opts.job_id, options=EnqueueOptions(cwd=opts.cwd))
    print(json.dumps(job.to_dict(), indent=2) if opts.as_json else f"OK: queued {job.job_id} ({job.job_type})")
    return 0


def _cmd_list(opts: argparse.Namespace) -> int:
    jobs = list_queue(status=opts.status)
    if opts.as_json:
        print(json.dumps([j.to_dict() for j in jobs], indent=2))
    elif not jobs:
        print("Off-peak queue is empty.")
    else:
        for j in jobs:
            print(f"{j.job_id}  status={j.status}  type={j.job_type}  family={j.family}  cmd={' '.join(j.command)}")
    return 0


def _cmd_run(opts: argparse.Namespace) -> int:
    report = run_due_jobs(
        spare_threshold_pct=opts.spare_threshold, near_reset_minutes=opts.near_reset_minutes,
        force=opts.force, options=QueueRunOptions(max_jobs=opts.max_jobs, timeout_s=opts.timeout),
    )
    print(json.dumps(report.to_dict(), indent=2) if opts.as_json else f"OK: queue run ({report.reason}) executed={len(report.executed)} deferred={len(report.deferred)}")
    return 1 if any(j.status == "failed" for j in report.executed) else 0


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os queue add|list|run`."""
    opts = build_queue_parser().parse_args(list(arguments) if arguments is not None else None)
    handlers = {"add": _cmd_add, "list": _cmd_list, "run": _cmd_run}
    try:
        return handlers[opts.subcommand](opts)
    except QueueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
