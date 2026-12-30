#!/usr/bin/env python3
"""Atomic, locked local-disk run ledger for Agent OS card execution.

Runtime ledgers, locks, and default worktrees live under
`~/.local/state/agent-os/` (overridable via `AGENT_OS_STATE_DIR` or
`XDG_STATE_HOME`), keeping state strictly outside Google Drive and `/tmp/`.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import socket
import tempfile
import threading
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

from agent_os import hook_policy, telemetry

SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")
_LOCK_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}


class LedgerError(ValueError):
    """Raised when ledger persistence or state transitions fail."""


@dataclass(frozen=True)
class AttemptTelemetry:
    """Optional telemetry fields attached to a single card execution attempt."""

    initial_context_tokens: int | None = None
    peak_context_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    request_model: str | None = None
    response_model: str | None = None
    levers: tuple[str, ...] | None = None
    failure_category: str | None = None
    net_loc: int | None = None
    files_touched: int | None = None
    quota_pct_used: float | None = None


def utc_now() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def current_owner_metadata(timestamp: str | None = None) -> dict[str, Any]:
    """Return cross-process ownership metadata (`owner_pid`, `owner_host`, `claimed_at`)."""
    return {"owner_pid": os.getpid(), "owner_host": socket.gethostname(), "claimed_at": timestamp or utc_now()}


def is_pid_alive(pid: Any, host: Any = None) -> bool:
    """Return True if `pid` is a live local process (when `host` matches current host)."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if host and str(host).strip() and str(host).strip() != socket.gethostname():
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def _is_timestamp_stale(raw_ts: Any, stale_after_s: int) -> bool:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return False
    try:
        dt = datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() > max(60, int(stale_after_s))
    except ValueError:
        return False


def is_owner_active(
    run: Mapping[str, Any], *, current_pid: int | None = None, stale_after_s: int = 3600,
) -> bool:
    """Return True if an `in_progress` run is actively held by another live PID on this host."""
    if run.get("status") != "in_progress":
        return False
    owner_pid = run.get("owner_pid")
    owner_host = run.get("owner_host")
    if isinstance(owner_pid, bool) or not isinstance(owner_pid, int) or owner_pid <= 0:
        return False
    if owner_host and str(owner_host).strip() != socket.gethostname():
        return False
    if current_pid is not None and owner_pid == current_pid:
        return False
    ts = run.get("last_heartbeat_at") or run.get("claimed_at") or run.get("started_at")
    if _is_timestamp_stale(ts, stale_after_s):
        return False
    return is_pid_alive(owner_pid, owner_host)


def sanitize_id(raw: str) -> str:
    """Convert an arbitrary card stem or branch into a safe filename token."""
    cleaned = SAFE_ID_RE.sub("-", raw.strip()).strip("-.")
    if not cleaned:
        raise LedgerError("identifier cannot be empty")
    return cleaned


def state_dir() -> Path:
    """Return local-disk runtime state root (`$AGENT_OS_STATE_DIR` or `~/.local/state/agent-os`)."""
    override = os.environ.get("AGENT_OS_STATE_DIR", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".local" / "state")
    return (base / "agent-os").resolve()


def default_worktree_root() -> Path:
    """Return default git worktree root under local state (`~/.local/state/agent-os/worktrees`)."""
    return state_dir() / "worktrees"


def canonical_repo_root(root: Path) -> Path:
    """Return the primary repository root for `root` (mapping linked git worktrees to main repo)."""
    resolved = Path(root).resolve()
    main_root = hook_policy.resolve_git_main_root(resolved)
    return main_root if main_root is not None else resolved


def repo_key(root: Path) -> str:
    """Return a collision-resistant local-disk folder key for `root` (shared across worktrees)."""
    canonical = canonical_repo_root(root)
    digest = hashlib.sha256(canonical.as_posix().encode("utf-8")).hexdigest()[:12]
    return f"{sanitize_id(canonical.name or 'repo')}-{digest}"


def runs_dir(root: Path) -> Path:
    """Return the local-disk run ledger directory scoped to `root`."""
    return state_dir() / "runs" / repo_key(root)


def run_path(root: Path, card_id: str) -> Path:
    """Return the JSON ledger file path for `card_id`."""
    return runs_dir(root) / f"{sanitize_id(card_id)}.json"


@contextlib.contextmanager
def card_lock(root: Path, card_id: str) -> Iterator[None]:
    """Acquire exclusive thread + POSIX `fcntl.flock` lock for `card_id`."""
    lock_file = runs_dir(root) / f".{sanitize_id(card_id)}.lock"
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


def atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    """Atomically persist `payload` as UTF-8 JSON via temp file + `os.replace`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, indent=2) + "\n")
            handle.flush()
            with contextlib.suppress(OSError):
                os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def load_run(root: Path, card_id: str) -> dict[str, Any] | None:
    """Load run ledger JSON for `card_id`, or return None when absent."""
    path = run_path(root, card_id)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise LedgerError(f"corrupt run ledger for '{card_id}': {exc}") from exc
    if not isinstance(data, dict):
        raise LedgerError(f"corrupt run ledger for '{card_id}': expected JSON object")
    return data


def save_run(root: Path, run: Mapping[str, Any]) -> Path:
    """Atomically write `run` ledger JSON under local state dir."""
    path = run_path(root, str(run["card_id"]))
    atomic_write_json(path, run)
    return path


def list_runs(root: Path) -> list[dict[str, Any]]:
    """Return all tracked run ledger dicts for `root`, sorted by filename."""
    folder = runs_dir(root)
    if not folder.is_dir():
        return []
    runs: list[dict[str, Any]] = []
    for path in sorted(folder.glob("*.json")):
        if path.name.startswith("."):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LedgerError(f"corrupt run ledger '{path.name}': {exc}") from exc
        if not isinstance(data, dict):
            raise LedgerError(f"corrupt run ledger '{path.name}': expected JSON object")
        runs.append(data)
    return runs


def write_run_pointer(repo_root: Path, run: Mapping[str, Any]) -> Path:
    """Write per-worktree `.agent-os/run.json` or repo `.agent-os/active-run.json` with lease scope."""
    pointer: dict[str, Any] = {k: run.get(k) for k in ("card_id", "role", "branch", "worktree_path", "service")}
    raw_touches = run.get("touches")
    pointer["touches"] = list(raw_touches) if isinstance(raw_touches, (list, tuple)) else []
    wt = run.get("worktree_path")
    target = (
        (Path(wt) / ".agent-os" / "run.json")
        if isinstance(wt, str) and wt
        else (canonical_repo_root(repo_root) / ".agent-os" / "active-run.json")
    )
    atomic_write_json(target, pointer)
    return target


def clear_run_pointers(repo_root: Path, run: Mapping[str, Any]) -> None:
    """Clear per-worktree `run.json` and matching repo `active-run.json`."""
    wt = run.get("worktree_path")
    if isinstance(wt, str) and wt:
        (Path(wt) / ".agent-os" / "run.json").unlink(missing_ok=True)
    active_file = canonical_repo_root(repo_root) / ".agent-os" / "active-run.json"
    if not active_file.is_file():
        return
    try:
        current = json.loads(active_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return
    if isinstance(current, dict) and current.get("card_id") == run.get("card_id"):
        active_file.unlink(missing_ok=True)


def _norm_levers(raw: Any) -> tuple[str, ...] | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        return tuple(p.strip() for p in raw.split(",") if p.strip()) or None
    if isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        return tuple(str(p).strip() for p in raw if str(p).strip())
    raise LedgerError(f"invalid levers value: {raw!r}")


def _norm_token_count(name: str, value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise LedgerError(f"invalid {name}: expected non-negative int, got {value!r}")
    return value


def _norm_nonneg_float(name: str, value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise LedgerError(f"invalid {name}: expected non-negative number, got {value!r}")
    return float(value)


def coerce_attempt_telemetry(metrics: AttemptTelemetry | Mapping[str, Any] | None) -> AttemptTelemetry:
    """Normalize optional attempt telemetry dataclass or mapping into `AttemptTelemetry`."""
    if metrics is None:
        return AttemptTelemetry()
    data = asdict(metrics) if isinstance(metrics, AttemptTelemetry) else dict(metrics)
    int_keys = ("initial_context_tokens", "peak_context_tokens", "cache_read_tokens", "cache_write_tokens", "net_loc", "files_touched")
    ints = {k: _norm_token_count(k, data.get(k)) for k in int_keys}
    str_keys = ("request_model", "response_model", "failure_category")
    strs = {k: (str(data[k]).strip() or None) if data.get(k) is not None else None for k in str_keys}
    return AttemptTelemetry(
        **ints, **strs, levers=_norm_levers(data.get("levers")),
        quota_pct_used=_norm_nonneg_float("quota_pct_used", data.get("quota_pct_used")),
    )


def build_attempt_entry(
    number: int, timestamp: str, hypothesis: str, outcome: str, error: str,
    metrics: AttemptTelemetry | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a structured attempt dict preserving explicit nulls for absent telemetry."""
    data = asdict(coerce_attempt_telemetry(metrics))
    if data["levers"] is not None:
        data["levers"] = list(data["levers"])
    return {"number": number, "timestamp": timestamp, "hypothesis": hypothesis, "outcome": outcome, "error": error, **data}


def _apply_attempt_span(
    sp: telemetry.Span,
    attempt_entry: Mapping[str, Any],
    error_type: str | None,
    message: str,
) -> None:
    """Attach attempt telemetry attributes and failure metadata to a ledger span."""
    sp.update({
        "agent_os.attempt": attempt_entry.get("number"),
        "agent_os.levers": attempt_entry.get("levers"),
        "agent_os.initial_context_tokens": attempt_entry.get("initial_context_tokens"),
        "agent_os.peak_context_tokens": attempt_entry.get("peak_context_tokens"),
        "gen_ai.usage.cache_read_input_tokens": attempt_entry.get("cache_read_tokens"),
        "gen_ai.usage.cache_write_input_tokens": attempt_entry.get("cache_write_tokens"),
        "gen_ai.request.model": attempt_entry.get("request_model"),
        "gen_ai.response.model": attempt_entry.get("response_model"),
    })
    if attempt_entry.get("outcome") == "fail":
        cat = str(attempt_entry.get("failure_category") or "infra")
        err_msg = message or str(attempt_entry.get("error") or "")
        sp.fail(cat, error_type=error_type or "AttemptFailed", message=err_msg)


def emit_ledger_span(
    action: str, run: Mapping[str, Any], *,
    attempt_entry: Mapping[str, Any] | None = None, error_type: str | None = None, message: str = "",
) -> None:
    """Emit a schema-valid `ledger.record` telemetry span for a ledger mutation."""
    attempts = run.get("attempts") or []
    strike = sum(1 for item in attempts if isinstance(item, Mapping) and item.get("outcome") == "fail")
    with telemetry.span("ledger.record", card_id=run.get("card_id"), role=run.get("role")) as sp:
        sp.update({"agent_os.ledger_action": action, "agent_os.ledger_status": run.get("status"), "agent_os.strike": strike})
        if attempt_entry is not None:
            _apply_attempt_span(sp, attempt_entry, error_type, message)
        elif action == "quota_pause":
            sp.fail("quota_pause", error_type=error_type or "QuotaPause", message=message or "paused for quota")


def pause_run(root: Path, card_id: str, reset_at: str | None, *, reason: str = "quota_pause") -> dict[str, Any]:
    """Mark an active run as `quota_pause` with reset timestamp under exclusive lock and clear pointers."""
    with card_lock(root, card_id):
        run = load_run(root, card_id)
        if run is None or run.get("status") != "in_progress":
            status = "missing" if run is None else run.get("status")
            raise LedgerError(f"cannot pause card '{card_id}' with status '{status}'")
        run.update({"status": "quota_pause", "reset_at": reset_at, "pause_reason": reason, "paused_at": utc_now()})
        save_run(root, run)
        clear_run_pointers(root, run)
    emit_ledger_span("quota_pause", run, message=f"{reason} (reset_at={reset_at})")
    return run


def resume_run(root: Path, card_id: str) -> dict[str, Any]:
    """Resume a `quota_pause` run back to `in_progress` preserving attempts and worktree."""
    with card_lock(root, card_id):
        run = load_run(root, card_id)
        if run is None or run.get("status") != "quota_pause":
            status = "missing" if run is None else run.get("status")
            raise LedgerError(f"cannot resume card '{card_id}' with status '{status}'")
        now = utc_now()
        run.update({
            "status": "in_progress",
            "resumed_at": now,
            "last_heartbeat_at": now,
            "reset_at": None,
            "pause_reason": None,
            **current_owner_metadata(now),
        })
        save_run(root, run)
        write_run_pointer(root, run)
    emit_ledger_span("resume", run)
    return run
