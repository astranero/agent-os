#!/usr/bin/env python3
"""Deterministic run health classifier and Kill-and-Recover watchdog for Agent OS.

Evaluates `.agent-os/runs/*.json` ledgers against configurable stall, wall-time,
error-loop, and retry-cap thresholds, emitting structured verdicts:

* `HEALTHY`
* `PAUSED_QUOTA`
* `STALLED_SILENT`
* `ERROR_LOOP`
* `BUDGET_EXCEEDED`
* `RETRY_CAP_EXCEEDED`

For any unhealthy verdict, produces a Kill-and-Recover Escalation Packet with
`git diff --stat`, last error, hypotheses tried, and concrete recovery action.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_os import coordinator
from agent_os.paths import resolve_project_root

DEFAULT_STALE_SECONDS = 240
DEFAULT_MAX_WALL_SECONDS = 600
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_ERROR_REPEAT = 3
HEALTHY_VERDICTS = frozenset({"HEALTHY", "PAUSED_QUOTA"})
_TERMINAL_STATUS_VERDICTS: dict[str, str] = {
    "quota_pause": "PAUSED_QUOTA",
    "completed": "HEALTHY",
    "aborted": "HEALTHY",
}

RECOVERY_ACTIONS: dict[str, str] = {
    "RETRY_CAP_EXCEEDED": (
        "Stop automated retries immediately. Preserve uncommitted diff, attach the failing "
        "reproducer and hypotheses below, and escalate to the architect or human owner."
    ),
    "ERROR_LOOP": (
        "Kill the looping agent run, preserve working-tree diff, inspect the repeated error "
        "root cause, and restart with a fresh narrowed prompt excluding failed hypotheses."
    ),
    "BUDGET_EXCEEDED": (
        "Terminate the over-budget run, checkpoint any passing partial work via `git diff --stat`, "
        "split the remaining scope into a smaller vertical slice, and resume cleanly."
    ),
    "STALLED_SILENT": (
        "Verify live process status, kill the silent/stalled run, inspect on-disk diff to "
        "preserve completed edits, and finish or respawn on the remaining scope."
    ),
}


@dataclass(frozen=True)
class WatchdogThresholds:
    """Configurable health thresholds for deterministic run evaluation."""

    stale_seconds: int = DEFAULT_STALE_SECONDS
    max_wall_seconds: int = DEFAULT_MAX_WALL_SECONDS
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    error_repeat_threshold: int = DEFAULT_ERROR_REPEAT


def _parse_iso(timestamp: str | None) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string into an aware datetime."""
    if not timestamp:
        return None
    normalized = timestamp.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _latest_activity(run: dict[str, Any], log_path: Path | None) -> datetime | None:
    """Return the most recent activity timestamp across heartbeat, attempts, and log mtime."""
    candidates: list[datetime] = []
    for key in ("started_at", "last_heartbeat_at", "paused_at", "resumed_at"):
        parsed = _parse_iso(run.get(key))
        if parsed:
            candidates.append(parsed)
    for attempt in run.get("attempts") or []:
        parsed = _parse_iso(attempt.get("timestamp"))
        if parsed:
            candidates.append(parsed)
    if log_path is not None and log_path.is_file():
        candidates.append(datetime.fromtimestamp(log_path.stat().st_mtime, tz=timezone.utc))
    return max(candidates) if candidates else None


def _paused_duration_seconds(run: dict[str, Any], current_time: datetime) -> int:
    """Return non-negative seconds spent paused in `quota_pause` to exclude from active wall time."""
    paused_at = _parse_iso(run.get("paused_at"))
    if paused_at is None:
        return 0
    resumed_at = _parse_iso(run.get("resumed_at"))
    if resumed_at is not None and resumed_at > paused_at:
        return int((resumed_at - paused_at).total_seconds())
    if str(run.get("status") or "") == "quota_pause" and current_time > paused_at:
        return int((current_time - paused_at).total_seconds())
    return 0


def _trailing_error_repeat_count(attempts: list[dict[str, Any]]) -> tuple[int, str]:
    """Return `(consecutive_identical_errors, last_error_signature)` across failed attempts."""
    failed = [item for item in attempts if item.get("outcome") == "fail"]
    if not failed:
        return 0, ""
    last_err = " ".join(str(failed[-1].get("error") or "").split())
    if not last_err:
        return 0, ""
    streak = 0
    for item in reversed(failed):
        sig = " ".join(str(item.get("error") or "").split())
        if sig == last_err:
            streak += 1
        else:
            break
    return streak, last_err


def _git_diff_stat(run: dict[str, Any], root: Path | None) -> str:
    """Collect `git diff --stat` from the run's worktree or repository root."""
    wt = run.get("worktree_path")
    target = Path(wt) if isinstance(wt, str) and wt and Path(wt).is_dir() else root
    if target is None or not target.is_dir():
        return "(unavailable)"
    proc = subprocess.run(
        ["git", "diff", "--stat"],
        cwd=str(target),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return "(not a git repository)"
    return proc.stdout.strip() or "(working tree clean)"


def _classify_verdict(
    run: dict[str, Any],
    elapsed_wall: int,
    idle_seconds: int,
    failed_count: int,
    repeat_count: int,
    thresholds: WatchdogThresholds,
) -> str:
    """Deterministically map run telemetry into one watchdog verdict."""
    status = str(run.get("status") or "")
    if status in _TERMINAL_STATUS_VERDICTS:
        return _TERMINAL_STATUS_VERDICTS[status]
    effective_cap = min(int(run.get("max_attempts") or thresholds.max_attempts), thresholds.max_attempts)
    if repeat_count >= thresholds.error_repeat_threshold:
        return "ERROR_LOOP"
    if status == "escalated" or failed_count >= effective_cap:
        return "RETRY_CAP_EXCEEDED"
    if elapsed_wall > thresholds.max_wall_seconds:
        return "BUDGET_EXCEEDED"
    return "STALLED_SILENT" if idle_seconds > thresholds.stale_seconds else "HEALTHY"


def evaluate_run(
    run: dict[str, Any],
    *,
    now: datetime | None = None,
    thresholds: WatchdogThresholds | None = None,
    log_path: Path | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    """Evaluate one coordinator run ledger and attach an escalation packet if unhealthy."""
    current_time = now or datetime.now(timezone.utc)
    cfg = thresholds or WatchdogThresholds()
    started_at = _parse_iso(run.get("started_at")) or current_time
    latest = _latest_activity(run, log_path) or started_at
    paused_secs = _paused_duration_seconds(run, current_time)
    elapsed_wall = max(0, int((current_time - started_at).total_seconds()) - paused_secs)
    idle_seconds = max(0, int((current_time - latest).total_seconds()))

    attempts = list(run.get("attempts") or [])
    failed_count = sum(1 for item in attempts if item.get("outcome") == "fail")
    repeat_count, last_error = _trailing_error_repeat_count(attempts)
    verdict = _classify_verdict(run, elapsed_wall, idle_seconds, failed_count, repeat_count, cfg)

    result: dict[str, Any] = {
        "card_id": run.get("card_id"),
        "role": run.get("role"),
        "status": run.get("status"),
        "verdict": verdict,
        "elapsed_wall_seconds": elapsed_wall,
        "idle_seconds": idle_seconds,
        "failed_attempts": failed_count,
        "max_attempts": int(run.get("max_attempts") or cfg.max_attempts),
        "reset_at": run.get("reset_at"),
        "escalation_packet": None,
    }
    if verdict not in HEALTHY_VERDICTS:
        result["escalation_packet"] = {
            "verdict": verdict,
            "card_id": run.get("card_id"),
            "role": run.get("role"),
            "branch": run.get("branch"),
            "worktree_path": run.get("worktree_path"),
            "elapsed_wall_seconds": elapsed_wall,
            "idle_seconds": idle_seconds,
            "last_error": last_error or "(no error recorded)",
            "hypotheses_tried": [
                f"#{a.get('number')}: {a.get('hypothesis')} [{a.get('outcome')}]" for a in attempts
            ],
            "git_diff_stat": _git_diff_stat(run, root),
            "recovery_action": RECOVERY_ACTIONS[verdict],
        }
    return result


def render_escalation_packet(evaluation: dict[str, Any]) -> str:
    """Format one watchdog evaluation (healthy summary or escalation packet) in Markdown."""
    verdict = evaluation["verdict"]
    if verdict == "PAUSED_QUOTA":
        return (
            f"OK [{verdict}]: card={evaluation['card_id']} role={evaluation['role']} "
            f"status={evaluation['status']} reset_at={evaluation.get('reset_at') or 'unknown'} "
            f"idle={evaluation['idle_seconds']}s"
        )
    if verdict == "HEALTHY":
        return (
            f"OK [{verdict}]: card={evaluation['card_id']} role={evaluation['role']} "
            f"status={evaluation['status']} idle={evaluation['idle_seconds']}s wall={evaluation['elapsed_wall_seconds']}s"
        )
    pkt = evaluation["escalation_packet"]
    lines = [
        f"## Kill-and-Recover Escalation Packet — `{verdict}`",
        "",
        f"- **Card:** `{pkt['card_id']}` (role: `{pkt['role']}`, branch: `{pkt['branch']}`)",
        f"- **Timing:** elapsed `{pkt['elapsed_wall_seconds']}s`, idle `{pkt['idle_seconds']}s`",
        f"- **Last error:** `{pkt['last_error']}`",
        f"- **Recovery action:** {pkt['recovery_action']}",
        "",
        "### Hypotheses tried",
        "",
    ]
    if pkt["hypotheses_tried"]:
        lines.extend(f"- {entry}" for entry in pkt["hypotheses_tried"])
    else:
        lines.append("- None recorded")
    lines.extend(("", "### git diff --stat", "", "```text", pkt["git_diff_stat"], "```", ""))
    return "\n".join(lines)


def build_watchdog_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for the Agent OS watchdog."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--card", dest="card_id", default=None, help="inspect a single card ID")
    parser.add_argument("--root", type=Path, default=None)
    parser.add_argument("--stale-seconds", type=int, default=DEFAULT_STALE_SECONDS)
    parser.add_argument("--max-wall-seconds", type=int, default=DEFAULT_MAX_WALL_SECONDS)
    parser.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS)
    parser.add_argument("--error-repeat", type=int, default=DEFAULT_ERROR_REPEAT)
    parser.add_argument("--log", type=Path, default=None, help="optional run log file for mtime freshness")
    parser.add_argument("--now", default=None, help="override current UTC ISO-8601 time (testing)")
    parser.add_argument("--json", action="store_true", dest="as_json")
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint evaluating active or specified runs and printing escalation packets."""
    options = build_watchdog_parser().parse_args(list(arguments) if arguments is not None else None)
    root = resolve_project_root(options.root)
    try:
        runs = coordinator.get_status(root, options.card_id)
    except (OSError, coordinator.CoordinatorError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    now = _parse_iso(options.now) if options.now else datetime.now(timezone.utc)
    thresholds = WatchdogThresholds(
        stale_seconds=options.stale_seconds,
        max_wall_seconds=options.max_wall_seconds,
        max_attempts=options.max_attempts,
        error_repeat_threshold=options.error_repeat,
    )
    evaluations = [
        evaluate_run(run, now=now, thresholds=thresholds, log_path=options.log, root=root)
        for run in runs
    ]
    if options.as_json:
        print(json.dumps(evaluations, indent=2))
    elif not evaluations:
        print("OK: no tracked runs to evaluate")
    else:
        for ev in evaluations:
            print(render_escalation_packet(ev))

    unhealthy = any(ev["verdict"] not in HEALTHY_VERDICTS for ev in evaluations)
    return 1 if unhealthy else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
