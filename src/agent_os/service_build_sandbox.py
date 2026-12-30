#!/usr/bin/env python3
"""Shared kernel-sandbox wrapping, cancellable subprocess execution, and gate helpers."""

from __future__ import annotations

import contextlib
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agent_os import (
    airlock_sandbox,
    context_fit,
    coordinator,
    hook_policy,
    jittest_gate,
    parallel_scheduler,
    paths,
    repo_guard_bridge,
    repo_guard_gates,
    run_ledger,
    service_catalog,
    telemetry,
)

SAFE_GIT_PREFIX: tuple[str, ...] = (
    "git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never",
)
_NPM_NO_TEST_PLACEHOLDER = "no test specified"


def terminate_process_tree(proc: subprocess.Popen[str]) -> None:
    """Terminate a process group cleanly (`SIGTERM`, then `SIGKILL`) without raising."""
    if proc.poll() is not None:
        return
    if hasattr(os, "killpg"):
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGTERM)
    with contextlib.suppress(OSError):
        proc.terminate()
    try:
        proc.wait(timeout=0.4)
    except subprocess.TimeoutExpired:
        if hasattr(os, "killpg"):
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=0.2)


def sibling_service_deny_paths(worktree: Path, service: str | None) -> tuple[Path, ...]:
    """Return paths to sibling `services/<other>/` directories inside `worktree`."""
    if not service:
        return ()
    svc_root = Path(worktree).resolve() / "services"
    if not svc_root.is_dir():
        return ()
    return tuple(
        sorted(p.resolve() for p in svc_root.iterdir() if p.is_dir() and p.name != service)
    )


def build_default_deny_reads(
    worktree: Path,
    service: str | None = None,
    *,
    state_root: Path | None = None,
    extra: Sequence[Path | str] = (),
) -> tuple[Path, ...]:
    """Assemble holdout, run-ledger, and sibling-service read-denial paths."""
    base_state = Path(state_root).expanduser().resolve() if state_root is not None else run_ledger.state_dir()
    raw: list[Path] = [base_state / "holdout", base_state / "runs"]
    raw.extend(sibling_service_deny_paths(worktree, service))
    raw.extend(Path(p).expanduser().resolve() for p in extra)
    deduped: list[Path] = []
    for item in raw:
        if item not in deduped:
            deduped.append(item)
    return tuple(deduped)


@contextlib.contextmanager
def sandboxed_command(
    command: Sequence[str],
    *,
    workspace: Path,
    env: Mapping[str, str],
    label: str,
    no_network: bool = True,
    unsafe_no_sandbox: bool = False,
    extra_deny_reads: Sequence[Path | str] = (),
    extra_allow_reads: Sequence[Path | str] = (),
    extra_allow_writes: Sequence[Path | str] = (),
    preserve_env_keys: Sequence[str] = (),
) -> Iterator[tuple[list[str], dict[str, str], str | None]]:
    """Yield `(argv, sanitized_env, unverified_surface)` wrapped in OS kernel sandbox when available."""
    clean_env = airlock_sandbox.sanitize_environment(env)[0]
    for key in preserve_env_keys:
        if key in env and env[key]:
            clean_env[key] = env[key]
    if unsafe_no_sandbox:
        yield list(command), clean_env, f"{label} ran unsandboxed (--unsafe-no-sandbox)"
        return
    backend = airlock_sandbox.resolve_backend("auto")
    deny_paths = tuple(Path(p) for p in extra_deny_reads)
    if backend == "nono" and any(p.resolve().is_relative_to(workspace.resolve()) for p in deny_paths) and shutil.which("bwrap"):
        backend = "bwrap"
    if backend is None:
        yield list(command), clean_env, f"{label} ran unsandboxed (no OS sandbox backend available)"
        return
    with tempfile.TemporaryDirectory(prefix="agent-os-sb-") as tmp_str:
        tmp_dir = Path(tmp_str).resolve()
        clean_env["TMPDIR"] = str(tmp_dir)
        profile_file: Path | None = None
        try:
            if backend == "seatbelt":
                sbpl = airlock_sandbox.render_seatbelt_profile(
                    workspace, tmp_dir,
                    extra_deny_reads=deny_paths,
                    extra_allow_reads=extra_allow_reads,
                    extra_allow_writes=extra_allow_writes,
                    no_network=no_network,
                )
                profile_file = tmp_dir / "airlock.sb"
                profile_file.write_text(sbpl, encoding="utf-8")
            argv = airlock_sandbox.build_sandbox_command(
                command, workspace=workspace, tmp_dir=tmp_dir, backend=backend,
                profile_path=profile_file, no_network=no_network,
                extra_deny_reads=deny_paths,
                extra_allow_reads=extra_allow_reads,
                extra_allow_writes=extra_allow_writes,
            )
            yield argv, clean_env, None
        finally:
            if profile_file is not None and profile_file.exists():
                profile_file.unlink(missing_ok=True)


def run_cancellable_argv(
    argv: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout_s: float,
    token: Any | None = None,
) -> tuple[int, str, bool]:
    """Run `argv` in a new process group with `GateCancelToken` & timeout process-tree cleanup."""
    if token is not None and token.is_cancelled():
        return 130, "cancelled by fail-fast", False
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as out_f:
        try:
            proc = subprocess.Popen(
                argv, cwd=str(cwd), env=env, stdout=out_f, stderr=subprocess.STDOUT,
                text=True, start_new_session=True,
            )
        except OSError as exc:
            return 1, f"OSERROR: {exc}", False
        if token is not None and not token.register(proc):
            return 130, "cancelled by fail-fast", False
        deadline = time.monotonic() + max(0.5, float(timeout_s))
        try:
            while proc.poll() is None:
                if token is not None and token.is_cancelled():
                    terminate_process_tree(proc)
                    return 130, "cancelled by fail-fast", False
                if time.monotonic() >= deadline:
                    terminate_process_tree(proc)
                    out_f.seek(0)
                    return 124, f"{out_f.read()}\nTIMEOUT after {timeout_s}s".strip(), True
                time.sleep(0.02)
            if token is not None and token.is_cancelled():
                return 130, "cancelled by fail-fast", False
            out_f.seek(0)
            return int(proc.returncode or 0), out_f.read(), False
        finally:
            if token is not None:
                token.unregister(proc)


def _node_test_command(directory: Path, worktree: Path, service: str | None) -> str | None:
    pkg = directory / "package.json"
    if not pkg.is_file():
        return None
    try:
        data = json.loads(pkg.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    scripts = data.get("scripts") if isinstance(data, dict) else None
    test_script = scripts.get("test") if isinstance(scripts, dict) else None
    if not isinstance(test_script, str) or not test_script.strip() or _NPM_NO_TEST_PLACEHOLDER in test_script.lower():
        return None
    if directory != worktree and service:
        return f"npm --prefix services/{service} test"
    return "npm test"


def _detect_dir_test_cmd(directory: Path, worktree: Path, service: str | None) -> str | None:
    py = shlex.quote(sys.executable)
    if (directory / "tests").is_dir():
        rel = f"services/{service}/tests" if (directory != worktree and service) else "tests"
        return f"{py} -m unittest discover -s {rel}"
    if node_cmd := _node_test_command(directory, worktree, service):
        return node_cmd
    if (directory / "go.mod").is_file():
        return f"go test ./services/{service}/..." if (directory != worktree and service) else "go test ./..."
    if (directory / "Cargo.toml").is_file():
        return f"cargo test --manifest-path services/{service}/Cargo.toml" if (directory != worktree and service) else "cargo test"
    return None


def detect_polyglot_test_commands(worktree: Path, service: str | None, svc_dir: Path | None) -> tuple[str, ...]:
    """Detect native Python, Node/TS, Go, or Rust test commands for service or repo root."""
    if svc_dir is not None and svc_dir.is_dir():
        if cmd := _detect_dir_test_cmd(svc_dir, worktree, service):
            return (cmd,)
    if cmd := _detect_dir_test_cmd(worktree, worktree, None):
        return (cmd,)
    return ()


def check_worktree_file_leases(
    worktree: Path, base_ref: str, *, touches: Sequence[str] = (), service: str | None = None,
) -> list[str]:
    """Return sorted worktree modified/untracked paths violating `touches` or `services/<svc>/`."""
    if not touches and not service:
        return []
    safe_ref = repo_guard_gates.validate_diff_base(base_ref) or "HEAD"
    diff = subprocess.run(
        [*SAFE_GIT_PREFIX, "diff", "--name-only", safe_ref, "--"],
        cwd=str(worktree), capture_output=True, text=True, check=False,
    )
    changed = [ln.strip() for ln in diff.stdout.splitlines() if ln.strip()] if diff.returncode == 0 else []
    st = subprocess.run(
        [*SAFE_GIT_PREFIX, "status", "--porcelain", "-z", "-uall"],
        cwd=str(worktree), capture_output=True, text=True, check=False,
    )
    untracked = [
        entry[3:] for entry in st.stdout.split("\0")
        if entry.startswith("?? ") and not entry[3:].startswith(".agent-os/") and entry[3:] != "node_modules"
    ] if st.returncode == 0 else []
    return sorted(
        rel for rel in (set(changed) | set(untracked))
        if not rel.startswith(".agent-os/") and hook_policy.check_file_lease(rel, touches, service) is not None
    )


def run_jittest_fallback(
    worktree: Path, base_ref: str, service: str | None, timeout_s: int,
) -> dict[str, Any]:
    """Execute built-in zero-dep JiTTest AST mutation & RLVR shortcut detector in a shadow copy."""
    test_cmd: list[str] | None = None
    if service:
        svc_tests = worktree / "services" / service / "tests"
        if svc_tests.is_dir() and paths.is_within_root(svc_tests, worktree.resolve()):
            test_cmd = [sys.executable, "-m", "unittest", "discover", "-s", f"services/{service}/tests", "-p", "test_*.py"]
    return jittest_gate.run_jittest_gate(
        worktree, diff_range=base_ref, test_cmd=test_cmd, timeout=min(30, max(5, int(timeout_s))),
    )


def _parse_json_blob(raw: str) -> dict[str, Any] | None:
    text = (raw or "").strip()
    for cand in (text, text[text.find("{"):] if "{" in text else ""):
        if not cand:
            continue
        try:
            parsed = json.loads(cand)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue
    return None


def run_cancellable_rg_cli(
    gate_name: str,
    argv: list[str],
    worktree: Path,
    timeout_s: int,
    token: Any | None,
) -> tuple[str, dict[str, Any]]:
    """Run a `repo-guard` CLI invocation cancellably under `GateCancelToken`."""
    env = telemetry.child_env(dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    t0 = time.monotonic()
    rc, out, timed_out = run_cancellable_argv(argv, worktree, env, timeout_s, token)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if token is not None and token.is_cancelled() and rc == 130:
        return "cancelled", {"status": "skipped", "passed": True, "duration_ms": elapsed_ms}
    parsed = _parse_json_blob(out)
    if parsed is None:
        cat = "timeout" if timed_out else "infra"
        detail = out.splitlines()[-1] if out.strip() else f"{gate_name} exited {rc} without valid JSON"
        return "error", {"status": "FAIL", "passed": False, "returncode": rc or 1, "duration_ms": elapsed_ms, "summary": detail, "findings": [], "failure_category": cat}
    parsed.setdefault("duration_ms", elapsed_ms)
    parsed.setdefault("returncode", rc)
    return "ok", parsed


def eval_rg_subgate_payload(
    name: str, feature: str, worktree: Path, base_ref: str, timeout_s: int, token: Any | None,
) -> tuple[str, dict[str, Any]]:
    """Run cancellable `repo-guard contracts --catalog` or `test-tampering` and normalize status."""
    if name == "gate.contract_drift" and not (worktree / "catalog-info.yaml").is_file():
        return "skipped", {"status": "skipped", "passed": True}
    exe = shutil.which("repo-guard")
    if not exe:
        return "unverified", {"status": "unverified", "passed": None, "unverified_surface": f"{name} (repo-guard not installed on PATH)"}
    feats = repo_guard_bridge.detect_repo_guard_features(exe, cwd=worktree, timeout_s=min(10, timeout_s))
    if not feats.get(feature):
        return "unverified", {"status": "unverified", "passed": None, "unverified_surface": f"{name} (feature '{feature}' unsupported by installed repo-guard)"}
    base = repo_guard_gates.validate_diff_base(base_ref) or "HEAD"
    argv = (
        [exe, "contracts", str(worktree), "--catalog", "--base", base, "--json"]
        if name == "gate.contract_drift"
        else [exe, "test-tampering", str(worktree), "--base", base, "--json"]
    )
    status, payload = run_cancellable_rg_cli(name, argv, worktree, timeout_s, token)
    if status == "ok":
        cat_block = payload.get("catalog") if isinstance(payload.get("catalog"), dict) else {}
        passed = int(payload.get("returncode") or 0) == 0 and bool(payload.get("passed", cat_block.get("passed", True)))
        payload["passed"], payload["status"] = passed, ("PASS" if passed else "FAIL")
        if cat_block.get("findings") and not payload.get("findings"):
            payload["findings"] = cat_block["findings"]
    return status, payload


def eval_rg_diff_payload(
    worktree: Path, base_ref: str, timeout_s: int, token: Any | None,
) -> tuple[str, dict[str, Any]]:
    """Run cancellable `repo-guard check --diff` and normalize status."""
    exe = shutil.which("repo-guard")
    if not exe:
        return "unverified", {"status": "unverified", "passed": None, "unverified_surface": "repo-guard diff check (repo-guard not installed on PATH)"}
    base = repo_guard_gates.validate_diff_base(base_ref) or "HEAD"
    argv = [exe, "check", str(worktree), "--no-sca", "--no-security", "--diff", base, "--format", "json"]
    status, payload = run_cancellable_rg_cli("gate.repo_guard_diff", argv, worktree, timeout_s, token)
    if status == "ok":
        gate_ok = int(payload.get("returncode") or 0) == 0 and str((payload.get("release_gate") or {}).get("status", "PASS")).upper() != "BLOCKED"
        payload["passed"], payload["status"] = gate_ok, ("PASS" if gate_ok else "FAIL")
    return status, payload


def eval_catalog_and_fit(worktree: Path, token: Any | None = None) -> tuple[str, str]:
    """Validate `catalog-info.yaml` and evaluate context-fit; return `(status, rendered_log)`."""
    if not (worktree / "catalog-info.yaml").is_file():
        return "skipped", ""
    try:
        cat = service_catalog.load_catalog(worktree)
        issues = service_catalog.validate_catalog(cat)
    except (service_catalog.CatalogError, OSError, ValueError) as exc:
        issues, cat = [str(exc)], None
    if issues or cat is None:
        return "failed", "Catalog validation failed:\n" + "\n".join(f"- {i}" for i in issues) + "\n"
    if token is not None and token.is_cancelled():
        return "skipped", ""
    report = context_fit.evaluate_catalog_fit(service_catalog.build_index(cat))
    rendered = context_fit.render_fit_report(report) + "\n"
    return ("passed" if report.passed else "failed"), rendered


def render_verification_receipt_text(
    card_id: str, service: str | None, gate_result: Any, review_result: Any, meta: Mapping[str, Any],
) -> str:
    """Render deterministic Markdown Verification Receipt required by `coordinator.complete_run`."""
    unverified = sorted({*gate_result.unverified_surfaces, *review_result.unverified_surfaces})
    lines = [
        f"# Verification Receipt — {card_id}",
        "",
        f"- **Service:** `{service or 'root'}`",
        f"- **Completed at:** `{run_ledger.utc_now()}`",
        f"- **Attempts:** `{meta.get('attempts', 1)}` (model=`{meta.get('coder_model', 'unknown')}`, verifier=`{meta.get('verifier_model', 'unknown')}`)",
        f"- **Active cost levers:** `{', '.join(meta.get('levers') or ()) or 'none'}`",
        f"- **Merged SHA:** `{meta.get('merged_sha') or 'unmerged'}`",
        "",
        "## Deterministic Gates",
        *(f"- `{o.gate_name}`: `{o.status.upper()}` (`{o.log_path or 'n/a'}`)" for o in gate_result.outcomes),
        "",
        "## Independent Review",
        f"- **Verifier verdict:** `{review_result.verifier_verdict}` — {review_result.verifier_summary}",
        f"- **Holdout tests:** `{review_result.holdout_result.status if review_result.holdout_result else 'none'}`",
        "",
        "## Unverified Surface",
        *([f"- {u}" for u in unverified] or ["- None."]),
        "",
    ]
    return "\n".join(lines)


def append_progress_note_file(svc_dir: Path | None, service: str | None, card_id: str, summary: str) -> Path | None:
    """Append a concise handoff line to `services/<svc>/PROGRESS.md` when `svc_dir` exists."""
    if svc_dir is None or not svc_dir.is_dir():
        return None
    progress = svc_dir / "PROGRESS.md"
    if progress.is_symlink() or not paths.is_within_root(progress, svc_dir):
        raise ValueError(f"PROGRESS.md escapes service directory: {service!r}")
    clean_summary = " ".join(summary.strip().split())[:240] or "Completed card."
    entry = f"- [{run_ledger.utc_now()}] `{card_id}`: {clean_summary}\n"
    if progress.is_file():
        existing = progress.read_text(encoding="utf-8")
        sep = "" if (not existing or existing.endswith("\n")) else "\n"
        progress.write_text(existing + sep + entry, encoding="utf-8")
    else:
        progress.write_text(f"# {service} Progress\n\n{entry}", encoding="utf-8")
    return progress


class RunBudgetTracker:
    """Thread-safe global wall-clock and token circuit breaker for a service build run."""

    def __init__(self, max_wall_seconds: int | None = None, max_tokens: int | None = None) -> None:
        self.max_wall_seconds = max_wall_seconds
        self.max_tokens = max_tokens
        self._start_mono = time.monotonic()
        self._total_tokens = 0
        self._lock = threading.Lock()

    def record_usage(self, usage: Mapping[str, Any] | None) -> None:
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
        coordinator.cleanup_orphaned_worktree(repo_root, cand, force=True)
    wt = coordinator.create_worktree(repo_root, branch, base_ref=base_branch, worktree_base=worktree_base)
    run["worktree_path"] = str(wt)
    run_ledger.save_run(repo_root, run)
    run_ledger.write_run_pointer(repo_root, run)
    return wt


def claim_or_resume_card(
    repo_root: Path, card: Any, ledger_id: str, base_branch: str, cfg: Any,
) -> tuple[dict[str, Any], Path]:
    """Claim or resume a card while holding `card_lock` across ownership check, worktree, and save."""
    emit_action: str | None = None
    claimed_run: dict[str, Any] | None = None
    wt: Path | None = None
    with run_ledger.card_lock(repo_root, ledger_id):
        existing = run_ledger.load_run(repo_root, ledger_id)
        now = run_ledger.utc_now()
        if existing is not None and existing.get("status") == "quota_pause":
            existing.update({
                "status": "in_progress", "resumed_at": now, "last_heartbeat_at": now,
                "reset_at": None, "pause_reason": None, "service": card.service, "touches": list(card.touches),
                **run_ledger.current_owner_metadata(now),
            })
            wt = _ensure_worktree_locked(repo_root, existing, base_branch, cfg.worktree_base)
            claimed_run, emit_action = existing, "resume"
        elif existing is not None and existing.get("status") == "in_progress":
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
            wt = _ensure_worktree_locked(repo_root, existing, base_branch, cfg.worktree_base)
            claimed_run, emit_action = existing, "heartbeat"
    if claimed_run is not None and wt is not None:
        if emit_action:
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
        return {
            "status": self.status, "completed": list(self.completed), "escalated": list(self.escalated),
            "paused": list(self.paused), "failed": list(self.failed), "blocked": list(self.blocked),
            "needs_human": self.needs_human, "warnings": list(self.warnings),
            "outcomes": {k: v.to_dict() for k, v in self.outcomes.items()},
        }
