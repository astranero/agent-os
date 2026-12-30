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
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from agent_os import (
    airlock_sandbox,
    context_fit,
    hook_policy,
    jittest_gate,
    paths,
    repo_guard_bridge,
    repo_guard_gates,
    run_ledger,
    service_catalog,
    telemetry,
)

SAFE_GIT_PREFIX: tuple[str, ...] = (
    "git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.ext.allow=never", "-c", "diff.external=", "-c", "core.sshCommand=false",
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


def _merge_preserved_env(clean_env: dict[str, str], raw_env: Mapping[str, str], keys: Sequence[str]) -> None:
    for key in keys:
        val = raw_env.get(key)
        if val:
            clean_env[key] = val


def _resolve_sandbox_backend(
    workspace: Path, deny_paths: tuple[Path, ...], deny_writes: tuple[Path, ...] = (),
) -> str | None:
    backend = airlock_sandbox.resolve_backend("auto")
    if backend != "nono":
        return backend
    ws = workspace.resolve()
    needs_bwrap = bool(deny_writes) or any(p.resolve().is_relative_to(ws) for p in deny_paths)
    if needs_bwrap and airlock_sandbox.is_bwrap_supported():
        return "bwrap"
    return backend


@contextlib.contextmanager
def sandboxed_command(
    command: Sequence[str],
    *,
    workspace: Path,
    env: Mapping[str, str],
    label: str,
    no_network: bool = True,
    allow_loopback: bool = False,
    unsafe_no_sandbox: bool = False,
    extra_deny_reads: Sequence[Path | str] = (),
    extra_allow_reads: Sequence[Path | str] = (),
    extra_allow_writes: Sequence[Path | str] = (),
    extra_deny_writes: Sequence[Path | str] = (),
    readonly_workspace: bool = False,
    preserve_env_keys: Sequence[str] = (),
) -> Iterator[tuple[list[str], dict[str, str], str | None]]:
    """Yield `(argv, sanitized_env, unverified_surface)` wrapped in OS kernel sandbox when available."""
    clean_env = airlock_sandbox.sanitize_environment(env)[0]
    _merge_preserved_env(clean_env, env, preserve_env_keys)
    if unsafe_no_sandbox:
        yield list(command), clean_env, f"{label} ran unsandboxed (--unsafe-no-sandbox)"
        return
    deny_paths = tuple(Path(p) for p in extra_deny_reads)
    deny_writes = tuple(Path(p) for p in extra_deny_writes)
    backend = _resolve_sandbox_backend(workspace, deny_paths, deny_writes)
    if backend is None:
        raise airlock_sandbox.AirlockUnavailableError(
            f"{label}: no usable OS kernel sandbox backend available; pass --unsafe-no-sandbox to override."
        )
    with tempfile.TemporaryDirectory(prefix="agent-os-sb-") as tmp_str:
        tmp_dir = Path(tmp_str).resolve()
        clean_env["TMPDIR"] = str(tmp_dir)
        profile_file: Path | None = None
        try:
            if backend == "seatbelt":
                sbpl = airlock_sandbox.render_seatbelt_profile(
                    workspace, tmp_dir, extra_deny_reads=deny_paths,
                    extra_allow_reads=extra_allow_reads, extra_allow_writes=extra_allow_writes,
                    extra_deny_writes=deny_writes, readonly_workspace=readonly_workspace,
                    no_network=no_network, allow_loopback=allow_loopback,
                )
                profile_file = tmp_dir / "airlock.sb"
                profile_file.write_text(sbpl, encoding="utf-8")
            argv = airlock_sandbox.build_sandbox_command(
                command, workspace=workspace, tmp_dir=tmp_dir, backend=backend, profile_path=profile_file,
                no_network=no_network, allow_loopback=allow_loopback, extra_deny_reads=deny_paths,
                extra_allow_reads=extra_allow_reads, extra_allow_writes=extra_allow_writes,
                extra_deny_writes=deny_writes, readonly_workspace=readonly_workspace,
            )
            yield argv, clean_env, None
        finally:
            if profile_file is not None:
                profile_file.unlink(missing_ok=True)


def _poll_cancellable_proc(
    proc: subprocess.Popen[str], out_f: Any, deadline: float, timeout_s: float, token: Any | None,
) -> tuple[int, str, bool]:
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
        try:
            return _poll_cancellable_proc(proc, out_f, time.monotonic() + max(0.5, float(timeout_s)), timeout_s, token)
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


def _lease_untracked_rel(entry: str) -> str | None:
    if not entry.startswith("?? "):
        return None
    rel = entry[3:]
    if not rel or rel.startswith(".agent-os/") or rel == "node_modules":
        return None
    return rel


def _list_worktree_modified(worktree: Path, base_ref: str) -> set[str]:
    safe_ref = repo_guard_gates.validate_diff_base(base_ref) or "HEAD"
    diff = subprocess.run(
        [*SAFE_GIT_PREFIX, "diff", "--name-only", safe_ref, "--"],
        cwd=str(worktree), capture_output=True, text=True, check=False,
    )
    changed = {ln.strip() for ln in diff.stdout.splitlines() if ln.strip()} if diff.returncode == 0 else set()
    st = subprocess.run(
        [*SAFE_GIT_PREFIX, "status", "--porcelain", "-z", "-uall"],
        cwd=str(worktree), capture_output=True, text=True, check=False,
    )
    if st.returncode == 0:
        for entry in st.stdout.split("\0"):
            if rel := _lease_untracked_rel(entry):
                changed.add(rel)
    return changed


def check_worktree_file_leases(
    worktree: Path, base_ref: str, *, touches: Sequence[str] = (), service: str | None = None,
) -> list[str]:
    """Return sorted worktree modified/untracked paths violating `touches` or `services/<svc>/`."""
    if not touches and not service:
        return []
    return sorted(
        rel for rel in _list_worktree_modified(worktree, base_ref)
        if not rel.startswith(".agent-os/") and hook_policy.check_file_lease(rel, touches, service) is not None
    )


def format_jittest_unverified(mut_unverified: str | None, jit: Mapping[str, Any]) -> str | None:
    """Combine Stryker-missing and JiTTest sandbox unverified notices when mutants ran."""
    parts: list[str] = []
    if mut_unverified and "stryker" in mut_unverified:
        parts.append(f"stryker not installed ({mut_unverified})")
    if jit.get("unverified_surface"):
        parts.append(str(jit["unverified_surface"]))
    return "; ".join(parts) or None


def run_jittest_fallback(
    worktree: Path, base_ref: str, service: str | None, timeout_s: int,
    *, cancel_token: Any | None = None, unsafe_no_sandbox: bool = False,
) -> dict[str, Any]:
    """Execute built-in zero-dep JiTTest AST mutation & RLVR shortcut detector in a shadow copy."""
    test_cmd: list[str] | None = None
    if service:
        svc_tests = worktree / "services" / service / "tests"
        if svc_tests.is_dir() and paths.is_within_root(svc_tests, worktree.resolve()):
            test_cmd = [sys.executable, "-m", "unittest", "discover", "-s", f"services/{service}/tests", "-p", "test_*.py"]
    return jittest_gate.run_jittest_gate(
        worktree, diff_range=base_ref, test_cmd=test_cmd, timeout=min(30, max(5, int(timeout_s))),
        service=service, cancel_token=cancel_token, unsafe_no_sandbox=unsafe_no_sandbox,
    )


def parse_json_blob(raw: str) -> dict[str, Any] | None:
    """Parse the first JSON object from stdout, tolerating leading warning lines."""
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
    parsed = parse_json_blob(out)
    if parsed is None:
        cat = "timeout" if timed_out else "infra"
        detail = out.splitlines()[-1] if out.strip() else f"{gate_name} exited {rc} without valid JSON"
        return "error", {"status": "FAIL", "passed": False, "returncode": rc or 1, "duration_ms": elapsed_ms, "summary": detail, "findings": [], "failure_category": cat}
    parsed.setdefault("duration_ms", elapsed_ms)
    parsed.setdefault("returncode", rc)
    return "ok", parsed


def _normalize_rg_subgate_ok(payload: dict[str, Any]) -> None:
    cat_block = payload.get("catalog") if isinstance(payload.get("catalog"), dict) else {}
    passed = int(payload.get("returncode") or 0) == 0 and bool(payload.get("passed", cat_block.get("passed", True)))
    payload["passed"], payload["status"] = passed, ("PASS" if passed else "FAIL")
    if cat_block.get("findings") and not payload.get("findings"):
        payload["findings"] = cat_block["findings"]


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
        _normalize_rg_subgate_ok(payload)
    return status, payload


def _rg_diff_gate_passed(payload: Mapping[str, Any]) -> bool:
    if int(payload.get("returncode") or 0) != 0:
        return False
    has_passed = payload.get("passed") is not None
    gate = payload.get("gate")
    has_gate = isinstance(gate, Mapping) and gate.get("passed") is not None
    if has_passed or has_gate:
        return (bool(payload["passed"]) if has_passed else True) and (bool(gate["passed"]) if has_gate else True)
    rel_gate = payload.get("release_gate")
    if isinstance(rel_gate, Mapping):
        return str(rel_gate.get("status", "PASS")).upper() != "BLOCKED"
    return True


def eval_rg_diff_payload(
    worktree: Path, base_ref: str, timeout_s: int, token: Any | None,
) -> tuple[str, dict[str, Any]]:
    """Run cancellable `repo-guard check --diff` and normalize status."""
    exe = shutil.which("repo-guard")
    if not exe:
        return "unverified", {"status": "unverified", "passed": None, "unverified_surface": "repo-guard diff check (repo-guard not installed on PATH)"}
    base = repo_guard_gates.validate_diff_base(base_ref) or "HEAD"
    argv = [exe, "check", str(worktree), "--no-sca", "--diff", base, "--format", "json"]
    status, payload = run_cancellable_rg_cli("gate.repo_guard_diff", argv, worktree, timeout_s, token)
    if status == "ok":
        gate_ok = _rg_diff_gate_passed(payload)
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


def _bullet_section(items: Sequence[str], empty: str = "None.") -> str:
    return "\n".join(f"- {x}" for x in items) if items else empty


def _format_audit_lines(gate_result: Any) -> list[str]:
    items = [*gate_result.trajectory_findings, *gate_result.shortcut_findings]
    return [
        json.dumps({k: v for k, v in f.items() if k != "transcript_path"}, sort_keys=True)
        for f in items if isinstance(f, dict)
    ]


def render_verifier_prompt_text(ctx: Any, svc_files: Sequence[str], diff_txt: str) -> str:
    """Render transcript-isolated Markdown prompt for `service-verifier`."""
    log_lines = [f"`{name}`: `{p}`" for name, p in sorted(ctx.gate_result.raw_log_paths.items())]
    tamper_lines = [json.dumps(f, sort_keys=True) for f in ctx.gate_result.tampering_findings]
    parts = [
        f"# Independent Verification Request — {ctx.card_id}",
        "Inspect target service files, contracts, git diff, and raw deterministic gate logs (read-only).",
        "## Implementation Card\n" + ctx.card_text.strip(),
        "## Contracts & Context Pack\n" + (ctx.context_pack_md.strip() or "(none)"),
        "## Target Service Files (read-only)\n" + _bullet_section(svc_files, "(none)"),
        "## Git Diff\n```diff\n" + (diff_txt.strip() or "(empty diff)") + "\n```",
        "## Diff-Aware Test-Tampering Flags\n" + _bullet_section(tamper_lines),
        "## Trajectory & Anti-Cheat Audit Flags\n" + _bullet_section(_format_audit_lines(ctx.gate_result)),
        "## Raw Deterministic Gate Logs (use read_file on demand)\n" + _bullet_section(log_lines),
    ]
    return "\n\n".join(parts) + "\n"
