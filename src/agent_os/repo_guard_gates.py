#!/usr/bin/env python3
"""Feature-detected `repo-guard` contract-drift & test-tampering gates (A6)."""

from __future__ import annotations

import concurrent.futures
import contextvars
import json
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_os import telemetry

_FINDING_LIMIT = 10
_SEVERITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_BOUNDARY_TOKENS: tuple[str, ...] = (
    "boundary", "cross-service-import", "shared-database-ownership", "undeclared-base-url-env", "outside-root",
)
_BREAK_TOKENS: tuple[str, ...] = ("breaking-change", "api-removed", "consumer-optional-field-removed")


def _run_cmd(cmd: list[str], cwd: Path, timeout_s: int) -> tuple[int, str, str, int, bool]:
    env = telemetry.child_env(dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    start = time.monotonic()
    try:
        proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, env=env, timeout=max(1, int(timeout_s)), check=False)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip(), int((time.monotonic() - start) * 1000), False
    except subprocess.TimeoutExpired as exc:
        return 124, "", str(exc), int((time.monotonic() - start) * 1000), True
    except OSError as exc:
        return 1, "", str(exc), int((time.monotonic() - start) * 1000), False


def _parse_json(stdout: str) -> dict[str, Any] | None:
    s = stdout.strip()
    for cand in (s, s[s.find("{"):] if "{" in s else ""):
        try:
            if cand and isinstance(parsed := json.loads(cand), dict):
                return parsed
        except json.JSONDecodeError:
            continue
    return None


def validate_diff_base(ref: str | None) -> str | None:
    """Validate an optional git base ref/range against option injection, whitespace, and control chars."""
    if ref is None:
        return None
    if not isinstance(ref, str) or not ref or ref.startswith("-"):
        raise ValueError(f"invalid git base ref: {ref!r}")
    if any(ch in ref for ch in ("\x00", "\n", "\r")) or any(ch.isspace() for ch in ref):
        raise ValueError(f"invalid git base ref: {ref!r}")
    return ref


_valid_ref = validate_diff_base


_ORIG_RUN_CMD = _run_cmd
_FEATURE_CACHE_LOCK = threading.Lock()
_FEATURE_CACHE: dict[tuple[str, int, int, str], bool] = {}


def _resolve_binary_path(binary: str) -> Path | None:
    cand = Path(binary)
    if cand.is_file():
        return cand.resolve()
    found = shutil.which(binary)
    return Path(found).resolve() if found else None


def _disk_feature_cache_path() -> Path | None:
    if os.environ.get("AGENT_OS_NO_CACHE", "").strip().lower() in ("1", "true", "yes", "on"):
        return None
    override = os.environ.get("AGENT_OS_CACHE_DIR", "").strip()
    base = Path(override).expanduser() if override else (Path.home() / ".cache" / "agent-os")
    try:
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        return base / "rg-features-v1.json"
    except OSError:
        return None


def _read_disk_feature(cache_id: str) -> bool | None:
    path = _disk_feature_cache_path()
    if path is None or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        val = data.get(cache_id) if isinstance(data, dict) else None
        return val if isinstance(val, bool) else None
    except (OSError, json.JSONDecodeError):
        return None


def _write_disk_feature(cache_id: str, supported: bool) -> None:
    path = _disk_feature_cache_path()
    if path is None:
        return
    try:
        with _FEATURE_CACHE_LOCK:
            data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
            if not isinstance(data, dict):
                data = {}
            data[cache_id] = supported
            if len(data) > 64:
                data = dict(list(data.items())[-32:])
            tmp = path.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
            tmp.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
            os.replace(tmp, path)
    except (OSError, json.JSONDecodeError):
        pass


def _lookup_cached_feature(cache_key: tuple[str, int, int, str] | None) -> bool | None:
    if cache_key is None:
        return None
    with _FEATURE_CACHE_LOCK:
        if cache_key in _FEATURE_CACHE:
            return _FEATURE_CACHE[cache_key]
    cache_id = "|".join(str(x) for x in cache_key)
    disk_val = _read_disk_feature(cache_id)
    if disk_val is not None:
        with _FEATURE_CACHE_LOCK:
            _FEATURE_CACHE[cache_key] = disk_val
    return disk_val


def _feature_cache_key(binary: str, feature: str) -> tuple[str, int, int, str] | None:
    if _run_cmd is not _ORIG_RUN_CMD:
        return None
    resolved = _resolve_binary_path(binary)
    if resolved is None:
        return None
    try:
        st = resolved.stat()
    except OSError:
        return None
    return (str(resolved), st.st_mtime_ns, st.st_size, feature)


def _probe_feature(binary: str, feature: str, cwd: Path, timeout_s: int) -> bool:
    cache_key = _feature_cache_key(binary, feature)
    cached = _lookup_cached_feature(cache_key)
    if cached is not None:
        return cached
    sub = "contracts" if feature == "contracts_catalog" else "test-tampering"
    rc, out, err, _, timed_out = _run_cmd([binary, sub, "--help"], cwd, timeout_s)
    combined = f"{out}\n{err}"
    supported = False if (timed_out or rc != 0 or "unknown command" in combined.lower()) else (
        ("--catalog" in combined and "--base" in combined) if feature == "contracts_catalog" else ("--base" in combined)
    )
    if cache_key is not None and not timed_out:
        with _FEATURE_CACHE_LOCK:
            _FEATURE_CACHE[cache_key] = supported
        _write_disk_feature("|".join(str(x) for x in cache_key), supported)
    return supported


def detect_repo_guard_features(binary: str | None = None, *, cwd: Path | None = None, timeout_s: int = 10) -> dict[str, bool]:
    """Feature-detect Wave 1 `repo-guard` subcommands (`contracts --catalog`, `test-tampering`)."""
    exe = binary or shutil.which("repo-guard")
    if not exe:
        return {"contracts_catalog": False, "test_tampering": False}
    work = Path(cwd).resolve() if cwd is not None else Path.cwd()
    feats = ("contracts_catalog", "test_tampering")
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futs = {f: pool.submit(_probe_feature, exe, f, work, timeout_s) for f in feats}
        return {f: futs[f].result() for f in feats}


def _normalize_one_finding(f: dict[str, Any]) -> dict[str, Any]:
    raw_line = f.get("line", 0)
    return {
        "severity": str(f.get("severity", "medium")).lower(),
        "category": str(f.get("category", "general")),
        "rule_id": str(f.get("rule_id", "")),
        "file": str(f.get("file", "")),
        "line": int(raw_line) if isinstance(raw_line, int) and not isinstance(raw_line, bool) else 0,
        "message": str(f.get("message", "")).strip(),
    }


def _compact_findings(raw: Any) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    items = [_normalize_one_finding(f) for f in (raw if isinstance(raw, list) else ()) if isinstance(f, dict)]
    items.sort(key=lambda x: (_SEVERITY_RANK.get(x["severity"], 9), x["file"], x["line"], x["rule_id"], x["message"]))
    return len(items), items[:_FINDING_LIMIT], items


def _has_token(items: list[dict[str, Any]], tokens: tuple[str, ...]) -> bool:
    for f in items:
        hay = f"{f.get('category', '')} {f.get('rule_id', '')}".lower()
        if any(tok in hay for tok in tokens):
            return True
    return False


def _classify_contract_failure(all_findings: list[dict[str, Any]], timed_out: bool) -> str:
    if timed_out:
        return "timeout"
    blocking = [f for f in all_findings if f.get("severity") in ("critical", "high")] or all_findings
    if _has_token(blocking, _BOUNDARY_TOKENS) and not _has_token(blocking, _BREAK_TOKENS):
        return "boundary"
    return "contract_break"


def _unverified_gate(sp: telemetry.Span, surf: str, command: str) -> dict[str, Any]:
    sp.set("agent_os.unverified_surface", surf)
    return {"status": "unverified", "passed": None, "command": command, "summary": surf, "findings": [], "unverified_surface": surf}


def _json_error(sp: telemetry.Span, err_type: str, display: str, run_out: tuple[int, str, str, int, bool]) -> dict[str, Any]:
    rc, _, err, ms, timed_out = run_out
    detail = err.splitlines()[-1] if err else f"{display.split()[1]} exited {rc} without valid JSON"
    cat = "timeout" if timed_out else "infra"
    sp.fail(cat, error_type=err_type, message=detail)
    return {"status": "FAIL", "passed": False, "returncode": rc or 1, "duration_ms": ms, "command": display, "summary": detail, "findings": [], "error": detail, "failure_category": cat}


def _eval_contract_payload(sp: telemetry.Span, parsed: dict[str, Any], display: str, base: str, run_out: tuple[int, str, str, int, bool]) -> dict[str, Any]:
    rc, _, _, ms, timed_out = run_out
    cat = parsed.get("catalog") if isinstance(parsed.get("catalog"), dict) else {}
    s = cat.get("summary") if isinstance(cat.get("summary"), dict) else {}
    total, findings, all_findings = _compact_findings(cat.get("findings") or parsed.get("findings"))
    passed = rc == 0 and bool(parsed.get("passed", cat.get("passed", True)))
    summary = f"{'PASS' if passed else 'FAIL'} ({s.get('apis_checked', 0)}/{s.get('apis', 0)} APIs checked, {s.get('breaking_apis', 0)} breaking, {total} finding(s))"
    out: dict[str, Any] = {
        "status": "PASS" if passed else "FAIL", "passed": passed, "returncode": rc, "duration_ms": ms,
        "command": display, "base": base, "degraded": bool(cat.get("degraded")), "summary": summary,
        "counts": s, "total_findings": total, "findings": findings,
    }
    if not passed:
        fail_cat = _classify_contract_failure(all_findings, timed_out)
        out["failure_category"] = fail_cat
        sp.fail(fail_cat, error_type="ContractDriftFailed", message=summary)
    return out


def run_contract_drift_check(root: Path | str, *, diff_base: str | None = None, timeout_s: int = 120, binary: str | None = None, **span_attrs: Any) -> dict[str, Any]:
    """Run `repo-guard contracts --catalog [--base <ref>] --json` when catalog exists and emit `gate.contract_drift`."""
    repo = Path(root).expanduser().resolve()
    if not (repo / "catalog-info.yaml").is_file():
        return {"status": "skipped", "passed": True, "reason": "no catalog-info.yaml at repository root", "findings": []}
    base = validate_diff_base(diff_base)
    display = "repo-guard contracts . --catalog" + (f" --base {base}" if base else "") + " --json"
    with telemetry.span("gate.contract_drift", **span_attrs) as sp:
        exe = binary or shutil.which("repo-guard")
        if not exe:
            return _unverified_gate(sp, "Contract drift check (repo-guard not installed on PATH)", display)
        if not _probe_feature(exe, "contracts_catalog", repo, min(10, timeout_s)):
            return _unverified_gate(sp, "Contract drift check (installed repo-guard does not support `contracts --catalog`)", display)
        run_out = _run_cmd([exe, "contracts", str(repo), "--catalog", *(["--base", base] if base else []), "--json"], repo, timeout_s)
        parsed = _parse_json(run_out[1])
        return _json_error(sp, "ContractDriftError", display, run_out) if parsed is None else _eval_contract_payload(sp, parsed, display, base or "", run_out)


def run_test_tampering_check(root: Path | str, *, diff_base: str = "HEAD", timeout_s: int = 120, binary: str | None = None, **span_attrs: Any) -> dict[str, Any]:
    """Run `repo-guard test-tampering --base <ref> --json` and emit `gate.test_tampering`."""
    repo, base = Path(root).expanduser().resolve(), validate_diff_base(diff_base) or "HEAD"
    display = f"repo-guard test-tampering . --base {base} --json"
    with telemetry.span("gate.test_tampering", **span_attrs) as sp:
        exe = binary or shutil.which("repo-guard")
        if not exe:
            return _unverified_gate(sp, "Test-tampering gate (repo-guard not installed on PATH)", display)
        if not _probe_feature(exe, "test_tampering", repo, min(10, timeout_s)):
            return _unverified_gate(sp, "Test-tampering gate (installed repo-guard does not support `test-tampering`)", display)
        run_out = _run_cmd([exe, "test-tampering", str(repo), "--base", base, "--json"], repo, timeout_s)
        if (parsed := _parse_json(run_out[1])) is None:
            return _json_error(sp, "TestTamperingError", display, run_out)
        s = parsed.get("summary") if isinstance(parsed.get("summary"), dict) else {}
        total, findings, _ = _compact_findings(parsed.get("findings"))
        passed = run_out[0] == 0 and bool(parsed.get("passed", True))
        summary = f"{'PASS' if passed else 'FAIL'} ({s.get('deleted_tests', 0)} deleted, {s.get('newly_skipped', 0)} newly skipped, {s.get('assertions_removed', 0)} assertion drop(s))"
        out: dict[str, Any] = {
            "status": "PASS" if passed else "FAIL", "passed": passed, "returncode": run_out[0], "duration_ms": run_out[3],
            "command": display, "base": base, "summary": summary, "counts": s, "total_findings": total, "findings": findings,
        }
        if not passed:
            fail_cat = "timeout" if run_out[4] else "tampering"
            out["failure_category"] = fail_cat
            sp.fail(fail_cat, error_type="TestTamperingDetected", message=summary)
        return out


_RG_CATEGORY_MAP: tuple[tuple[str, str], ...] = (
    ("contract", "contract_break"), ("boundary", "boundary"), ("test_integrity", "tampering"), ("tamper", "tampering"),
)


def extra_gate_failure_category(result: dict[str, Any]) -> str | None:
    """Return failure category for a failed extra gate (`test_tampering` or `contract_drift`), if any."""
    for key, default_cat in (("test_tampering", "tampering"), ("contract_drift", "contract_break")):
        gate = result.get(key)
        if isinstance(gate, dict) and gate.get("status") == "FAIL":
            return str(gate.get("failure_category") or default_cat)
    return None


def classify_repo_guard_failure(result: dict[str, Any]) -> str:
    """Classify a failed `repo-guard` bridge result into a normalized telemetry failure category."""
    detail = str(result.get("summary") or result.get("error") or "").lower()
    if "timed out" in detail or "timeout" in detail:
        return "timeout"
    if extra_cat := extra_gate_failure_category(result):
        return extra_cat
    cats = " ".join(str(f.get("category") or "").lower() for f in (result.get("top_findings") or ()) if isinstance(f, dict))
    return next((cat for tok, cat in _RG_CATEGORY_MAP if tok in cats), "infra")


def _execute_gate_tasks(
    tasks: list[tuple[str, Callable[[], dict[str, Any]]]],
) -> list[tuple[str, dict[str, Any]]]:
    if len(tasks) <= 1:
        return [(key, fn()) for key, fn in tasks]
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futs = [(key, pool.submit(contextvars.copy_context().run, fn)) for key, fn in tasks]
        return [(key, fut.result()) for key, fut in futs]


def attach_extra_gates(
    binary: str, repo_root: Path, result: dict[str, Any], diff_base: str | None, timeout_s: int,
    summary_fn: Callable[[dict[str, Any]], str],
) -> None:
    """Attach feature-detected contract-drift and test-tampering gates concurrently."""
    unverified: list[str] = []
    failed_gates: list[str] = []
    tasks: list[tuple[str, Callable[[], dict[str, Any]]]] = []
    if (repo_root / "catalog-info.yaml").is_file():
        tasks.append(("contract_drift", lambda: run_contract_drift_check(repo_root, diff_base=diff_base, timeout_s=timeout_s, binary=binary)))
    if diff_base:
        tasks.append(("test_tampering", lambda: run_test_tampering_check(repo_root, diff_base=diff_base, timeout_s=timeout_s, binary=binary)))
    for key, gate in _execute_gate_tasks(tasks):
        result[key] = gate
        result["duration_ms"] = int(result.get("duration_ms", 0)) + int(gate.get("duration_ms", 0))
        if gate.get("unverified_surface"):
            unverified.append(str(gate["unverified_surface"]))
        elif gate.get("status") == "FAIL":
            failed_gates.append(key)
            result["passed"], result["status"], result["returncode"] = False, "FAIL", result.get("returncode") or 1
    if unverified:
        result["unverified_surface"] = unverified
    if failed_gates:
        result["summary"] = f"{summary_fn(result)} · {' · '.join(f'{g}=FAIL' for g in failed_gates)}"


def render_extra_gates_markdown(rg_info: dict[str, Any]) -> list[str]:
    """Render Verification Receipt Markdown lines for `contract_drift` and `test_tampering` gates."""
    lines: list[str] = []
    for key, label in (("contract_drift", "Contract drift (catalog)"), ("test_tampering", "Test tampering")):
        gate = rg_info.get(key)
        if not isinstance(gate, dict) or gate.get("status") == "skipped":
            continue
        lines.append(f"- **{label}:** `{str(gate.get('status', 'unknown')).upper()}` — {gate.get('summary') or gate.get('unverified_surface') or ''}")
        for item in (gate.get("findings") or ())[:_FINDING_LIMIT]:
            loc = f"{item['file']}:{item['line']}" if item.get("line") else item.get("file", "")
            lines.append(f"  - `[{str(item.get('severity', 'high')).upper()}]` `{loc}`: {item.get('message', '')}")
    return lines
