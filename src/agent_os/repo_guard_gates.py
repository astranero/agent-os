#!/usr/bin/env python3
"""Feature-detected `repo-guard` contract-drift & test-tampering gates (A6)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_os import telemetry

_FINDING_LIMIT = 10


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


def _valid_ref(ref: str | None) -> str | None:
    if ref is None:
        return None
    cleaned = str(ref).strip()
    if not cleaned or cleaned.startswith("-") or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"invalid git base ref: {ref!r}")
    return cleaned


def _probe_feature(binary: str, feature: str, cwd: Path, timeout_s: int) -> bool:
    sub = "contracts" if feature == "contracts_catalog" else "test-tampering"
    rc, out, err, _, timed_out = _run_cmd([binary, sub, "--help"], cwd, timeout_s)
    combined = f"{out}\n{err}"
    if timed_out or rc != 0 or "unknown command" in combined.lower():
        return False
    return ("--catalog" in combined and "--base" in combined) if feature == "contracts_catalog" else ("--base" in combined)


def detect_repo_guard_features(binary: str | None = None, *, cwd: Path | None = None, timeout_s: int = 10) -> dict[str, bool]:
    """Feature-detect Wave 1 `repo-guard` subcommands (`contracts --catalog`, `test-tampering`)."""
    exe = binary or shutil.which("repo-guard")
    work = Path(cwd).resolve() if cwd is not None else Path.cwd()
    return {f: bool(exe) and _probe_feature(exe, f, work, timeout_s) for f in ("contracts_catalog", "test_tampering")}


def _compact_findings(raw: Any) -> list[dict[str, Any]]:
    return [
        {"severity": str(f.get("severity", "medium")).lower(), "category": str(f.get("category", "general")),
         "rule_id": str(f.get("rule_id", "")), "file": str(f.get("file", "")),
         "line": int(f.get("line", 0)) if not isinstance(f.get("line"), bool) else 0, "message": str(f.get("message", "")).strip()}
        for f in (raw if isinstance(raw, list) else ())[:_FINDING_LIMIT] if isinstance(f, dict)
    ]


def _unverified_gate(sp: telemetry.Span, surf: str, command: str) -> dict[str, Any]:
    sp.set("agent_os.unverified_surface", surf)
    return {"status": "unverified", "passed": None, "command": command, "summary": surf, "findings": [], "unverified_surface": surf}


def _json_error(sp: telemetry.Span, err_type: str, display: str, run_out: tuple[int, str, str, int, bool]) -> dict[str, Any]:
    rc, _, err, ms, timed_out = run_out
    detail = err.splitlines()[-1] if err else f"{display.split()[1]} exited {rc} without valid JSON"
    sp.fail("timeout" if timed_out else "infra", error_type=err_type, message=detail)
    return {"status": "FAIL", "passed": False, "returncode": rc or 1, "duration_ms": ms, "command": display, "summary": detail, "findings": [], "error": detail}


def _eval_contract_payload(sp: telemetry.Span, parsed: dict[str, Any], display: str, base: str, run_out: tuple[int, str, str, int, bool]) -> dict[str, Any]:
    rc, _, _, ms, timed_out = run_out
    cat = parsed.get("catalog") if isinstance(parsed.get("catalog"), dict) else {}
    s = cat.get("summary") if isinstance(cat.get("summary"), dict) else {}
    findings = _compact_findings(cat.get("findings") or parsed.get("findings"))
    passed = rc == 0 and bool(parsed.get("passed", cat.get("passed", True)))
    summary = f"{'PASS' if passed else 'FAIL'} ({s.get('apis_checked', 0)}/{s.get('apis', 0)} APIs checked, {s.get('breaking_apis', 0)} breaking, {len(findings)} finding(s))"
    if not passed:
        tags = " ".join(f"{f.get('category', '')} {f.get('rule_id', '')}".lower() for f in findings)
        sp.fail("timeout" if timed_out else ("boundary" if "boundary" in tags else "contract_break"), error_type="ContractDriftFailed", message=summary)
    return {"status": "PASS" if passed else "FAIL", "passed": passed, "returncode": rc, "duration_ms": ms, "command": display, "base": base, "degraded": bool(cat.get("degraded")), "summary": summary, "counts": s, "findings": findings}


def run_contract_drift_check(root: Path | str, *, diff_base: str | None = None, timeout_s: int = 120, binary: str | None = None, **span_attrs: Any) -> dict[str, Any]:
    """Run `repo-guard contracts --catalog [--base <ref>] --json` when catalog exists and emit `gate.contract_drift`."""
    repo = Path(root).expanduser().resolve()
    if not (repo / "catalog-info.yaml").is_file():
        return {"status": "skipped", "passed": True, "reason": "no catalog-info.yaml at repository root", "findings": []}
    base = _valid_ref(diff_base)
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
    repo, base = Path(root).expanduser().resolve(), _valid_ref(diff_base) or "HEAD"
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
        findings, passed = _compact_findings(parsed.get("findings")), run_out[0] == 0 and bool(parsed.get("passed", True))
        summary = f"{'PASS' if passed else 'FAIL'} ({s.get('deleted_tests', 0)} deleted, {s.get('newly_skipped', 0)} newly skipped, {s.get('assertions_removed', 0)} assertion drop(s))"
        if not passed:
            sp.fail("timeout" if run_out[4] else "tampering", error_type="TestTamperingDetected", message=summary)
        return {"status": "PASS" if passed else "FAIL", "passed": passed, "returncode": run_out[0], "duration_ms": run_out[3], "command": display, "base": base, "summary": summary, "counts": s, "findings": findings}


def attach_extra_gates(
    binary: str, repo_root: Path, result: dict[str, Any], diff_base: str | None, timeout_s: int,
    summary_fn: Callable[[dict[str, Any]], str],
) -> None:
    """Attach feature-detected contract-drift and test-tampering gates to a check result."""
    unverified, was_pass = [], bool(result.get("passed"))
    pairs = [
        *([] if not (repo_root / "catalog-info.yaml").is_file() else [("contract_drift", run_contract_drift_check(repo_root, diff_base=diff_base, timeout_s=timeout_s, binary=binary))]),
        *([] if not diff_base else [("test_tampering", run_test_tampering_check(repo_root, diff_base=diff_base, timeout_s=timeout_s, binary=binary))]),
    ]
    for key, gate in pairs:
        result[key] = gate
        if gate.get("unverified_surface"):
            unverified.append(str(gate["unverified_surface"]))
        elif gate.get("status") == "FAIL":
            result["passed"], result["status"], result["returncode"] = False, "FAIL", result.get("returncode") or 1
    if unverified:
        result["unverified_surface"] = unverified
    if was_pass and not result.get("passed"):
        result["summary"] = summary_fn(result)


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
