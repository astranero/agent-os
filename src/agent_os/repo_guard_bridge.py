#!/usr/bin/env python3
"""Bridge between Agent OS verification/packets and the `repo-guard` engine.

Executes `repo-guard check --no-sca --format json` (and fallback
`repo-guard value-stream --json` for `--diff` runs) via list-form subprocesses,
normalizes compact deterministic summaries, and renders Markdown sections for
Verification Receipts and PR Review Packets.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from agent_os import repo_guard_gates, telemetry

detect_repo_guard_features = repo_guard_gates.detect_repo_guard_features
run_contract_drift_check = repo_guard_gates.run_contract_drift_check
run_test_tampering_check = repo_guard_gates.run_test_tampering_check

SEVERITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SCORE_KEYS: tuple[str, ...] = ("quality", "security", "drift", "structure", "sbom", "architecture", "flow")
SUMMARY_SCORE_LABELS: tuple[tuple[str, str], ...] = (
    ("quality", "Q"),
    ("security", "S"),
    ("drift", "D"),
    ("architecture", "Arch"),
    ("flow", "Flow"),
)
TOP_FINDINGS_LIMIT = 10


def _to_float(value: Any) -> float | None:
    """Coerce a numeric value to rounded float, returning None when absent or boolean."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return round(float(value), 1)
    except (TypeError, ValueError):
        return None


def _to_int(value: Any, default: int = 0) -> int:
    """Coerce an integer value safely, returning `default` on failure."""
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_dict(value: Any) -> dict[str, Any]:
    """Return `value` if it is a dict, else an empty dict."""
    return value if isinstance(value, dict) else {}


def _fmt_num(value: float | None) -> str:
    """Format a score cleanly (`100.0` -> `'100'`, `98.9` -> `'98.9'`, `None` -> `'n/a'`)."""
    if value is None:
        return "n/a"
    return f"{value:.1f}".rstrip("0").rstrip(".")


def _parse_json_output(stdout: str) -> dict[str, Any] | None:
    """Parse JSON dict from command stdout, tolerating leading log lines."""
    text = stdout.strip()
    if not text:
        return None
    candidates = [text]
    brace_idx = text.find("{")
    if brace_idx > 0:
        candidates.append(text[brace_idx:])
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue
    return None


def _run_rg_command(cmd: list[str], cwd: Path, timeout_s: int) -> tuple[int, str, str, int]:
    """Run one list-form `repo-guard` subprocess safely with bytecode disabled."""
    env = telemetry.child_env(dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, cwd=str(cwd), capture_output=True, text=True, env=env, timeout=timeout_s, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", str(exc), int((time.monotonic() - start) * 1000)
    elapsed_ms = int((time.monotonic() - start) * 1000)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip(), elapsed_ms


def _extract_raw_value_stream(raw: Any) -> dict[str, Any] | None:
    """Unwrap a value-stream dict from raw CLI output, check JSON, or verify JSON."""
    if not isinstance(raw, dict):
        return None
    if any(k in raw for k in ("flow_score", "dora", "primary_bottleneck", "test_integrity")):
        return raw
    direct = _as_dict(raw.get("value_stream"))
    if direct:
        return direct
    rg = _as_dict(raw.get("repo_guard"))
    nested = _as_dict(rg.get("value_stream")) or _as_dict(_as_dict(rg.get("report")).get("value_stream"))
    return nested or None


def _normalize_bottleneck(raw_bn: Any) -> dict[str, str] | None:
    """Normalize a primary bottleneck dict or string into `{id, title, category}`."""
    if isinstance(raw_bn, str) and raw_bn.strip():
        bn_id = raw_bn.strip()
        return {"id": bn_id, "title": bn_id, "category": bn_id}
    if not isinstance(raw_bn, dict):
        return None
    bn_id = str(raw_bn.get("id") or raw_bn.get("category") or "").strip()
    title = str(raw_bn.get("title") or bn_id).strip()
    category = str(raw_bn.get("category") or bn_id).strip()
    return {"id": bn_id, "title": title, "category": category} if (bn_id or title) else None


def _normalize_secondary_bottlenecks(raw_list: Any) -> list[str]:
    """Extract up to 5 compact secondary bottleneck identifiers."""
    if not isinstance(raw_list, list):
        return []
    out: list[str] = []
    for item in raw_list[:5]:
        label = (
            str(item.get("id") or item.get("title") or item.get("category") or "").strip()
            if isinstance(item, dict)
            else str(item).strip()
        )
        if label and label not in out:
            out.append(label)
    return out


def _normalize_dora_block(dora: dict[str, Any]) -> dict[str, Any]:
    """Extract compact DORA delivery metrics from a value-stream `dora` mapping."""
    ai_vs_human = _as_dict(dora.get("ai_vs_human"))
    ai_share = dora.get("ai_share_pct") if "ai_share_pct" in dora else ai_vs_human.get("ai_share_pct")
    return {
        "branch": str(dora.get("branch") or ""),
        "dirty_files": _to_int(dora.get("dirty_files"), 0),
        "median_batch_loc": _to_float(dora.get("median_batch_loc")),
        "p90_batch_loc": _to_float(dora.get("p90_batch_loc")),
        "oversized_commits_gt400": _to_int(dora.get("oversized_commits_gt400"), 0),
        "rework_rate_pct": _to_float(dora.get("rework_rate_pct")),
        "revert_commits": _to_int(dora.get("revert_commits"), 0),
        "ai_share_pct": _to_float(ai_share),
    }


def _normalize_test_integrity_block(ti: dict[str, Any]) -> dict[str, Any]:
    """Extract compact test-integrity metrics from a value-stream `test_integrity` mapping."""
    untested_raw = ti.get("changed_untested_files")
    untested_count = (
        len(untested_raw) if isinstance(untested_raw, list) else _to_int(ti.get("changed_untested_count"), 0)
    )
    return {
        "score": _to_float(ti.get("score")),
        "tests_analyzed": _to_int(ti.get("tests_analyzed"), 0),
        "assertion_free_count": _to_int(ti.get("assertion_free_count"), 0),
        "tautology_count": _to_int(ti.get("tautology_count"), 0),
        "changed_untested_count": untested_count,
    }


def normalize_value_stream_payload(raw: Any) -> dict[str, Any] | None:
    """Normalize raw `repo-guard value-stream`, `check`, or `verify` JSON into a compact snapshot."""
    vs = _extract_raw_value_stream(raw)
    if not vs:
        return None
    caps = _as_dict(vs.get("capabilities"))
    friction = _as_dict(vs.get("friction"))
    signals = [str(s).strip() for s in (friction.get("signals") or ()) if str(s).strip()][:5]
    dx4 = _as_dict(vs.get("dx_core4"))
    out: dict[str, Any] = {
        "flow_score": _to_float(vs.get("flow_score")),
        "primary_bottleneck": _normalize_bottleneck(vs.get("primary_bottleneck")),
        "secondary_bottlenecks": _normalize_secondary_bottlenecks(vs.get("secondary_bottlenecks")),
        "dora": _normalize_dora_block(_as_dict(vs.get("dora"))),
        "test_integrity": _normalize_test_integrity_block(_as_dict(vs.get("test_integrity"))),
        "capabilities": {
            "passed_count": _to_int(caps.get("passed_count"), 0),
            "total_count": _to_int(caps.get("total_count"), 0),
            "score": _to_float(caps.get("score")),
        },
        "friction": {"level": str(friction.get("level") or "unknown"), "signals": signals},
    }
    if dx4:
        out["dx_core4"] = {
            "balanced_pairs": _to_int(dx4.get("balanced_pairs"), 0),
            "total_pairs": _to_int(dx4.get("total_pairs"), 4),
            "goodhart_warning": bool(dx4.get("goodhart_warning", False)),
            "alerts": [str(a) for a in (dx4.get("alerts") or ())][:4],
        }
    return out


def _normalize_finding(item: dict[str, Any]) -> dict[str, Any]:
    """Normalize a single finding dict into a compact deterministic record."""
    return {
        "severity": str(item.get("severity") or "low").lower(),
        "category": str(item.get("category") or "general"),
        "file": str(item.get("file") or ""),
        "line": _to_int(item.get("line"), 0),
        "message": str(item.get("message") or "").strip(),
        "cwe": str(item.get("cwe") or ""),
    }


def _summarize_findings(
    raw_src: dict[str, Any],
) -> tuple[dict[str, int], int, list[dict[str, Any]]]:
    """Extract severity counts, total count, and top-10 sorted compact findings."""
    raw_list = raw_src.get("findings")
    if isinstance(raw_list, list):
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        normalized = [_normalize_finding(f) for f in raw_list if isinstance(f, dict)]
        for f in normalized:
            if f["severity"] in counts:
                counts[f["severity"]] += 1
        normalized.sort(
            key=lambda x: (SEVERITY_RANK.get(x["severity"], 9), x["file"], x["line"], x["category"], x["message"])
        )
        return counts, len(normalized), normalized[:TOP_FINDINGS_LIMIT]

    raw_counts = _as_dict(raw_src.get("severity_counts"))
    counts = {k: _to_int(raw_counts.get(k), 0) for k in ("critical", "high", "medium", "low", "info")}
    top_raw = raw_src.get("top_findings") if isinstance(raw_src.get("top_findings"), list) else []
    top = [_normalize_finding(f) for f in top_raw if isinstance(f, dict)][:TOP_FINDINGS_LIMIT]
    total = _to_int(raw_src.get("total_findings"), sum(counts.values()))
    return counts, total, top


def _normalize_gate(raw_src: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    """Extract normalized gate dict and overall boolean pass status."""
    raw_gate = raw_src.get("gate")
    if isinstance(raw_gate, dict):
        passed = bool(raw_gate.get("passed", raw_src.get("passed", True)))
        reasons = [str(r) for r in (raw_gate.get("reasons") or ()) if str(r).strip()]
        return passed, {"passed": passed, "threshold": _to_float(raw_gate.get("threshold")), "reasons": reasons}
    passed = bool(raw_src.get("passed", str(raw_src.get("status", "")).upper() != "FAIL"))
    return passed, {"passed": passed, "threshold": None, "reasons": []}


def _unwrap_repo_guard_source(raw: Any) -> dict[str, Any] | None:
    """Unwrap verify-envelope or legacy `.report` wrappers from raw repo-guard JSON."""
    if not isinstance(raw, dict):
        return None
    src = raw["repo_guard"] if ("overall_status" in raw and isinstance(raw.get("repo_guard"), dict)) else raw
    inner = src.get("report")
    if isinstance(inner, dict) and any(k in inner for k in ("scores", "gate", "findings")):
        return inner
    return src


def normalize_repo_guard_payload(raw: Any) -> dict[str, Any] | None:
    """Normalize raw `repo-guard check --format json` or `agent-os verify --json` output."""
    src = _unwrap_repo_guard_source(raw)
    if src is None:
        return None
    if str(src.get("status") or "").lower() == "skipped":
        return {"status": "skipped", "reason": str(src.get("reason") or "skipped")}
    if not any(k in src for k in ("scores", "gate", "findings", "passed", "severity_counts")):
        return None

    passed, gate = _normalize_gate(src)
    raw_scores = _as_dict(src.get("scores"))
    scores = {k: _to_float(raw_scores.get(k)) for k in SCORE_KEYS}
    counts, total_findings, top_findings = _summarize_findings(src)
    vs = normalize_value_stream_payload(src)
    if scores["flow"] is None and vs is not None and vs.get("flow_score") is not None:
        scores["flow"] = vs["flow_score"]

    return {
        "status": "PASS" if passed else "FAIL",
        "passed": passed,
        "gate": gate,
        "scores": scores,
        "severity_counts": counts,
        "total_findings": total_findings,
        "baselined": _to_int(src.get("baselined"), 0),
        "top_findings": top_findings,
        "value_stream": vs,
    }


def _score_summary_segment(scores: dict[str, Any]) -> str:
    """Format compact `Q=100 S=100 D=100 Arch=100 Flow=93` score segment."""
    parts = [f"{lbl}={_fmt_num(scores.get(key))}" for key, lbl in SUMMARY_SCORE_LABELS if scores.get(key) is not None]
    return " ".join(parts)


def format_repo_guard_summary(summary: dict[str, Any]) -> str:
    """Format a compact one-line summary for `CheckResult.summary`."""
    if summary.get("status") == "skipped":
        return f"skipped ({summary.get('reason', 'not run')})"
    counts = _as_dict(summary.get("severity_counts"))
    crit = _to_int(counts.get("critical"))
    high = _to_int(counts.get("high"))
    total = _to_int(summary.get("total_findings"), sum(_to_int(v) for v in counts.values()))

    segments = ["PASSED" if summary.get("passed") else "FAILED"]
    score_seg = _score_summary_segment(_as_dict(summary.get("scores")))
    if score_seg:
        segments.append(score_seg)
    sev_tag = f"{crit} critical, {high} high" if crit else f"{high} high"
    segments.append(f"findings={total} ({sev_tag})")
    bn = _as_dict(_as_dict(summary.get("value_stream")).get("primary_bottleneck"))
    if bn.get("id"):
        segments.append(f"bottleneck={bn['id']}")
    return " · ".join(segments)


def _attach_fallback_value_stream(
    binary: str, repo_root: Path, normalized: dict[str, Any], timeout_s: int
) -> int:
    """Run fallback `repo-guard value-stream --json` when check omitted it (e.g. `--diff`)."""
    vs_code, vs_out, _, vs_ms = _run_rg_command([binary, "value-stream", str(repo_root), "--json"], repo_root, timeout_s)
    if vs_code != 0:
        return vs_ms
    vs_norm = normalize_value_stream_payload(_parse_json_output(vs_out))
    if vs_norm is not None:
        normalized["value_stream"] = vs_norm
        if normalized["scores"]["flow"] is None and vs_norm.get("flow_score") is not None:
            normalized["scores"]["flow"] = vs_norm["flow_score"]
    return vs_ms


def _rg_failure_category(result: dict[str, Any]) -> str:
    """Classify a failed `repo-guard` result into a normalized telemetry failure category."""
    return repo_guard_gates.classify_repo_guard_failure(result)


def _build_rg_check_cmd(
    binary: str, repo_root: Path, diff_range: str | None, skip_security: bool
) -> tuple[list[str], str]:
    sec_flags = ["--no-security"] if skip_security else []
    extra = ["--diff", diff_range] if diff_range else []
    cmd = [binary, "check", str(repo_root), "--no-sca", *sec_flags, "--format", "json", *extra]
    sec_disp = " --no-security" if skip_security else ""
    display = f"repo-guard check . --no-sca{sec_disp} --format json" + (f" --diff {diff_range}" if diff_range else "")
    return cmd, display


def _rg_parse_error_result(
    code: int, stderr: str, elapsed_ms: int, display_cmd: str, diff_range: str | None
) -> dict[str, Any]:
    detail = stderr.splitlines()[-1] if stderr else f"repo-guard exited {code} without valid JSON"
    return {
        "status": "FAIL",
        "returncode": code or 1,
        "duration_ms": elapsed_ms,
        "command": display_cmd,
        "diff_range": diff_range,
        "summary": detail,
        "error": detail,
    }


def _execute_repo_guard_check(root: Path | str, cfg: dict[str, Any]) -> dict[str, Any]:
    if cfg["disabled"]:
        return {"status": "skipped", "reason": "disabled via --no-repo-guard"}
    diff_base = repo_guard_gates.validate_diff_base(cfg["diff_base"])
    diff_range = repo_guard_gates.validate_diff_base(cfg["diff_range"])
    binary = shutil.which("repo-guard")
    if not binary:
        return {"status": "skipped", "reason": "repo-guard not installed on PATH"}

    repo_root = Path(root).resolve()
    timeout_s, skip_security = int(cfg["timeout_s"]), bool(cfg["skip_security"])
    cmd, display_cmd = _build_rg_check_cmd(binary, repo_root, diff_range, skip_security)
    code, stdout, stderr, elapsed_ms = _run_rg_command(cmd, repo_root, timeout_s)
    normalized = normalize_repo_guard_payload(_parse_json_output(stdout))
    if normalized is None:
        return _rg_parse_error_result(code, stderr, elapsed_ms, display_cmd, diff_range)

    if cfg["include_value_stream"] and not normalized.get("value_stream"):
        elapsed_ms += _attach_fallback_value_stream(binary, repo_root, normalized, timeout_s)

    overall_pass = code == 0 and bool(normalized["passed"])
    normalized["status"], normalized["passed"] = ("PASS" if overall_pass else "FAIL"), overall_pass
    result: dict[str, Any] = {
        **normalized, "returncode": code, "duration_ms": elapsed_ms,
        "command": display_cmd, "diff_range": diff_range, "summary": format_repo_guard_summary(normalized),
    }
    repo_guard_gates.attach_extra_gates(binary, repo_root, result, diff_base, timeout_s, format_repo_guard_summary)
    if skip_security:
        result["unverified_surface"] = [*list(result.get("unverified_surface") or ()), "Semgrep/Opengrep SAST security scan (skipped via --no-security)"]
    return result


def run_repo_guard_check(
    root: Path | str,
    *,
    disabled: bool = False,
    diff_range: str | None = None,
    diff_base: str | None = None,
    include_value_stream: bool = True,
    **opts: Any,
) -> dict[str, Any]:
    """Run `repo-guard check` (with value-stream fallback on `--diff`) and emit a telemetry span."""
    timeout_s = opts.pop("timeout_s", 120)
    skip_security = opts.pop("skip_security", False)
    if opts:
        raise TypeError(f"run_repo_guard_check() got unexpected keyword argument(s): {', '.join(sorted(opts))}")
    cfg = {
        "disabled": disabled, "diff_range": diff_range, "diff_base": diff_base,
        "include_value_stream": include_value_stream, "timeout_s": timeout_s, "skip_security": skip_security,
    }
    with telemetry.span("gate.repo_guard") as sp:
        result = _execute_repo_guard_check(root, cfg)
        if result.get("status") == "skipped":
            sp.set("agent_os.skipped_reason", result.get("reason"))
        elif result.get("status") == "FAIL":
            sp.fail(_rg_failure_category(result), error_type="RepoGuardFailed", message=str(result.get("summary") or ""))
        return result


def _value_stream_table_lines(vs: dict[str, Any]) -> list[str]:
    """Render compact Markdown rows describing a normalized value-stream snapshot."""
    dora = _as_dict(vs.get("dora"))
    ti = _as_dict(vs.get("test_integrity"))
    caps = _as_dict(vs.get("capabilities"))
    bn = _as_dict(vs.get("primary_bottleneck"))
    bn_text = f"`{bn['id']}` — {bn['title']}" if bn.get("id") else "None"
    batch_text = f"{_fmt_num(dora.get('median_batch_loc'))} / {_fmt_num(dora.get('p90_batch_loc'))} LOC"
    rework_pct = dora.get("rework_rate_pct")
    rework_text = f"{_fmt_num(rework_pct)}%" if rework_pct is not None else "n/a"
    ti_text = (
        f"{_fmt_num(ti.get('score'))}/100 ({_to_int(ti.get('tests_analyzed'))} tests, "
        f"{_to_int(ti.get('changed_untested_count'))} changed untested)"
    )
    caps_text = f"{_to_int(caps.get('passed_count'))}/{_to_int(caps.get('total_count'))} passed"
    return [
        "| Metric | Value |",
        "|---|---|",
        f"| Flow score | {_fmt_num(vs.get('flow_score'))}/100 |",
        f"| Primary bottleneck | {bn_text} |",
        f"| Batch LOC (median / p90) | {batch_text} |",
        f"| Rework rate | {rework_text} (reverts={_to_int(dora.get('revert_commits'))}) |",
        f"| Working tree dirty files | {_to_int(dora.get('dirty_files'))} |",
        f"| Test integrity | {ti_text} |",
        f"| DORA AI capabilities | {caps_text} |",
    ]


def render_value_stream_markdown(
    vs_info: dict[str, Any], *, heading: str = "## Local value-stream & DORA telemetry"
) -> str:
    """Render a deterministic Markdown section for a normalized value-stream snapshot."""
    lines = [heading, "", *_value_stream_table_lines(vs_info)]
    secondary = vs_info.get("secondary_bottlenecks") or []
    if secondary:
        lines.append(f"\n- **Secondary bottlenecks:** {', '.join(f'`{s}`' for s in secondary)}")
    friction = _as_dict(vs_info.get("friction"))
    signals = friction.get("signals") or []
    if signals:
        lines.append(f"- **Friction ({friction.get('level', 'unknown')}):** {'; '.join(signals)}")
    return "\n".join(lines)


def _render_top_findings_lines(top_findings: list[dict[str, Any]]) -> list[str]:
    """Render bullet lines for up to 10 normalized top findings."""
    if not top_findings:
        return []
    lines = ["- **Top findings:**"]
    for item in top_findings[:TOP_FINDINGS_LIMIT]:
        loc = f"{item['file']}:{item['line']}" if item.get("line") else item.get("file", "")
        tag = f"{item['category']}/{item['cwe']}" if item.get("cwe") else item.get("category", "")
        lines.append(f"  - `[{item['severity'].upper()}]` `{loc}` ({tag}): {item['message']}")
    return lines


def render_repo_guard_markdown(
    rg_info: dict[str, Any],
    *,
    heading: str = "### Static analysis & value stream (repo-guard)",
    include_value_stream: bool = True,
) -> str:
    """Render a deterministic Markdown section for a normalized `repo-guard` report."""
    if rg_info.get("status") == "skipped":
        return f"{heading}\n\n- **Status:** SKIPPED ({rg_info.get('reason', 'not executed')})"
    if rg_info.get("error") and "scores" not in rg_info:
        return f"{heading}\n\n- **Status:** FAIL ({rg_info['error']})"

    scores = _as_dict(rg_info.get("scores"))
    counts = _as_dict(rg_info.get("severity_counts"))
    score_line = " | ".join(
        f"{k.capitalize()}: {_fmt_num(scores.get(k))}" for k in SCORE_KEYS if scores.get(k) is not None
    )
    lines = [
        heading,
        "",
        f"- **Release gate:** `{'PASSED' if rg_info.get('passed') else 'FAILED'}`",
        f"- **Scores:** {score_line or 'n/a'}",
        (
            f"- **Findings:** {_to_int(rg_info.get('total_findings'))} "
            f"(critical={_to_int(counts.get('critical'))}, high={_to_int(counts.get('high'))}, "
            f"medium={_to_int(counts.get('medium'))}, low={_to_int(counts.get('low'))}, "
            f"baselined={_to_int(rg_info.get('baselined'))})"
        ),
        *_render_top_findings_lines(list(rg_info.get("top_findings") or ())),
        *repo_guard_gates.render_extra_gates_markdown(rg_info),
    ]
    vs = rg_info.get("value_stream") if include_value_stream else None
    if isinstance(vs, dict) and vs:
        lines.extend(("", *_value_stream_table_lines(vs)))
    return "\n".join(lines)
