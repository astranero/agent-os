#!/usr/bin/env python3
"""Concurrent deterministic gates, parallel review stage, and receipts for `service_build` (A11)."""

from __future__ import annotations

import concurrent.futures
import contextvars
import json
import os
import re
import shlex
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_os import (
    context_fit,
    cost_policy,
    holdout,
    mutation_gate,
    paths,
    repo_guard_bridge,
    run_ledger,
    service_build_runner,
    telemetry,
    validate_card,
)

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_FORBIDDEN_SHELL_TOKENS = frozenset({"|", ";", "||", ">", ">>", "<", "<<", "&"})
_FENCE_BLOCK_RE = re.compile(r"```[^\n]*\n(.*?)```", re.DOTALL)


@dataclass(frozen=True)
class GateContext:
    """Immutable inputs shared across all concurrent deterministic gates for one attempt."""

    worktree: Path
    card_id: str
    service: str | None
    attempt: int
    base_ref: str
    log_dir: Path
    levers: tuple[str, ...] = ()
    test_commands: tuple[str, ...] = ()
    timeout_s: int = 120
    card_text: str = ""


@dataclass(frozen=True)
class GateOutcome:
    """Structured result of one deterministic gate execution."""

    gate_name: str
    status: str  # passed | failed | unverified | skipped
    passed: bool
    failure_category: str | None = None
    log_path: str = ""
    digest: cost_policy.GateDigest | None = None
    unverified_surface: str | None = None
    findings: tuple[dict[str, Any], ...] = ()
    duration_ms: int = 0


GateFn = Callable[[GateContext], GateOutcome]


@dataclass(frozen=True)
class GateHooks:
    """Optional injectable overrides for each deterministic gate (tests / custom runners)."""

    tests_fn: GateFn | None = None
    tampering_fn: GateFn | None = None
    contract_drift_fn: GateFn | None = None
    repo_guard_diff_fn: GateFn | None = None
    context_fit_fn: GateFn | None = None
    mutation_fn: GateFn | None = None


@dataclass(frozen=True)
class GateSuiteResult:
    """Aggregated outcome of running all deterministic gates concurrently with fail-fast."""

    passed: bool
    failed_gate: str | None
    failure_category: str | None
    outcomes: tuple[GateOutcome, ...]
    digests: tuple[cost_policy.GateDigest, ...]
    raw_log_paths: dict[str, str]
    unverified_surfaces: tuple[str, ...]
    tampering_findings: tuple[dict[str, Any], ...]
    duration_ms: int


@dataclass(frozen=True)
class ReviewContext:
    """Inputs for the concurrent cross-family verifier + V1 holdout review stage."""

    worktree: Path
    repo_root: Path
    card_id: str
    service: str | None
    attempt: int
    base_ref: str
    card_text: str
    context_pack_md: str
    gate_result: GateSuiteResult
    verifier_model: str
    verifier_family: str
    log_dir: Path
    levers: tuple[str, ...] = ()
    holdout_path: Path | None = None
    timeout_verifier_s: int = 300
    timeout_holdout_s: int = 120


@dataclass(frozen=True)
class ReviewResult:
    """Combined verdict of parallel cross-family verifier and hidden V1 holdout tests."""

    passed: bool
    verifier_verdict: str
    verifier_issues: tuple[str, ...]
    verifier_summary: str
    verifier_usage: dict[str, Any]
    holdout_result: holdout.HoldoutResult | None
    failure_category: str | None
    failure_digest: cost_policy.GateDigest | None
    unverified_surfaces: tuple[str, ...]
    duration_ms: int


def _write_log(log_dir: Path, filename: str, content: str) -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    target = log_dir / filename
    target.write_text(content, encoding="utf-8")
    return target


def parse_verification_commands(card_text: str) -> tuple[str, ...]:
    """Extract executable lines from `## Verification commands` code fence in a card."""
    _, sections = validate_card.split_sections(card_text or "")
    raw = sections.get("Verification commands", "")
    if not raw.strip():
        return ()
    blocks = _FENCE_BLOCK_RE.findall(raw)
    body = "\n".join(blocks) if blocks else raw
    return tuple(ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#"))


def _split_segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = [[]]
    for tok in tokens:
        if tok in _FORBIDDEN_SHELL_TOKENS or "$(" in tok or "`" in tok:
            raise ValueError(f"unsupported shell operator in verification command: {tok!r}")
        if tok == "&&":
            if segments[-1]:
                segments.append([])
        else:
            segments[-1].append(tok)
    return [seg for seg in segments if seg]


def _parse_segment_env(seg: list[str], cmd_line: str) -> tuple[dict[str, str], list[str]]:
    env_ov: dict[str, str] = {}
    idx = 0
    while idx < len(seg) and _ENV_ASSIGN_RE.match(seg[idx]):
        k, _, v = seg[idx].partition("=")
        env_ov[k] = v
        idx += 1
    argv = seg[idx:]
    if not argv:
        raise ValueError(f"verification command has no executable: {cmd_line!r}")
    return env_ov, argv


def _split_chained_argv(cmd_line: str) -> list[tuple[dict[str, str], list[str]]]:
    tokens = shlex.split(cmd_line)
    return [_parse_segment_env(seg, cmd_line) for seg in _split_segments(tokens)] if tokens else []


def _exec_test_command(cmd_line: str, cwd: Path, timeout_s: int) -> tuple[int, str, bool]:
    try:
        steps = _split_chained_argv(cmd_line)
    except ValueError as exc:
        return 2, str(exc), False
    chunks: list[str] = []
    for env_ov, argv in steps:
        env = telemetry.child_env({**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **env_ov})
        try:
            proc = subprocess.run(argv, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=max(1, timeout_s), check=False)
        except subprocess.TimeoutExpired as exc:
            chunks.append(f"$ {cmd_line}\nTIMEOUT after {timeout_s}s: {exc}")
            return 124, "\n".join(chunks), True
        except OSError as exc:
            chunks.append(f"$ {cmd_line}\nOSERROR: {exc}")
            return 1, "\n".join(chunks), False
        chunks.append(f"$ {' '.join(argv)}\n{proc.stdout}{proc.stderr}".rstrip())
        if proc.returncode != 0:
            return proc.returncode, "\n".join(chunks), False
    return 0, "\n".join(chunks), False


def _default_test_commands(ctx: GateContext) -> tuple[str, ...]:
    if ctx.test_commands:
        return ctx.test_commands
    parsed = parse_verification_commands(ctx.card_text)
    if parsed:
        return parsed
    if ctx.service and (ctx.worktree / "services" / ctx.service / "tests").is_dir():
        return (f"python3 -m unittest discover -s services/{ctx.service}/tests",)
    if (ctx.worktree / "tests").is_dir():
        return ("python3 -m unittest discover -s tests",)
    return ()


def _run_tests_gate(ctx: GateContext) -> GateOutcome:
    start = time.monotonic()
    cmds = _default_test_commands(ctx)
    with telemetry.span("gate.tests", card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt, levers=list(ctx.levers)) as sp:
        if not cmds:
            return GateOutcome("gate.tests", "skipped", True, duration_ms=0)
        outputs: list[str] = []
        rc, timed_out = 0, False
        for cmd in cmds:
            rc, out, timed_out = _exec_test_command(cmd, ctx.worktree, ctx.timeout_s)
            outputs.append(out)
            if rc != 0:
                break
        combined = "\n\n".join(outputs) + "\n"
        log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_tests.log", combined)
        sp.set("agent_os.log_path", str(log_path))
        elapsed = int((time.monotonic() - start) * 1000)
        if rc == 0:
            return GateOutcome("gate.tests", "passed", True, log_path=str(log_path), duration_ms=elapsed)
        cat = "timeout" if timed_out else "test_fail"
        digest = cost_policy.build_gate_digest("gate.tests", log_path, combined)
        sp.fail(cat, error_type="TimeoutExpired" if timed_out else "TestsFailed", message=digest.summary_text.splitlines()[0])
        return GateOutcome("gate.tests", "failed", False, cat, str(log_path), digest, duration_ms=elapsed)


def _outcome_from_rg_gate(name: str, res: dict[str, Any], ctx: GateContext, default_cat: str) -> GateOutcome:
    log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_{name.replace('.', '_')}.log", json.dumps(res, indent=2) + "\n")
    status = str(res.get("status") or "").lower()
    findings = tuple(res.get("findings") or res.get("top_findings") or ())
    elapsed = int(res.get("duration_ms") or 0)
    if status == "skipped":
        return GateOutcome(name, "skipped", True, log_path=str(log_path), duration_ms=elapsed)
    if status == "unverified":
        return GateOutcome(name, "unverified", True, log_path=str(log_path), unverified_surface=str(res.get("unverified_surface") or res.get("summary") or name), duration_ms=elapsed)
    if res.get("passed", status == "pass"):
        return GateOutcome(name, "passed", True, log_path=str(log_path), findings=findings, duration_ms=elapsed)
    cat = str(res.get("failure_category") or default_cat)
    digest = cost_policy.build_gate_digest(name, log_path, json.dumps(res, indent=2))
    return GateOutcome(name, "failed", False, cat, str(log_path), digest, findings=findings, duration_ms=elapsed)


def _make_rg_subgate(name: str, check_fn: Callable[..., dict[str, Any]], default_cat: str) -> GateFn:
    def _runner(ctx: GateContext) -> GateOutcome:
        res = check_fn(
            ctx.worktree, diff_base=ctx.base_ref, timeout_s=ctx.timeout_s,
            card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt,
        )
        return _outcome_from_rg_gate(name, res, ctx, default_cat)
    return _runner


def _run_rg_diff_gate(ctx: GateContext) -> GateOutcome:
    res = repo_guard_bridge.run_repo_guard_check(
        ctx.worktree, diff_range=ctx.base_ref, diff_base=None, include_value_stream=False, timeout_s=ctx.timeout_s,
    )
    return _outcome_from_rg_gate("gate.repo_guard_diff", res, ctx, "infra")


def _run_context_fit_gate(ctx: GateContext) -> GateOutcome:
    if not (ctx.worktree / "catalog-info.yaml").is_file():
        return GateOutcome("gate.context_fit", "skipped", True)
    start = time.monotonic()
    report = context_fit.evaluate_catalog_fit(ctx.worktree)
    rendered = context_fit.render_fit_report(report) + "\n"
    log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_context_fit.log", rendered)
    elapsed = int((time.monotonic() - start) * 1000)
    if report.passed:
        return GateOutcome("gate.context_fit", "passed", True, log_path=str(log_path), duration_ms=elapsed)
    digest = cost_policy.build_gate_digest("gate.context_fit", log_path, rendered)
    return GateOutcome("gate.context_fit", "failed", False, "fit_red", str(log_path), digest, duration_ms=elapsed)


def _run_mutation_gate(ctx: GateContext) -> GateOutcome:
    res = mutation_gate.run_mutation_gate(
        ctx.worktree, base_ref=ctx.base_ref, timeout_s=ctx.timeout_s,
        card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt,
    )
    raw_txt = res.failure_digest or res.unverified_surface or f"mutation status={res.status} score={res.score}"
    log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_mutation.log", raw_txt + "\n")
    if res.status == "unverified":
        return GateOutcome("gate.mutation", "unverified", True, log_path=str(log_path), unverified_surface=res.unverified_surface, duration_ms=res.duration_ms)
    if res.status == "passed":
        return GateOutcome("gate.mutation", "passed", True, log_path=str(log_path), duration_ms=res.duration_ms)
    digest = cost_policy.build_gate_digest("gate.mutation", log_path, raw_txt)
    return GateOutcome("gate.mutation", "failed", False, "mutation_survived", str(log_path), digest, duration_ms=res.duration_ms)


def _build_gate_tasks(hooks: GateHooks | None) -> list[tuple[str, GateFn]]:
    h = hooks or GateHooks()
    return [
        ("gate.tests", h.tests_fn or _run_tests_gate),
        ("gate.test_tampering", h.tampering_fn or _make_rg_subgate("gate.test_tampering", repo_guard_bridge.run_test_tampering_check, "tampering")),
        ("gate.contract_drift", h.contract_drift_fn or _make_rg_subgate("gate.contract_drift", repo_guard_bridge.run_contract_drift_check, "contract_break")),
        ("gate.repo_guard_diff", h.repo_guard_diff_fn or _run_rg_diff_gate),
        ("gate.context_fit", h.context_fit_fn or _run_context_fit_gate),
        ("gate.mutation", h.mutation_fn or _run_mutation_gate),
    ]


def _safe_gate_call(name: str, fn: GateFn, ctx: GateContext) -> GateOutcome:
    try:
        return fn(ctx)
    except Exception as exc:  # noqa: BLE001 - isolate unexpected gate exceptions
        log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_{name.replace('.', '_')}_err.log", f"{type(exc).__name__}: {exc}\n")
        digest = cost_policy.build_gate_digest(name, log_path, f"{type(exc).__name__}: {exc}")
        return GateOutcome(name, "failed", False, "infra", str(log_path), digest)


def _await_fail_fast(pending: dict[concurrent.futures.Future[GateOutcome], str]) -> tuple[list[GateOutcome], GateOutcome | None]:
    outcomes: list[GateOutcome] = []
    first_fail: GateOutcome | None = None
    while pending and first_fail is None:
        done, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
        for fut in done:
            pending.pop(fut, None)
            out = fut.result()
            outcomes.append(out)
            if out.status == "failed" and first_fail is None:
                first_fail = out
                for rem in pending:
                    rem.cancel()
                break
    return outcomes, first_fail


def _collect_gate_suite(outcomes: list[GateOutcome], first_fail: GateOutcome | None, elapsed_ms: int) -> GateSuiteResult:
    ordered = tuple(sorted(outcomes, key=lambda o: o.gate_name))
    return GateSuiteResult(
        passed=first_fail is None,
        failed_gate=first_fail.gate_name if first_fail else None,
        failure_category=first_fail.failure_category if first_fail else None,
        outcomes=ordered,
        digests=tuple(o.digest for o in ordered if o.digest is not None),
        raw_log_paths={o.gate_name: o.log_path for o in ordered if o.log_path},
        unverified_surfaces=tuple(o.unverified_surface for o in ordered if o.unverified_surface),
        tampering_findings=tuple(f for o in ordered if o.gate_name == "gate.test_tampering" for f in o.findings),
        duration_ms=elapsed_ms,
    )


def run_deterministic_gates(
    ctx: GateContext, *, hooks: GateHooks | None = None, max_workers: int | None = None,
) -> GateSuiteResult:
    """Run all 6 deterministic gates concurrently with fail-fast on the first red result."""
    tasks = _build_gate_tasks(hooks)
    workers = max_workers or min(len(tasks), max(2, (os.cpu_count() or 2) - 1))
    start = time.monotonic()
    with telemetry.span("gates", card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt, levers=list(ctx.levers)) as sp:
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        pending = {pool.submit(contextvars.copy_context().run, _safe_gate_call, name, fn, ctx): name for name, fn in tasks}
        first_fail: GateOutcome | None = None
        try:
            outcomes, first_fail = _await_fail_fast(pending)
        finally:
            pool.shutdown(wait=(first_fail is None), cancel_futures=True)
        suite = _collect_gate_suite(outcomes, first_fail, int((time.monotonic() - start) * 1000))
        if first_fail is not None:
            sp.fail(first_fail.failure_category or "infra", error_type="GateFailed", message=f"{first_fail.gate_name} failed")
        return suite


def _git_diff_text(worktree: Path, base_ref: str) -> str:
    proc = subprocess.run(["git", "diff", base_ref, "--no-color"], cwd=str(worktree), capture_output=True, text=True, check=False)
    diff_text = proc.stdout if proc.returncode == 0 else ""
    return diff_text[:24_000] if len(diff_text) > 24_000 else diff_text


def _list_service_files(worktree: Path, service: str | None) -> list[str]:
    if not service:
        return []
    svc_dir = worktree / "services" / service
    if not svc_dir.is_dir():
        return []
    return [
        p.relative_to(worktree).as_posix()
        for p in sorted(svc_dir.rglob("*"))
        if p.is_file() and paths.is_within_root(p, worktree) and not context_fit.is_excluded_path(p.relative_to(svc_dir))
    ]


def build_verifier_prompt(ctx: ReviewContext) -> str:
    """Build transcript-isolated prompt with read-only files, diff, tampering flags, and raw gate log paths."""
    svc_files = _list_service_files(ctx.worktree, ctx.service)
    diff_txt = _git_diff_text(ctx.worktree, ctx.base_ref)
    log_lines = [f"- `{name}`: `{p}`" for name, p in sorted(ctx.gate_result.raw_log_paths.items())]
    tamper_lines = [json.dumps(f, sort_keys=True) for f in ctx.gate_result.tampering_findings]
    parts = [
        f"# Independent Verification Request — {ctx.card_id}",
        "Inspect target service files, contracts, git diff, and raw deterministic gate logs (read-only).",
        "## Implementation Card\n" + ctx.card_text.strip(),
        "## Contracts & Context Pack\n" + (ctx.context_pack_md.strip() or "(none)"),
        "## Target Service Files (read-only)\n" + ("\n".join(f"- {f}" for f in svc_files) or "(none)"),
        "## Git Diff\n```diff\n" + (diff_txt.strip() or "(empty diff)") + "\n```",
        "## Diff-Aware Test-Tampering Flags\n" + ("\n".join(f"- {ln}" for ln in tamper_lines) or "None."),
        "## Raw Deterministic Gate Logs (use read_file on demand)\n" + ("\n".join(log_lines) or "None."),
    ]
    return "\n\n".join(parts) + "\n"


def _extract_verifier_issues(payload: dict[str, Any]) -> tuple[str, ...]:
    raw = list(payload.get("issues") or []) + list(payload.get("findings") or [])
    out: list[str] = []
    for item in raw:
        if isinstance(item, dict):
            loc = f"{item.get('file', '')}:{item.get('line', '')}".strip(":")
            out.append(f"[{item.get('severity', 'HIGH')}] {loc} {item.get('message', '')}".strip())
        elif str(item).strip():
            out.append(str(item).strip())
    return tuple(out)


@dataclass(frozen=True)
class _VerifierEval:
    ok: bool
    verdict: str
    issues: tuple[str, ...]
    summary: str
    usage: dict[str, Any]
    failure_category: str | None
    unverified_surfaces: tuple[str, ...]


def _fail_verifier_eval(
    sp: telemetry.Span, err_meta: tuple[str, str], issues: tuple[str, ...], summary: str,
    resp: service_build_runner.RunnerResponse, unverified: tuple[str, ...] = (),
) -> _VerifierEval:
    cat, err_type = err_meta
    msg = summary or (issues[0] if issues else "verifier rejected")
    sp.fail(cat, error_type=err_type, message=msg)
    return _VerifierEval(False, "REJECT", issues or (msg,), summary, resp.usage, cat, unverified)


def _extract_unverified(out: dict[str, Any]) -> tuple[str, ...]:
    return tuple(s for x in (out.get("unverified_surfaces") or ()) if (s := str(x).strip()))


def _evaluate_verifier_response(sp: telemetry.Span, resp: service_build_runner.RunnerResponse) -> _VerifierEval:
    if not resp.ok or not isinstance(resp.structured_output, dict):
        cat = "timeout" if resp.timed_out else "infra"
        msg = resp.error or "verifier returned invalid output"
        return _fail_verifier_eval(sp, (cat, "VerifierError"), (msg,), msg, resp)
    out = resp.structured_output
    verdict = str(out.get("verdict") or "REJECT").upper()
    issues = _extract_verifier_issues(out)
    tampering = bool(out.get("test_tampering_detected"))
    unverified = _extract_unverified(out)
    summary = str(out.get("summary") or "")
    if verdict != "PASS" or tampering:
        cat = "tampering" if tampering else "verifier_reject"
        return _fail_verifier_eval(sp, (cat, "VerifierRejected"), issues, summary, resp, unverified)
    return _VerifierEval(True, "PASS", issues, summary, resp.usage, None, unverified)


def _run_verifier_task(ctx: ReviewContext, runner: service_build_runner.BuildRunner) -> _VerifierEval:
    req = service_build_runner.RunnerRequest(
        role="service-verifier", agent_name="service-verifier", model=ctx.verifier_model,
        model_family=ctx.verifier_family, prompt=build_verifier_prompt(ctx), cwd=ctx.worktree,
        log_path=ctx.log_dir / f"attempt{ctx.attempt}_verifier.log",
        timeout_s=ctx.timeout_verifier_s, attempt=ctx.attempt, card_id=ctx.card_id, service=ctx.service,
    )
    with telemetry.span("verifier", card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt, role="service-verifier", model_family=ctx.verifier_family, levers=list(ctx.levers)) as sp:
        sp.set("gen_ai.request.model", ctx.verifier_model)
        resp = runner.run_verifier(req)
        sp.update({
            "gen_ai.response.model": resp.usage.get("response_model"),
            "gen_ai.usage.input_tokens": resp.usage.get("input_tokens"),
            "gen_ai.usage.cache_read_input_tokens": resp.usage.get("cache_read_tokens"),
            "gen_ai.usage.output_tokens": resp.usage.get("output_tokens"),
        })
        return _evaluate_verifier_response(sp, resp)


def _run_holdout_task(ctx: ReviewContext) -> holdout.HoldoutResult | None:
    if ctx.holdout_path is None or not Path(ctx.holdout_path).is_dir():
        return None
    return holdout.run_holdout_tests(
        ctx.worktree, ctx.holdout_path, timeout_s=ctx.timeout_holdout_s,
        card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt,
    )


def run_review_stage(ctx: ReviewContext, runner: service_build_runner.BuildRunner) -> ReviewResult:
    """Run cross-family `service-verifier` and V1 `holdout.run_holdout_tests` concurrently."""
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        v_fut = pool.submit(contextvars.copy_context().run, _run_verifier_task, ctx, runner)
        h_fut = pool.submit(contextvars.copy_context().run, _run_holdout_task, ctx)
        ve = v_fut.result()
        ho_res = h_fut.result()
    elapsed = int((time.monotonic() - start) * 1000)
    ho_ok = ho_res is None or ho_res.passed
    if ve.ok and ho_ok:
        return ReviewResult(True, ve.verdict, ve.issues, ve.summary, ve.usage, ho_res, None, None, ve.unverified_surfaces, elapsed)
    if not ho_ok and ho_res is not None:
        cat = "timeout" if ho_res.status == "timeout" else "holdout_fail"
        log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_holdout.log", ho_res.failure_digest + "\n")
        digest = cost_policy.build_gate_digest("gate.holdout", log_path, ho_res.failure_digest)
        return ReviewResult(False, ve.verdict, ve.issues, ve.summary, ve.usage, ho_res, cat, digest, ve.unverified_surfaces, elapsed)
    raw_v = "\n".join([ve.summary, *(f"- {i}" for i in ve.issues)]) + "\n"
    log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_verifier_issues.log", raw_v)
    digest = cost_policy.build_gate_digest("verifier", log_path, raw_v)
    return ReviewResult(False, ve.verdict, ve.issues, ve.summary, ve.usage, ho_res, ve.failure_category or "verifier_reject", digest, ve.unverified_surfaces, elapsed)


def write_verification_receipt(
    receipt_path: Path,
    *,
    card_id: str,
    service: str | None,
    gate_result: GateSuiteResult,
    review_result: ReviewResult,
    meta: dict[str, Any],
) -> Path:
    """Write a deterministic Markdown Verification Receipt required by `coordinator.complete_run`."""
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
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
    receipt_path.write_text("\n".join(lines), encoding="utf-8")
    return receipt_path


def append_progress_note(worktree_or_root: Path, service: str | None, card_id: str, summary: str) -> Path | None:
    """Append a concise handoff line to `services/<svc>/PROGRESS.md` when the service dir exists."""
    if not service:
        return None
    svc_dir = Path(worktree_or_root) / "services" / service
    if not svc_dir.is_dir():
        return None
    progress = svc_dir / "PROGRESS.md"
    clean_summary = " ".join(summary.strip().split())[:240] or "Completed card."
    entry = f"- [{run_ledger.utc_now()}] `{card_id}`: {clean_summary}\n"
    if progress.is_file():
        existing = progress.read_text(encoding="utf-8")
        sep = "" if (not existing or existing.endswith("\n")) else "\n"
        progress.write_text(existing + sep + entry, encoding="utf-8")
    else:
        progress.write_text(f"# {service} Progress\n\n{entry}", encoding="utf-8")
    return progress
