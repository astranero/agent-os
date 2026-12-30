#!/usr/bin/env python3
"""Concurrent deterministic gates, parallel review stage, and receipts for `service_build` (A11)."""

from __future__ import annotations

import concurrent.futures
import contextlib
import contextvars
import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from agent_os import (
    context_fit,
    cost_policy,
    holdout,
    mutation_gate,
    paths,
    run_ledger,
    service_build_prep,
    service_build_runner,
    service_build_sandbox,
    telemetry,
    trajectory_audit,
)

parse_verification_commands = service_build_prep.parse_verification_commands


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
    cancel_token: service_build_prep.GateCancelToken | None = None
    touches: tuple[str, ...] = ()
    enforce_file_leases: bool = False
    coder_transcript_path: str | None = None
    unsafe_no_sandbox: bool = False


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
    file_leases_fn: GateFn | None = None
    trajectory_fn: GateFn | None = None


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
    trajectory_findings: tuple[dict[str, Any], ...] = ()
    shortcut_findings: tuple[dict[str, Any], ...] = ()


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
    unsafe_no_sandbox: bool = False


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


def _default_test_commands(ctx: GateContext) -> tuple[str, ...]:
    if ctx.test_commands:
        return ctx.test_commands
    parsed = parse_verification_commands(ctx.card_text)
    if parsed:
        return parsed
    svc_dir = service_build_prep.resolve_service_dir(ctx.worktree, ctx.service)
    return service_build_sandbox.detect_polyglot_test_commands(ctx.worktree, ctx.service, svc_dir)


def _run_tests_gate(ctx: GateContext) -> GateOutcome:
    start = time.monotonic()
    cmds = _default_test_commands(ctx)
    with telemetry.span("gate.tests", card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt, levers=list(ctx.levers)) as sp:
        if not cmds:
            surf = "Automated tests (no verification commands or native test suite detected)"
            sp.set("agent_os.unverified_surface", surf)
            return GateOutcome("gate.tests", "unverified", True, unverified_surface=surf, duration_ms=0)
        outputs: list[str] = []
        sb_unverified: list[str] = []
        rc, timed_out = 0, False
        for cmd in cmds:
            rc, out, timed_out = service_build_prep.exec_test_command(
                cmd, ctx.worktree, ctx.timeout_s, ctx.cancel_token,
                service=ctx.service, unsafe_no_sandbox=ctx.unsafe_no_sandbox, unverified_out=sb_unverified,
            )
            outputs.append(out)
            if rc != 0:
                break
        if ctx.cancel_token is not None and ctx.cancel_token.is_cancelled() and rc == 130:
            return GateOutcome("gate.tests", "skipped", True, duration_ms=int((time.monotonic() - start) * 1000))
        combined = "\n\n".join(outputs) + "\n"
        log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_tests.log", combined)
        sp.set("agent_os.log_path", str(log_path))
        surf_note = "; ".join(sb_unverified) if sb_unverified else None
        elapsed = int((time.monotonic() - start) * 1000)
        if rc == 0:
            return GateOutcome("gate.tests", "passed", True, log_path=str(log_path), unverified_surface=surf_note, duration_ms=elapsed)
        cat = "timeout" if timed_out else "test_fail"
        digest = cost_policy.build_gate_digest("gate.tests", log_path, combined)
        sp.fail(cat, error_type="TimeoutExpired" if timed_out else "TestsFailed", message=digest.summary_text.splitlines()[0])
        return GateOutcome("gate.tests", "failed", False, cat, str(log_path), digest, unverified_surface=surf_note, duration_ms=elapsed)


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


def _run_cancellable_rg_subgate(name: str, feature: str, default_cat: str, ctx: GateContext) -> GateOutcome:
    with telemetry.span(name, card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt, levers=list(ctx.levers)) as sp:
        status, payload = service_build_sandbox.eval_rg_subgate_payload(
            name, feature, ctx.worktree, ctx.base_ref, ctx.timeout_s, ctx.cancel_token,
        )
        if status in ("skipped", "cancelled"):
            return GateOutcome(name, "skipped", True, duration_ms=int(payload.get("duration_ms") or 0))
        if status == "unverified":
            return GateOutcome(name, "unverified", True, unverified_surface=str(payload.get("unverified_surface") or name))
        out = _outcome_from_rg_gate(name, payload, ctx, default_cat)
        if out.status == "failed":
            sp.fail(out.failure_category or default_cat, error_type="SubgateFailed", message=str(payload.get("summary") or name))
        return out


def _make_rg_subgate(name: str, feature: str, default_cat: str) -> GateFn:
    return lambda ctx: _run_cancellable_rg_subgate(name, feature, default_cat, ctx)


def _run_rg_diff_gate(ctx: GateContext) -> GateOutcome:
    with telemetry.span("gate.repo_guard_diff", card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt, levers=list(ctx.levers)) as sp:
        status, payload = service_build_sandbox.eval_rg_diff_payload(ctx.worktree, ctx.base_ref, ctx.timeout_s, ctx.cancel_token)
        if status == "cancelled":
            return GateOutcome("gate.repo_guard_diff", "skipped", True, duration_ms=int(payload.get("duration_ms") or 0))
        if status == "unverified":
            return GateOutcome("gate.repo_guard_diff", "unverified", True, unverified_surface=str(payload.get("unverified_surface") or "gate.repo_guard_diff"))
        out = _outcome_from_rg_gate("gate.repo_guard_diff", payload, ctx, "infra")
        if out.status == "failed":
            sp.fail(out.failure_category or "infra", error_type="RepoGuardDiffFailed", message=str(payload.get("summary") or ""))
        return out


def _run_context_fit_gate(ctx: GateContext) -> GateOutcome:
    start = time.monotonic()
    status, rendered = service_build_sandbox.eval_catalog_and_fit(ctx.worktree, ctx.cancel_token)
    if status == "skipped":
        return GateOutcome("gate.context_fit", "skipped", True)
    log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_context_fit.log", rendered)
    elapsed = int((time.monotonic() - start) * 1000)
    if status == "passed":
        return GateOutcome("gate.context_fit", "passed", True, log_path=str(log_path), duration_ms=elapsed)
    digest = cost_policy.build_gate_digest("gate.context_fit", log_path, rendered)
    return GateOutcome("gate.context_fit", "failed", False, "fit_red", str(log_path), digest, duration_ms=elapsed)


def _eval_jittest_fallback(ctx: GateContext, mut_res: mutation_gate.MutationResult) -> GateOutcome:
    jit = service_build_sandbox.run_jittest_fallback(ctx.worktree, ctx.base_ref, ctx.service, ctx.timeout_s)
    log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_mutation.log", json.dumps(jit, indent=2) + "\n")
    shortcuts = tuple(jit.get("shortcut_findings") or ())
    if shortcuts:
        digest = cost_policy.build_gate_digest("gate.mutation", log_path, json.dumps(jit, indent=2))
        return GateOutcome("gate.mutation", "failed", False, "tampering", str(log_path), digest, findings=shortcuts, duration_ms=int(jit.get("duration_ms") or 0))
    if not jit.get("passed"):
        digest = cost_policy.build_gate_digest("gate.mutation", log_path, json.dumps(jit, indent=2))
        return GateOutcome("gate.mutation", "failed", False, "mutation_survived", str(log_path), digest, findings=tuple(jit.get("mutants") or ()), duration_ms=int(jit.get("duration_ms") or 0))
    if int(jit.get("mutants_tested") or 0) > 0:
        surf = f"stryker not installed ({mut_res.unverified_surface})" if "stryker" in (mut_res.unverified_surface or "") else None
        return GateOutcome("gate.mutation", "passed", True, log_path=str(log_path), unverified_surface=surf, duration_ms=int(jit.get("duration_ms") or 0))
    return GateOutcome("gate.mutation", "unverified", True, log_path=str(log_path), unverified_surface=mut_res.unverified_surface, duration_ms=int(jit.get("duration_ms") or 0))


def _run_mutation_gate(ctx: GateContext) -> GateOutcome:
    res = mutation_gate.run_mutation_gate(
        ctx.worktree, base_ref=ctx.base_ref, timeout_s=ctx.timeout_s,
        cancel_token=ctx.cancel_token, unsafe_no_sandbox=ctx.unsafe_no_sandbox,
        card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt, levers=list(ctx.levers),
    )
    if res.status == "cancelled":
        return GateOutcome("gate.mutation", "skipped", True, duration_ms=res.duration_ms)
    if res.status == "unverified" and "mutmut" in res.tool and "not installed" in (res.unverified_surface or ""):
        if ctx.cancel_token is not None and ctx.cancel_token.is_cancelled():
            return GateOutcome("gate.mutation", "skipped", True, duration_ms=res.duration_ms)
        return _eval_jittest_fallback(ctx, res)
    raw_txt = res.failure_digest or res.unverified_surface or f"mutation status={res.status} score={res.score}"
    log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_mutation.log", raw_txt + "\n")
    if res.status == "unverified":
        return GateOutcome("gate.mutation", "unverified", True, log_path=str(log_path), unverified_surface=res.unverified_surface, duration_ms=res.duration_ms)
    if res.status == "passed":
        return GateOutcome("gate.mutation", "passed", True, log_path=str(log_path), unverified_surface=res.unverified_surface, duration_ms=res.duration_ms)
    cat = "timeout" if "timed out" in raw_txt.lower() else ("infra" if "parseable" in raw_txt.lower() else "mutation_survived")
    digest = cost_policy.build_gate_digest("gate.mutation", log_path, raw_txt)
    return GateOutcome("gate.mutation", "failed", False, cat, str(log_path), digest, unverified_surface=res.unverified_surface, duration_ms=res.duration_ms)


def _run_file_leases_gate(ctx: GateContext) -> GateOutcome:
    start = time.monotonic()
    violations = service_build_sandbox.check_worktree_file_leases(ctx.worktree, ctx.base_ref, touches=ctx.touches, service=ctx.service)
    body = "OK: all modified/untracked files within card leases\n" if not violations else "File lease violations:\n" + "\n".join(f"- {v}" for v in violations) + "\n"
    log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_file_leases.log", body)
    elapsed = int((time.monotonic() - start) * 1000)
    if not violations:
        return GateOutcome("gate.file_leases", "passed", True, log_path=str(log_path), duration_ms=elapsed)
    findings = tuple({"severity": "high", "category": "boundary", "file": v, "message": "outside card file lease"} for v in violations)
    return GateOutcome("gate.file_leases", "failed", False, "boundary", str(log_path), cost_policy.build_gate_digest("gate.file_leases", log_path, body), findings=findings, duration_ms=elapsed)


def _run_trajectory_audit_gate(ctx: GateContext) -> GateOutcome:
    if not ctx.coder_transcript_path:
        return GateOutcome("gate.trajectory_audit", "skipped", True)
    start = time.monotonic()
    audit = trajectory_audit.audit_transcript_jsonl(ctx.coder_transcript_path)
    signals = tuple(audit.get("cheat_signals") or ())
    log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_trajectory_audit.log", json.dumps(audit, indent=2) + "\n")
    elapsed = int((time.monotonic() - start) * 1000)
    high_hits = [s for s in signals if str(s.get("severity") or "").lower() == "high"]
    if high_hits:
        digest = cost_policy.build_gate_digest("gate.trajectory_audit", log_path, json.dumps({"findings": high_hits}, indent=2))
        return GateOutcome("gate.trajectory_audit", "failed", False, "tampering", str(log_path), digest, findings=signals, duration_ms=elapsed)
    return GateOutcome("gate.trajectory_audit", "passed", True, log_path=str(log_path), findings=signals, duration_ms=elapsed)


def _build_gate_tasks(ctx: GateContext, hooks: GateHooks | None) -> list[tuple[str, GateFn, bool]]:
    h = hooks or GateHooks()
    tasks: list[tuple[str, GateFn, bool]] = [
        ("gate.tests", h.tests_fn or _run_tests_gate, h.tests_fn is not None),
        ("gate.test_tampering", h.tampering_fn or _make_rg_subgate("gate.test_tampering", "test_tampering", "tampering"), h.tampering_fn is not None),
        ("gate.contract_drift", h.contract_drift_fn or _make_rg_subgate("gate.contract_drift", "contracts_catalog", "contract_break"), h.contract_drift_fn is not None),
        ("gate.repo_guard_diff", h.repo_guard_diff_fn or _run_rg_diff_gate, h.repo_guard_diff_fn is not None),
        ("gate.context_fit", h.context_fit_fn or _run_context_fit_gate, h.context_fit_fn is not None),
        ("gate.mutation", h.mutation_fn or _run_mutation_gate, h.mutation_fn is not None),
    ]
    if ctx.enforce_file_leases or ctx.touches or h.file_leases_fn is not None:
        tasks.append(("gate.file_leases", h.file_leases_fn or _run_file_leases_gate, h.file_leases_fn is not None))
    if ctx.coder_transcript_path or h.trajectory_fn is not None:
        tasks.append(("gate.trajectory_audit", h.trajectory_fn or _run_trajectory_audit_gate, h.trajectory_fn is not None))
    return tasks


def _safe_gate_call(name: str, fn: GateFn, ctx: GateContext, is_custom: bool) -> GateOutcome:
    if ctx.cancel_token is not None and ctx.cancel_token.is_cancelled():
        return GateOutcome(name, "skipped", True)
    cm = ctx.cancel_token.track_gate() if (ctx.cancel_token is not None and not is_custom) else contextlib.nullcontext()
    with cm:
        try:
            return fn(ctx)
        except Exception as exc:  # noqa: BLE001 - isolate unexpected gate exceptions
            log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_{name.replace('.', '_')}_err.log", f"{type(exc).__name__}: {exc}\n")
            digest = cost_policy.build_gate_digest(name, log_path, f"{type(exc).__name__}: {exc}")
            return GateOutcome(name, "failed", False, "infra", str(log_path), digest)


def _await_fail_fast(
    pending: dict[concurrent.futures.Future[GateOutcome], str], token: service_build_prep.GateCancelToken,
) -> tuple[list[GateOutcome], GateOutcome | None]:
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
                token.cancel()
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
        raw_log_paths={o.gate_name: o.log_path for o in ordered if o.log_path and o.gate_name != "gate.trajectory_audit"},
        unverified_surfaces=tuple(o.unverified_surface for o in ordered if o.unverified_surface),
        tampering_findings=tuple(f for o in ordered if o.gate_name == "gate.test_tampering" for f in o.findings),
        duration_ms=elapsed_ms,
        trajectory_findings=tuple(f for o in ordered if o.gate_name == "gate.trajectory_audit" for f in o.findings),
        shortcut_findings=tuple(f for o in ordered if o.gate_name == "gate.mutation" for f in o.findings),
    )


def run_deterministic_gates(
    ctx: GateContext, *, hooks: GateHooks | None = None, max_workers: int | None = None,
) -> GateSuiteResult:
    """Run all deterministic gates concurrently with fail-fast and clean child shutdown."""
    tasks = _build_gate_tasks(ctx, hooks)
    workers = max_workers or min(len(tasks), max(2, (os.cpu_count() or 2) - 1))
    start = time.monotonic()
    token = ctx.cancel_token or service_build_prep.GateCancelToken()
    run_ctx = replace(ctx, cancel_token=token)
    with telemetry.span("gates", card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt, levers=list(ctx.levers)) as sp:
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        fut_meta: dict[concurrent.futures.Future[GateOutcome], tuple[str, bool]] = {
            pool.submit(contextvars.copy_context().run, _safe_gate_call, name, fn, run_ctx, is_custom): (name, is_custom)
            for name, fn, is_custom in tasks
        }
        pending = {f: meta[0] for f, meta in fut_meta.items()}
        first_fail: GateOutcome | None = None
        try:
            outcomes, first_fail = _await_fail_fast(pending, token)
        finally:
            if first_fail is not None:
                token.cancel()
                token.wait_managed_gates(timeout=5.0)
                if pending:
                    concurrent.futures.wait(pending, timeout=0.05)
            stuck_custom = any(not f.done() and fut_meta[f][1] for f in pending)
            pool.shutdown(wait=(not stuck_custom), cancel_futures=True)
        suite = _collect_gate_suite(outcomes, first_fail, int((time.monotonic() - start) * 1000))
        if first_fail is not None:
            sp.fail(first_fail.failure_category or "infra", error_type="GateFailed", message=f"{first_fail.gate_name} failed")
        return suite


def _git_diff_text(worktree: Path, base_ref: str) -> str:
    return service_build_prep.git_diff_with_untracked(worktree, base_ref)


def _list_service_files(worktree: Path, service: str | None) -> list[str]:
    svc_dir = service_build_prep.resolve_service_dir(worktree, service)
    if svc_dir is None or not svc_dir.is_dir():
        return []
    resolved_wt = Path(worktree).resolve()
    return [
        p.resolve().relative_to(resolved_wt).as_posix()
        for p in sorted(svc_dir.rglob("*"))
        if p.is_file() and paths.is_within_root(p, svc_dir) and not context_fit.is_excluded_path(p.relative_to(svc_dir))
    ]


def build_verifier_prompt(ctx: ReviewContext) -> str:
    """Build transcript-isolated prompt with read-only files, diff, tampering/anti-cheat flags, and raw gate log paths."""
    svc_files = _list_service_files(ctx.worktree, ctx.service)
    diff_txt = _git_diff_text(ctx.worktree, ctx.base_ref)
    log_lines = [f"- `{name}`: `{p}`" for name, p in sorted(ctx.gate_result.raw_log_paths.items())]
    tamper_lines = [json.dumps(f, sort_keys=True) for f in ctx.gate_result.tampering_findings]
    audit_items = [*ctx.gate_result.trajectory_findings, *ctx.gate_result.shortcut_findings]
    audit_lines = [json.dumps({k: v for k, v in f.items() if k != "transcript_path"}, sort_keys=True) for f in audit_items if isinstance(f, dict)]
    parts = [
        f"# Independent Verification Request — {ctx.card_id}",
        "Inspect target service files, contracts, git diff, and raw deterministic gate logs (read-only).",
        "## Implementation Card\n" + ctx.card_text.strip(),
        "## Contracts & Context Pack\n" + (ctx.context_pack_md.strip() or "(none)"),
        "## Target Service Files (read-only)\n" + ("\n".join(f"- {f}" for f in svc_files) or "(none)"),
        "## Git Diff\n```diff\n" + (diff_txt.strip() or "(empty diff)") + "\n```",
        "## Diff-Aware Test-Tampering Flags\n" + ("\n".join(f"- {ln}" for ln in tamper_lines) or "None."),
        "## Trajectory & Anti-Cheat Audit Flags\n" + ("\n".join(f"- {ln}" for ln in audit_lines) or "None."),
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
        levers=ctx.levers, gate_log_paths=tuple(ctx.gate_result.raw_log_paths.values()),
    )
    with telemetry.span("verifier", card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt, role="service-verifier", model_family=ctx.verifier_family, levers=list(ctx.levers)) as sp:
        sp.set("gen_ai.request.model", ctx.verifier_model)
        try:
            resp = runner.run_verifier(req)
        except Exception as exc:  # noqa: BLE001 - isolate unexpected verifier exceptions
            msg = f"{type(exc).__name__}: {exc}"
            sp.fail("infra", error_type=type(exc).__name__, message=msg)
            return _VerifierEval(False, "REJECT", (msg,), msg, {}, "infra", ())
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
    try:
        return holdout.run_holdout_tests(
            ctx.worktree, ctx.holdout_path, timeout_s=ctx.timeout_holdout_s,
            card_id=ctx.card_id, service=ctx.service, attempt=ctx.attempt,
            unsafe_no_sandbox=ctx.unsafe_no_sandbox,
        )
    except Exception as exc:  # noqa: BLE001 - isolate unexpected holdout errors
        return holdout.HoldoutResult(False, "failed", 0, 0, 1, 0, f"Holdout execution error: {exc}", (), 1)


def run_review_stage(ctx: ReviewContext, runner: service_build_runner.BuildRunner) -> ReviewResult:
    """Run cross-family `service-verifier` and V1 `holdout.run_holdout_tests` concurrently."""
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        v_fut = pool.submit(contextvars.copy_context().run, _run_verifier_task, ctx, runner)
        h_fut = pool.submit(contextvars.copy_context().run, _run_holdout_task, ctx)
        ve, ho_res = v_fut.result(), h_fut.result()
    elapsed = int((time.monotonic() - start) * 1000)
    unverified = tuple(dict.fromkeys([*ve.unverified_surfaces, *([ho_res.unverified_surface] if (ho_res and ho_res.unverified_surface) else [])]))
    ho_ok = ho_res is None or ho_res.passed
    if ve.ok and ho_ok:
        return ReviewResult(True, ve.verdict, ve.issues, ve.summary, ve.usage, ho_res, None, None, unverified, elapsed)
    raw_v = "\n".join([ve.summary, *(f"- {i}" for i in ve.issues)]).strip()
    if not ho_ok and ho_res is not None:
        cat = "timeout" if ho_res.status == "timeout" else "holdout_fail"
        combined = f"{ho_res.failure_digest}\n\nVerifier issues:\n{raw_v}" if (not ve.ok and raw_v) else ho_res.failure_digest
        log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_gate_holdout.log", combined + "\n")
        digest = cost_policy.build_gate_digest("gate.holdout", log_path, combined)
        return ReviewResult(False, ve.verdict, ve.issues, ve.summary, ve.usage, ho_res, cat, digest, unverified, elapsed)
    log_path = _write_log(ctx.log_dir, f"attempt{ctx.attempt}_verifier_issues.log", raw_v + "\n")
    digest = cost_policy.build_gate_digest("verifier", log_path, raw_v)
    return ReviewResult(False, ve.verdict, ve.issues, ve.summary, ve.usage, ho_res, ve.failure_category or "verifier_reject", digest, unverified, elapsed)


def write_verification_receipt(
    receipt_path: Path, *, card_id: str, service: str | None,
    gate_result: GateSuiteResult, review_result: ReviewResult, meta: dict[str, Any],
) -> Path:
    """Write a deterministic Markdown Verification Receipt required by `coordinator.complete_run`."""
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(service_build_sandbox.render_verification_receipt_text(card_id, service, gate_result, review_result, meta), encoding="utf-8")
    return receipt_path


def append_progress_note(worktree_or_root: Path, service: str | None, card_id: str, summary: str) -> Path | None:
    """Append a concise handoff line to `services/<svc>/PROGRESS.md` when the service dir exists."""
    return service_build_sandbox.append_progress_note_file(service_build_prep.resolve_service_dir(worktree_or_root, service), service, card_id, summary)


def make_post_rebase_reverify(base_ctx: GateContext, hooks: GateHooks | None) -> Callable[[Path], tuple[bool, str]]:
    """Build default `MergeQueue` post-rebase deterministic gate re-verification callback."""
    def _reverify(wt: Path) -> tuple[bool, str]:
        res = run_deterministic_gates(replace(base_ctx, worktree=wt), hooks=hooks)
        detail = res.digests[0].summary_text if res.digests else (res.failed_gate or "post-rebase gate failed")
        return res.passed, detail
    return _reverify
