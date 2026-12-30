#!/usr/bin/env python3
"""Deterministic contract-first service build state machine (slice A11)."""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from agent_os import (
    coordinator,
    cost_policy,
    holdout,
    parallel_scheduler,
    quota_scheduler,
    run_ledger,
    service_build_gates,
    service_build_prep,
    service_build_runner,
    service_build_sandbox,
    telemetry,
)

load_cards = service_build_prep.load_cards
BuildPlan = service_build_sandbox.BuildPlan
CardBuildOutcome = service_build_sandbox.CardBuildOutcome
BuildRunResult = service_build_sandbox.BuildRunResult

CONTRARIAN_DIRECTIVE = (
    "Retry Attempt 2 (contrarian): your previous approach failed deterministic/review gates. "
    "Abandon the prior approach, diagnose the root cause from the stripped failure digest (read Full log on demand), "
    "and implement a cleanly different solution."
)
CROSS_FAMILY_DIRECTIVE = (
    "Retry Attempt 3 (cross-family escalation): two prior attempts failed. "
    "Inspect the stripped failure digest and full log path independently, verify all contract and test invariants, "
    "and apply a minimal verified fix or return needs_human=true if blocked."
)


class _CardIncompleteError(RuntimeError):
    """Internal signal preventing `parallel_scheduler` from marking non-completed cards done."""

    def __init__(self, outcome: CardBuildOutcome) -> None:
        super().__init__(outcome.error or outcome.status)
        self.outcome = outcome
        self.failure_category = outcome.failure_category or ("quota_pause" if outcome.status == "quota_pause" else "infra")


@dataclass(frozen=True)
class BuildConfig:
    """Configuration for planning and executing contract-first service card builds."""

    cards_dir: Path | str | None = None
    base_branch: str | None = None
    max_parallel: int = parallel_scheduler.DEFAULT_MAX_PARALLEL
    parallel_one: bool = False
    cost_mode: str | None = None
    requested_levers: tuple[str, ...] | None = None
    role: str = "service-coder"
    worktree_base: Path | None = None
    state_root: Path | None = None
    holdout_project_slug: str | None = None
    max_attempts: int = coordinator.DEFAULT_MAX_ATTEMPTS
    timeout_coder_s: int = 600
    timeout_verifier_s: int = 300
    timeout_gates_s: int = 120
    allow_same_family_verifier: bool = False
    allow_single_family_quota: bool = False
    skip_merge: bool = False
    prefix_snapshot_ref: str | None = None
    reverify_fn: Callable[[Path], Any] | None = None
    regenerate_fn: Callable[[Path], Any] | None = None
    gate_hooks: service_build_gates.GateHooks | None = None
    quota_checker: Callable[[str], quota_scheduler.QuotaDecision] | None = None
    mcp_config_path: Path | None = None
    runner: str = "auto"
    unsafe_no_sandbox: bool = False
    allow_unfit: bool = False
    force_reclaim: bool = False
    max_wall_seconds: int | None = None
    max_tokens: int | None = None
    max_budget_usd: float | None = None
    quota_provider: quota_scheduler.QuotaProvider | None = None


@dataclass(frozen=True)
class _PassedAttempt:
    coder_model: str
    verifier_model: str
    gate_res: service_build_gates.GateSuiteResult
    review_res: service_build_gates.ReviewResult
    coder_resp: service_build_runner.RunnerResponse


@dataclass
class _CardLoopState:
    repo_root: Path
    card: parallel_scheduler.CardSpec
    ledger_id: str
    card_text: str
    base_branch: str
    active_levers: tuple[str, ...]
    routing_policy: dict[str, Any]
    context_pack_md: str
    static_sections: dict[str, Any]
    quota_snap: quota_scheduler.QuotaSnapshot | None
    run: dict[str, Any]
    worktree: Path
    log_dir: Path
    holdout_path: Path | None
    prefix_hashes: list[str] = field(default_factory=list)
    last_digest: cost_policy.GateDigest | None = None
    unverified: list[str] = field(default_factory=list)
    budget: service_build_sandbox.RunBudgetTracker | None = None


def build_plan(
    root: Path | str, cards_dir: Path | str | None = None, *, config: BuildConfig | None = None,
) -> BuildPlan:
    """Validate catalog + fit, load cards, compute parallel DAG & critical path, and pre-flight MCP."""
    cfg = config or BuildConfig(cards_dir=cards_dir)
    repo_root = Path(root).resolve()
    folder = service_build_prep.resolve_cards_dir(repo_root, cards_dir or cfg.cards_dir)
    base_branch = service_build_prep.detect_base_branch(repo_root, cfg.base_branch)
    fit_report = service_build_prep.validate_catalog_fit(repo_root)
    cards = load_cards(repo_root, folder)
    completed, resumable, escalated = service_build_prep.partition_ledger_statuses(repo_root, cards)
    eff_par = 1 if cfg.parallel_one else max(1, int(cfg.max_parallel))
    sched = parallel_scheduler.plan_schedule(cards, max_parallel=eff_par, completed_ids=completed)
    warnings = tuple(service_build_runner.check_disabled_mcp_warning(cfg.mcp_config_path))
    return BuildPlan(str(repo_root), str(folder), base_branch, sched, fit_report, warnings, completed, resumable, escalated)


def _prep_quota(family: str, policy: dict[str, Any], cfg: BuildConfig, card: parallel_scheduler.CardSpec) -> quota_scheduler.QuotaDecision:
    if cfg.quota_checker is not None:
        return cfg.quota_checker(family)
    opts = quota_scheduler.QuotaCheckOptions(
        max_parallel=cfg.max_parallel, card_id=card.card_id, role=cfg.role, allow_single_family=cfg.allow_single_family_quota,
    )
    provider = cfg.quota_provider or quota_scheduler.resolve_quota_provider(cfg.runner, max_budget_usd=cfg.max_budget_usd)
    return quota_scheduler.check_quota(family, policy=policy, options=opts, provider=provider)


def _pause_for_quota(
    repo_root: Path, card: parallel_scheduler.CardSpec, reset_at: str | None, cfg: BuildConfig, reason: str,
) -> CardBuildOutcome:
    lid = service_build_prep.ledger_card_id(card)
    existing = run_ledger.load_run(repo_root, lid)
    if existing is None and card.card_path:
        opts = coordinator.ClaimOptions(
            use_worktree=False, worktree_base=cfg.worktree_base, max_attempts=cfg.max_attempts,
            service=card.service, touches=tuple(card.touches),
        )
        existing = coordinator.claim_card(repo_root, card.card_path, cfg.role, opts)
        lid = str(existing["card_id"])
    if existing is not None and existing.get("status") == "in_progress":
        run_ledger.pause_run(repo_root, lid, reset_at, reason=reason)
    return CardBuildOutcome(
        card.card_id, card.service, "quota_pause", attempts=len((existing or {}).get("attempts") or ()),
        worktree_path=(existing or {}).get("worktree_path"), reset_at=reset_at, failure_category="quota_pause", error=reason,
    )


def _claim_or_resume(
    repo_root: Path, card: parallel_scheduler.CardSpec, base_branch: str, cfg: BuildConfig,
) -> tuple[dict[str, Any], Path]:
    lid = service_build_prep.ledger_card_id(card)
    return service_build_sandbox.claim_or_resume_card(repo_root, card, lid, base_branch, cfg)


def _build_escalation_packet(st: _CardLoopState, reason: str) -> dict[str, Any]:
    info = {
        "ledger_id": st.ledger_id, "run": st.run, "worktree": st.worktree,
        "last_digest": st.last_digest, "unverified": st.unverified,
    }
    return service_build_prep.build_escalation_packet(st.repo_root, st.card, info, reason)


def _record_strike(st: _CardLoopState, attempt: int, fail_cat: str, detail: str, usage: dict[str, Any]) -> CardBuildOutcome | None:
    try:
        coordinator.record_attempt(
            st.repo_root, st.ledger_id, f"attempt-{attempt}", "fail", detail,
            metrics=service_build_prep.attempt_metrics(usage, st.active_levers, fail_cat),
        )
        return None
    except coordinator.RetryCapError as exc:
        return CardBuildOutcome(
            st.card.card_id, st.card.service, "escalated", attempts=attempt, needs_human=True,
            worktree_path=str(st.worktree), prefix_hashes=tuple(st.prefix_hashes), failure_category=fail_cat,
            error=str(exc), escalation_packet=_build_escalation_packet(st, str(exc)),
            unverified_surfaces=tuple(sorted(set(st.unverified))),
        )


def _record_usage_metrics(st: _CardLoopState, usage: dict[str, Any], cfg: BuildConfig) -> None:
    if st.budget is not None:
        st.budget.record_usage(usage)
    if cfg.quota_provider is not None and isinstance(usage.get("cost_usd"), (int, float)):
        cfg.quota_provider.record_spend(float(usage["cost_usd"]))


def _invoke_coder_turn(
    st: _CardLoopState, attempt: int, route: quota_scheduler.ModelRoute,
    runner: service_build_runner.BuildRunner, cfg: BuildConfig,
) -> service_build_runner.RunnerResponse:
    dynamic: dict[str, Any] = {"card": st.card_text, "progress": service_build_prep.progress_tail(st.worktree, st.card.service)}
    if gaps := service_build_prep.extract_context_pack_gaps(st.context_pack_md):
        dynamic["context_pack_gaps"] = gaps
    if attempt >= 2 and st.last_digest is not None:
        dynamic["failure_digest"] = st.last_digest
        dynamic["retry_directive"] = CONTRARIAN_DIRECTIVE if attempt == 2 else CROSS_FAMILY_DIRECTIVE
    expected_hash = st.prefix_hashes[0] if st.prefix_hashes else None
    assembled = cost_policy.assemble_prompt(
        st.static_sections, dynamic, expected_prefix_hash=expected_hash, card_id=st.card.card_id, attempt=attempt,
    )
    if expected_hash is not None:
        cost_policy.assert_prefix_stable(expected_hash, assembled.prefix_hash, context=f"{st.card.card_id} attempt {attempt}")
    st.prefix_hashes.append(assembled.prefix_hash)
    req = service_build_runner.RunnerRequest(
        role=cfg.role, agent_name="service-coder", model=route.model, model_family=route.family,
        prompt=assembled.prompt, cwd=st.worktree, log_path=st.log_dir / f"attempt{attempt}_coder.log",
        timeout_s=cfg.timeout_coder_s, attempt=attempt, card_id=st.card.card_id, service=st.card.service, levers=st.active_levers,
    )
    with telemetry.span("invoke_agent", card_id=st.card.card_id, service=st.card.service, attempt=attempt, role=cfg.role, model_family=route.family, levers=list(st.active_levers)) as sp:
        sp.set("gen_ai.request.model", route.model)
        resp = runner.run_coder(req)
        st.unverified.extend(resp.unverified_surfaces)
        _record_usage_metrics(st, resp.usage, cfg)
        sp.update({
            "gen_ai.response.model": resp.usage.get("response_model"),
            "gen_ai.usage.input_tokens": resp.usage.get("input_tokens"),
            "gen_ai.usage.non_cached_input_tokens": resp.usage.get("input_tokens"),
            "gen_ai.usage.cache_read_input_tokens": resp.usage.get("cache_read_tokens"),
            "gen_ai.usage.cache_write_input_tokens": resp.usage.get("cache_write_tokens"),
            "gen_ai.usage.output_tokens": resp.usage.get("output_tokens"),
            "agent_os.initial_context_tokens": resp.usage.get("initial_context_tokens"),
            "agent_os.peak_context_tokens": resp.usage.get("peak_context_tokens"),
        })
        if not resp.ok:
            sp.fail("timeout" if resp.timed_out else "infra", error_type="CoderFailed", message=resp.error)
        return resp


def _finalize_passing_attempt(
    st: _CardLoopState, attempt: int, passed: _PassedAttempt,
    merge_queue: parallel_scheduler.MergeQueue | None, cfg: BuildConfig,
) -> CardBuildOutcome | None:
    dest_rel = f"services/{st.card.service}/tests/acceptance/{st.card.card_id}" if st.card.service else f"tests/acceptance/{st.card.card_id}"
    ho_promote = (st.holdout_path, dest_rel) if (st.holdout_path is not None and st.holdout_path.is_dir()) else None
    out = passed.coder_resp.structured_output or {}
    summary = str(out.get("progress_note") or out.get("summary") or "Completed.")
    merged_sha: str | None = None
    if merge_queue is not None and not cfg.skip_merge:
        base_gctx = service_build_gates.GateContext(
            st.worktree, st.card.card_id, st.card.service, attempt, st.base_branch,
            st.log_dir, st.active_levers, timeout_s=cfg.timeout_gates_s, card_text=st.card_text,
            touches=tuple(st.card.touches), enforce_file_leases=True, unsafe_no_sandbox=cfg.unsafe_no_sandbox,
        )
        reverify = service_build_gates.make_post_rebase_reverify(base_gctx, cfg.gate_hooks)
        mres = service_build_prep.merge_with_progress(
            merge_queue, st.worktree, (st.card.card_id, st.card.service, st.run.get("branch"), summary),
            service_build_gates.append_progress_note, touches=tuple(st.card.touches),
            holdout_promote=ho_promote, reverify_fn=reverify,
        )
        if not mres.merged:
            log_p = st.log_dir / f"attempt{attempt}_merge.log"
            log_p.parent.mkdir(parents=True, exist_ok=True)
            log_p.write_text(f"{mres.reason}: {mres.detail}\n", encoding="utf-8")
            st.last_digest = cost_policy.build_gate_digest("merge_queue", log_p, f"{mres.reason}\n{mres.detail}")
            fail_cat = mres.failure_category or ("test_fail" if mres.reason == "gate_failed" else "infra")
            return _record_strike(st, attempt, fail_cat, st.last_digest.summary_text, passed.coder_resp.usage)
        merged_sha = mres.merged_sha
    else:
        if ho_promote is not None:
            holdout.promote_holdout_tests(ho_promote[0], st.worktree, ho_promote[1])
        service_build_gates.append_progress_note(st.worktree, st.card.service, st.card.card_id, summary)
        service_build_prep.commit_worktree_changes(st.worktree, st.card.card_id, st.card.service)
    receipt_path = service_build_gates.write_verification_receipt(
        st.log_dir / "verification-receipt.md", card_id=st.card.card_id, service=st.card.service,
        gate_result=passed.gate_res, review_result=passed.review_res,
        meta={"attempts": attempt, "coder_model": passed.coder_model, "verifier_model": passed.verifier_model, "levers": st.active_levers, "merged_sha": merged_sha},
    )
    coordinator.record_attempt(st.repo_root, st.ledger_id, f"attempt-{attempt}", "pass", "", metrics=service_build_prep.attempt_metrics(passed.coder_resp.usage, st.active_levers))
    coordinator.complete_run(st.repo_root, st.ledger_id, receipt_path, clean_wt=not cfg.skip_merge)
    return CardBuildOutcome(
        st.card.card_id, st.card.service, "completed", attempts=attempt, worktree_path=str(st.worktree),
        receipt_path=str(receipt_path), merged_sha=merged_sha, prefix_hashes=tuple(st.prefix_hashes),
        unverified_surfaces=tuple(sorted(set(st.unverified))),
    )


def _coder_needs_human(resp: service_build_runner.RunnerResponse) -> bool:
    out = resp.structured_output or {}
    return bool(out.get("needs_human")) or str(out.get("status") or "").lower() == "needs_human"


def _handle_coder_failure(st: _CardLoopState, attempt: int, c_resp: service_build_runner.RunnerResponse) -> CardBuildOutcome | None:
    if _coder_needs_human(c_resp):
        msg = str((c_resp.structured_output or {}).get("summary") or "coder requested human input")
        service_build_prep.escalate_run_in_ledger(st.repo_root, st.ledger_id, msg)
        return CardBuildOutcome(
            st.card.card_id, st.card.service, "escalated", attempts=attempt, needs_human=True,
            worktree_path=str(st.worktree), prefix_hashes=tuple(st.prefix_hashes), error=msg,
            escalation_packet=_build_escalation_packet(st, msg),
        )
    log_p = st.log_dir / f"attempt{attempt}_coder_err.log"
    log_p.parent.mkdir(parents=True, exist_ok=True)
    log_p.write_text(f"{c_resp.error}\n{c_resp.raw_stderr}\n", encoding="utf-8")
    st.last_digest = cost_policy.build_gate_digest("coder", log_p, c_resp.error or c_resp.raw_stderr)
    return _record_strike(st, attempt, "timeout" if c_resp.timed_out else "infra", st.last_digest.summary_text, c_resp.usage)


def _refresh_quota_snap(st: _CardLoopState, cfg: BuildConfig) -> quota_scheduler.QuotaDecision:
    prim_fam = str(st.routing_policy["roles"]["service-coder"]["primary"]["family"])
    q_dec = _prep_quota(prim_fam, st.routing_policy, cfg, st.card)
    if q_dec.snapshot is not None:
        st.quota_snap = q_dec.snapshot
    return q_dec


def _budget_escalate(st: _CardLoopState, attempt: int, reason: str) -> CardBuildOutcome:
    service_build_prep.escalate_run_in_ledger(st.repo_root, st.ledger_id, reason)
    return CardBuildOutcome(
        st.card.card_id, st.card.service, "escalated", attempts=attempt, needs_human=True,
        worktree_path=str(st.worktree), prefix_hashes=tuple(st.prefix_hashes), failure_category="budget_exceeded",
        error=reason, escalation_packet=_build_escalation_packet(st, reason),
        unverified_surfaces=tuple(sorted(set(st.unverified))),
    )


def _run_gates_and_review(
    st: _CardLoopState, attempt: int, coder_route: quota_scheduler.ModelRoute,
    c_resp: service_build_runner.RunnerResponse, runner: service_build_runner.BuildRunner, cfg: BuildConfig,
) -> tuple[_PassedAttempt | None, CardBuildOutcome | None]:
    g_ctx = service_build_gates.GateContext(
        st.worktree, st.card.card_id, st.card.service, attempt, st.base_branch,
        st.log_dir, st.active_levers, timeout_s=cfg.timeout_gates_s, card_text=st.card_text,
        touches=tuple(st.card.touches), enforce_file_leases=True,
        coder_transcript_path=c_resp.transcript_path, unsafe_no_sandbox=cfg.unsafe_no_sandbox,
    )
    gate_res = service_build_gates.run_deterministic_gates(g_ctx, hooks=cfg.gate_hooks)
    st.unverified.extend(gate_res.unverified_surfaces)
    if not gate_res.passed:
        st.last_digest = gate_res.digests[0] if gate_res.digests else None
        msg = st.last_digest.summary_text if st.last_digest else "gate failed"
        return None, _record_strike(st, attempt, gate_res.failure_category or "test_fail", msg, c_resp.usage)
    _refresh_quota_snap(st, cfg)
    v_route = quota_scheduler.route_model(
        "service-verifier", coder_family=coder_route.family, snapshot=st.quota_snap,
        policy=st.routing_policy, allow_same_family_fallback=cfg.allow_same_family_verifier,
    )
    if v_route.blocked:
        v_reset = service_build_prep.family_reset_at(st.quota_snap, v_route.family)
        return None, _pause_for_quota(st.repo_root, st.card, v_reset, cfg, v_route.reason or "verifier_quota_exhausted")
    r_ctx = service_build_gates.ReviewContext(
        st.worktree, st.repo_root, st.card.card_id, st.card.service, attempt, st.base_branch,
        st.card_text, st.context_pack_md, gate_res, v_route.model, v_route.family,
        st.log_dir, st.active_levers, st.holdout_path, cfg.timeout_verifier_s, cfg.timeout_gates_s,
        unsafe_no_sandbox=cfg.unsafe_no_sandbox,
    )
    rev_res = service_build_gates.run_review_stage(r_ctx, runner)
    st.unverified.extend(rev_res.unverified_surfaces)
    _record_usage_metrics(st, rev_res.verifier_usage, cfg)
    if not rev_res.passed:
        st.last_digest = rev_res.failure_digest
        msg = st.last_digest.summary_text if st.last_digest else "review failed"
        return None, _record_strike(st, attempt, rev_res.failure_category or "verifier_reject", msg, c_resp.usage)
    return _PassedAttempt(coder_route.model, v_route.model, gate_res, rev_res, c_resp), None


def _run_one_attempt(
    st: _CardLoopState, attempt: int, runner: service_build_runner.BuildRunner,
    merge_queue: parallel_scheduler.MergeQueue | None, cfg: BuildConfig,
) -> CardBuildOutcome | None:
    if st.budget is not None and (b_err := st.budget.exceeded_reason()):
        return _budget_escalate(st, attempt - 1, b_err)
    if attempt > 1:
        q_dec = _refresh_quota_snap(st, cfg)
        if q_dec.action == "pause":
            return _pause_for_quota(st.repo_root, st.card, q_dec.reset_at, cfg, q_dec.reason)
    c_route = quota_scheduler.route_model("service-coder", attempt=attempt, snapshot=st.quota_snap, policy=st.routing_policy)
    if c_route.blocked or (attempt >= 3 and c_route.cross_family_unavailable):
        alt_fam = str((st.routing_policy["roles"]["service-coder"].get("attempt_3_fallback") or {}).get("family") or c_route.family)
        reset_at = service_build_prep.family_reset_at(st.quota_snap, alt_fam) or service_build_prep.family_reset_at(st.quota_snap, c_route.family)
        return _pause_for_quota(st.repo_root, st.card, reset_at, cfg, c_route.reason or "quota_exhausted")
    if attempt > 1:
        service_build_prep.reset_worktree_for_retry(st.repo_root, st.worktree, st.base_branch, st.run)
    with telemetry.span("build.attempt", card_id=st.card.card_id, service=st.card.service, attempt=attempt, role=cfg.role, model_family=c_route.family, levers=list(st.active_levers)):
        c_resp = _invoke_coder_turn(st, attempt, c_route, runner, cfg)
        if st.budget is not None and (b_err := st.budget.exceeded_reason()):
            return _budget_escalate(st, attempt, b_err)
        if _coder_needs_human(c_resp) or not c_resp.ok:
            return _handle_coder_failure(st, attempt, c_resp)
        passed, stop_out = _run_gates_and_review(st, attempt, c_route, c_resp, runner, cfg)
        if passed is None:
            return stop_out
        return _finalize_passing_attempt(st, attempt, passed, merge_queue, cfg)


def _init_loop_state(
    repo_root: Path, card: parallel_scheduler.CardSpec, base_branch: str, levers: tuple[str, ...],
    cfg: BuildConfig, budget: service_build_sandbox.RunBudgetTracker | None = None,
) -> tuple[_CardLoopState | None, CardBuildOutcome | None]:
    r_policy = quota_scheduler.load_routing_policy(repo_root=repo_root)
    prim_fam = str(r_policy["roles"]["service-coder"]["primary"]["family"])
    snap_ref = cfg.prefix_snapshot_ref or (service_build_prep.git(repo_root, "rev-parse", f"refs/heads/{base_branch}").stdout.strip() or base_branch)
    pack_md, static_sec, q_dec = service_build_prep.run_concurrent_prep(
        repo_root, card, snap_ref, lambda: _prep_quota(prim_fam, r_policy, cfg, card),
    )
    if q_dec.action == "pause":
        return None, _pause_for_quota(repo_root, card, q_dec.reset_at, cfg, q_dec.reason)
    run, wt = _claim_or_resume(repo_root, card, base_branch, cfg)
    cpath = Path(str(card.card_path)) if card.card_path else None
    card_text = cpath.read_text(encoding="utf-8") if cpath and cpath.is_file() else f"# {card.card_id}\n"
    slug = cfg.holdout_project_slug or run_ledger.sanitize_id(repo_root.name)
    ho_dir = holdout.holdout_dir(cfg.state_root, slug, card.card_id)
    log_dir = run_ledger.runs_dir(repo_root) / "logs" / run_ledger.sanitize_id(card.card_id)
    st = _CardLoopState(
        repo_root, card, str(run["card_id"]), card_text, base_branch, levers, r_policy, pack_md, static_sec, q_dec.snapshot,
        run, wt, log_dir, ho_dir if ho_dir.is_dir() else None,
        last_digest=service_build_prep.rehydrate_last_digest(run, log_dir), budget=budget,
    )
    return st, None


def _existing_terminal_outcome(
    existing: dict[str, Any] | None, card: parallel_scheduler.CardSpec,
) -> CardBuildOutcome | None:
    if existing is None:
        return None
    st_val, attempts = existing.get("status"), len(existing.get("attempts") or ())
    if st_val == "completed":
        return CardBuildOutcome(card.card_id, card.service, "completed", attempts=attempts, receipt_path=existing.get("receipt_path"))
    if st_val == "escalated":
        msg = str(existing.get("escalation_reason") or "card already escalated; human intervention required")
        return CardBuildOutcome(card.card_id, card.service, "escalated", attempts=attempts, needs_human=True, worktree_path=existing.get("worktree_path"), error=msg)
    return None


def _enforce_fit_report(plan: BuildPlan, cfg: BuildConfig) -> None:
    if plan.fit_report is not None and not plan.fit_report.passed and not cfg.allow_unfit:
        raise ValueError(
            f"context-fit gate is {plan.fit_report.status} (RED); split oversized services/contracts or pass --allow-unfit to override"
        )


def run_card_lifecycle(
    root: Path | str, card: parallel_scheduler.CardSpec, runner: service_build_runner.BuildRunner,
    *, config: BuildConfig | None = None, merge_queue: parallel_scheduler.MergeQueue | None = None,
    budget_tracker: service_build_sandbox.RunBudgetTracker | None = None,
) -> CardBuildOutcome:
    """Execute the full deterministic per-card build loop with 3-strike diversified ladder."""
    cfg, repo_root = config or BuildConfig(), Path(root).resolve()
    base_branch = service_build_prep.detect_base_branch(repo_root, cfg.base_branch)
    levers = service_build_prep.resolve_active_levers(repo_root, card.card_id, cfg.requested_levers, cfg.cost_mode)
    existing = run_ledger.load_run(repo_root, service_build_prep.ledger_card_id(card))
    if (terminal := _existing_terminal_outcome(existing, card)) is not None:
        return terminal
    eff_budget = budget_tracker or (
        service_build_sandbox.RunBudgetTracker(cfg.max_wall_seconds, cfg.max_tokens)
        if (cfg.max_wall_seconds is not None or cfg.max_tokens is not None) else None
    )
    if eff_budget is not None and (b_err := eff_budget.exceeded_reason()):
        return CardBuildOutcome(card.card_id, card.service, "escalated", needs_human=True, failure_category="budget_exceeded", error=b_err)
    with telemetry.span("build.card", card_id=card.card_id, service=card.service, levers=list(levers)):
        st, early = _init_loop_state(repo_root, card, base_branch, levers, cfg, budget=eff_budget)
        if st is None:
            assert early is not None
            return early
        prior_fails = sum(1 for a in st.run.get("attempts") or () if a.get("outcome") == "fail")
        for attempt in range(prior_fails + 1, max(1, int(cfg.max_attempts)) + 1):
            if (result := _run_one_attempt(st, attempt, runner, merge_queue, cfg)) is not None:
                return result
        return CardBuildOutcome(
            card.card_id, card.service, "escalated", attempts=cfg.max_attempts, needs_human=True,
            worktree_path=str(st.worktree), prefix_hashes=tuple(st.prefix_hashes),
            escalation_packet=_build_escalation_packet(st, "exhausted attempts"),
        )


def _derive_run_status(paused: tuple[str, ...], escalated: tuple[str, ...], failed: tuple[str, ...]) -> str:
    return "quota_pause" if paused else ("escalated" if escalated else ("failed" if failed else "completed"))


def _make_build_run_result(
    outcomes: dict[str, CardBuildOutcome], sched_res: parallel_scheduler.ScheduleRunResult, warnings: tuple[str, ...],
) -> BuildRunResult:
    by_status = lambda s: tuple(sorted(cid for cid, o in outcomes.items() if o.status == s))
    completed, escalated, paused = by_status("completed"), by_status("escalated"), tuple(sorted({*by_status("quota_pause"), *sched_res.paused}))
    failed = tuple(sorted({*by_status("failed"), *(c for c in sched_res.failed if c not in escalated and c not in paused)}))
    blocked = tuple(sorted(sched_res.blocked))
    needs_human = bool(escalated) or any(o.needs_human for o in outcomes.values())
    return BuildRunResult(_derive_run_status(paused, escalated, failed), completed, escalated, paused, failed, blocked, needs_human, outcomes, sched_res, warnings)


def run_build(
    root: Path | str,
    cards_dir: Path | str | None = None,
    *,
    runner: service_build_runner.BuildRunner | None = None,
    config: BuildConfig | None = None,
) -> BuildRunResult:
    """Dispatch ready cards in parallel via `parallel_scheduler` (or sequentially with `parallel_one`)."""
    cfg = config or BuildConfig(cards_dir=cards_dir)
    repo_root = Path(root).resolve()
    service_build_prep.resolve_active_levers(repo_root, None, cfg.requested_levers, cfg.cost_mode)
    eff_runner = runner or service_build_runner.resolve_runner(cfg.runner, unsafe_no_sandbox=cfg.unsafe_no_sandbox, max_budget_usd=cfg.max_budget_usd)
    q_provider = cfg.quota_provider or quota_scheduler.resolve_quota_provider(cfg.runner, max_budget_usd=cfg.max_budget_usd)
    budget = service_build_sandbox.RunBudgetTracker(cfg.max_wall_seconds, cfg.max_tokens) if (cfg.max_wall_seconds is not None or cfg.max_tokens is not None) else None
    with telemetry.span("build.run") as sp:
        plan = build_plan(repo_root, cards_dir or cfg.cards_dir, config=cfg)
        _enforce_fit_report(plan, cfg)
        eff_cfg = replace(cfg, base_branch=plan.base_branch, quota_provider=q_provider)
        mqueue = None if cfg.skip_merge else parallel_scheduler.MergeQueue(
            repo_root, base_branch=plan.base_branch, reverify_fn=cfg.reverify_fn, regenerate_fn=cfg.regenerate_fn,
        )
        outcomes: dict[str, CardBuildOutcome] = {}
        lock = threading.Lock()

        def _worker(card: parallel_scheduler.CardSpec) -> CardBuildOutcome:
            out = run_card_lifecycle(repo_root, card, eff_runner, config=eff_cfg, merge_queue=mqueue, budget_tracker=budget)
            with lock:
                outcomes[card.card_id] = out
            if out.status != "completed":
                raise _CardIncompleteError(out)
            return out

        r_policy = quota_scheduler.load_routing_policy(repo_root=repo_root)
        prim_fam = str(r_policy["roles"]["service-coder"]["primary"]["family"])
        eff_par = 1 if cfg.parallel_one else max(1, int(cfg.max_parallel))
        q_opts = quota_scheduler.QuotaCheckOptions(max_parallel=eff_par, role=cfg.role, allow_single_family=cfg.allow_single_family_quota)
        sched_quota = (lambda: cfg.quota_checker(prim_fam)) if cfg.quota_checker is not None else (lambda: quota_scheduler.check_quota(prim_fam, policy=r_policy, options=q_opts, provider=q_provider))
        sched_res = parallel_scheduler.run_schedule(
            list(plan.schedule.cards.values()), _worker, max_parallel=eff_par,
            quota_fn=sched_quota, completed_ids=plan.completed_ids,
        )
        res = _make_build_run_result(outcomes, sched_res, plan.warnings)
        sp.update({"agent_os.completed_cards": len(res.completed), "agent_os.paused_cards": len(res.paused), "agent_os.escalated_cards": len(res.escalated)})
        return res


def _pick_next_card(repo_root: Path, cards_dir: Path | str | None, plan: BuildPlan) -> parallel_scheduler.CardSpec | None:
    esc = set(plan.escalated_ids)
    ready = [cid for cid in (plan.schedule.waves[0] if plan.schedule.waves else ()) if cid not in esc]
    target_id = plan.resumable_ids[0] if plan.resumable_ids else (ready[0] if ready else (plan.escalated_ids[0] if plan.escalated_ids else None))
    if target_id is None:
        return None
    if target_id in plan.schedule.cards:
        return plan.schedule.cards[target_id]
    return next((c for c in load_cards(repo_root, cards_dir) if c.card_id == target_id), None)


def run_next(
    root: Path | str,
    cards_dir: Path | str | None = None,
    *,
    runner: service_build_runner.BuildRunner | None = None,
    config: BuildConfig | None = None,
) -> CardBuildOutcome | None:
    """Resume any active/paused card from local-disk ledger, else run the next ready card."""
    cfg = config or BuildConfig(cards_dir=cards_dir)
    repo_root = Path(root).resolve()
    plan = build_plan(repo_root, cards_dir or cfg.cards_dir, config=cfg)
    _enforce_fit_report(plan, cfg)
    card = _pick_next_card(repo_root, cards_dir or cfg.cards_dir, plan)
    if card is None:
        return None
    mqueue = None if cfg.skip_merge else parallel_scheduler.MergeQueue(
        repo_root, base_branch=plan.base_branch, reverify_fn=cfg.reverify_fn, regenerate_fn=cfg.regenerate_fn,
    )
    q_provider = cfg.quota_provider or quota_scheduler.resolve_quota_provider(cfg.runner, max_budget_usd=cfg.max_budget_usd)
    eff_cfg = replace(cfg, base_branch=plan.base_branch, quota_provider=q_provider)
    eff_runner = runner or service_build_runner.resolve_runner(cfg.runner, unsafe_no_sandbox=cfg.unsafe_no_sandbox, max_budget_usd=cfg.max_budget_usd)
    return run_card_lifecycle(repo_root, card, eff_runner, config=eff_cfg, merge_queue=mqueue)


def main(argv: Sequence[str] | None = None, *, runner: service_build_runner.BuildRunner | None = None) -> int:
    """CLI entrypoint delegating to `service_build_cli.main`."""
    from agent_os import service_build_cli

    return service_build_cli.main(argv, runner=runner)
