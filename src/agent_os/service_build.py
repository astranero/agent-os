#!/usr/bin/env python3
"""Deterministic contract-first service build state machine (slice A11)."""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field, replace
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
    telemetry,
)

load_cards = service_build_prep.load_cards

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
    return quota_scheduler.check_quota(family, policy=policy, options=opts)


def _ensure_worktree(repo_root: Path, run: dict[str, Any], base_branch: str, cfg: BuildConfig) -> Path:
    wt_val = run.get("worktree_path")
    if isinstance(wt_val, str) and wt_val and Path(wt_val).is_dir():
        run_ledger.write_run_pointer(repo_root, run)
        return Path(wt_val)
    branch = str(run.get("branch") or f"card/{run['card_id']}")
    wt = coordinator.create_worktree(repo_root, branch, base_ref=base_branch, worktree_base=cfg.worktree_base)
    run["worktree_path"] = str(wt)
    run_ledger.save_run(repo_root, run)
    run_ledger.write_run_pointer(repo_root, run)
    return wt


def _pause_for_quota(
    repo_root: Path, card: parallel_scheduler.CardSpec, reset_at: str | None, cfg: BuildConfig, reason: str,
) -> CardBuildOutcome:
    lid = service_build_prep.ledger_card_id(card)
    existing = run_ledger.load_run(repo_root, lid)
    if existing is None and card.card_path:
        opts = coordinator.ClaimOptions(use_worktree=False, worktree_base=cfg.worktree_base, max_attempts=cfg.max_attempts)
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
    existing = run_ledger.load_run(repo_root, lid)
    if existing is not None and existing.get("status") == "quota_pause":
        run = run_ledger.resume_run(repo_root, lid)
        return run, _ensure_worktree(repo_root, run, base_branch, cfg)
    if existing is not None and existing.get("status") == "in_progress":
        run = coordinator.record_heartbeat(repo_root, lid, note="resumed by service_build")
        return run, _ensure_worktree(repo_root, run, base_branch, cfg)
    if not card.card_path:
        raise coordinator.CoordinatorError(f"card '{card.card_id}' has no card_path on disk")
    opts = coordinator.ClaimOptions(
        use_worktree=True, base_ref=base_branch, worktree_base=cfg.worktree_base, max_attempts=cfg.max_attempts,
    )
    run = coordinator.claim_card(repo_root, card.card_path, cfg.role, opts)
    return run, Path(str(run["worktree_path"]))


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


def _invoke_coder_turn(
    st: _CardLoopState, attempt: int, route: quota_scheduler.ModelRoute,
    runner: service_build_runner.BuildRunner, cfg: BuildConfig,
) -> service_build_runner.RunnerResponse:
    dynamic: dict[str, Any] = {"card": st.card_text, "progress": service_build_prep.progress_tail(st.worktree, st.card.service)}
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
        )
        reverify = service_build_gates.make_post_rebase_reverify(base_gctx, cfg.gate_hooks)
        mres = service_build_prep.merge_with_progress(
            merge_queue, st.worktree, (st.card.card_id, st.card.service, st.run.get("branch"), summary),
            service_build_gates.append_progress_note, holdout_promote=ho_promote, reverify_fn=reverify,
        )
        if not mres.merged:
            log_p = st.log_dir / f"attempt{attempt}_merge.log"
            log_p.parent.mkdir(parents=True, exist_ok=True)
            log_p.write_text(f"{mres.reason}: {mres.detail}\n", encoding="utf-8")
            st.last_digest = cost_policy.build_gate_digest("merge_queue", log_p, f"{mres.reason}\n{mres.detail}")
            return _record_strike(st, attempt, "test_fail" if mres.reason == "gate_failed" else "infra", st.last_digest.summary_text, passed.coder_resp.usage)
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
    coordinator.complete_run(st.repo_root, st.ledger_id, receipt_path)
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


def _run_gates_and_review(
    st: _CardLoopState, attempt: int, coder_route: quota_scheduler.ModelRoute,
    c_resp: service_build_runner.RunnerResponse, runner: service_build_runner.BuildRunner, cfg: BuildConfig,
) -> tuple[_PassedAttempt | None, CardBuildOutcome | None]:
    g_ctx = service_build_gates.GateContext(
        st.worktree, st.card.card_id, st.card.service, attempt, st.base_branch,
        st.log_dir, st.active_levers, timeout_s=cfg.timeout_gates_s, card_text=st.card_text,
    )
    gate_res = service_build_gates.run_deterministic_gates(g_ctx, hooks=cfg.gate_hooks)
    st.unverified.extend(gate_res.unverified_surfaces)
    if not gate_res.passed:
        st.last_digest = gate_res.digests[0] if gate_res.digests else None
        msg = st.last_digest.summary_text if st.last_digest else "gate failed"
        return None, _record_strike(st, attempt, gate_res.failure_category or "test_fail", msg, c_resp.usage)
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
    )
    rev_res = service_build_gates.run_review_stage(r_ctx, runner)
    st.unverified.extend(rev_res.unverified_surfaces)
    if not rev_res.passed:
        st.last_digest = rev_res.failure_digest
        msg = st.last_digest.summary_text if st.last_digest else "review failed"
        return None, _record_strike(st, attempt, rev_res.failure_category or "verifier_reject", msg, c_resp.usage)
    return _PassedAttempt(coder_route.model, v_route.model, gate_res, rev_res, c_resp), None


def _run_one_attempt(
    st: _CardLoopState, attempt: int, runner: service_build_runner.BuildRunner,
    merge_queue: parallel_scheduler.MergeQueue | None, cfg: BuildConfig,
) -> CardBuildOutcome | None:
    c_route = quota_scheduler.route_model("service-coder", attempt=attempt, snapshot=st.quota_snap, policy=st.routing_policy)
    if attempt >= 3 and (c_route.blocked or c_route.cross_family_unavailable):
        alt_fam = str((st.routing_policy["roles"]["service-coder"].get("attempt_3_fallback") or {}).get("family") or c_route.family)
        reset_at = service_build_prep.family_reset_at(st.quota_snap, alt_fam) or service_build_prep.family_reset_at(st.quota_snap, c_route.family)
        return _pause_for_quota(st.repo_root, st.card, reset_at, cfg, c_route.reason or "cross_family_unavailable")
    if attempt > 1:
        service_build_prep.reset_worktree_for_retry(st.repo_root, st.worktree, st.base_branch, st.run)
    with telemetry.span("build.attempt", card_id=st.card.card_id, service=st.card.service, attempt=attempt, role=cfg.role, model_family=c_route.family, levers=list(st.active_levers)):
        c_resp = _invoke_coder_turn(st, attempt, c_route, runner, cfg)
        if _coder_needs_human(c_resp) or not c_resp.ok:
            return _handle_coder_failure(st, attempt, c_resp)
        passed, stop_out = _run_gates_and_review(st, attempt, c_route, c_resp, runner, cfg)
        if passed is None:
            return stop_out
        return _finalize_passing_attempt(st, attempt, passed, merge_queue, cfg)


def _init_loop_state(
    repo_root: Path, card: parallel_scheduler.CardSpec, base_branch: str, levers: tuple[str, ...], cfg: BuildConfig,
) -> tuple[_CardLoopState | None, CardBuildOutcome | None]:
    r_policy = quota_scheduler.load_routing_policy(repo_root=repo_root)
    prim_fam = str(r_policy["roles"]["service-coder"]["primary"]["family"])
    pack_md, static_sec, q_dec = service_build_prep.run_concurrent_prep(
        repo_root, card, cfg.prefix_snapshot_ref or base_branch, lambda: _prep_quota(prim_fam, r_policy, cfg, card),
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
        last_digest=service_build_prep.rehydrate_last_digest(run, log_dir),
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


def run_card_lifecycle(
    root: Path | str, card: parallel_scheduler.CardSpec, runner: service_build_runner.BuildRunner,
    *, config: BuildConfig | None = None, merge_queue: parallel_scheduler.MergeQueue | None = None,
) -> CardBuildOutcome:
    """Execute the full deterministic per-card build loop with 3-strike diversified ladder."""
    cfg, repo_root = config or BuildConfig(), Path(root).resolve()
    base_branch = service_build_prep.detect_base_branch(repo_root, cfg.base_branch)
    levers = service_build_prep.resolve_active_levers(repo_root, card.card_id, cfg.requested_levers, cfg.cost_mode)
    existing = run_ledger.load_run(repo_root, service_build_prep.ledger_card_id(card))
    if (terminal := _existing_terminal_outcome(existing, card)) is not None:
        return terminal
    with telemetry.span("build.card", card_id=card.card_id, service=card.service, levers=list(levers)):
        st, early = _init_loop_state(repo_root, card, base_branch, levers, cfg)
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
    eff_runner = runner or service_build_runner.AgyHeadlessRunner()
    with telemetry.span("build.run") as sp:
        plan = build_plan(repo_root, cards_dir or cfg.cards_dir, config=cfg)
        start_sha = service_build_prep.git(repo_root, "rev-parse", f"refs/heads/{plan.base_branch}").stdout.strip() or plan.base_branch
        eff_cfg = replace(cfg, base_branch=plan.base_branch, prefix_snapshot_ref=cfg.prefix_snapshot_ref or start_sha)
        mqueue = None if cfg.skip_merge else parallel_scheduler.MergeQueue(
            repo_root, base_branch=plan.base_branch, reverify_fn=cfg.reverify_fn, regenerate_fn=cfg.regenerate_fn,
        )
        outcomes: dict[str, CardBuildOutcome] = {}
        lock = threading.Lock()

        def _worker(card: parallel_scheduler.CardSpec) -> CardBuildOutcome:
            out = run_card_lifecycle(repo_root, card, eff_runner, config=eff_cfg, merge_queue=mqueue)
            with lock:
                outcomes[card.card_id] = out
            if out.status != "completed":
                raise _CardIncompleteError(out)
            return out

        r_policy = quota_scheduler.load_routing_policy(repo_root=repo_root)
        prim_fam = str(r_policy["roles"]["service-coder"]["primary"]["family"])
        eff_par = 1 if cfg.parallel_one else max(1, int(cfg.max_parallel))
        q_opts = quota_scheduler.QuotaCheckOptions(max_parallel=eff_par, role=cfg.role, allow_single_family=cfg.allow_single_family_quota)
        sched_quota = (lambda: cfg.quota_checker(prim_fam)) if cfg.quota_checker is not None else (lambda: quota_scheduler.check_quota(prim_fam, policy=r_policy, options=q_opts))
        sched_res = parallel_scheduler.run_schedule(list(plan.schedule.cards.values()), _worker, max_parallel=eff_par, quota_fn=sched_quota)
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
    card = _pick_next_card(repo_root, cards_dir or cfg.cards_dir, plan)
    if card is None:
        return None
    mqueue = None if cfg.skip_merge else parallel_scheduler.MergeQueue(
        repo_root, base_branch=plan.base_branch, reverify_fn=cfg.reverify_fn, regenerate_fn=cfg.regenerate_fn,
    )
    eff_cfg = replace(cfg, base_branch=plan.base_branch)
    return run_card_lifecycle(repo_root, card, runner or service_build_runner.AgyHeadlessRunner(), config=eff_cfg, merge_queue=mqueue)


def main(argv: Sequence[str] | None = None, *, runner: service_build_runner.BuildRunner | None = None) -> int:
    """CLI entrypoint delegating to `service_build_cli.main`."""
    from agent_os import service_build_cli

    return service_build_cli.main(argv, runner=runner)
