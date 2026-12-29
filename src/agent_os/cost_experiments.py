"""Tier-2 cost-lever paired experiment harness, holdback, and kill switch (slice C2)."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path
from typing import Any

from agent_os import bench, cost_policy, run_ledger, telemetry

Z_95_ONE_SIDED = 1.6448536269514722
STRIKE_TOLERANCE = 0.05


class ExperimentPolicyError(cost_policy.CostPolicyError):
    """Raised when a Tier-2 lever promotion or activation violates cost policy or input rules."""


@dataclass(frozen=True)
class PairedObservation:
    """One paired on/off benchmark observation for a single card."""

    card_id: str
    off_pass: bool
    on_pass: bool
    off_strikes: float
    on_strikes: float
    off_tokens: int
    on_tokens: int


@dataclass(frozen=True)
class PairedEvaluation:
    """Statistical non-inferiority summary for a paired Tier-2 lever experiment."""

    lever_name: str
    n: int
    p_off: float
    p_on: float
    drop_pp: float
    upper_drop_pp: float
    mcnemar_p: float
    discordant_off_only: int
    discordant_on_only: int
    mean_strikes_off: float
    mean_strikes_on: float
    mean_tokens_off: float
    mean_tokens_on: float
    token_savings_pct: float
    margin_pp: float
    min_pairs: int
    sufficient_n: bool
    non_inferior: bool
    strikes_ok: bool
    eligible: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PromotionConfig:
    """Configuration options for Tier-2 lever promotion and activation."""

    margin_pp: float = 2.0
    min_pairs: int = 30
    holdback_rate: float = 0.10
    seed: str = "default"
    policy: Mapping[str, Any] | None = None
    mode: str | None = None
    state_root: Path | str | None = None

    @classmethod
    def merge(cls, base: PromotionConfig | None, overrides: Mapping[str, Any]) -> PromotionConfig:
        target = base if base is not None else cls()
        if not overrides:
            return target
        allowed = frozenset(f.name for f in fields(cls))
        for key in overrides:
            if key not in allowed:
                raise TypeError(f"unexpected keyword argument: {key!r}")
        return replace(target, **overrides)


@dataclass(frozen=True)
class PromotionRecord:
    """Persisted promotion state for one Tier-2 cost lever."""

    lever_name: str
    status: str  # promoted | rejected | killed
    promoted: bool
    active: bool
    holdback_rate: float
    seed: str
    margin_pp: float
    min_pairs: int
    evaluation: dict[str, Any]
    reasons: tuple[str, ...] = ()
    promoted_at: str | None = None
    killed_at: str | None = None
    kill_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class LiveOutcome:
    """One live production outcome tagged with holdback (control) vs lever (treatment)."""

    card_id: str
    is_holdback: bool
    passed: bool


@dataclass(frozen=True)
class KillSwitchResult:
    """Result of evaluating live holdback vs treatment outcomes for a promoted lever."""

    lever_name: str
    triggered: bool
    n_control: int
    k_control: int
    control_pass_rate: float
    n_treatment: int
    k_treatment: int
    treatment_pass_rate: float
    p_value: float
    alpha: float
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def experiments_dir(state_root: Path | str | None = None) -> Path:
    """Return local-disk experiment state directory (`run_ledger.state_dir() / 'experiments'`)."""
    base = Path(state_root).expanduser().resolve() if state_root is not None else run_ledger.state_dir()
    return base / "experiments"


def _promotion_path(lever_name: str, state_root: Path | str | None = None) -> Path:
    return experiments_dir(state_root) / f"{run_ledger.sanitize_id(lever_name)}.json"


def _log_choose(n: int, k: int) -> float:
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def mcnemar_exact_p(off_only: int, on_only: int) -> float:
    """Compute exact two-sided McNemar binomial p-value from discordant counts `(b, c)`."""
    if off_only < 0 or on_only < 0:
        raise ExperimentPolicyError("discordant counts must be non-negative")
    m = off_only + on_only
    if m == 0:
        return 1.0
    k = min(off_only, on_only)
    log_half = m * math.log(0.5)
    tail = sum(math.exp(_log_choose(m, i) + log_half) for i in range(k + 1))
    return min(1.0, 2.0 * tail)


def newcombe_upper_drop_pp(
    both_pass: int, off_only: int, on_only: int, both_fail: int, z: float = Z_95_ONE_SIDED
) -> float:
    """Compute Newcombe Method 10 one-sided 95% upper confidence bound on `(p_off - p_on)` in pp."""
    n = both_pass + off_only + on_only + both_fail
    if n <= 0:
        return 100.0
    n_off = both_pass + off_only
    n_on = both_pass + on_only
    p_off, p_on = n_off / n, n_on / n
    _, u_off = bench.wilson_ci(n_off, n, z=z)
    l_on, _ = bench.wilson_ci(n_on, n, z=z)
    denom = n_off * (on_only + both_fail) * n_on * (off_only + both_fail)
    if denom > 0:
        num = both_pass * both_fail - off_only * on_only
        phi = (max(num - n / 2.0, 0.0) if num > 0 else float(num)) / math.sqrt(denom)
    else:
        phi = 0.0
    d1, d2 = u_off - p_off, p_on - l_on
    delta_u = math.sqrt(max(0.0, d1 * d1 - 2.0 * phi * d1 * d2 + d2 * d2))
    return min(100.0, max(-100.0, ((p_off - p_on) + delta_u) * 100.0))


def fisher_exact_greater_p(k_ctrl: int, n_ctrl: int, k_treat: int, n_treat: int) -> float:
    """Compute exact one-sided Fisher p-value for H1: `p_ctrl > p_treat`."""
    if n_ctrl <= 0 or n_treat <= 0:
        return 1.0
    total_n = n_ctrl + n_treat
    total_k = k_ctrl + k_treat
    log_denom = _log_choose(total_n, n_ctrl)
    hi = min(n_ctrl, total_k)
    lo = max(k_ctrl, total_k - n_treat)
    prob = 0.0
    for x in range(lo, hi + 1):
        prob += math.exp(_log_choose(total_k, x) + _log_choose(total_n - total_k, n_ctrl - x) - log_denom)
    return min(1.0, max(0.0, prob))


def _coerce_pair(item: Any) -> PairedObservation:
    if isinstance(item, PairedObservation):
        obs = item
    elif isinstance(item, Mapping):
        obs = PairedObservation(
            str(item["card_id"]), bool(item["off_pass"]), bool(item["on_pass"]),
            float(item["off_strikes"]), float(item["on_strikes"]), int(item["off_tokens"]), int(item["on_tokens"]),
        )
    elif isinstance(item, Sequence) and not isinstance(item, (str, bytes, bytearray)) and len(item) == 7:
        obs = PairedObservation(
            str(item[0]), bool(item[1]), bool(item[2]),
            float(item[3]), float(item[4]), int(item[5]), int(item[6]),
        )
    else:
        raise ExperimentPolicyError(f"invalid paired observation: {item!r}")
    if not obs.card_id.strip() or obs.off_strikes < 0 or obs.on_strikes < 0 or obs.off_tokens < 0 or obs.on_tokens < 0:
        raise ExperimentPolicyError(f"invalid values in paired observation '{obs.card_id}'")
    return obs


def _validate_eval_args(margin_pp: float, min_pairs: int) -> None:
    if margin_pp < 0.0:
        raise ExperimentPolicyError("margin_pp must be >= 0")
    if min_pairs < 1:
        raise ExperimentPolicyError("min_pairs must be >= 1")


def _eligibility_reasons(
    n: int, min_pairs: int, upper_drop_pp: float, margin_pp: float, mean_s_off: float, mean_s_on: float
) -> tuple[bool, bool, bool, tuple[str, ...]]:
    sufficient_n = n >= min_pairs
    non_inferior = n > 0 and upper_drop_pp <= margin_pp
    strikes_ok = n > 0 and mean_s_on <= mean_s_off + STRIKE_TOLERANCE
    reasons: list[str] = []
    if not sufficient_n:
        reasons.append(f"insufficient paired sample size: n={n} < {min_pairs}")
    if not non_inferior:
        reasons.append(f"upper 95% drop bound {upper_drop_pp:.2f}pp exceeds margin {margin_pp:.2f}pp")
    if not strikes_ok:
        reasons.append(f"mean strikes increased from {mean_s_off:.3f} to {mean_s_on:.3f} (> +{STRIKE_TOLERANCE})")
    return sufficient_n, non_inferior, strikes_ok, tuple(reasons)


def _summarize_pairs(obs: Sequence[PairedObservation]) -> tuple[int, int, int, int, float, float, float, float]:
    both_pass = off_only = on_only = both_fail = 0
    s_off = s_on = 0.0
    t_off = t_on = 0
    for o in obs:
        both_pass += int(o.off_pass and o.on_pass)
        off_only += int(o.off_pass and not o.on_pass)
        on_only += int(not o.off_pass and o.on_pass)
        both_fail += int(not o.off_pass and not o.on_pass)
        s_off += o.off_strikes
        s_on += o.on_strikes
        t_off += o.off_tokens
        t_on += o.on_tokens
    n = len(obs)
    if n == 0:
        return 0, 0, 0, 0, 0.0, 0.0, 0.0, 0.0
    return both_pass, off_only, on_only, both_fail, s_off / n, s_on / n, t_off / n, t_on / n


def evaluate_paired_lever(
    lever_name: str, pairs: Sequence[Any], margin_pp: float = 2.0, min_pairs: int = 30
) -> PairedEvaluation:
    """Evaluate paired on/off benchmark outcomes using McNemar + Newcombe 95% non-inferiority bound."""
    _validate_eval_args(margin_pp, min_pairs)
    obs = [_coerce_pair(item) for item in pairs]
    n = len(obs)
    both_pass, off_only, on_only, both_fail, mean_s_off, mean_s_on, mean_t_off, mean_t_on = _summarize_pairs(obs)
    p_off = (both_pass + off_only) / n if n else 0.0
    p_on = (both_pass + on_only) / n if n else 0.0
    drop_pp = (p_off - p_on) * 100.0
    upper_drop = newcombe_upper_drop_pp(both_pass, off_only, on_only, both_fail)
    p_val = mcnemar_exact_p(off_only, on_only)
    savings_pct = ((mean_t_off - mean_t_on) / mean_t_off * 100.0) if mean_t_off > 0 else 0.0
    suff_n, non_inf, strikes_ok, reasons = _eligibility_reasons(
        n, min_pairs, upper_drop, margin_pp, mean_s_off, mean_s_on
    )
    eligible = suff_n and non_inf and strikes_ok
    with telemetry.span("cost_experiments.evaluate", levers=[lever_name]) as sp:
        sp.update({
            "agent_os.pairs": n, "agent_os.upper_drop_pp": round(upper_drop, 4),
            "agent_os.mcnemar_p": round(p_val, 6), "agent_os.eligible": eligible,
        })
    return PairedEvaluation(
        lever_name, n, round(p_off, 6), round(p_on, 6), round(drop_pp, 4), round(upper_drop, 4),
        p_val, off_only, on_only, round(mean_s_off, 4), round(mean_s_on, 4),
        round(mean_t_off, 2), round(mean_t_on, 2), round(savings_pct, 2),
        margin_pp, min_pairs, suff_n, non_inf, strikes_ok, eligible, reasons,
    )


def _check_tier2_policy(lever_name: str, cfg: PromotionConfig, sp: telemetry.Span) -> str:
    policy = cfg.policy if cfg.policy is not None else cost_policy.load_cost_policy()
    active_mode = (cfg.mode or str(policy.get("mode") or "strict")).strip().lower()
    sp.set("agent_os.cost_mode", active_mode)
    if active_mode not in ("strict", "experiment"):
        msg = f"unsupported cost policy mode '{active_mode}'"
        sp.fail("boundary", error_type="InvalidCostMode", message=msg)
        raise ExperimentPolicyError(msg)
    registry = policy.get("levers") if isinstance(policy, Mapping) else {}
    spec = registry.get(lever_name) if isinstance(registry, Mapping) else None
    if not isinstance(spec, Mapping):
        msg = f"unknown cost lever: '{lever_name}'"
        sp.fail("boundary", error_type="UnknownCostLever", message=msg)
        raise ExperimentPolicyError(msg)
    tier = spec.get("tier")
    if tier == "rejected":
        msg = f"rejected cost lever is never permitted: '{lever_name}'"
        sp.fail("boundary", error_type="RejectedCostLever", message=msg)
        raise ExperimentPolicyError(msg)
    if tier != 2:
        msg = f"lever '{lever_name}' is tier {tier}, not a Tier-2 experiment lever"
        sp.fail("boundary", error_type="NotTier2Lever", message=msg)
        raise ExperimentPolicyError(msg)
    if active_mode == "strict":
        msg = f"strict mode refuses Tier-2 lever '{lever_name}'"
        sp.fail("boundary", error_type="StrictModeRefusal", message=msg)
        raise ExperimentPolicyError(msg)
    return active_mode


def should_holdback(lever_name: str, card_id: str, seed: str, rate: float = 0.10) -> bool:
    """Deterministically assign `card_id` to the randomized control holdback at `rate`."""
    if not (0.0 <= rate <= 1.0):
        raise ExperimentPolicyError("holdback rate must be within [0.0, 1.0]")
    if rate == 0.0:
        return False
    if rate == 1.0:
        return True
    digest = hashlib.sha256(f"{seed}:{lever_name}:{card_id}".encode("utf-8")).digest()
    unit = int.from_bytes(digest[:8], "big") / float(1 << 64)
    return unit < rate


def promote_lever(
    lever_name: str, pairs: Sequence[Any], *, config: PromotionConfig | None = None, **overrides: Any
) -> PromotionRecord:
    """Promote a Tier-2 lever to local state when experiment mode is active and non-inferiority passes."""
    cfg = PromotionConfig.merge(config, overrides)
    if not (0.0 <= cfg.holdback_rate <= 1.0):
        raise ExperimentPolicyError("holdback_rate must be within [0.0, 1.0]")
    with telemetry.span("cost_experiments.promote", levers=[lever_name]) as sp:
        _check_tier2_policy(lever_name, cfg, sp)
        ev = evaluate_paired_lever(lever_name, pairs, margin_pp=cfg.margin_pp, min_pairs=cfg.min_pairs)
        if not ev.eligible:
            sp.set("agent_os.promoted", False)
            sp.fail("test_fail", error_type="NonInferiorityFailed", message="; ".join(ev.reasons))
            return PromotionRecord(
                lever_name, "rejected", False, False, cfg.holdback_rate, cfg.seed,
                cfg.margin_pp, cfg.min_pairs, ev.to_dict(), ev.reasons,
            )
        record = PromotionRecord(
            lever_name, "promoted", True, True, cfg.holdback_rate, cfg.seed,
            cfg.margin_pp, cfg.min_pairs, ev.to_dict(), (), run_ledger.utc_now(),
        )
        run_ledger.atomic_write_json(_promotion_path(lever_name, cfg.state_root), record.to_dict())
        sp.set("agent_os.promoted", True)
        return record


def load_promotion(lever_name: str, *, state_root: Path | str | None = None) -> PromotionRecord | None:
    """Load persisted `PromotionRecord` for `lever_name`, or None if absent."""
    path = _promotion_path(lever_name, state_root)
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ExperimentPolicyError(f"corrupt promotion record for '{lever_name}'")
    return PromotionRecord(
        str(data["lever_name"]), str(data["status"]), bool(data["promoted"]), bool(data["active"]),
        float(data["holdback_rate"]), str(data["seed"]), float(data["margin_pp"]), int(data["min_pairs"]),
        dict(data.get("evaluation") or {}), tuple(data.get("reasons") or ()),
        data.get("promoted_at"), data.get("killed_at"), data.get("kill_reason"),
    )


def list_promotions(*, state_root: Path | str | None = None) -> list[PromotionRecord]:
    """Return all persisted Tier-2 lever promotion records sorted by lever name."""
    folder = experiments_dir(state_root)
    if not folder.is_dir():
        return []
    out: list[PromotionRecord] = []
    for path in sorted(folder.glob("*.json")):
        rec = load_promotion(path.stem, state_root=state_root)
        if rec is not None:
            out.append(rec)
    return out


def activate_lever(
    lever_name: str, card_id: str, *, config: PromotionConfig | None = None, **overrides: Any
) -> bool:
    """Return True if a promoted Tier-2 lever should run on `card_id` (enforcing strict refusal & holdback)."""
    cfg = PromotionConfig.merge(config, overrides)
    with telemetry.span("cost_experiments.activate", card_id=card_id, levers=[lever_name]) as sp:
        _check_tier2_policy(lever_name, cfg, sp)
        rec = load_promotion(lever_name, state_root=cfg.state_root)
        if rec is None or not rec.active:
            sp.update({"agent_os.activated": False, "agent_os.holdback": False})
            return False
        seed = cfg.seed if "seed" in overrides or config is not None else rec.seed
        held = should_holdback(lever_name, card_id, seed, rate=rec.holdback_rate)
        active = not held
        sp.update({"agent_os.activated": active, "agent_os.holdback": held})
        return active


def _coerce_live(item: Any) -> LiveOutcome:
    if isinstance(item, LiveOutcome):
        return item
    if isinstance(item, Mapping):
        return LiveOutcome(str(item["card_id"]), bool(item["is_holdback"]), bool(item["passed"]))
    if isinstance(item, Sequence) and not isinstance(item, (str, bytes, bytearray)) and len(item) == 3:
        return LiveOutcome(str(item[0]), bool(item[1]), bool(item[2]))
    raise ExperimentPolicyError(f"invalid live outcome: {item!r}")


def _partition_live_outcomes(live_outcomes: Sequence[Any]) -> tuple[int, int, int, int]:
    n_c = k_c = n_t = k_t = 0
    for item in live_outcomes:
        obs = _coerce_live(item)
        if obs.is_holdback:
            n_c += 1
            k_c += int(obs.passed)
        else:
            n_t += 1
            k_t += int(obs.passed)
    return n_c, k_c, n_t, k_t


def _disable_promoted_lever(lever_name: str, reason: str, state_root: Path | str | None) -> None:
    rec = load_promotion(lever_name, state_root=state_root)
    if rec is not None and rec.active:
        killed = replace(rec, active=False, status="killed", killed_at=run_ledger.utc_now(), kill_reason=reason)
        run_ledger.atomic_write_json(_promotion_path(lever_name, state_root), killed.to_dict())


def check_kill_switch(
    lever_name: str,
    live_outcomes: Sequence[Any],
    *,
    alpha: float = 0.05,
    min_control: int = 10,
    min_treatment: int = 10,
    state_root: Path | str | None = None,
) -> KillSwitchResult:
    """Disable a promoted lever and emit alert span when 10% holdback statistically outperforms it."""
    if not (0.0 < alpha < 1.0):
        raise ExperimentPolicyError("alpha must be within (0.0, 1.0)")
    n_c, k_c, n_t, k_t = _partition_live_outcomes(live_outcomes)
    p_c = (k_c / n_c) if n_c else 0.0
    p_t = (k_t / n_t) if n_t else 0.0
    p_val = fisher_exact_greater_p(k_c, n_c, k_t, n_t)
    triggered = n_c >= min_control and n_t >= min_treatment and p_c > p_t and p_val < alpha
    reason = (
        f"holdback control ({p_c:.1%}, {k_c}/{n_c}) outperformed lever ({p_t:.1%}, {k_t}/{n_t}); p={p_val:.4g}"
        if triggered else "within tolerance"
    )
    with telemetry.span("cost_experiments.kill_switch", levers=[lever_name]) as sp:
        sp.update({
            "agent_os.killed": triggered, "agent_os.p_value": round(p_val, 6),
            "agent_os.control_pass_rate": round(p_c, 4), "agent_os.treatment_pass_rate": round(p_t, 4),
        })
        if triggered:
            _disable_promoted_lever(lever_name, reason, state_root)
            sp.fail("boundary", error_type="KillSwitchTriggered", message=reason)
    return KillSwitchResult(
        lever_name, triggered, n_c, k_c, round(p_c, 4), n_t, k_t, round(p_t, 4), p_val, alpha, reason
    )
