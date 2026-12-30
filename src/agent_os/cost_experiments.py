"""Tier-2 cost-lever paired experiment harness, holdback, and kill switch (slice C2)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import threading
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path
from typing import Any

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

from agent_os import bench, cost_policy, run_ledger, telemetry

Z_95_ONE_SIDED = 1.6448536269514722
STRIKE_TOLERANCE = 0.05
_STRIKE_EPS = 1e-12
_EXP_LOCK_GUARD = threading.Lock()
_EXP_LOCKS: dict[str, threading.Lock] = {}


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
    seed: str | None = None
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


@contextlib.contextmanager
def _experiment_lock(lever_name: str, state_root: Path | str | None = None) -> Iterator[None]:
    lock_file = experiments_dir(state_root) / f".{run_ledger.sanitize_id(lever_name)}.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with _EXP_LOCK_GUARD:
        tlock = _EXP_LOCKS.setdefault(lock_file.resolve().as_posix(), threading.Lock())
    with tlock, open(lock_file, "a+", encoding="utf-8") as handle:
        if _fcntl is not None:
            _fcntl.flock(handle.fileno(), _fcntl.LOCK_EX)
        try:
            yield
        finally:
            if _fcntl is not None:
                _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)


def _log_choose(n: int, k: int) -> float:
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def _nonneg_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ExperimentPolicyError(f"{name} must be a non-negative integer, got {val!r}")
    return val


def _finite_float(val: Any, name: str) -> float:
    if isinstance(val, bool):
        raise ExperimentPolicyError(f"{name} must be numeric, got bool")
    try:
        num = float(val)
    except (TypeError, ValueError) as exc:
        raise ExperimentPolicyError(f"{name} must be numeric: {exc}") from exc
    if not math.isfinite(num):
        raise ExperimentPolicyError(f"{name} must be finite, got {val!r}")
    return num


def mcnemar_exact_p(off_only: int, on_only: int) -> float:
    """Compute exact two-sided McNemar binomial p-value from discordant counts `(b, c)`."""
    b, c = _nonneg_int(off_only, "off_only"), _nonneg_int(on_only, "on_only")
    m = b + c
    if m == 0:
        return 1.0
    k = min(b, c)
    log_half = m * math.log(0.5)
    tail = sum(math.exp(_log_choose(m, i) + log_half) for i in range(k + 1))
    return min(1.0, 2.0 * tail)


def newcombe_upper_drop_pp(
    both_pass: int, off_only: int, on_only: int, both_fail: int, z: float = Z_95_ONE_SIDED
) -> float:
    """Compute Newcombe Method 10 one-sided 95% upper confidence bound on `(p_off - p_on)` in pp."""
    a, b = _nonneg_int(both_pass, "both_pass"), _nonneg_int(off_only, "off_only")
    c, d = _nonneg_int(on_only, "on_only"), _nonneg_int(both_fail, "both_fail")
    zf = _finite_float(z, "z")
    if zf <= 0.0:
        raise ExperimentPolicyError("z must be > 0")
    n = a + b + c + d
    if n <= 0:
        return 100.0
    n_off, n_on = a + b, a + c
    f_off, f_on = c + d, b + d
    p_off, p_on = n_off / n, n_on / n
    _, u_off = bench.wilson_ci(n_off, n, z=zf)
    l_on, _ = bench.wilson_ci(n_on, n, z=zf)
    if n_off > 0 and f_off > 0 and n_on > 0 and f_on > 0:
        num = a * d - b * c
        denom_sqrt = math.sqrt(n_off) * math.sqrt(f_off) * math.sqrt(n_on) * math.sqrt(f_on)
        phi = (max(num - n / 2.0, 0.0) if num > 0 else float(num)) / denom_sqrt
    else:
        phi = 0.0
    d1, d2 = u_off - p_off, p_on - l_on
    delta_u = math.sqrt(max(0.0, d1 * d1 - 2.0 * phi * d1 * d2 + d2 * d2))
    return min(100.0, max(-100.0, ((p_off - p_on) + delta_u) * 100.0))


def fisher_exact_greater_p(k_ctrl: int, n_ctrl: int, k_treat: int, n_treat: int) -> float:
    """Compute exact one-sided Fisher p-value for H1: `p_ctrl > p_treat`."""
    kc, nc = _nonneg_int(k_ctrl, "k_ctrl"), _nonneg_int(n_ctrl, "n_ctrl")
    kt, nt = _nonneg_int(k_treat, "k_treat"), _nonneg_int(n_treat, "n_treat")
    if kc > nc or kt > nt:
        raise ExperimentPolicyError(f"success counts exceed totals: {kc}/{nc}, {kt}/{nt}")
    if nc == 0 or nt == 0:
        return 1.0
    total_n = nc + nt
    total_k = kc + kt
    log_denom = _log_choose(total_n, nc)
    hi = min(nc, total_k)
    lo = max(kc, total_k - nt)
    prob = sum(
        math.exp(_log_choose(total_k, x) + _log_choose(total_n - total_k, nc - x) - log_denom)
        for x in range(lo, hi + 1)
    )
    return min(1.0, max(0.0, prob))


def _coerce_pair(item: Any) -> PairedObservation:
    try:
        if isinstance(item, PairedObservation):
            raw: tuple[Any, ...] = (
                item.card_id, item.off_pass, item.on_pass,
                item.off_strikes, item.on_strikes, item.off_tokens, item.on_tokens,
            )
        elif isinstance(item, Mapping):
            raw = (
                item["card_id"], item["off_pass"], item["on_pass"],
                item["off_strikes"], item["on_strikes"], item["off_tokens"], item["on_tokens"],
            )
        elif isinstance(item, Sequence) and not isinstance(item, (str, bytes, bytearray)) and len(item) == 7:
            raw = tuple(item)
        else:
            raise ExperimentPolicyError(f"invalid paired observation: {item!r}")
    except KeyError as exc:
        raise ExperimentPolicyError(f"missing field in paired observation: {exc}") from exc
    cid = str(raw[0]).strip()
    s_off, s_on = _finite_float(raw[3], "off_strikes"), _finite_float(raw[4], "on_strikes")
    t_off, t_on = _nonneg_int(raw[5], "off_tokens"), _nonneg_int(raw[6], "on_tokens")
    if not cid or s_off < 0.0 or s_on < 0.0:
        raise ExperimentPolicyError(f"invalid values in paired observation '{cid}'")
    return PairedObservation(cid, bool(raw[1]), bool(raw[2]), s_off, s_on, t_off, t_on)


def pairs_from_benchmark(
    results: bench.BenchmarkResult | Sequence[bench.CardOutcome], *, off_arm: str = "A", on_arm: str = "B"
) -> list[PairedObservation]:
    """Pair matching `card_id` outcomes across two arms of a B1 benchmark run."""
    outcomes = results.outcomes if isinstance(results, bench.BenchmarkResult) else results
    by_off = {o.card_id: o for o in outcomes if o.arm == off_arm}
    by_on = {o.card_id: o for o in outcomes if o.arm == on_arm}
    return [
        PairedObservation(
            cid, by_off[cid].passed, by_on[cid].passed,
            float(by_off[cid].strikes), float(by_on[cid].strikes), by_off[cid].tokens, by_on[cid].tokens,
        )
        for cid in sorted(set(by_off) & set(by_on))
    ]


def _validate_eval_args(margin_pp: float, min_pairs: int) -> None:
    if _finite_float(margin_pp, "margin_pp") < 0.0:
        raise ExperimentPolicyError("margin_pp must be >= 0")
    if isinstance(min_pairs, bool) or not isinstance(min_pairs, int) or min_pairs < 1:
        raise ExperimentPolicyError("min_pairs must be >= 1")


def _eligibility_reasons(
    n: int, min_pairs: int, upper_drop_pp: float, margin_pp: float, mean_s_off: float, mean_s_on: float
) -> tuple[bool, bool, bool, tuple[str, ...]]:
    sufficient_n = n >= min_pairs
    non_inferior = n > 0 and upper_drop_pp <= margin_pp
    strikes_ok = n > 0 and mean_s_on <= mean_s_off + STRIKE_TOLERANCE + _STRIKE_EPS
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
    rf = _finite_float(rate, "rate")
    if not (0.0 <= rf <= 1.0):
        raise ExperimentPolicyError("holdback rate must be within [0.0, 1.0]")
    if rf == 0.0:
        return False
    if rf == 1.0:
        return True
    digest = hashlib.sha256(f"{seed}:{lever_name}:{card_id}".encode("utf-8")).digest()
    unit = int.from_bytes(digest[:8], "big") / float(1 << 64)
    return unit < rf


def promote_lever(
    lever_name: str, pairs: Sequence[Any], *, config: PromotionConfig | None = None, **overrides: Any
) -> PromotionRecord:
    """Promote a Tier-2 lever to local state when experiment mode is active and non-inferiority passes."""
    cfg = PromotionConfig.merge(config, overrides)
    hr = _finite_float(cfg.holdback_rate, "holdback_rate")
    if not (0.0 <= hr <= 1.0):
        raise ExperimentPolicyError("holdback_rate must be within [0.0, 1.0]")
    seed = cfg.seed if cfg.seed is not None else "default"
    with telemetry.span("cost_experiments.promote", levers=[lever_name]) as sp:
        _check_tier2_policy(lever_name, cfg, sp)
        ev = evaluate_paired_lever(lever_name, pairs, margin_pp=cfg.margin_pp, min_pairs=cfg.min_pairs)
        if not ev.eligible:
            sp.set("agent_os.promoted", False)
            sp.fail("test_fail", error_type="NonInferiorityFailed", message="; ".join(ev.reasons))
            return PromotionRecord(
                lever_name, "rejected", False, False, hr, seed,
                cfg.margin_pp, cfg.min_pairs, ev.to_dict(), ev.reasons,
            )
        record = PromotionRecord(
            lever_name, "promoted", True, True, hr, seed,
            cfg.margin_pp, cfg.min_pairs, ev.to_dict(), (), run_ledger.utc_now(),
        )
        with _experiment_lock(lever_name, cfg.state_root):
            run_ledger.atomic_write_json(_promotion_path(lever_name, cfg.state_root), record.to_dict())
        sp.set("agent_os.promoted", True)
        return record


def load_promotion(lever_name: str, *, state_root: Path | str | None = None) -> PromotionRecord | None:
    """Load persisted `PromotionRecord` for `lever_name`, or None if absent."""
    path = _promotion_path(lever_name, state_root)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ExperimentPolicyError(f"corrupt promotion record for '{lever_name}'")
        return PromotionRecord(
            str(data["lever_name"]), str(data["status"]), bool(data["promoted"]), bool(data["active"]),
            float(data["holdback_rate"]), str(data["seed"]), float(data["margin_pp"]), int(data["min_pairs"]),
            dict(data.get("evaluation") or {}), tuple(data.get("reasons") or ()),
            data.get("promoted_at"), data.get("killed_at"), data.get("kill_reason"),
        )
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise ExperimentPolicyError(f"corrupt promotion record for '{lever_name}': {exc}") from exc


def list_promotions(*, state_root: Path | str | None = None) -> list[PromotionRecord]:
    """Return all persisted Tier-2 lever promotion records sorted by lever name."""
    folder = experiments_dir(state_root)
    if not folder.is_dir():
        return []
    out: list[PromotionRecord] = []
    for path in sorted(folder.glob("*.json")):
        if path.name.startswith("."):
            continue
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
        seed = cfg.seed if cfg.seed is not None else rec.seed
        held = should_holdback(lever_name, card_id, seed, rate=rec.holdback_rate)
        active = not held
        sp.update({"agent_os.activated": active, "agent_os.holdback": held})
        return active


def _coerce_live(item: Any) -> LiveOutcome:
    if isinstance(item, LiveOutcome):
        return item
    if isinstance(item, Mapping):
        try:
            return LiveOutcome(str(item["card_id"]), bool(item["is_holdback"]), bool(item["passed"]))
        except KeyError as exc:
            raise ExperimentPolicyError(f"missing field in live outcome: {exc}") from exc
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
    with _experiment_lock(lever_name, state_root):
        rec = load_promotion(lever_name, state_root=state_root)
        if rec is not None and rec.active:
            killed = replace(rec, active=False, status="killed", killed_at=run_ledger.utc_now(), kill_reason=reason)
            run_ledger.atomic_write_json(_promotion_path(lever_name, state_root), killed.to_dict())


def _validate_kill_switch_args(alpha: float, min_control: int, min_treatment: int) -> float:
    af = _finite_float(alpha, "alpha")
    if not (0.0 < af < 1.0):
        raise ExperimentPolicyError("alpha must be within (0.0, 1.0)")
    if isinstance(min_control, bool) or min_control < 1:
        raise ExperimentPolicyError("min_control must be >= 1")
    if isinstance(min_treatment, bool) or min_treatment < 1:
        raise ExperimentPolicyError("min_treatment must be >= 1")
    return af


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
    af = _validate_kill_switch_args(alpha, min_control, min_treatment)
    n_c, k_c, n_t, k_t = _partition_live_outcomes(live_outcomes)
    p_c = (k_c / n_c) if n_c else 0.0
    p_t = (k_t / n_t) if n_t else 0.0
    p_val = fisher_exact_greater_p(k_c, n_c, k_t, n_t)
    triggered = n_c >= min_control and n_t >= min_treatment and p_c > p_t and p_val < af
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
        lever_name, triggered, n_c, k_c, round(p_c, 4), n_t, k_t, round(p_t, 4), p_val, af, reason
    )
