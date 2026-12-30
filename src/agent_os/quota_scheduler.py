#!/usr/bin/env python3
"""Quota-aware scheduling and cross-family model routing for Agent OS (Q1)."""

from __future__ import annotations

import math
import re
import shutil
import subprocess
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from agent_os import resources, telemetry, yaml_fast

POLICY_REL_PATH = ".ai/policies/model-routing.yaml"
ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|\([A-Za-z0-9])")
SPINNER_RE = re.compile(r"^[\u2800-\u28ff\s]+")
PCT_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*%(?:\s|$|\()")
OFFSET_TZ_RE = re.compile(r"^(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?$", re.IGNORECASE)
SPACE_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2})(?::(\d{2}))?\s+([A-Za-z0-9_/+:-]+)(?:\s+\([^)]*\))?$"
)
ROW_FALLBACK_RE = re.compile(
    r"^(.*?)\s+"
    r"(weekly(?:\s+limit(?:\s+remaining)?)?|five\s+hour(?:\s+limit(?:\s+remaining)?)?|"
    r"5-?hour(?:\s+limit(?:\s+remaining)?)?|5h|7d)"
    r"\s+(\S+)(?:\s+(.*))?$",
    re.IGNORECASE,
)
TZ_OFFSETS: dict[str, int] = {
    "UTC": 0, "GMT": 0, "WET": 0, "WEST": 60, "BST": 60, "CET": 60, "CEST": 120,
    "EET": 120, "EEST": 180, "IST": 330, "SGT": 480, "HKT": 480, "JST": 540,
    "KST": 540, "AEST": 600, "AEDT": 660, "NZST": 720, "NZDT": 780, "AST": -240,
    "ADT": -180, "EST": -300, "EDT": -240, "CST": -360, "CDT": -300,
    "MST": -420, "MDT": -360, "PST": -480, "PDT": -420, "AKST": -540,
    "AKDT": -480, "HST": -600,
}


class QuotaProbeError(RuntimeError):
    """Raised when probing `agy usage` fails or times out."""


@dataclass(frozen=True)
class QuotaBucket:
    family: str
    window: str
    remaining_pct: float | None
    disabled: bool = False
    reset_at: str | None = None
    reset_at_raw: str | None = None


@dataclass(frozen=True)
class QuotaSnapshot:
    buckets: dict[tuple[str, str], QuotaBucket]

    def bucket(self, family: str, window: str) -> QuotaBucket | None:
        return self.buckets.get((family.lower(), window))

    def remaining_pct(self, family: str, window: str) -> float | None:
        item = self.bucket(family, window)
        return None if item is None or item.disabled else item.remaining_pct

    def is_family_exhausted(self, family: str) -> bool:
        for win in ("weekly", "five_hour"):
            item = self.bucket(family, win)
            if item is not None and (item.disabled or (item.remaining_pct is not None and item.remaining_pct <= 0)):
                return True
        return False


@dataclass(frozen=True)
class ModelRoute:
    role: str
    model: str
    family: str
    degraded: bool = False
    cross_family_unavailable: bool = False
    blocked: bool = False
    reason: str = ""


@dataclass(frozen=True)
class QuotaCheckOptions:
    """Optional concurrency and telemetry context for `check_quota()`."""

    max_parallel: int | None = None
    card_id: str | None = None
    role: str | None = None
    allow_single_family: bool = False


@dataclass(frozen=True)
class QuotaDecision:
    action: str
    family: str
    remaining_5h_pct: float | None
    remaining_weekly_pct: float | None
    threshold_pct: float
    reset_at: str | None
    reason: str
    slots: int
    snapshot: QuotaSnapshot | None = None


def _parse_tz(tz_token: str) -> timezone | ZoneInfo | None:
    upper = tz_token.upper()
    if upper in TZ_OFFSETS:
        return timezone(timedelta(minutes=TZ_OFFSETS[upper]))
    offset_match = OFFSET_TZ_RE.match(tz_token)
    if offset_match:
        sign = 1 if offset_match.group(1) == "+" else -1
        hours, mins = int(offset_match.group(2)), int(offset_match.group(3) or 0)
        if hours <= 23 and mins <= 59:
            return timezone(timedelta(minutes=sign * (hours * 60 + mins)))
    try:
        return ZoneInfo(tz_token)
    except ZoneInfoNotFoundError:
        return None


def parse_reset_timestamp(raw: str | None) -> str | None:
    """Normalize ISO-8601 or `YYYY-MM-DD HH:MM TZ` timestamps to UTC ISO-8601."""
    text = (raw or "").strip()
    if not text or text == "-":
        return None
    try:
        iso = datetime.fromisoformat(text.replace("Z", "+00:00"))
        iso = iso if iso.tzinfo else iso.replace(tzinfo=timezone.utc)
        return iso.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except ValueError:
        pass
    match = SPACE_TS_RE.match(text)
    tzinfo = _parse_tz(match.group(4)) if match else None
    if not match or tzinfo is None:
        return text
    dt = datetime.fromisoformat(f"{match.group(1)}T{match.group(2)}:{match.group(3) or '00'}").replace(tzinfo=tzinfo)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _normalize_family(raw: str) -> str | None:
    low = raw.lower()
    if "gemini" in low:
        return "gemini"
    if "claude" in low or "anthropic" in low:
        return "claude"
    return re.sub(r"[^a-z0-9]+", "-", low).strip("-") or None


def _normalize_window(raw: str) -> str | None:
    low = raw.lower()
    if any(tok in low for tok in ("five hour", "5-hour", "5 hour")) or low == "5h":
        return "five_hour"
    return "weekly" if ("week" in low or low == "7d") else None


def _split_usage_row(line: str) -> list[str]:
    if "\t" in line:
        return [p.strip() for p in re.split(r"\t+", line) if p.strip()]
    parts = [p.strip() for p in re.split(r" {2,}", line) if p.strip()]
    if len(parts) >= 3:
        return parts
    match = ROW_FALLBACK_RE.match(line)
    return [g.strip() for g in match.groups() if g and g.strip()] if match else []


def _clean_usage_line(raw_line: str) -> str:
    segs = [cleaned for s in raw_line.split("\r") if (cleaned := SPINNER_RE.sub("", s).strip())]
    return segs[-1] if segs else ""


def _parse_bucket_value(raw_val: str) -> tuple[float | None, bool]:
    val = raw_val.strip().lower()
    pct_match = PCT_RE.match(val)
    if val in ("disabled", "n/a", "unavailable") or pct_match is None:
        return None, True
    pct = float(pct_match.group(1))
    if not math.isfinite(pct) or pct < 0.0 or pct > 100.0:
        return None, True
    return pct, False


def _parse_usage_line(raw_line: str) -> QuotaBucket | None:
    """Parse one stripped line of `agy usage` output into a `QuotaBucket` or None."""
    line = _clean_usage_line(raw_line)
    if not line or line.lower().startswith(("quota:", "fetching usage")):
        return None
    cols = _split_usage_row(line)
    if len(cols) < 3:
        return None
    family, window = _normalize_family(cols[0]), _normalize_window(cols[1])
    if not family or not window:
        return None
    pct, disabled = _parse_bucket_value(cols[2])
    raw_reset = cols[3].strip() if len(cols) > 3 else None
    return QuotaBucket(
        family=family,
        window=window,
        remaining_pct=pct,
        disabled=disabled,
        reset_at=parse_reset_timestamp(raw_reset),
        reset_at_raw=raw_reset or None,
    )


def parse_agy_usage(raw_output: str) -> QuotaSnapshot:
    """Parse `agy usage` output (ANSI, spinners, tabs, spaces, disabled, timestamps)."""
    buckets: dict[tuple[str, str], QuotaBucket] = {}
    for raw_line in ANSI_RE.sub("", raw_output or "").splitlines():
        bucket = _parse_usage_line(raw_line)
        if bucket is not None:
            buckets[(bucket.family, bucket.window)] = bucket
    return QuotaSnapshot(buckets=buckets)


def fetch_agy_usage(*, command: Sequence[str] = ("agy", "usage"), timeout_s: float = 15.0) -> QuotaSnapshot:
    """Run `agy usage` as a list-form subprocess and parse its output."""
    try:
        proc = subprocess.run(list(command), capture_output=True, text=True, timeout=timeout_s, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise QuotaProbeError(f"failed to run {' '.join(command)}: {exc}") from exc
    if proc.returncode != 0:
        raise QuotaProbeError(f"{' '.join(command)} exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()}")
    return parse_agy_usage(f"{proc.stdout}\n{proc.stderr}")


def load_routing_policy(policy_path: Path | None = None, *, repo_root: Path | None = None) -> dict[str, Any]:
    """Load `.ai/policies/model-routing.yaml` from explicit path, repo, or bundled data."""
    if policy_path is not None:
        raw = Path(policy_path).read_text(encoding="utf-8")
    elif repo_root is not None and (Path(repo_root) / POLICY_REL_PATH).is_file():
        raw = (Path(repo_root) / POLICY_REL_PATH).read_text(encoding="utf-8")
    else:
        raw = resources.read_bundled_text(POLICY_REL_PATH)
    data = yaml_fast.load_single(raw)
    if not isinstance(data, dict) or not isinstance(data.get("roles"), dict):
        raise ValueError("invalid model-routing.yaml: missing 'roles' mapping")
    return data


def _finite_pct(value: float | None) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    val = float(value)
    return val if math.isfinite(val) else None


def _effective_slot_pct(gemini_5h: float | None, claude_5h: float | None, allow_single_family: bool) -> float:
    g, c = _finite_pct(gemini_5h), _finite_pct(claude_5h)
    if g is None and c is None:
        return -1.0
    if g is None or c is None:
        return (g if g is not None else float(c)) if allow_single_family else -1.0
    return min(g, c)


def quota_slots(
    gemini_5h: float | None, claude_5h: float | None, max_parallel: int = 4,
    *, pause_threshold: float = 15.0, allow_single_family: bool = False,
) -> int:
    """Scale parallel agent slots smoothly `4 -> 2 -> 1 -> 0` from remaining 5-hour quota."""
    thresh = _finite_pct(pause_threshold)
    if isinstance(max_parallel, bool) or max_parallel <= 0 or thresh is None:
        return 0
    eff = _effective_slot_pct(gemini_5h, claude_5h, allow_single_family)
    if eff < thresh:
        return 0
    if eff < 30.0:
        return min(max_parallel, 1)
    return min(max_parallel, max(1, max_parallel // 2)) if eff < 50.0 else max_parallel


def _route_verifier(
    spec: Mapping[str, Any], coder_family: str, snapshot: QuotaSnapshot | None, allow_same_family_fallback: bool
) -> ModelRoute:
    by_coder = spec.get("by_coder_family") or {}
    target = by_coder.get(coder_family) or by_coder.get("gemini")
    opp_fam, opp_model = str(target["family"]), str(target["model"])
    if snapshot is None or not snapshot.is_family_exhausted(opp_fam):
        return ModelRoute(role="service-verifier", model=opp_model, family=opp_fam)
    if allow_same_family_fallback and not snapshot.is_family_exhausted(coder_family):
        same = by_coder.get(opp_fam) or target
        return ModelRoute(
            role="service-verifier", model=str(same["model"]), family=coder_family,
            degraded=True, cross_family_unavailable=True, blocked=False,
            reason=f"degraded to same-family verifier: '{opp_fam}' exhausted",
        )
    reason = (
        f"both verifier family '{opp_fam}' and fallback '{coder_family}' exhausted"
        if allow_same_family_fallback
        else f"opposite verifier family '{opp_fam}' exhausted/disabled"
    )
    return ModelRoute(
        role="service-verifier", model=opp_model, family=opp_fam,
        degraded=False, cross_family_unavailable=True, blocked=True, reason=reason,
    )


def _route_cross_family_retry(
    role: str, primary: Mapping[str, Any], alt: Mapping[str, Any], attempt: int, snapshot: QuotaSnapshot | None
) -> ModelRoute:
    prim_fam, alt_fam = str(primary["family"]), str(alt["family"])
    if snapshot is not None and snapshot.is_family_exhausted(alt_fam):
        both_out = snapshot.is_family_exhausted(prim_fam)
        reason = (
            f"attempt {attempt} blocked: both '{prim_fam}' and cross-family '{alt_fam}' exhausted"
            if both_out
            else f"attempt {attempt} cross-family '{alt_fam}' exhausted"
        )
        return ModelRoute(
            role=role, model=str(primary["model"]), family=prim_fam,
            degraded=True, cross_family_unavailable=True, blocked=both_out, reason=reason,
        )
    return ModelRoute(role=role, model=str(alt["model"]), family=alt_fam)


def _fallback_if_exhausted(
    role: str, primary: Mapping[str, Any], alt: Any, snapshot: QuotaSnapshot | None
) -> ModelRoute:
    prim_fam = str(primary["family"])
    if snapshot is None or not snapshot.is_family_exhausted(prim_fam):
        return ModelRoute(role=role, model=str(primary["model"]), family=prim_fam)
    if isinstance(alt, Mapping) and not snapshot.is_family_exhausted(str(alt["family"])):
        alt_fam = str(alt["family"])
        return ModelRoute(
            role=role, model=str(alt["model"]), family=alt_fam,
            degraded=True, reason=f"primary '{prim_fam}' exhausted; fell back to '{alt_fam}'",
        )
    return ModelRoute(
        role=role, model=str(primary["model"]), family=prim_fam,
        degraded=False, cross_family_unavailable=True, blocked=True,
        reason=f"all candidate model families exhausted (primary '{prim_fam}')",
    )


def route_model(
    role: str, *, attempt: int = 1, coder_family: str | None = None,
    snapshot: QuotaSnapshot | None = None, policy: Mapping[str, Any] | None = None,
    allow_same_family_fallback: bool = False,
) -> ModelRoute:
    """Resolve model and family for `role` with cross-family Attempt 3 / verifier enforcement."""
    cfg = policy if policy is not None else load_routing_policy()
    spec = (cfg.get("roles") or {}).get(role)
    if not isinstance(spec, Mapping):
        raise ValueError(f"unknown routing role '{role}'")
    if role == "service-verifier":
        base_coder = (coder_family or cfg["roles"]["service-coder"]["primary"]["family"]).lower()
        return _route_verifier(spec, base_coder, snapshot, allow_same_family_fallback)
    primary = spec["primary"]
    alt = spec.get("attempt_3_fallback") if role == "service-coder" else spec.get("fallback")
    if role == "service-coder" and attempt >= 3 and isinstance(alt, Mapping):
        return _route_cross_family_retry(role, primary, alt, attempt, snapshot)
    return _fallback_if_exhausted(role, primary, alt, snapshot)


def _bucket_remaining(bucket: QuotaBucket | None) -> float | None:
    return None if bucket is None or bucket.disabled else bucket.remaining_pct


def _is_bucket_exhausted(bucket: QuotaBucket | None) -> bool:
    if bucket is None:
        return False
    return bucket.disabled or (bucket.remaining_pct is not None and bucket.remaining_pct <= 0)


def _quota_pause_reason(
    family: str, fh: QuotaBucket | None, wk: QuotaBucket | None, threshold: float
) -> tuple[str | None, str, str | None]:
    rem_5h = _bucket_remaining(fh)
    reset = (fh.reset_at if fh else None) or (wk.reset_at if wk else None)
    if _is_bucket_exhausted(wk):
        wk_reset = wk.reset_at if wk else None
        return "WeeklyQuotaExhausted", f"{family} weekly quota exhausted", wk_reset or reset
    if rem_5h is None:
        return "QuotaDisabled", f"{family} 5-hour quota disabled/unavailable", reset
    if rem_5h < threshold:
        return "QuotaBelowThreshold", f"{family} 5-hour quota {rem_5h}% < {threshold}%", reset
    return None, "", reset


def _effective_5h(snap: QuotaSnapshot, family: str) -> float | None:
    return None if snap.is_family_exhausted(family) else snap.remaining_pct(family, "five_hour")


def _evaluate_quota(
    family: str, snap: QuotaSnapshot, threshold: float, max_parallel: int, allow_single_family: bool
) -> tuple[QuotaDecision, str | None, str]:
    fh, wk = snap.bucket(family, "five_hour"), snap.bucket(family, "weekly")
    rem_5h, rem_wk = _bucket_remaining(fh), _bucket_remaining(wk)
    err_type, msg, reset = _quota_pause_reason(family, fh, wk, threshold)
    action, reason = ("pause", "quota_pause") if err_type else ("allow", "ok")
    slots = (
        0
        if action == "pause"
        else quota_slots(
            _effective_5h(snap, "gemini"), _effective_5h(snap, "claude"),
            max_parallel=max_parallel, pause_threshold=threshold, allow_single_family=allow_single_family,
        )
    )
    return QuotaDecision(action, family, rem_5h, rem_wk, threshold, reset, reason, slots, snap), err_type, msg


class QuotaProvider(Protocol):
    """Pluggable quota/budget provider (`agy usage` subscription or USD API budget)."""

    def snapshot(self) -> QuotaSnapshot: ...

    def record_spend(self, cost_usd: float) -> None: ...


class AgyQuotaProvider:
    """Subscription quota provider backed by `agy usage`."""

    def __init__(self, *, command: Sequence[str] = ("agy", "usage"), timeout_s: float = 15.0) -> None:
        self.command = tuple(command)
        self.timeout_s = float(timeout_s)

    def snapshot(self) -> QuotaSnapshot:
        """Probe current subscription quota via `agy usage`."""
        return fetch_agy_usage(command=self.command, timeout_s=self.timeout_s)

    def record_spend(self, cost_usd: float) -> None:
        """No-op spend hook for subscription providers."""
        return None


class UsdBudgetQuotaProvider:
    """API / USD budget quota provider for non-`agy` runners (e.g. `claude -p`)."""

    def __init__(
        self, *, max_budget_usd: float = 10.0, spent_usd: float = 0.0,
        families: Sequence[str] = ("claude", "gemini"),
    ) -> None:
        if isinstance(max_budget_usd, bool) or float(max_budget_usd) <= 0:
            raise ValueError(f"max_budget_usd must be positive, got {max_budget_usd!r}")
        self.max_budget_usd = float(max_budget_usd)
        self._spent_usd = max(0.0, float(spent_usd))
        self._families = tuple(str(f).lower() for f in families)
        self._lock = threading.Lock()

    def record_spend(self, cost_usd: float) -> None:
        """Accumulate observed USD API spend against `max_budget_usd`."""
        if isinstance(cost_usd, (int, float)) and not isinstance(cost_usd, bool) and cost_usd > 0:
            with self._lock:
                self._spent_usd += float(cost_usd)

    def snapshot(self) -> QuotaSnapshot:
        """Return synthetic quota snapshot derived from remaining USD budget percentage."""
        with self._lock:
            rem_pct = max(0.0, min(100.0, ((self.max_budget_usd - self._spent_usd) / self.max_budget_usd) * 100.0))
        buckets = {
            (fam, win): QuotaBucket(family=fam, window=win, remaining_pct=round(rem_pct, 2))
            for fam in self._families for win in ("five_hour", "weekly")
        }
        return QuotaSnapshot(buckets=buckets)


def resolve_quota_provider(
    runner: str = "auto", *, max_budget_usd: float | None = None,
) -> QuotaProvider:
    """Select `UsdBudgetQuotaProvider` for Claude/API runners or `AgyQuotaProvider` for `agy`."""
    norm = (runner or "auto").strip().lower()
    if norm == "claude" or (norm == "auto" and not shutil.which("agy") and shutil.which("claude")):
        return UsdBudgetQuotaProvider(max_budget_usd=float(max_budget_usd if max_budget_usd is not None else 10.0))
    return AgyQuotaProvider()


def _resolve_threshold(threshold_pct: float | None, thresholds: Mapping[str, Any]) -> float:
    raw = threshold_pct if threshold_pct is not None else thresholds.get("five_hour_pause_pct", 15)
    eff = _finite_pct(raw)
    if eff is None or eff < 0.0 or eff > 100.0:
        raise ValueError(f"invalid threshold_pct: {raw!r} (expected 0..100)")
    return eff


def check_quota(
    family: str = "gemini",
    *,
    threshold_pct: float | None = None,
    snapshot: QuotaSnapshot | None = None,
    policy: Mapping[str, Any] | None = None,
    options: QuotaCheckOptions | None = None,
    provider: QuotaProvider | None = None,
) -> QuotaDecision:
    """Check 5-hour/weekly quota for `family`, emit `quota.check` span, and return allow or pause."""
    opts = options or QuotaCheckOptions()
    cfg = policy if policy is not None else load_routing_policy()
    thresholds = cfg.get("thresholds") or {}
    eff_threshold = _resolve_threshold(threshold_pct, thresholds)
    eff_max_par = int(opts.max_parallel if opts.max_parallel is not None else thresholds.get("max_parallel_default", 4))
    with telemetry.span("quota.check", card_id=opts.card_id, role=opts.role, model_family=family) as sp:
        try:
            snap = snapshot if snapshot is not None else (provider.snapshot() if provider is not None else fetch_agy_usage())
        except QuotaProbeError as exc:
            sp.fail("infra", error_type=type(exc).__name__, message=str(exc))
            return QuotaDecision("pause", family, None, None, eff_threshold, None, "probe_failed", 0, None)
        decision, err_type, msg = _evaluate_quota(family.lower(), snap, eff_threshold, eff_max_par, opts.allow_single_family)
        sp.update({
            "agent_os.quota_action": decision.action, "agent_os.quota_remaining_5h_pct": decision.remaining_5h_pct,
            "agent_os.quota_remaining_weekly_pct": decision.remaining_weekly_pct,
            "agent_os.quota_reset_at": decision.reset_at, "agent_os.quota_slots": decision.slots,
        })
        if err_type is not None:
            sp.fail("quota_pause", error_type=err_type, message=msg)
        return decision
