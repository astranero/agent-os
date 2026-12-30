#!/usr/bin/env python3
"""T2 calibrated telemetry analytics with Wilson 95% CIs and DuckDB/stdlib backends."""

from __future__ import annotations

import json
import math
import os
import statistics
import sys
import time
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

from agent_os import telemetry, telemetry_cli, yaml_fast

DEFAULT_MIN_WARN, DEFAULT_MIN_RECALIBRATE = 30, 80
_BUCKET_ORDER = ("0-25k", "25k-50k", "50k-75k", ">75k", "unknown")
_TOKEN_KEYS = (
    "gen_ai.usage.non_cached_input_tokens", "gen_ai.usage.input_tokens",
    "gen_ai.usage.cache_read_input_tokens", "gen_ai.usage.cache_write_input_tokens",
    "gen_ai.usage.output_tokens", "gen_ai.usage.reasoning_output_tokens",
)
_NON_LLM_STAGE_PREFIXES = ("gate.", "quota.", "card.", "ledger.")
DEFAULT_CACHE_PRICING: dict[str, float] = {"write_5m": 1.25, "write_1h": 2.0, "read": 0.10}


def compute_effective_input_tokens(
    non_cached: float,
    cache_write: float,
    cache_read: float,
    *,
    provider: str | None = None,
    cache_ttl: str = "5m",
    cache_pricing: Mapping[str, Mapping[str, float]] | None = None,
) -> float:
    """Compute cache-weighted effective input tokens (`nc + w_write*cw + w_read*cr`)."""
    prov_key = (provider or "").strip().lower()
    cfg = DEFAULT_CACHE_PRICING
    if isinstance(cache_pricing, Mapping):
        raw = cache_pricing.get(prov_key) or cache_pricing.get("default")
        if isinstance(raw, Mapping):
            cfg = {**DEFAULT_CACHE_PRICING, **{str(k): float(v) for k, v in raw.items()}}
    write_mult = cfg["write_1h"] if str(cache_ttl).strip().lower() == "1h" else cfg["write_5m"]
    return non_cached + write_mult * cache_write + cfg["read"] * cache_read


def _split_input_tokens(attrs: Mapping[str, Any]) -> tuple[float, float, float]:
    """Return `(non_cached, cache_read, cache_write)` without double-counting OTel inclusive `input_tokens`."""
    cr_t = _num(attrs.get("gen_ai.usage.cache_read_input_tokens")) or 0.0
    cw_t = _num(attrs.get("gen_ai.usage.cache_write_input_tokens")) or 0.0
    nc_raw = _num(attrs.get("gen_ai.usage.non_cached_input_tokens"))
    if nc_raw is not None:
        return max(0.0, nc_raw), cr_t, cw_t
    in_raw = _num(attrs.get("gen_ai.usage.input_tokens")) or 0.0
    cached_total = cr_t + cw_t
    if cached_total > 0 and in_raw >= cached_total:
        return max(0.0, in_raw - cached_total), cr_t, cw_t
    return max(0.0, in_raw), cr_t, cw_t


def compute_wilson_ci(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Return Wilson score confidence interval `(low, high)` clamped to `[0.0, 1.0]`."""
    if n < 0 or successes < 0 or successes > n or z <= 0:
        raise ValueError(f"invalid Wilson CI inputs: successes={successes}, n={n}, z={z}")
    if n == 0:
        return (0.0, 0.0)
    p, z2, denom = successes / n, z * z, 1.0 + (z * z) / n
    c, m = (p + z2 / (2.0 * n)) / denom, (z / denom) * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
    return (max(0.0, c - m), min(1.0, c + m))


def duckdb_available() -> bool:
    """Return True if optional `duckdb` package is importable."""
    try:
        import duckdb  # noqa: F401
        return True
    except ImportError:
        return False

def _num(val: Any) -> float | None:
    try:
        return None if isinstance(val, bool) or val is None else (v if math.isfinite(v := float(val)) else None)
    except (TypeError, ValueError):
        return None

def _first(*vals: Any) -> float | None:
    return next((n for v in vals if (n := _num(v)) is not None), None)

def _med(vals: Sequence[float | None]) -> float | None:
    return statistics.median(nums) if (nums := [v for v in vals if v is not None]) else None

def _div(num: float, den: float, digits: int = 4) -> float | None:
    return round(num / den, digits) if den > 0 else None

def _bucket_cx(loc: float | None, fc: float | None) -> str:
    return "unknown" if (loc is None and fc is None) else ("low" if ((loc or 0) <= 100 and (fc or 0) <= 2) else ("medium" if ((loc or 0) <= 250 and (fc or 0) <= 4) else "high"))

def _load_sample_floors(policy_root: Path | str | None) -> tuple[int, int]:
    pol = Path(policy_root).expanduser().resolve() / ".ai" / "policies" / "context-budget.yaml" if policy_root else None
    try:
        data = yaml_fast.load_single(pol.read_text(encoding="utf-8")) if pol and pol.is_file() else None
    except (OSError, yaml.YAMLError):
        data = None
    cal = data.get("calibration") if isinstance(data, dict) and isinstance(data.get("calibration"), dict) else {}
    return int(cal.get("min_samples_warn", DEFAULT_MIN_WARN)), int(cal.get("min_samples_recalibrate", DEFAULT_MIN_RECALIBRATE))

def _state_dir() -> Path:
    override = os.environ.get("AGENT_OS_STATE_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    return (Path(xdg).expanduser() if xdg else (Path.home() / ".local" / "state")) / "agent-os"


def _load_ledgers(runs_dir: Path | str | None) -> list[dict[str, Any]]:
    folder = Path(runs_dir).expanduser() if runs_dir else Path(os.environ.get("AGENT_OS_RUNS_DIR", "").strip() or (_state_dir() / "runs"))
    if not folder.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for path in sorted(folder.rglob("*.json")):
        if path.name.startswith("."):
            continue
        try:
            if isinstance(obj := json.loads(path.read_text(encoding="utf-8")), dict):
                out.append(obj)
        except (OSError, json.JSONDecodeError):
            continue
    return out


def _ledger_in_window(att: dict[str, Any], card: dict[str, Any], cutoff_ns: int | None) -> bool:
    if cutoff_ns is None:
        return True
    for raw in (att.get("timestamp"), card.get("completed_at"), card.get("last_heartbeat_at"), card.get("started_at")):
        if (ts := telemetry.parse_iso_ns(raw)) is not None:
            return ts >= cutoff_ns
    return True


def _span_index(spans: Sequence[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    return {(str(s.get("trace_id") or ""), str(s.get("span_id") or "")): s for s in spans if s.get("span_id")}


def _ancestors_of(sp: dict[str, Any], index: dict[tuple[str, str], dict[str, Any]]) -> list[tuple[str, str]]:
    tid, cur = str(sp.get("trace_id") or ""), str(sp.get("parent_span_id") or "")
    seen = {(tid, str(sp.get("span_id") or ""))}
    ancestors: list[tuple[str, str]] = []
    while cur:
        key = (tid, cur)
        if key in seen:
            break
        seen.add(key)
        ancestors.append(key)
        parent = index.get(key)
        cur = str(parent.get("parent_span_id") or "") if parent else ""
    return ancestors


def _inherited_attr(sp: dict[str, Any], key: str, index: dict[tuple[str, str], dict[str, Any]]) -> Any:
    val = (sp.get("attributes") or {}).get(key)
    if val not in (None, ""):
        return val
    for anc_key in _ancestors_of(sp, index):
        anc = index.get(anc_key)
        if anc and (aval := (anc.get("attributes") or {}).get(key)) not in (None, ""):
            return aval
    return None


def _is_llm_span(sp: dict[str, Any]) -> bool:
    attrs = sp.get("attributes") or {}
    stage = str(attrs.get("agent_os.stage") or sp.get("name") or "")
    if stage.startswith(_NON_LLM_STAGE_PREFIXES):
        return False
    return attrs.get("gen_ai.operation.name") == "chat" or any(attrs.get(k) is not None for k in _TOKEN_KEYS)


def _llm_leaves(group: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    index = _span_index(group)
    llm = [s for s in group if _is_llm_span(s)]
    excluded: set[tuple[str, str]] = set()
    for sp in llm:
        excluded.update(_ancestors_of(sp, index))
    leaves = [s for s in llm if (str(s.get("trace_id") or ""), str(s.get("span_id") or "")) not in excluded]
    return sorted(leaves, key=lambda s: (int(s.get("start_ns") or 0), int(s.get("end_ns") or 0)))


def _leaf_token_sums(
    group: Sequence[dict[str, Any]],
    *,
    cache_ttl: str = "5m",
    cache_pricing: Mapping[str, Mapping[str, float]] | None = None,
) -> tuple[float, float, float, float, float, list[float]]:
    nc = cr = cw = eff_in = tot = 0.0
    turns: list[float] = []
    for sp in _llm_leaves(group):
        a = sp.get("attributes") or {}
        in_t, cr_t, cw_t = _split_input_tokens(a)
        out_t = _num(a.get("gen_ai.usage.output_tokens")) or 0.0
        reason_t = _num(a.get("gen_ai.usage.reasoning_output_tokens")) or 0.0
        ttl = str(a.get("agent_os.cache_ttl") or cache_ttl)
        prov = str(a.get("gen_ai.provider.name") or "") or None
        eff_in += compute_effective_input_tokens(in_t, cw_t, cr_t, provider=prov, cache_ttl=ttl, cache_pricing=cache_pricing)
        tot += in_t + cr_t + cw_t + out_t + reason_t
        nc, cr, cw = nc + in_t, cr + cr_t, cw + cw_t
        turn_in = in_t + cr_t + cw_t
        if turn_in > 0:
            turns.append(turn_in)
    return nc, cr, cw, eff_in, tot, turns


def _make_row(cid: str, att: int, vals: dict[str, Any]) -> dict[str, Any]:
    it, pt = vals["init_t"], vals["peak_t"]
    bucket = "unknown" if it is None else next((lbl for lim, lbl in ((25_000, "0-25k"), (50_000, "25k-50k"), (75_000, "50k-75k")) if it <= lim), ">75k")
    ratio = (pt / it) if (it is not None and it > 0 and pt is not None) else None
    cw = float(vals.get("cw", 0.0))
    eff_in = vals.get("eff_in")
    if eff_in is None:
        eff_in = compute_effective_input_tokens(float(vals["nc"]), cw, float(vals["cr"]))
    return {
        "card_id": cid, "attempt": att, "passed": bool(vals["passed"]), "card_finished": bool(vals["finished"]),
        "initial_tokens": it, "peak_tokens": pt, "growth_ratio": ratio, "non_cached": vals["nc"],
        "cache_read": vals["cr"], "cache_write": cw, "effective_input": float(eff_in),
        "total_tokens": vals["tot"], "quota_pct": vals["quota"],
        "bucket": bucket, "complexity": _bucket_cx(vals["loc"], vals["files"]),
    }


def _resolve_passed(la: dict[str, Any], card: dict[str, Any], group: Sequence[dict[str, Any]]) -> bool:
    return (str(la["outcome"]).lower() == "pass") if la.get("outcome") else ((card.get("status") == "completed") if card else all(s.get("status") != "error" for s in group))


def _attr_values(attrs: Sequence[dict[str, Any]], key: str) -> list[Any]:
    return [a.get(key) for a in attrs]


def _extract_context_bounds(attrs: Sequence[dict[str, Any]], la: dict[str, Any], turns: list[float]) -> tuple[float | None, float | None]:
    peak_v = [v for a in attrs if (v := _num(a.get("agent_os.peak_context_tokens"))) is not None]
    init_t = _first(*_attr_values(attrs, "agent_os.initial_context_tokens"), la.get("initial_context_tokens"), turns[0] if turns else None)
    peak_t = _first(max(peak_v) if peak_v else None, la.get("peak_context_tokens"), max(turns) if turns else None)
    return init_t, peak_t


def _span_attempt_row(
    key: tuple[str, int],
    group: list[dict[str, Any]],
    la: dict[str, Any],
    card: dict[str, Any],
    has_card_id: bool,
    cache_cfg: tuple[str, Mapping[str, Mapping[str, float]] | None] = ("5m", None),
) -> dict[str, Any]:
    ordered = sorted(group, key=lambda s: (int(s.get("start_ns") or 0), int(s.get("end_ns") or 0)))
    nc, cr, cw, eff_in, tot, turns = _leaf_token_sums(ordered, cache_ttl=cache_cfg[0], cache_pricing=cache_cfg[1])
    attrs = [s.get("attributes") or {} for s in ordered]
    init_t, peak_t = _extract_context_bounds(attrs, la, turns)
    passed = _resolve_passed(la, card, ordered)
    finished = (card.get("status") == "completed") if card else (passed and has_card_id)
    quota = _first(la.get("quota_pct_used"), *_attr_values(attrs, "agent_os.quota_pct"), *_attr_values(attrs, "agent_os.quota_pct_used"))
    return _make_row(key[0], key[1], {
        "passed": passed, "finished": finished, "init_t": init_t, "peak_t": peak_t,
        "nc": nc, "cr": cr, "cw": cw, "eff_in": eff_in, "tot": tot, "quota": quota,
        "loc": _first(la.get("net_loc"), card.get("net_loc")), "files": _first(la.get("files_touched"), card.get("files_touched")),
    })


def _ledger_row(
    cid: str,
    num: int,
    att: dict[str, Any],
    card: dict[str, Any],
    cache_cfg: tuple[str, Mapping[str, Mapping[str, float]] | None] = ("5m", None),
) -> dict[str, Any]:
    nc, cr = _num(att.get("non_cached_input_tokens")) or 0.0, _num(att.get("cache_read_tokens")) or 0.0
    cw = _num(att.get("cache_write_tokens")) or 0.0
    eff_in = compute_effective_input_tokens(nc, cw, cr, cache_ttl=cache_cfg[0], cache_pricing=cache_cfg[1])
    tot = nc + cr + cw + (_num(att.get("output_tokens")) or 0.0) + (_num(att.get("reasoning_output_tokens")) or 0.0)
    return _make_row(cid, num, {
        "passed": _resolve_passed(att, card, ()), "finished": card.get("status") == "completed",
        "init_t": _num(att.get("initial_context_tokens")), "peak_t": _num(att.get("peak_context_tokens")),
        "nc": nc, "cr": cr, "cw": cw, "eff_in": eff_in, "tot": tot,
        "quota": _first(att.get("quota_pct_used"), card.get("quota_pct_used")),
        "loc": _first(att.get("net_loc"), card.get("net_loc")), "files": _first(att.get("files_touched"), card.get("files_touched")),
    })


def _index_ledgers(ledgers: Sequence[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], dict[tuple[str, int], dict[str, Any]]]:
    cards = {str(c["card_id"]): c for c in ledgers if c.get("card_id")}
    return cards, {(cid, int(a.get("number", i))): a for cid, c in cards.items() for i, a in enumerate(c.get("attempts") or (), 1) if isinstance(a, dict)}


def _has_context_or_llm_signal(sp: dict[str, Any]) -> bool:
    attrs = sp.get("attributes") or {}
    if _is_llm_span(sp):
        return True
    return attrs.get("agent_os.initial_context_tokens") is not None or attrs.get("agent_os.peak_context_tokens") is not None


def _join_attempts(
    spans: Sequence[dict[str, Any]],
    ledgers: Sequence[dict[str, Any]],
    cutoff_ns: int | None = None,
    *,
    cache_ttl: str = "5m",
    cache_pricing: Mapping[str, Mapping[str, float]] | None = None,
) -> list[dict[str, Any]]:
    cards, lmap = _index_ledgers(ledgers)
    index = _span_index(spans)
    groups: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    explicit_card: set[tuple[str, int]] = set()
    for sp in spans:
        cid_raw = _inherited_attr(sp, "agent_os.card_id", index)
        if not cid_raw and not _has_context_or_llm_signal(sp):
            continue
        cid = str(cid_raw or sp.get("trace_id") or "")
        att = int(_num(_inherited_attr(sp, "agent_os.attempt", index)) or 1)
        groups[(cid, att)].append(sp)
        if cid_raw:
            explicit_card.add((cid, att))
    cache_cfg = (cache_ttl, cache_pricing)
    span_rows = [
        _span_attempt_row(k, g, lmap.get(k, {}), cards.get(k[0], {}), k in explicit_card, cache_cfg)
        for k, g in sorted(groups.items())
    ]
    ledger_rows = [
        _ledger_row(cid, num, att, cards[cid], cache_cfg)
        for (cid, num), att in sorted(lmap.items())
        if (cid, num) not in groups and _ledger_in_window(att, cards[cid], cutoff_ns)
    ]
    return [*span_rows, *ledger_rows]


def _group_rows_duckdb(rows: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
    import duckdb
    con = duckdb.connect(":memory:")
    try:
        con.execute("CREATE TABLE attempts (bucket VARCHAR, complexity VARCHAR, passed BOOLEAN, init_t DOUBLE, peak_t DOUBLE, ratio DOUBLE, nc DOUBLE, cr DOUBLE, cw DOUBLE, eff_in DOUBLE)")
        params = [
            [r["bucket"], r["complexity"], bool(r["passed"]), r["initial_tokens"], r["peak_tokens"], r["growth_ratio"], r["non_cached"], r["cache_read"], r["cache_write"], r["effective_input"]]
            for r in rows
        ]
        if hasattr(con, "executemany"):
            con.executemany("INSERT INTO attempts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", params)
        else:
            for p in params:
                con.execute("INSERT INTO attempts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", p)
        return list(con.execute("SELECT bucket, complexity, COUNT(*), SUM(CASE WHEN passed THEN 1 ELSE 0 END), MEDIAN(init_t), MEDIAN(peak_t), MEDIAN(ratio), SUM(nc), SUM(cr), SUM(cw), SUM(eff_in) FROM attempts GROUP BY bucket, complexity").fetchall())
    finally:
        con.close()


def _group_rows_stdlib(rows: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        grouped[(r["bucket"], r["complexity"])].append(r)
    return [
        (
            b, c, len(rs), sum(1 for x in rs if x["passed"]),
            _med([x["initial_tokens"] for x in rs]), _med([x["peak_tokens"] for x in rs]),
            _med([x["growth_ratio"] for x in rs]), sum(x["non_cached"] for x in rs),
            sum(x["cache_read"] for x in rs), sum(x["cache_write"] for x in rs),
            sum(x["effective_input"] for x in rs),
        )
        for (b, c), rs in grouped.items()
    ]


def _group_rows_with_engine(rows: list[dict[str, Any]], use_db: bool) -> tuple[list[tuple[Any, ...]], str]:
    if use_db:
        try:
            import duckdb
            duck_err = getattr(duckdb, "Error", RuntimeError)
            err_types = (ImportError, OSError, RuntimeError, AttributeError, ValueError, duck_err) if isinstance(duck_err, type) and issubclass(duck_err, BaseException) else (ImportError, OSError, RuntimeError, AttributeError, ValueError)
            try:
                return _group_rows_duckdb(rows), "duckdb"
            except err_types:
                pass
        except (ImportError, OSError):
            pass
    return _group_rows_stdlib(rows), "stdlib"


def _bucket_cache_metrics(row: tuple[Any, ...]) -> tuple[float | None, float]:
    nc = _num(row[7]) or 0.0
    cr = _num(row[8]) or 0.0
    cw = (_num(row[9]) or 0.0) if len(row) > 9 else 0.0
    raw_eff = _num(row[10]) if len(row) > 10 else None
    eff = compute_effective_input_tokens(nc, cw, cr) if raw_eff is None else raw_eff
    return _div(cr, nc + cw + cr), round(eff, 1)


def _round_opt(value: Any, digits: int) -> float | None:
    parsed = _num(value)
    return None if parsed is None else round(parsed, digits)


def _format_one_bucket(row: tuple[Any, ...], min_warn: int, min_recal: int) -> dict[str, Any]:
    n, succ = int(row[2]), int(row[3] or 0)
    lo, hi = compute_wilson_ci(succ, n)
    hit_rate, eff_in = _bucket_cache_metrics(row)
    tier = "calibrated_recommendation" if n >= min_recal else ("directional_warning" if n >= min_warn else "suppressed")
    return {
        "initial_context_bucket": str(row[0]), "complexity": str(row[1]), "n": n, "successes": succ,
        "pass_rate": _div(succ, n) or 0.0, "wilson_ci_95": [round(lo, 4), round(hi, 4)],
        "median_initial_tokens": _round_opt(row[4], 1),
        "median_peak_tokens": _round_opt(row[5], 1),
        "median_growth_ratio": _round_opt(row[6], 2),
        "cache_hit_rate": hit_rate,
        "effective_input_tokens": eff_in,
        "recommendation_tier": tier,
    }


def _build_recommendations(buckets: list[dict[str, Any]], min_warn: int, min_recal: int) -> list[dict[str, Any]]:
    by_cx, recs = {(b["complexity"], b["initial_context_bucket"]): b for b in buckets}, []
    for b in buckets:
        base = by_cx.get((b["complexity"], "0-25k"))
        if base and b["initial_context_bucket"] not in ("0-25k", "unknown") and min(b["n"], base["n"]) >= min_warn and b["wilson_ci_95"][1] < base["wilson_ci_95"][0]:
            tier = "calibrated_recommendation" if min(b["n"], base["n"]) >= min_recal else "directional_warning"
            recs.append({"tier": tier, "complexity": b["complexity"], "bucket": b["initial_context_bucket"], "n": b["n"], "baseline_n": base["n"], "pass_rate": b["pass_rate"], "baseline_pass_rate": base["pass_rate"], "message": f"[{tier}] {b['complexity']} cards at {b['initial_context_bucket']} pass {b['pass_rate'] * 100:.1f}% vs {base['pass_rate'] * 100:.1f}% at 0-25k (n={b['n']})."})
    return recs


def _aggregate_overall_totals(rows: list[dict[str, Any]]) -> tuple[int, dict[str, float], list[float], list[float | None]]:
    finished_ids: set[str] = set()
    totals = {"nc": 0.0, "cr": 0.0, "cw": 0.0, "eff_in": 0.0, "tot": 0.0}
    quotas: list[float] = []
    ratios: list[float | None] = []
    for r in rows:
        if r["card_finished"] and r["card_id"]:
            finished_ids.add(str(r["card_id"]))
        totals["nc"] += r["non_cached"]
        totals["cr"] += r["cache_read"]
        totals["cw"] += r["cache_write"]
        totals["eff_in"] += r["effective_input"]
        totals["tot"] += r["total_tokens"]
        if r["quota_pct"] is not None:
            quotas.append(r["quota_pct"])
        ratios.append(r["growth_ratio"])
    return len(finished_ids), totals, quotas, ratios


def _overall_metrics(rows: list[dict[str, Any]]) -> tuple[int, dict[str, Any]]:
    fin_n, totals, quotas, ratios = _aggregate_overall_totals(rows)
    med_r = _med(ratios)
    return fin_n, {
        "cache_hit_rate": _div(totals["cr"], totals["nc"] + totals["cw"] + totals["cr"]),
        "effective_input_tokens": round(totals["eff_in"], 1),
        "effective_input_per_finished_card": _div(totals["eff_in"], fin_n, 1),
        "median_growth_ratio": None if med_r is None else round(med_r, 2),
        "tokens_per_finished_card": _div(totals["tot"], fin_n, 1),
        "quota_per_finished_card": _div(sum(quotas), fin_n, 2) if quotas else None,
    }


def _collect_model_drift(spans: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    index = _span_index(spans)
    counts: dict[tuple[str, str], int] = defaultdict(int)
    cards_by_pair: dict[tuple[str, str], set[str]] = defaultdict(set)
    for sp in spans:
        attrs = sp.get("attributes") or {}
        req = str(attrs.get("gen_ai.request.model") or "").strip()
        resp = str(attrs.get("gen_ai.response.model") or "").strip()
        if req and resp and req != resp:
            pair = (req, resp)
            counts[pair] += 1
            if (cid := _inherited_attr(sp, "agent_os.card_id", index)):
                cards_by_pair[pair].add(str(cid))
    return [
        {
            "request_model": req,
            "response_model": resp,
            "count": cnt,
            "cards": sorted(cards_by_pair[(req, resp)]),
            "message": f"[model_drift] requested '{req}' but served '{resp}' ({cnt} span(s))",
        }
        for (req, resp), cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]


def _thrash_diag(rows: list[dict[str, Any]]) -> dict[str, int]:
    return {"high_growth_attempts": sum((r["growth_ratio"] or 0.0) >= 2.5 for r in rows), "peak_over_100k_attempts": sum((r["peak_tokens"] or 0.0) > 100_000 for r in rows)}


def _window_bounds(since: str, now_ns: Any) -> int | None:
    since_sec = telemetry_cli.parse_since_seconds(since)
    if since_sec is None:
        return None
    ref_ns = time.time_ns() if now_ns is None else int(now_ns)
    return ref_ns - since_sec * 1_000_000_000


def _filtered_spans(spans: Sequence[dict[str, Any]] | None, cutoff_ns: int | None, telemetry_dir: Path | str | None) -> list[dict[str, Any]]:
    if spans is None:
        return telemetry.read_spans(Path(telemetry_dir) if telemetry_dir else None, since_ns=cutoff_ns)
    raw = list(spans)
    return raw if cutoff_ns is None else [s for s in raw if s.get("start_ns", 0) >= cutoff_ns]


def build_calibration_report(spans: Sequence[dict[str, Any]] | None = None, ledgers: Sequence[dict[str, Any]] | None = None, *, since: str = "30d", telemetry_dir: Path | str | None = None, runs_dir: Path | str | None = None, **opts: Any) -> dict[str, Any]:
    """Compute stratified exogenous context-rot calibration report (callable by CLI and `build report`)."""
    cutoff_ns = _window_bounds(since, opts.get("now_ns"))
    filtered = _filtered_spans(spans, cutoff_ns, telemetry_dir)
    cache_ttl = str(opts.get("cache_ttl") or "5m")
    cache_pricing = opts.get("cache_pricing")
    rows = _join_attempts(filtered, _load_ledgers(runs_dir) if ledgers is None else list(ledgers), cutoff_ns, cache_ttl=cache_ttl, cache_pricing=cache_pricing)
    min_warn, min_recal = _load_sample_floors(opts.get("policy_root"))
    use_db = bool(opts.get("use_duckdb", True)) and bool(rows) and duckdb_available()
    grouped, engine = _group_rows_with_engine(rows, use_db)
    buckets = [_format_one_bucket(r, min_warn, min_recal) for r in sorted(grouped, key=lambda t: (t[1], _BUCKET_ORDER.index(t[0]) if t[0] in _BUCKET_ORDER else 9))]
    fin_n, overall = _overall_metrics(rows)
    return {
        "since": since, "engine": engine, "attempts_count": len(rows), "finished_cards": fin_n,
        "sample_floors": {"directional_warning": min_warn, "calibrated_recommendation": min_recal},
        "overall": overall, "buckets": buckets, "recommendations": _build_recommendations(buckets, min_warn, min_recal),
        "model_drift": _collect_model_drift(filtered), "thrashing_diagnostics": _thrash_diag(rows),
    }


def _fmt_opt(value: Any, suffix: str = "") -> str:
    return "n/a" if value is None else f"{value}{suffix}"


def render_calibration_report(report: Mapping[str, Any]) -> str:
    """Render calibrated context-rot analytics with `n`, Wilson 95% CIs, and gated recommendations."""
    ov, td = report["overall"], report["thrashing_diagnostics"]
    floors = report.get("sample_floors") or {}
    min_w, min_r = floors.get("directional_warning", DEFAULT_MIN_WARN), floors.get("calibrated_recommendation", DEFAULT_MIN_RECALIBRATE)
    chr_txt = f"{ov['cache_hit_rate'] * 100:.1f}%" if ov["cache_hit_rate"] is not None else "n/a"
    lines = [
        f"Context calibration (--since {report['since']}, engine={report['engine']}) | {report['attempts_count']} attempt(s), {report['finished_cards']} finished card(s)",
        f"Overall: cache_hit={chr_txt}  eff_in={_fmt_opt(ov.get('effective_input_tokens'))}  median_growth={_fmt_opt(ov['median_growth_ratio'], 'x')}  tokens/card={_fmt_opt(ov['tokens_per_finished_card'])}  quota/card={_fmt_opt(ov['quota_per_finished_card'])}",
        f"Thrashing diagnostics (endogenous peak): high_growth(>=2.5x)={td['high_growth_attempts']}  peak>100k={td['peak_over_100k_attempts']}",
        "Stratified pass rates (initial_context_tokens x complexity, Wilson 95% CI):",
        *(f"  {b['initial_context_bucket']:<8} {b['complexity']:<8} n={b['n']:<4} pass={b['pass_rate'] * 100:5.1f}%  Wilson 95% CI=[{b['wilson_ci_95'][0] * 100:4.1f}%, {b['wilson_ci_95'][1] * 100:4.1f}%]  growth={_fmt_opt(b['median_growth_ratio'], 'x')}  [{b['recommendation_tier']}]" for b in report["buckets"]),
        "Recommendations: " + (f"suppressed (need n>={min_w} directional / n>={min_r} calibrated per stratum)" if not report["recommendations"] else "\n" + "\n".join(f"  - {r['message']}" for r in report["recommendations"])),
    ]
    drift = report.get("model_drift") or []
    if drift:
        lines.append("Model drift alerts:\n" + "\n".join(f"  - {d['message']}" for d in drift))
    return "\n".join(lines)


def run_context_cli(options: Any) -> int:
    """CLI handler for `agent-os telemetry context [--since 30d] [--json]`."""
    cwd = Path.cwd()
    policy_root = cwd if (cwd / ".ai" / "policies" / "context-budget.yaml").is_file() else None
    try:
        report = build_calibration_report(since=options.since, telemetry_dir=options.directory, runs_dir=getattr(options, "runs_dir", None), policy_root=policy_root)
    except ValueError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if options.as_json else render_calibration_report(report))
    return 0

def add_context_subparser(subparsers: Any) -> None:
    """Register `agent-os telemetry context` subcommand on `telemetry_cli`'s subparsers."""
    p = subparsers.add_parser("context", help="Calibrated context-rot analytics (Wilson 95%% CIs, n>=30/80 gates)")
    for flag, kw in (("--since", {"default": "30d"}), ("--dir", {"dest": "directory", "type": Path, "default": None}), ("--runs-dir", {"dest": "runs_dir", "type": Path, "default": None}), ("--json", {"action": "store_true", "dest": "as_json"})):
        p.add_argument(flag, **kw)
    p.set_defaults(func=run_context_cli)
