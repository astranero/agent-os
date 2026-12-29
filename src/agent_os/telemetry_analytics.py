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

from agent_os import telemetry, telemetry_cli

DEFAULT_MIN_WARN, DEFAULT_MIN_RECALIBRATE = 30, 80
_BUCKET_ORDER = ("0-25k", "25k-50k", "50k-75k", ">75k", "unknown")
_TOKEN_KEYS = ("gen_ai.usage.non_cached_input_tokens", "gen_ai.usage.input_tokens", "gen_ai.usage.cache_read_input_tokens", "gen_ai.usage.output_tokens")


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
        data = yaml.safe_load(pol.read_text(encoding="utf-8")) if pol and pol.is_file() else None
    except (OSError, yaml.YAMLError):
        data = None
    cal = data.get("calibration") if isinstance(data, dict) and isinstance(data.get("calibration"), dict) else {}
    return int(cal.get("min_samples_warn", DEFAULT_MIN_WARN)), int(cal.get("min_samples_recalibrate", DEFAULT_MIN_RECALIBRATE))

def _load_ledgers(runs_dir: Path | str | None) -> list[dict[str, Any]]:
    state = Path(os.environ.get("AGENT_OS_STATE_DIR", "").strip() or (Path.home() / ".local" / "state" / "agent-os"))
    folder = Path(runs_dir).expanduser() if runs_dir else Path(os.environ.get("AGENT_OS_RUNS_DIR", "").strip() or (state / "runs"))
    out: list[dict[str, Any]] = []
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else ():
        try:
            if isinstance(obj := json.loads(path.read_text(encoding="utf-8")), dict):
                out.append(obj)
        except (OSError, json.JSONDecodeError):
            continue
    return out

def _llm_leaves(group: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    llm = [s for s in group if (a := s.get("attributes") or {}).get("gen_ai.operation.name") == "chat" or any(a.get(k) is not None for k in _TOKEN_KEYS)]
    parents = {(s.get("trace_id", ""), s.get("parent_span_id", "")) for s in llm if s.get("parent_span_id")}
    return [s for s in llm if (s.get("trace_id", ""), s.get("span_id", "")) not in parents]

def _leaf_token_sums(group: Sequence[dict[str, Any]]) -> tuple[float, float, float, list[float]]:
    nc = cr = tot = 0.0
    turns: list[float] = []
    for sp in _llm_leaves(group):
        a = sp.get("attributes") or {}
        in_t, cr_t = (_first(a.get("gen_ai.usage.non_cached_input_tokens"), a.get("gen_ai.usage.input_tokens")) or 0.0), (_num(a.get("gen_ai.usage.cache_read_input_tokens")) or 0.0)
        tot += in_t + cr_t + (_num(a.get("gen_ai.usage.cache_write_input_tokens")) or 0.0) + (_num(a.get("gen_ai.usage.output_tokens")) or 0.0)
        nc, cr = nc + in_t, cr + cr_t
        if in_t + cr_t > 0:
            turns.append(in_t + cr_t)
    return nc, cr, tot, turns

def _make_row(cid: str, att: int, vals: dict[str, Any]) -> dict[str, Any]:
    it, pt = vals["init_t"], vals["peak_t"]
    bucket = "unknown" if it is None else next((lbl for lim, lbl in ((25_000, "0-25k"), (50_000, "25k-50k"), (75_000, "50k-75k")) if it <= lim), ">75k")
    ratio = (pt / it) if (it is not None and it > 0 and pt is not None) else None
    return {"card_id": cid, "attempt": att, "passed": bool(vals["passed"]), "card_finished": bool(vals["finished"]), "initial_tokens": it, "peak_tokens": pt, "growth_ratio": ratio, "non_cached": vals["nc"], "cache_read": vals["cr"], "total_tokens": vals["tot"], "quota_pct": vals["quota"], "bucket": bucket, "complexity": _bucket_cx(vals["loc"], vals["files"])}

def _resolve_passed(la: dict[str, Any], card: dict[str, Any], group: Sequence[dict[str, Any]]) -> bool:
    return (str(la["outcome"]).lower() == "pass") if la.get("outcome") else ((card.get("status") == "completed") if card else all(s.get("status") != "error" for s in group))

def _span_attempt_row(key: tuple[str, int], group: list[dict[str, Any]], la: dict[str, Any], card: dict[str, Any]) -> dict[str, Any]:
    nc, cr, tot, turns = _leaf_token_sums(group)
    attrs = [s.get("attributes") or {} for s in group]
    peak_v = [v for a in attrs if (v := _num(a.get("agent_os.peak_context_tokens"))) is not None]
    init_t = _first(*(a.get("agent_os.initial_context_tokens") for a in attrs), la.get("initial_context_tokens"), turns[0] if turns else None)
    peak_t = _first(max(peak_v) if peak_v else None, la.get("peak_context_tokens"), max(turns) if turns else None)
    passed = _resolve_passed(la, card, group)
    return _make_row(key[0], key[1], {"passed": passed, "finished": card.get("status") == "completed" if card else passed, "init_t": init_t, "peak_t": peak_t, "nc": nc, "cr": cr, "tot": tot, "quota": _first(la.get("quota_pct_used"), *(a.get("agent_os.quota_pct") for a in attrs)), "loc": _first(la.get("net_loc"), card.get("net_loc")), "files": _first(la.get("files_touched"), card.get("files_touched"))})

def _ledger_row(cid: str, num: int, att: dict[str, Any], card: dict[str, Any]) -> dict[str, Any]:
    nc, cr = _num(att.get("non_cached_input_tokens")) or 0.0, _num(att.get("cache_read_tokens")) or 0.0
    tot = nc + cr + (_num(att.get("cache_write_tokens")) or 0.0) + (_num(att.get("output_tokens")) or 0.0)
    return _make_row(cid, num, {"passed": _resolve_passed(att, card, ()), "finished": card.get("status") == "completed", "init_t": _num(att.get("initial_context_tokens")), "peak_t": _num(att.get("peak_context_tokens")), "nc": nc, "cr": cr, "tot": tot, "quota": _first(att.get("quota_pct_used"), card.get("quota_pct_used")), "loc": _first(att.get("net_loc"), card.get("net_loc")), "files": _first(att.get("files_touched"), card.get("files_touched"))})

def _index_ledgers(ledgers: Sequence[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], dict[tuple[str, int], dict[str, Any]]]:
    cards = {str(c["card_id"]): c for c in ledgers if c.get("card_id")}
    return cards, {(cid, int(a.get("number", i))): a for cid, c in cards.items() for i, a in enumerate(c.get("attempts") or (), 1) if isinstance(a, dict)}

def _join_attempts(spans: Sequence[dict[str, Any]], ledgers: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    cards, lmap = _index_ledgers(ledgers)
    groups: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for sp in spans:
        a = sp.get("attributes") or {}
        groups[(str(a.get("agent_os.card_id") or sp.get("trace_id") or ""), int(_num(a.get("agent_os.attempt")) or 1))].append(sp)
    return [*[_span_attempt_row(k, g, lmap.get(k, {}), cards.get(k[0], {})) for k, g in sorted(groups.items())], *[_ledger_row(cid, num, att, cards[cid]) for (cid, num), att in sorted(lmap.items()) if (cid, num) not in groups]]

def _group_rows(rows: list[dict[str, Any]], use_db: bool) -> list[tuple[Any, ...]]:
    if use_db:
        import duckdb
        con = duckdb.connect(":memory:")
        try:
            con.execute("CREATE TABLE attempts (bucket VARCHAR, complexity VARCHAR, passed BOOLEAN, init_t DOUBLE, peak_t DOUBLE, ratio DOUBLE, nc DOUBLE, cr DOUBLE)")
            for r in rows:
                con.execute("INSERT INTO attempts VALUES (?, ?, ?, ?, ?, ?, ?, ?)", [r["bucket"], r["complexity"], bool(r["passed"]), r["initial_tokens"], r["peak_tokens"], r["growth_ratio"], r["non_cached"], r["cache_read"]])
            return list(con.execute("SELECT bucket, complexity, COUNT(*), SUM(CASE WHEN passed THEN 1 ELSE 0 END), MEDIAN(init_t), MEDIAN(peak_t), MEDIAN(ratio), SUM(nc), SUM(cr) FROM attempts GROUP BY bucket, complexity").fetchall())
        finally:
            con.close()
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        grouped[(r["bucket"], r["complexity"])].append(r)
    return [(b, c, len(rs), sum(1 for x in rs if x["passed"]), _med([x["initial_tokens"] for x in rs]), _med([x["peak_tokens"] for x in rs]), _med([x["growth_ratio"] for x in rs]), sum(x["non_cached"] for x in rs), sum(x["cache_read"] for x in rs)) for (b, c), rs in grouped.items()]

def _format_one_bucket(row: tuple[Any, ...], min_warn: int, min_recal: int) -> dict[str, Any]:
    b, c, n, succ, m_init, m_peak, m_ratio, nc, cr = row
    lo, hi = compute_wilson_ci(int(succ), int(n))
    return {"initial_context_bucket": b, "complexity": c, "n": int(n), "successes": int(succ), "pass_rate": _div(succ, n) or 0.0, "wilson_ci_95": [round(lo, 4), round(hi, 4)], "median_initial_tokens": None if m_init is None else round(m_init, 1), "median_peak_tokens": None if m_peak is None else round(m_peak, 1), "median_growth_ratio": None if m_ratio is None else round(m_ratio, 2), "cache_hit_rate": _div(cr, nc + cr), "recommendation_tier": "calibrated_recommendation" if n >= min_recal else ("directional_warning" if n >= min_warn else "suppressed")}

def _build_recommendations(buckets: list[dict[str, Any]], min_warn: int, min_recal: int) -> list[dict[str, Any]]:
    by_cx, recs = {(b["complexity"], b["initial_context_bucket"]): b for b in buckets}, []
    for b in buckets:
        base = by_cx.get((b["complexity"], "0-25k"))
        if base and b["initial_context_bucket"] not in ("0-25k", "unknown") and min(b["n"], base["n"]) >= min_warn and b["wilson_ci_95"][1] < base["wilson_ci_95"][0]:
            tier = "calibrated_recommendation" if min(b["n"], base["n"]) >= min_recal else "directional_warning"
            recs.append({"tier": tier, "complexity": b["complexity"], "bucket": b["initial_context_bucket"], "n": b["n"], "baseline_n": base["n"], "pass_rate": b["pass_rate"], "baseline_pass_rate": base["pass_rate"], "message": f"[{tier}] {b['complexity']} cards at {b['initial_context_bucket']} pass {b['pass_rate'] * 100:.1f}% vs {base['pass_rate'] * 100:.1f}% at 0-25k (n={b['n']})."})
    return recs

def _overall_metrics(rows: list[dict[str, Any]]) -> tuple[int, dict[str, Any]]:
    fin_n = len({r["card_id"] for r in rows if r["card_finished"] and r["card_id"]})
    nc, cr = sum(r["non_cached"] for r in rows), sum(r["cache_read"] for r in rows)
    quotas, med_r = [r["quota_pct"] for r in rows if r["quota_pct"] is not None], _med([r["growth_ratio"] for r in rows])
    return fin_n, {"cache_hit_rate": _div(cr, nc + cr), "median_growth_ratio": None if med_r is None else round(med_r, 2), "tokens_per_finished_card": _div(sum(r["total_tokens"] for r in rows), fin_n, 1), "quota_per_finished_card": _div(sum(quotas), fin_n, 2) if quotas else None}

def _thrash_diag(rows: list[dict[str, Any]]) -> dict[str, int]:
    return {"high_growth_attempts": sum((r["growth_ratio"] or 0.0) >= 2.5 for r in rows), "peak_over_100k_attempts": sum((r["peak_tokens"] or 0.0) > 100_000 for r in rows)}

def _filtered_spans(spans: Sequence[dict[str, Any]] | None, since: str, telemetry_dir: Path | str | None, now_ns: Any) -> list[dict[str, Any]]:
    since_sec, ref_ns = telemetry_cli.parse_since_seconds(since), (time.time_ns() if now_ns is None else int(now_ns))
    raw = list(telemetry.read_spans(Path(telemetry_dir) if telemetry_dir else None) if spans is None else spans)
    return raw if since_sec is None else [s for s in raw if s.get("start_ns", 0) >= ref_ns - since_sec * 1_000_000_000]

def build_calibration_report(spans: Sequence[dict[str, Any]] | None = None, ledgers: Sequence[dict[str, Any]] | None = None, *, since: str = "30d", telemetry_dir: Path | str | None = None, runs_dir: Path | str | None = None, **opts: Any) -> dict[str, Any]:
    """Compute stratified exogenous context-rot calibration report (callable by CLI and `build report`)."""
    rows = _join_attempts(_filtered_spans(spans, since, telemetry_dir, opts.get("now_ns")), _load_ledgers(runs_dir) if ledgers is None else list(ledgers))
    min_warn, min_recal = _load_sample_floors(opts.get("policy_root"))
    use_db = bool(opts.get("use_duckdb", True)) and bool(rows) and duckdb_available()
    buckets = [_format_one_bucket(r, min_warn, min_recal) for r in sorted(_group_rows(rows, use_db), key=lambda t: (t[1], _BUCKET_ORDER.index(t[0]) if t[0] in _BUCKET_ORDER else 9))]
    fin_n, overall = _overall_metrics(rows)
    return {"since": since, "engine": "duckdb" if use_db else "stdlib", "attempts_count": len(rows), "finished_cards": fin_n, "sample_floors": {"directional_warning": min_warn, "calibrated_recommendation": min_recal}, "overall": overall, "buckets": buckets, "recommendations": _build_recommendations(buckets, min_warn, min_recal), "thrashing_diagnostics": _thrash_diag(rows)}

def render_calibration_report(report: Mapping[str, Any]) -> str:
    """Render calibrated context-rot analytics with `n`, Wilson 95% CIs, and gated recommendations."""
    ov, td = report["overall"], report["thrashing_diagnostics"]
    chr_txt = f"{ov['cache_hit_rate'] * 100:.1f}%" if ov["cache_hit_rate"] is not None else "n/a"
    return "\n".join([
        f"Context calibration (--since {report['since']}, engine={report['engine']}) | {report['attempts_count']} attempt(s), {report['finished_cards']} finished card(s)",
        f"Overall: cache_hit={chr_txt}  median_growth={ov['median_growth_ratio'] or 'n/a'}x  tokens/card={ov['tokens_per_finished_card'] or 'n/a'}  quota/card={ov['quota_per_finished_card'] or 'n/a'}",
        f"Thrashing diagnostics (endogenous peak): high_growth(>=2.5x)={td['high_growth_attempts']}  peak>100k={td['peak_over_100k_attempts']}",
        "Stratified pass rates (initial_context_tokens x complexity, Wilson 95% CI):",
        *(f"  {b['initial_context_bucket']:<8} {b['complexity']:<8} n={b['n']:<4} pass={b['pass_rate'] * 100:5.1f}%  Wilson 95% CI=[{b['wilson_ci_95'][0] * 100:4.1f}%, {b['wilson_ci_95'][1] * 100:4.1f}%]  growth={b['median_growth_ratio'] or 'n/a'}x  [{b['recommendation_tier']}]" for b in report["buckets"]),
        "Recommendations: " + ("suppressed (need n>=30 directional / n>=80 calibrated per stratum)" if not report["recommendations"] else "\n" + "\n".join(f"  - {r['message']}" for r in report["recommendations"])),
    ])

def run_context_cli(options: Any) -> int:
    """CLI handler for `agent-os telemetry context [--since 30d] [--json]`."""
    try:
        report = build_calibration_report(since=options.since, telemetry_dir=options.directory, runs_dir=getattr(options, "runs_dir", None))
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
