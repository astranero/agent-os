#!/usr/bin/env python3
"""CLI for inspecting Agent OS step-level telemetry (`trace`, `where`, `ingest`, `export`)."""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_os import telemetry

_SINCE_RE = re.compile(r"^(\d+)([dhms])$", re.IGNORECASE)
_UNIT_SECONDS: dict[str, int] = {"d": 86400, "h": 3600, "m": 60, "s": 1}
_WHERE_BY_CHOICES: tuple[str, ...] = ("stage", "category", "service", "lever")

_META_FIELDS: tuple[tuple[str, str], ...] = (
    ("agent_os.failure_category", "cat"), ("error.type", "error"), ("agent_os.service", "svc"),
    ("agent_os.card_id", "card"), ("gen_ai.tool.name", "tool"), ("gen_ai.request.model", "model"),
)
_WAIT_KEYS: tuple[str, ...] = ("agent_os.queue_wait_ms", "agent_os.lock_wait_ms", "agent_os.quota_wait_ms")
_TOKEN_KEYS: tuple[str, ...] = (
    "gen_ai.usage.input_tokens", "gen_ai.usage.non_cached_input_tokens",
    "gen_ai.usage.cache_read_input_tokens", "gen_ai.usage.cache_write_input_tokens",
    "gen_ai.usage.output_tokens", "gen_ai.usage.reasoning_output_tokens",
)


def _safe_int(value: Any, default: int = 0) -> int:
    """Coerce ints, finite floats, or numeric strings to int without raising."""
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, (int, float)):
        return int(value) if value == value and abs(value) != float("inf") else default
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default


def _span_index(spans: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    return {(s.get("trace_id") or "", s.get("span_id") or ""): s for s in spans if s.get("span_id")}


def _ancestors_of(
    span: dict[str, Any], index: dict[tuple[str, str], dict[str, Any]]
) -> list[tuple[str, str]]:
    """Return `(trace_id, span_id)` keys of all ancestors of `span` (cycle-safe)."""
    trace_id = span.get("trace_id") or ""
    cur_parent = span.get("parent_span_id") or ""
    seen = {(trace_id, span.get("span_id") or "")}
    ancestors: list[tuple[str, str]] = []
    while cur_parent:
        key = (trace_id, cur_parent)
        if key in seen:
            break
        seen.add(key)
        ancestors.append(key)
        parent_span = index.get(key)
        cur_parent = (parent_span.get("parent_span_id") or "") if parent_span else ""
    return ancestors


def _leaf_subset(all_spans: list[dict[str, Any]], subset: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Exclude any span in `subset` that is an ancestor of another span in `subset`."""
    index = _span_index(all_spans)
    excluded: set[tuple[str, str]] = set()
    for sp in subset:
        excluded.update(_ancestors_of(sp, index))
    return [sp for sp in subset if (sp.get("trace_id") or "", sp.get("span_id") or "") not in excluded]


def find_first_failure(trace_spans: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the earliest leaf failing span in a trace (earliest `end_ns`, then `start_ns`)."""
    errors = [s for s in trace_spans if s.get("status") == "error"]
    if not errors:
        return None
    candidates = _leaf_subset(trace_spans, errors) or errors
    return min(candidates, key=lambda s: (s.get("end_ns", 0), s.get("start_ns", 0)))


def find_trace_spans(spans: list[dict[str, Any]], query: str) -> tuple[str | None, list[dict[str, Any]]]:
    """Resolve `latest`, a trace ID (or prefix), or a `card_id` into `(trace_id, spans)`."""
    from agent_os import telemetry_index

    return telemetry_index.resolve_trace_spans_from_list(spans, query)


def _format_span_meta(span: dict[str, Any]) -> str:
    """Render concise key=value metadata tags for one waterfall row."""
    attrs = span.get("attributes") or {}
    parts = [f"{tag}={attrs[key]}" for key, tag in _META_FIELDS if attrs.get(key)]
    in_tok, out_tok = attrs.get("gen_ai.usage.input_tokens"), attrs.get("gen_ai.usage.output_tokens")
    if in_tok is not None or out_tok is not None:
        cache_r = attrs.get("gen_ai.usage.cache_read_input_tokens")
        parts.append(f"tok={in_tok or 0}/{cache_r if cache_r is not None else '-'}/{out_tok or 0}")
    waits = sum(_safe_int(attrs.get(k)) for k in _WAIT_KEYS)
    if waits > 0:
        parts.append(f"wait={waits}ms")
    return " ".join(parts)


def _group_children(trace_spans: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    by_id = {s["span_id"] for s in trace_spans if s.get("span_id")}
    children: dict[str, list[dict[str, Any]]] = defaultdict(list)
    roots: list[dict[str, Any]] = []
    for sp in trace_spans:
        pid = sp.get("parent_span_id") or ""
        if pid and pid in by_id and pid != sp.get("span_id"):
            children[pid].append(sp)
        else:
            roots.append(sp)
    return roots, children


def _walk_tree(trace_spans: list[dict[str, Any]]) -> list[tuple[int, dict[str, Any]]]:
    """Order spans into a `(depth, span)` tree, attaching orphans safely without cycles."""
    roots, children = _group_children(trace_spans)
    ordered: list[tuple[int, dict[str, Any]]] = []
    visited: set[str] = set()

    def _visit(node: dict[str, Any], depth: int) -> None:
        sid = node.get("span_id", "")
        if sid and sid in visited:
            return
        if sid:
            visited.add(sid)
        ordered.append((depth, node))
        for child in children.get(sid, []):
            _visit(child, depth + 1)

    for root in roots:
        _visit(root, 0)
    for sp in trace_spans:
        if sp.get("span_id") not in visited:
            _visit(sp, 0)
    return ordered


def _format_waterfall_row(depth: int, sp: dict[str, Any], origin: int, first_fail_id: str | None) -> str:
    attrs = sp.get("attributes") or {}
    label = sp.get("name") or attrs.get("agent_os.stage") or "unknown"
    status = "ERR" if sp.get("status") == "error" else "OK "
    offset_ms = max(0.0, (sp["start_ns"] - origin) / 1e6)
    meta = _format_span_meta(sp)
    suffix = f"  {meta}" if meta else ""
    marker = "  << FIRST FAILURE" if sp.get("span_id") == first_fail_id else ""
    return f"[{status}] +{offset_ms:7.1f}ms  {sp['duration_ms']:7.1f}ms  {'  ' * depth}{label}{suffix}{marker}"


def render_trace_waterfall(trace_id: str, trace_spans: list[dict[str, Any]]) -> str:
    """Render an indented terminal waterfall with the first failing span highlighted."""
    if not trace_spans:
        return f"Trace {trace_id}: 0 spans"
    origin = min(s["start_ns"] for s in trace_spans)
    wall_ms = max(0.0, (max(s["end_ns"] for s in trace_spans) - origin) / 1e6)
    first_fail = find_first_failure(trace_spans)
    first_fail_id = first_fail.get("span_id") if first_fail else None
    lines = [f"Trace {trace_id} | {len(trace_spans)} span(s) | {wall_ms:.1f}ms | {'ERROR' if first_fail else 'OK'}"]
    if first_fail:
        fa = first_fail.get("attributes") or {}
        stage = fa.get("agent_os.stage") or first_fail["name"]
        lines.append(f"First failure: {stage} ({fa.get('agent_os.failure_category') or 'infra'}: {fa.get('error.type') or 'error'})")
    lines.append("")
    lines.extend(_format_waterfall_row(depth, sp, origin, first_fail_id) for depth, sp in _walk_tree(trace_spans))
    return "\n".join(lines)


def _cmd_trace(options: argparse.Namespace) -> int:
    trace_id, trace_spans = telemetry.find_trace_spans_fast(options.directory, options.run)
    if not trace_id:
        print(f"ERROR: no trace found matching '{options.run}'", file=sys.stderr)
        return 1
    if options.otlp_endpoint:
        raw = telemetry.read_raw_otlp_spans(options.directory, trace_id=trace_id)
        if not telemetry.export_otlp_http(raw, options.otlp_endpoint):
            print(f"ERROR: OTLP export failed for endpoint '{options.otlp_endpoint}'", file=sys.stderr)
            return 1
    if options.as_json:
        print(json.dumps({"trace_id": trace_id, "first_failure": find_first_failure(trace_spans), "spans": trace_spans}, indent=2))
    else:
        print(render_trace_waterfall(trace_id, trace_spans))
    return 0


def _cmd_export(options: argparse.Namespace) -> int:
    raw = telemetry.read_raw_otlp_spans(options.directory)
    if options.trace:
        prefix = options.trace.strip().lower()
        raw = [s for s in raw if str(s.get("traceId") or "").lower().startswith(prefix)]
    if not raw:
        print("OK: exported 0 span(s) (no matching spans)")
        return 0
    if not telemetry.export_otlp_http(raw, options.otlp_endpoint):
        print(f"ERROR: OTLP export failed for endpoint '{options.otlp_endpoint}'", file=sys.stderr)
        return 1
    print(f"OK: exported {len(raw)} span(s) to {options.otlp_endpoint}")
    return 0


def _cmd_ingest(options: argparse.Namespace) -> int:
    from agent_os import telemetry_ingest

    if not options.path.is_file():
        print(f"ERROR: transcript file not found: {options.path}", file=sys.stderr)
        return 1
    run_attrs = {"service": options.service, "card_id": options.card_id, "role": options.role, "attempt": options.attempt}
    result = telemetry_ingest.ingest_transcript(
        options.path,
        trace_id=options.trace,
        parent_span_id=options.parent_span or "",
        run_attrs=run_attrs,
        directory=options.directory,
        endpoint=options.otlp_endpoint,
    )
    if options.as_json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"OK: ingested {result['ingested']} chat span(s) "
            f"(skipped {result['skipped']}) into trace {result['trace_id']}"
        )
    return 0


def parse_since_seconds(raw: str) -> int | None:
    """Parse `--since` window (`7d`, `24h`, `30m`, `60s`, or `all`) into seconds."""
    text = raw.strip().lower()
    if text == "all":
        return None
    match = _SINCE_RE.match(text)
    if not match:
        raise ValueError(f"invalid --since duration '{raw}' (expected e.g. 7d, 24h, 30m, 60s, or all)")
    return int(match.group(1)) * _UNIT_SECONDS[match.group(2)]


def _leaf_error_spans(spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return _leaf_subset(spans, [s for s in spans if s.get("status") == "error"])


def _normalize_levers(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        items = sorted(str(item).strip() for item in value if str(item).strip())
        return "+".join(items) or "(none)"
    if isinstance(value, str) and value.strip():
        return value.strip()
    return "(none)"


def _resolve_inherited_attr(
    span: dict[str, Any], attr_key: str, index: dict[tuple[str, str], dict[str, Any]]
) -> Any:
    val = (span.get("attributes") or {}).get(attr_key)
    if val not in (None, "", []):
        return val
    for anc_key in _ancestors_of(span, index):
        anc = index.get(anc_key)
        if not anc:
            continue
        aval = (anc.get("attributes") or {}).get(attr_key)
        if aval not in (None, "", []):
            return aval
    return None


def _bucket_key(
    span: dict[str, Any], by: str, index: dict[tuple[str, str], dict[str, Any]] | None = None
) -> str:
    attrs = span.get("attributes") or {}
    if by == "category":
        return str(attrs.get("agent_os.failure_category") or "infra")
    if by == "service":
        val = _resolve_inherited_attr(span, "agent_os.service", index) if index is not None else attrs.get("agent_os.service")
        return str(val or "(unscoped)")
    if by == "lever":
        val = _resolve_inherited_attr(span, "agent_os.levers", index) if index is not None else attrs.get("agent_os.levers")
        return _normalize_levers(val)
    return str(attrs.get("agent_os.stage") or span.get("name") or "(unknown)")


def _leaf_llm_spans(spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    llm = [
        s for s in spans
        if (s.get("attributes") or {}).get("gen_ai.operation.name") == "chat"
        or any((s.get("attributes") or {}).get(k) is not None for k in _TOKEN_KEYS)
    ]
    return _leaf_subset(spans, llm)


def _span_token_counts(attrs: dict[str, Any]) -> tuple[int, int, int, int, int]:
    cr_t = _safe_int(attrs.get("gen_ai.usage.cache_read_input_tokens"))
    cw_t = _safe_int(attrs.get("gen_ai.usage.cache_write_input_tokens"))
    nc_raw = attrs.get("gen_ai.usage.non_cached_input_tokens")
    if nc_raw is not None:
        in_t = max(0, _safe_int(nc_raw))
    else:
        in_raw = max(0, _safe_int(attrs.get("gen_ai.usage.input_tokens")))
        in_t = max(0, in_raw - cr_t - cw_t) if (cr_t + cw_t > 0 and in_raw >= cr_t + cw_t) else in_raw
    return (
        in_t,
        cr_t,
        cw_t,
        _safe_int(attrs.get("gen_ai.usage.output_tokens")),
        _safe_int(attrs.get("gen_ai.usage.reasoning_output_tokens")),
    )


def _summarize_tokens(spans: list[dict[str, Any]], top: int) -> dict[str, Any]:
    leaves = _leaf_llm_spans(spans)
    by_label: dict[str, dict[str, int]] = defaultdict(
        lambda: {"input": 0, "cache_read": 0, "cache_write": 0, "output": 0, "reasoning": 0, "calls": 0}
    )
    tot_in = tot_cr = tot_cw = tot_out = tot_reason = 0
    for sp in leaves:
        attrs = sp.get("attributes") or {}
        in_t, cr_t, cw_t, out_t, r_t = _span_token_counts(attrs)
        tot_in, tot_cr, tot_cw, tot_out, tot_reason = (
            tot_in + in_t, tot_cr + cr_t, tot_cw + cw_t, tot_out + out_t, tot_reason + r_t
        )
        label = str(attrs.get("gen_ai.request.model") or attrs.get("agent_os.stage") or "chat")
        row = by_label[label]
        row["input"] += in_t
        row["cache_read"] += cr_t
        row["cache_write"] += cw_t
        row["output"] += out_t
        row["reasoning"] += r_t
        row["calls"] += 1
    ranked = sorted(
        [{"label": k, **v, "total": v["input"] + v["cache_read"] + v["cache_write"] + v["output"]} for k, v in by_label.items()],
        key=lambda r: (-r["total"], r["label"]),
    )
    eff_in = round(tot_in + 1.25 * tot_cw + 0.10 * tot_cr, 1)
    return {
        "leaf_calls": len(leaves), "total_input_tokens": tot_in, "total_cache_read_tokens": tot_cr,
        "total_cache_write_tokens": tot_cw, "total_output_tokens": tot_out, "total_reasoning_tokens": tot_reason,
        "effective_input_tokens": eff_in, "top": ranked[:top],
    }


def _summarize_slowest(spans: list[dict[str, Any]], top: int) -> list[dict[str, Any]]:
    stats: dict[str, list[float]] = defaultdict(list)
    for sp in spans:
        stage = str((sp.get("attributes") or {}).get("agent_os.stage") or sp.get("name") or "(unknown)")
        stats[stage].append(float(sp.get("duration_ms") or 0.0))
    rows = [
        {"stage": k, "count": len(vals), "total_ms": round(sum(vals), 1), "max_ms": round(max(vals), 1)}
        for k, vals in stats.items()
    ]
    return sorted(rows, key=lambda r: (-r["total_ms"], r["stage"]))[:top]


def _tokens_by_bucket(
    spans: list[dict[str, Any]], by: str, index: dict[tuple[str, str], dict[str, Any]]
) -> dict[str, dict[str, int]]:
    totals: dict[str, dict[str, int]] = defaultdict(lambda: {"input": 0, "cache_read": 0, "cache_write": 0, "output": 0, "total": 0})
    for sp in _leaf_llm_spans(spans):
        key = _bucket_key(sp, by, index)
        in_t, cr_t, cw_t, out_t, _ = _span_token_counts(sp.get("attributes") or {})
        bucket = totals[key]
        bucket["input"] += in_t
        bucket["cache_read"] += cr_t
        bucket["cache_write"] += cw_t
        bucket["output"] += out_t
        bucket["total"] += in_t + cr_t + cw_t + out_t
    return totals


def _make_funnel_row(
    key: str,
    errs: int,
    total: int,
    total_err: int,
    reasons: Counter[str],
    lever_tokens: dict[str, int] | None,
) -> dict[str, Any]:
    fail_pct = round(100.0 * errs / total, 1) if total else 0.0
    row: dict[str, Any] = {
        "key": key,
        "failures": errs,
        "failure_share_pct": round(100.0 * errs / total_err, 1) if total_err else 0.0,
        "total_spans": total,
        "fail_rate_pct": fail_pct,
        "pass_rate_pct": round(100.0 - fail_pct, 1) if total else 0.0,
        "top_reasons": [{"reason": r, "count": c} for r, c in reasons.most_common(3)],
    }
    if lever_tokens is not None:
        row["tokens"] = lever_tokens
    return row


def _build_funnel_rows(
    spans: list[dict[str, Any]], leaf_errors: list[dict[str, Any]], by: str, top: int
) -> list[dict[str, Any]]:
    index = _span_index(spans)
    totals: Counter[str] = Counter(_bucket_key(s, by, index) for s in (leaf_errors if by == "category" else spans))
    err_counts: Counter[str] = Counter()
    reasons: dict[str, Counter[str]] = defaultdict(Counter)
    for sp in leaf_errors:
        key = _bucket_key(sp, by, index)
        err_counts[key] += 1
        attrs = sp.get("attributes") or {}
        reason = str(attrs.get("agent_os.stage") if by == "category" else (attrs.get("agent_os.failure_category") or "infra"))
        reasons[key][reason] += 1
    key_pool = totals.keys() if (by == "lever" or not err_counts) else err_counts.keys()
    keys = sorted(key_pool, key=lambda k: (-err_counts[k], -totals[k], k))
    lever_toks = _tokens_by_bucket(spans, by, index) if by == "lever" else {}
    empty_tok = {"input": 0, "cache_read": 0, "cache_write": 0, "output": 0, "total": 0}
    return [
        _make_funnel_row(
            key, err_counts[key], totals[key], len(leaf_errors), reasons[key],
            lever_toks.get(key, dict(empty_tok)) if by == "lever" else None,
        )
        for key in keys[:top]
    ]


def build_where_report(
    spans: list[dict[str, Any]], *, since: str = "7d", by: str = "stage", top: int = 10, now_ns: int | None = None
) -> dict[str, Any]:
    """Compute failure funnel, slowest stages, leaf LLM tokens, and wait times."""
    if top < 1:
        raise ValueError(f"invalid --top value '{top}' (must be >= 1)")
    since_sec = parse_since_seconds(since)
    ref_ns = time.time_ns() if now_ns is None else now_ns
    filtered = spans if since_sec is None else [s for s in spans if s["start_ns"] >= ref_ns - since_sec * 1_000_000_000]
    leaf_errors = _leaf_error_spans(filtered)
    waits = {
        k.split(".", 1)[1]: sum(_safe_int((s.get("attributes") or {}).get(k)) for s in filtered)
        for k in _WAIT_KEYS
    }
    return {
        "since": since,
        "by": by,
        "total_spans": len(filtered),
        "total_failures": len(leaf_errors),
        "funnel": _build_funnel_rows(filtered, leaf_errors, by, top),
        "slowest_stages": _summarize_slowest(filtered, top),
        "tokens": _summarize_tokens(filtered, top),
        "waits_ms": waits,
    }


def _format_funnel_row(row: dict[str, Any], by: str) -> str:
    extras: list[str] = []
    if by == "lever":
        extras.append(f"pass={row['pass_rate_pct']:.1f}%")
        tok_total = (row.get("tokens") or {}).get("total", 0)
        if tok_total:
            extras.append(f"tok={tok_total}")
    why = ", ".join(f"{r['reason']} ({r['count']})" for r in row["top_reasons"])
    if why:
        extras.append(f"[{why}]")
    suffix = ("  " + " ".join(extras)) if extras else ""
    return f"  {row['failure_share_pct']:5.1f}%  {row['key']:<22} {row['failures']}/{row['total_spans']} failed{suffix}"


def _render_funnel_lines(report: dict[str, Any]) -> list[str]:
    total_err, by = report["total_failures"], report["by"]
    lines = ["  0 failures recorded."] if (total_err == 0 and by != "lever") else []
    for row in report["funnel"]:
        if total_err and row["failures"] == 0 and by != "lever":
            continue
        lines.append(_format_funnel_row(row, by))
    return lines


def render_where_report(report: dict[str, Any]) -> str:
    """Render a concise terminal failure funnel, slowest stages, token-heavy steps, and waits."""
    total_spans, total_err = report["total_spans"], report["total_failures"]
    if total_spans == 0:
        return f"No telemetry spans in window (--since {report['since']}): 0 spans."
    lines = [f"Telemetry failure funnel (--since {report['since']}, --by {report['by']}) | {total_err} failure(s) across {total_spans} span(s)"]
    lines.extend(_render_funnel_lines(report))
    slowest = report.get("slowest_stages") or []
    if slowest:
        lines.append("Slowest stages:")
        for row in slowest[:5]:
            lines.append(f"  {row['stage']:<24} total={row['total_ms']:7.1f}ms  max={row['max_ms']:7.1f}ms  ({row['count']}x)")
    tok = report["tokens"]
    if tok["leaf_calls"]:
        lines.append(f"Leaf LLM tokens ({tok['leaf_calls']} calls): in={tok['total_input_tokens']} cache_read={tok['total_cache_read_tokens']} out={tok['total_output_tokens']}")
        for item in tok.get("top") or []:
            lines.append(f"  {item['label']:<24} total={item['total']} (in={item['input']} cache_read={item['cache_read']} out={item['output']}, {item['calls']}x)")
    waits = report["waits_ms"]
    if any(waits.values()):
        lines.append(f"Wait time (ms): queue={waits['queue_wait_ms']} lock={waits['lock_wait_ms']} quota={waits['quota_wait_ms']}")
    return "\n".join(lines)


def _cmd_where(options: argparse.Namespace) -> int:
    try:
        since_sec = parse_since_seconds(options.since)
        now_ns = time.time_ns()
        cutoff_ns = None if since_sec is None else now_ns - since_sec * 1_000_000_000
        report = build_where_report(
            telemetry.read_spans(options.directory, since_ns=cutoff_ns),
            since=options.since, by=options.by, top=options.top, now_ns=now_ns,
        )
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    if options.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(render_where_report(report))
    return 0


def _cmd_context_lazy(options: argparse.Namespace) -> int:
    from agent_os import telemetry_analytics
    return int(telemetry_analytics.run_context_cli(options))


def _cmd_prune(options: argparse.Namespace) -> int:
    from agent_os import telemetry_index

    store = options.directory or telemetry.telemetry_dir()
    try:
        result = telemetry_index.prune_span_files(store, keep_days=options.keep_days, dry_run=bool(options.dry_run))
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    if options.as_json:
        print(json.dumps(result, indent=2))
    else:
        verb = "Would prune" if result["dry_run"] else "Pruned"
        print(f"OK: {verb} {len(result['pruned_files'])} file(s), kept {result['kept_files']}, freed {result['freed_bytes']} byte(s)")
    return 0


def build_telemetry_parser() -> argparse.ArgumentParser:
    """Build the `agent-os telemetry` CLI parser."""
    parser = argparse.ArgumentParser(prog="agent-os telemetry", description="Inspect and export Agent OS step-level telemetry.")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_trace = sub.add_parser("trace", help="Render waterfall for a trace ID, card ID, or 'latest'")
    p_trace.add_argument("run", nargs="?", default="latest")
    p_trace.add_argument("--dir", dest="directory", type=Path, default=None)
    p_trace.add_argument("--otlp-endpoint", default=None)
    p_trace.add_argument("--json", action="store_true", dest="as_json")
    p_trace.set_defaults(func=_cmd_trace)
    p_exp = sub.add_parser("export", help="Export stored spans to an OTLP/HTTP endpoint")
    p_exp.add_argument("--otlp-endpoint", required=True)
    p_exp.add_argument("--trace", default=None)
    p_exp.add_argument("--dir", dest="directory", type=Path, default=None)
    p_exp.set_defaults(func=_cmd_export)

    p_ing = sub.add_parser("ingest", help="Ingest Antigravity transcript_full.jsonl PLANNER_RESPONSE steps")
    p_ing.add_argument("path", type=Path)
    p_ing.add_argument("--trace", default=None)
    p_ing.add_argument("--parent-span", default=None)
    p_ing.add_argument("--service", default=None)
    p_ing.add_argument("--card", dest="card_id", default=None)
    p_ing.add_argument("--role", default=None)
    p_ing.add_argument("--attempt", type=int, default=None)
    p_ing.add_argument("--dir", dest="directory", type=Path, default=None)
    p_ing.add_argument("--otlp-endpoint", default=None)
    p_ing.add_argument("--json", action="store_true", dest="as_json")
    p_ing.set_defaults(func=_cmd_ingest)

    p_where = sub.add_parser("where", help="Failure funnel showing which stage fails most often and why")
    p_where.add_argument("--since", default="7d", help="Time window (e.g. 7d, 24h, 30m, 60s, all)")
    p_where.add_argument("--by", choices=_WHERE_BY_CHOICES, default="stage")
    p_where.add_argument("--top", type=int, default=10)
    p_where.add_argument("--dir", dest="directory", type=Path, default=None)
    p_where.add_argument("--json", action="store_true", dest="as_json")
    p_where.set_defaults(func=_cmd_where)
    p_ctx = sub.add_parser("context", help="Calibrated context-rot analytics (Wilson 95%% CIs, n>=30/80 gates)")
    for flag, kw in (("--since", {"default": "30d"}), ("--dir", {"dest": "directory", "type": Path, "default": None}), ("--runs-dir", {"dest": "runs_dir", "type": Path, "default": None}), ("--json", {"action": "store_true", "dest": "as_json"})):
        p_ctx.add_argument(flag, **kw)
    p_ctx.set_defaults(func=_cmd_context_lazy)
    p_pr = sub.add_parser("prune", help="Delete telemetry JSONL files older than --keep-days")
    p_pr.add_argument("--keep-days", type=int, default=30)
    p_pr.add_argument("--dir", dest="directory", type=Path, default=None)
    p_pr.add_argument("--dry-run", action="store_true")
    p_pr.add_argument("--json", action="store_true", dest="as_json")
    p_pr.set_defaults(func=_cmd_prune)
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os telemetry`."""
    options = build_telemetry_parser().parse_args(list(arguments) if arguments is not None else None)
    return int(options.func(options))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
