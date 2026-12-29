#!/usr/bin/env python3
"""CLI for inspecting Agent OS step-level telemetry (`trace`, `export`)."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_os import telemetry

_META_FIELDS: tuple[tuple[str, str], ...] = (
    ("agent_os.failure_category", "cat"), ("error.type", "error"), ("agent_os.service", "svc"),
    ("agent_os.card_id", "card"), ("gen_ai.tool.name", "tool"), ("gen_ai.request.model", "model"),
)
_WAIT_KEYS: tuple[str, ...] = ("agent_os.queue_wait_ms", "agent_os.lock_wait_ms", "agent_os.quota_wait_ms")


def find_first_failure(trace_spans: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return the earliest leaf failing span in a trace (earliest `end_ns`, then `start_ns`)."""
    errors = [s for s in trace_spans if s.get("status") == "error"]
    if not errors:
        return None
    failing_parents = {s.get("parent_span_id", "") for s in errors if s.get("parent_span_id")}
    candidates = [s for s in errors if s.get("span_id") not in failing_parents] or errors
    return min(candidates, key=lambda s: (s.get("end_ns", 0), s.get("start_ns", 0)))


def _match_trace_id(spans: list[dict[str, Any]], needle: str) -> str | None:
    """Resolve `latest`, exact/prefix `trace_id`, or `agent_os.card_id` to one trace ID."""
    if not needle or needle.lower() == "latest":
        return spans[-1]["trace_id"]
    lower = needle.lower()
    for predicate in (
        lambda s: s["trace_id"].lower() == lower,
        lambda s: s["trace_id"].lower().startswith(lower),
        lambda s: str((s.get("attributes") or {}).get("agent_os.card_id") or "") == needle,
    ):
        matched = [s for s in spans if predicate(s)]
        if matched:
            return matched[-1]["trace_id"]
    return None


def find_trace_spans(spans: list[dict[str, Any]], query: str) -> tuple[str | None, list[dict[str, Any]]]:
    """Resolve `latest`, a trace ID (or prefix), or a `card_id` into `(trace_id, spans)`."""
    if not spans:
        return None, []
    target_id = _match_trace_id(spans, query.strip())
    if not target_id:
        return None, []
    matched = [s for s in spans if s["trace_id"] == target_id]
    return target_id, sorted(matched, key=lambda s: (s["start_ns"], s["end_ns"]))


def _format_span_meta(span: dict[str, Any]) -> str:
    """Render concise key=value metadata tags for one waterfall row."""
    attrs = span.get("attributes") or {}
    parts = [f"{tag}={attrs[key]}" for key, tag in _META_FIELDS if attrs.get(key)]
    in_tok, out_tok = attrs.get("gen_ai.usage.input_tokens"), attrs.get("gen_ai.usage.output_tokens")
    if in_tok is not None or out_tok is not None:
        cache_r = attrs.get("gen_ai.usage.cache_read_input_tokens")
        parts.append(f"tok={in_tok or 0}/{cache_r if cache_r is not None else '-'}/{out_tok or 0}")
    waits = sum(int(attrs.get(k) or 0) for k in _WAIT_KEYS)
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
    spans = telemetry.read_spans(options.directory)
    trace_id, trace_spans = find_trace_spans(spans, options.run)
    if not trace_id:
        print(f"ERROR: no trace found matching '{options.run}'", file=sys.stderr)
        return 1
    if options.otlp_endpoint:
        raw = [s for s in telemetry.read_raw_otlp_spans(options.directory) if s.get("traceId") == trace_id]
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
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os telemetry`."""
    options = build_telemetry_parser().parse_args(list(arguments) if arguments is not None else None)
    return int(options.func(options))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
