#!/usr/bin/env python3
"""Antigravity `transcript_full.jsonl` ingester producing OTLP `chat` spans."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agent_os import telemetry

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$", re.IGNORECASE)
_INT_STR_RE = re.compile(r"^-?\d+$")


def _opt_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) and value.is_integer() else None
    if isinstance(value, str) and _INT_STR_RE.match(value.strip()):
        return int(value.strip())
    return None


def _infer_provider_family(model: str | None) -> tuple[str | None, str | None]:
    if not model:
        return None, None
    low = model.lower()
    if "gemini" in low:
        return "gemini", "gemini"
    if any(tok in low for tok in ("claude", "opus", "sonnet", "haiku")):
        return "anthropic", "claude"
    if low.startswith(("gpt", "o1", "o3", "o4")):
        return "openai", "openai"
    return None, None


def _normalize_trace_id(raw: str) -> str:
    cleaned = raw.strip().replace("-", "").lower()
    if _HEX32_RE.match(cleaned) and set(cleaned) != {"0"}:
        return cleaned
    return hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()[:32]


def _resolve_parent_context(transcript_path: Path, trace_id: str | None, parent_span_id: str) -> tuple[str, str]:
    if trace_id and trace_id.strip():
        return _normalize_trace_id(trace_id), parent_span_id.strip()
    cur = telemetry.current_span()
    if cur is not None:
        return cur.trace_id, parent_span_id.strip() or cur.span_id
    env_parent = telemetry.parse_traceparent(os.environ.get("TRACEPARENT"))
    if env_parent is not None:
        return env_parent[0], parent_span_id.strip() or env_parent[1]
    for part in reversed(transcript_path.resolve().parts):
        if _UUID_RE.match(part):
            return _normalize_trace_id(part), parent_span_id.strip()
    return hashlib.sha256(str(transcript_path.resolve()).encode("utf-8")).hexdigest()[:32], parent_span_id.strip()


def _step_span_id(trace_id: str, ordinal: int, step_index: int, created_at: str) -> str:
    return hashlib.sha256(f"{trace_id}:{ordinal}:{step_index}:{created_at}".encode("utf-8")).hexdigest()[:16]


def parse_planner_steps(transcript_path: Path) -> list[dict[str, Any]]:
    """Stream `PLANNER_RESPONSE` JSON objects from an Antigravity `transcript_full.jsonl` file."""
    steps: list[dict[str, Any]] = []
    try:
        with open(transcript_path, encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                if "PLANNER_RESPONSE" not in raw:
                    continue
                text = raw.strip()
                if not text:
                    continue
                try:
                    obj = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and obj.get("type") == "PLANNER_RESPONSE":
                    steps.append(obj)
    except OSError:
        return []
    return steps


def _apply_step_status(sp: telemetry.Span, step: dict[str, Any]) -> None:
    status = str(step.get("status") or "").upper()
    err = str(step.get("error") or "").strip()
    if status not in ("ERROR", "FAILED") and not err:
        return
    low = err.lower()
    category = "quota_pause" if "quota" in low else ("timeout" if "timeout" in low else "infra")
    sp.fail(category, error_type="PlannerError", message=err or f"planner step status={status}")


def _first_str(mapping: Mapping[str, Any], *keys: str) -> str | None:
    for key in keys:
        if (val := str(mapping.get(key) or "").strip()):
            return val
    return None


def _first_int(mapping: Mapping[str, Any], *keys: str) -> int | None:
    for key in keys:
        if (val := _opt_int(mapping.get(key))) is not None:
            return val
    return None


def _extract_response_model(step: Mapping[str, Any]) -> str | None:
    if (direct := _first_str(step, "response_model", "served_model", "actual_model", "model_version")):
        return direct
    for nested_key in ("response", "message", "usage"):
        nested = step.get(nested_key)
        if isinstance(nested, Mapping) and (val := _first_str(nested, "model", "response_model")):
            return val
    return None


def _resolve_step_timing(step: Mapping[str, Any], fallback_ns: int) -> tuple[int, int]:
    parsed_start = telemetry.parse_iso_ns(step.get("created_at"))
    start_ns = _opt_int(step.get("_start_ns"))
    if start_ns is None:
        start_ns = fallback_ns if parsed_start is None else parsed_start
    parsed_end = telemetry.parse_iso_ns(step.get("completed_at"))
    end_ns = _opt_int(step.get("_end_ns"))
    if end_ns is None:
        end_ns = start_ns if parsed_end is None else parsed_end
    return start_ns, end_ns


def _resolve_step_provider(step: Mapping[str, Any], model: str | None, resp_model: str | None) -> tuple[str | None, str | None]:
    provider, family = _infer_provider_family(model or resp_model)
    if not provider and step.get("_default_provider"):
        return str(step["_default_provider"]), str(step.get("_default_family") or "") or None
    return provider, family


def _build_chat_span(
    step: dict[str, Any],
    idx: int,
    parent: tuple[str, str],
    context_stats: tuple[int | None, int | None],
    base_attrs: dict[str, Any],
    fallback_ns: int,
) -> telemetry.Span:
    eff_index = idx if (si := _opt_int(step.get("step_index"))) is None else si
    start_ns, end_ns = _resolve_step_timing(step, fallback_ns)
    model, resp_model = _first_str(step, "model"), _extract_response_model(step)
    provider, family = _resolve_step_provider(step, model, resp_model)
    in_tok = _opt_int(step.get("input_tokens"))
    nc_tok = _opt_int(step.get("non_cached_input_tokens"))
    if nc_tok is None and not step.get("_inclusive_input"):
        nc_tok = in_tok

    event_key = str(step.get("_event_key") or step.get("created_at") or "")
    sid = _step_span_id(parent[0], idx, eff_index, event_key)
    sp = telemetry.Span("chat", "chat", parent).set_timing(start_ns, end_ns, span_id=sid)
    sp.update({
        **base_attrs,
        "gen_ai.operation.name": "chat",
        "gen_ai.provider.name": provider,
        "agent_os.model_family": family,
        "gen_ai.request.model": model,
        "gen_ai.response.model": resp_model,
        "gen_ai.usage.input_tokens": in_tok,
        "gen_ai.usage.non_cached_input_tokens": nc_tok,
        "gen_ai.usage.cache_read_input_tokens": _opt_int(step.get("cache_read_tokens")),
        "gen_ai.usage.cache_write_input_tokens": _opt_int(step.get("cache_write_tokens")),
        "gen_ai.usage.output_tokens": _opt_int(step.get("output_tokens")),
        "gen_ai.usage.reasoning_output_tokens": _opt_int(step.get("reasoning_output_tokens")),
        "agent_os.initial_context_tokens": context_stats[0],
        "agent_os.peak_context_tokens": context_stats[1],
        "agent_os.step_index": eff_index,
    })
    _apply_step_status(sp, step)
    return sp


def _normalize_run_attrs(run_attrs: Mapping[str, Any] | None, transcript_path: Path) -> dict[str, Any]:
    out: dict[str, Any] = {"agent_os.transcript_path": str(transcript_path)}
    for key, value in (run_attrs or {}).items():
        if value is not None:
            out[key if "." in key else f"agent_os.{key}"] = value
    return out


def _turn_context(step: dict[str, Any]) -> int | None:
    in_tok = _opt_int(step.get("input_tokens"))
    cache_r = _opt_int(step.get("cache_read_tokens"))
    cache_w = _opt_int(step.get("cache_write_tokens"))
    if in_tok is None and cache_r is None and cache_w is None:
        return None
    if step.get("_inclusive_input") and in_tok is not None and in_tok >= (cache_r or 0) + (cache_w or 0):
        return in_tok
    return (in_tok or 0) + (cache_r or 0) + (cache_w or 0)


def _decode_otlp_attr_map(raw_attrs: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(raw_attrs, list):
        return out
    for item in raw_attrs:
        if isinstance(item, Mapping) and "key" in item:
            out[str(item["key"])] = telemetry._decode_value(item.get("value"))
    return out


def _claude_provider_defaults(hint: str) -> dict[str, Any]:
    is_claude = "claude" in hint.lower()
    return {"_default_provider": "anthropic" if is_claude else None, "_default_family": "claude" if is_claude else None}


def _is_inclusive_otlp_input(
    nc_tok: int | None, in_tok: int | None, cr_tok: int | None, cw_tok: int | None
) -> bool:
    cached = (cr_tok or 0) + (cw_tok or 0)
    return nc_tok is None and in_tok is not None and cached > 0 and in_tok >= cached


def _step_from_otlp_span(sp: Mapping[str, Any]) -> dict[str, Any] | None:
    attrs = _decode_otlp_attr_map(sp.get("attributes"))
    model = _first_str(attrs, "gen_ai.request.model", "model")
    in_tok = _first_int(attrs, "gen_ai.usage.input_tokens", "gen_ai.usage.prompt_tokens")
    out_tok = _first_int(attrs, "gen_ai.usage.output_tokens", "gen_ai.usage.completion_tokens")
    if model is None and in_tok is None and out_tok is None:
        return None
    nc_tok = _opt_int(attrs.get("gen_ai.usage.non_cached_input_tokens"))
    cr_tok = _first_int(attrs, "gen_ai.usage.cache_read_input_tokens", "gen_ai.usage.cache_read.input_tokens")
    cw_tok = _first_int(attrs, "gen_ai.usage.cache_write_input_tokens", "gen_ai.usage.cache_creation_input_tokens", "gen_ai.usage.cache_creation.input_tokens")
    status_obj = sp.get("status") if isinstance(sp.get("status"), Mapping) else {}
    return {
        "model": model, "response_model": _first_str(attrs, "gen_ai.response.model"),
        "input_tokens": in_tok, "non_cached_input_tokens": nc_tok,
        "cache_read_tokens": cr_tok, "cache_write_tokens": cw_tok, "output_tokens": out_tok,
        "reasoning_output_tokens": _opt_int(attrs.get("gen_ai.usage.reasoning_output_tokens")),
        "status": "ERROR" if status_obj.get("code") == 2 else "DONE", "error": str(status_obj.get("message") or ""),
        "_start_ns": _opt_int(sp.get("startTimeUnixNano")), "_end_ns": _opt_int(sp.get("endTimeUnixNano")),
        "_event_key": f"otlp:{sp.get('traceId', '')}:{sp.get('spanId', '')}",
        "_inclusive_input": _is_inclusive_otlp_input(nc_tok, in_tok, cr_tok, cw_tok),
        **_claude_provider_defaults(str(sp.get("name") or "")),
    }


def _step_from_otlp_log(rec: Mapping[str, Any]) -> dict[str, Any] | None:
    attrs = _decode_otlp_attr_map(rec.get("attributes"))
    model = _first_str(attrs, "gen_ai.request.model", "model")
    in_tok = _first_int(attrs, "gen_ai.usage.input_tokens", "input_tokens")
    out_tok = _first_int(attrs, "gen_ai.usage.output_tokens", "output_tokens")
    if model is None and in_tok is None and out_tok is None:
        return None
    body_val = telemetry._decode_value(rec.get("body")) if isinstance(rec.get("body"), Mapping) else rec.get("body")
    event_name = str(attrs.get("event.name") or body_val or "")
    start_ns = _first_int(rec, "timeUnixNano", "observedTimeUnixNano")
    dur_ms = _opt_int(attrs.get("duration_ms")) or 0
    return {
        "model": model, "response_model": _first_str(attrs, "gen_ai.response.model", "response_model"),
        "input_tokens": in_tok,
        "cache_read_tokens": _first_int(attrs, "gen_ai.usage.cache_read_input_tokens", "cache_read_tokens"),
        "cache_write_tokens": _first_int(attrs, "gen_ai.usage.cache_write_input_tokens", "cache_creation_tokens", "cache_creation_input_tokens"),
        "output_tokens": out_tok, "error": str(attrs.get("error") or ""),
        "status": "ERROR" if attrs.get("error") else "DONE",
        "_start_ns": start_ns, "_end_ns": (start_ns + dur_ms * 1_000_000) if start_ns is not None else None,
        "_event_key": f"log:{event_name}:{start_ns}:{model}",
        **_claude_provider_defaults(event_name),
    }


def _step_from_claude_message(obj: Mapping[str, Any]) -> dict[str, Any] | None:
    msg = obj.get("message")
    if obj.get("type") != "assistant" or not isinstance(msg, Mapping):
        return None
    usage = msg.get("usage") if isinstance(msg.get("usage"), Mapping) else {}
    model = _first_str(msg, "model") or _first_str(obj, "model")
    if not model and not usage:
        return None
    return {
        "model": model, "response_model": _first_str(msg, "model"),
        "input_tokens": _opt_int(usage.get("input_tokens")),
        "cache_read_tokens": _opt_int(usage.get("cache_read_input_tokens")),
        "cache_write_tokens": _opt_int(usage.get("cache_creation_input_tokens")),
        "output_tokens": _opt_int(usage.get("output_tokens")),
        "created_at": _first_str(obj, "timestamp", "created_at") or "",
        "_event_key": f"claude-msg:{msg.get('id') or obj.get('timestamp') or ''}",
        "_default_provider": "anthropic", "_default_family": "claude",
    }


def _nested_mappings(obj: Mapping[str, Any], outer_key: str, inner_key: str, leaf_key: str) -> list[Mapping[str, Any]]:
    out: list[Mapping[str, Any]] = []
    for outer in obj.get(outer_key) if isinstance(obj.get(outer_key), list) else ():
        if not isinstance(outer, Mapping):
            continue
        for inner in outer.get(inner_key) if isinstance(outer.get(inner_key), list) else ():
            if not isinstance(inner, Mapping):
                continue
            out.extend(x for x in (inner.get(leaf_key) if isinstance(inner.get(leaf_key), list) else ()) if isinstance(x, Mapping))
    return out


def _steps_from_claude_obj(obj: Mapping[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for sp in _nested_mappings(obj, "resourceSpans", "scopeSpans", "spans"):
        if (st := _step_from_otlp_span(sp)):
            found.append(st)
    for rec in _nested_mappings(obj, "resourceLogs", "scopeLogs", "logRecords"):
        if (st := _step_from_otlp_log(rec)):
            found.append(st)
    if (st := _step_from_claude_message(obj)):
        found.append(st)
    return found


def parse_claude_otlp_steps(path: Path) -> list[dict[str, Any]]:
    """Parse Claude Code OTLP (`resourceSpans`/`resourceLogs`) and JSONL `assistant` usage steps."""
    steps: list[dict[str, Any]] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                text = raw.strip()
                if not text:
                    continue
                try:
                    obj = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, Mapping):
                    steps.extend(_steps_from_claude_obj(obj))
    except OSError:
        return []
    return steps


def _file_fallback_ns(transcript_path: Path) -> int:
    try:
        return int(transcript_path.stat().st_mtime_ns)
    except OSError:
        return time.time_ns()


def _collect_new_spans(
    steps: list[dict[str, Any]],
    parent: tuple[str, str],
    base_attrs: dict[str, Any],
    existing_keys: set[tuple[str, str]],
    default_ns: int,
) -> tuple[list[dict[str, Any]], int, int | None, int | None]:
    initial_ctx: int | None = None
    peak_ctx: int | None = None
    last_ns = default_ns
    new_otlp: list[dict[str, Any]] = []
    skipped = 0
    for idx, step in enumerate(steps):
        turn_ctx = _turn_context(step)
        if turn_ctx is not None:
            initial_ctx = turn_ctx if initial_ctx is None else initial_ctx
            peak_ctx = turn_ctx if peak_ctx is None else max(peak_ctx, turn_ctx)
        sp = _build_chat_span(step, idx, parent, (initial_ctx, peak_ctx), base_attrs, last_ns)
        last_ns = sp.end_ns
        key = (sp.trace_id, sp.span_id)
        if key in existing_keys:
            skipped += 1
            continue
        existing_keys.add(key)
        new_otlp.append(sp.to_otlp())
    return new_otlp, skipped, initial_ctx, peak_ctx


def _ingest_steps(
    transcript_path: Path,
    steps: list[dict[str, Any]],
    parent_ctx: tuple[str | None, str],
    run_attrs: Mapping[str, Any] | None,
    dest: tuple[Path | None, str | None],
) -> dict[str, Any]:
    parent = _resolve_parent_context(transcript_path, parent_ctx[0], parent_ctx[1])
    directory, endpoint = dest
    existing_keys = telemetry.existing_span_keys(directory, parent[0])
    base_attrs = _normalize_run_attrs(run_attrs, transcript_path)
    new_otlp, skipped, initial_ctx, peak_ctx = _collect_new_spans(
        steps, parent, base_attrs, existing_keys, _file_fallback_ns(transcript_path)
    )
    wrote = telemetry.write_otlp_spans(new_otlp, endpoint=endpoint, directory=directory) if new_otlp else True
    return {
        "trace_id": parent[0],
        "ingested": len(new_otlp),
        "skipped": skipped,
        "written": wrote,
        "path": str(transcript_path),
        "initial_context_tokens": initial_ctx,
        "peak_context_tokens": peak_ctx,
    }


def ingest_claude_otlp(
    path: Path | str,
    *,
    trace_id: str | None = None,
    parent_span_id: str = "",
    run_attrs: Mapping[str, Any] | None = None,
    directory: Path | None = None,
    endpoint: str | None = None,
) -> dict[str, Any]:
    """Ingest Claude Code OTLP JSONL (`resourceSpans`/`resourceLogs`) or `assistant` JSONL events."""
    transcript_path = Path(path).expanduser()
    steps = parse_claude_otlp_steps(transcript_path)
    return _ingest_steps(transcript_path, steps, (trace_id, parent_span_id), run_attrs, (directory, endpoint))


def ingest_transcript(
    path: Path | str,
    *,
    trace_id: str | None = None,
    parent_span_id: str = "",
    run_attrs: Mapping[str, Any] | None = None,
    directory: Path | None = None,
    endpoint: str | None = None,
) -> dict[str, Any]:
    """Ingest Antigravity `PLANNER_RESPONSE` or Claude Code OTLP/JSONL events into `chat` spans."""
    transcript_path = Path(path).expanduser()
    steps = parse_planner_steps(transcript_path)
    if not steps:
        steps = parse_claude_otlp_steps(transcript_path)
    return _ingest_steps(transcript_path, steps, (trace_id, parent_span_id), run_attrs, (directory, endpoint))
