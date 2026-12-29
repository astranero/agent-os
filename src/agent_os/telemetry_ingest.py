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
from datetime import datetime, timezone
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


def _parse_iso_ns(value: Any) -> int | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1_000_000_000)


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


def _build_chat_span(
    step: dict[str, Any],
    idx: int,
    parent: tuple[str, str],
    context_stats: tuple[int | None, int | None],
    base_attrs: dict[str, Any],
    fallback_ns: int,
) -> telemetry.Span:
    step_index = _opt_int(step.get("step_index"))
    eff_index = idx if step_index is None else step_index
    created_raw = str(step.get("created_at") or "")
    parsed_start = _parse_iso_ns(created_raw)
    start_ns = fallback_ns if parsed_start is None else parsed_start
    parsed_end = _parse_iso_ns(step.get("completed_at"))
    end_ns = start_ns if parsed_end is None else parsed_end
    model = str(step.get("model") or "").strip() or None
    provider, family = _infer_provider_family(model)
    in_tok = _opt_int(step.get("input_tokens"))
    cache_r = _opt_int(step.get("cache_read_tokens"))

    sid = _step_span_id(parent[0], idx, eff_index, created_raw)
    sp = telemetry.Span("chat", "chat", parent).set_timing(start_ns, end_ns, span_id=sid)
    sp.update({
        **base_attrs,
        "gen_ai.operation.name": "chat",
        "gen_ai.provider.name": provider,
        "agent_os.model_family": family,
        "gen_ai.request.model": model,
        "gen_ai.response.model": str(step.get("response_model") or "").strip() or None,
        "gen_ai.usage.input_tokens": in_tok,
        "gen_ai.usage.non_cached_input_tokens": in_tok,
        "gen_ai.usage.cache_read_input_tokens": cache_r,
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
    if in_tok is None and cache_r is None:
        return None
    return (in_tok or 0) + (cache_r or 0)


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
) -> tuple[list[dict[str, Any]], int]:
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
    return new_otlp, skipped


def ingest_transcript(
    path: Path | str,
    *,
    trace_id: str | None = None,
    parent_span_id: str = "",
    run_attrs: Mapping[str, Any] | None = None,
    directory: Path | None = None,
    endpoint: str | None = None,
) -> dict[str, Any]:
    """Ingest `PLANNER_RESPONSE` steps from `transcript_full.jsonl` into `chat` spans."""
    transcript_path = Path(path).expanduser()
    parent = _resolve_parent_context(transcript_path, trace_id, parent_span_id)
    steps = parse_planner_steps(transcript_path)
    existing_keys = telemetry.existing_span_keys(directory, parent[0])
    base_attrs = _normalize_run_attrs(run_attrs, transcript_path)
    new_otlp, skipped = _collect_new_spans(steps, parent, base_attrs, existing_keys, _file_fallback_ns(transcript_path))
    wrote = telemetry.write_otlp_spans(new_otlp, endpoint=endpoint, directory=directory) if new_otlp else True
    return {
        "trace_id": parent[0],
        "ingested": len(new_otlp),
        "skipped": skipped,
        "written": wrote,
        "path": str(transcript_path),
    }
