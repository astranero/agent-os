"""Agent OS step-level telemetry: stdlib-only OTLP-JSON spans (one trace per run).

Stable API (every later slice emits spans only through these names)::

    from agent_os import telemetry

    with telemetry.span("gate.tests", card_id="BILL-12", attempt=1) as sp:
        sp.set("gen_ai.usage.input_tokens", 1200)      # dotted keys verbatim
        if failed:
            sp.fail("test_fail", error_type="AssertionError", message="1 failed")

    @telemetry.span("compile.check")                   # decorator form
    def check() -> int: ...

    subprocess.run(cmd, env=telemetry.child_env())     # explicit propagation

Semantics:

* **Trace context.** A span parents to the innermost open span, else to an
  inherited W3C ``TRACEPARENT`` (``00-<trace>-<span>-<flags>``), else starts a new
  trace (trace id == run id). While a span is open ``os.environ["TRACEPARENT"]``
  points at it, so child processes (repo-guard, ``agy -p``, test runners) join.
* **Fixed schema.** Every span carries all ``SCHEMA_KEYS`` (unknown values are
  ``null``, never invented) plus the semconv aliases in ``ATTRIBUTE_ALIASES``
  (legacy and current ``gen_ai.*`` names both written). Keyword shorthands map to
  ``agent_os.<name>`` (``card_id=`` -> ``agent_os.card_id``).
* **Status.** ``ok`` or ``error``. Errors carry ``error.type`` and
  ``agent_os.failure_category`` from ``FAILURE_CATEGORIES`` (unknown -> ``infra``).
  An escaping exception marks the span ``infra`` (``timeout`` for timeouts);
  ``SystemExit(0)`` stays ``ok``.
* **Store.** Append-only JSON lines, one OTLP ``ExportTraceServiceRequest`` per
  line, in ``$AGENT_OS_TELEMETRY_DIR`` or
  ``$XDG_STATE_HOME|~/.local/state``/``agent-os/telemetry/spans-YYYYMMDD.jsonl``.
  Pointers, not payloads: never put prompt bodies or raw logs in attributes.
* **Fail-open.** Write/export errors never propagate; one stderr warning per
  process. ``AGENT_OS_TELEMETRY=0`` disables emission.
"""

from __future__ import annotations

import contextlib
import contextvars
import http.client
import json
import os
import re
import ssl
import sys
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent_os import __version__

FAILURE_CATEGORIES: tuple[str, ...] = (
    "test_fail", "tampering", "fit_red", "contract_break", "boundary", "mutation_survived",
    "holdout_fail", "verifier_reject", "tool_blocked", "timeout", "quota_pause", "infra",
)
SCHEMA_KEYS: tuple[str, ...] = (
    "agent_os.stage", "agent_os.service", "agent_os.card_id", "agent_os.attempt",
    "agent_os.role", "agent_os.model_family", "agent_os.levers",
    "gen_ai.operation.name", "gen_ai.provider.name", "gen_ai.request.model", "gen_ai.response.model",
    "gen_ai.usage.input_tokens", "gen_ai.usage.non_cached_input_tokens",
    "gen_ai.usage.output_tokens", "gen_ai.usage.reasoning_output_tokens",
    "gen_ai.usage.cache_read_input_tokens", "gen_ai.usage.cache_write_input_tokens",
    "agent_os.initial_context_tokens", "agent_os.peak_context_tokens",
    "agent_os.queue_wait_ms", "agent_os.lock_wait_ms", "agent_os.quota_wait_ms",
    "agent_os.failure_category", "error.type",
)
ATTRIBUTE_ALIASES: dict[str, tuple[str, ...]] = {
    "gen_ai.provider.name": ("gen_ai.system",),
    "gen_ai.usage.input_tokens": ("gen_ai.usage.prompt_tokens",),
    "gen_ai.usage.output_tokens": ("gen_ai.usage.completion_tokens",),
    "gen_ai.usage.cache_read_input_tokens": ("gen_ai.usage.cache_read.input_tokens",),
    "gen_ai.usage.cache_write_input_tokens": (
        "gen_ai.usage.cache_creation_input_tokens", "gen_ai.usage.cache_creation.input_tokens",
    ),
}
_ALIAS_TO_CANONICAL = {alias: key for key, aliases in ATTRIBUTE_ALIASES.items() for alias in aliases}
_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")
_TIMEOUT_TYPES = frozenset({"TimeoutError", "TimeoutExpired"})
_CURRENT: contextvars.ContextVar[Span | None] = contextvars.ContextVar("agent_os_span", default=None)
_WARNED: list[bool] = [False]


def telemetry_dir() -> Path:
    """Return the local span store directory (env override, else XDG state dir)."""
    override = os.environ.get("AGENT_OS_TELEMETRY_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    state = os.environ.get("XDG_STATE_HOME", "").strip() or str(Path.home() / ".local" / "state")
    return Path(state) / "agent-os" / "telemetry"


def enabled() -> bool:
    """Return False when `AGENT_OS_TELEMETRY` is set to 0/false/no/off."""
    return os.environ.get("AGENT_OS_TELEMETRY", "1").strip().lower() not in ("0", "false", "no", "off")


def otlp_endpoint() -> str:
    """Return configured optional OTLP/HTTP trace endpoint URL, or empty string."""
    return os.environ.get("AGENT_OS_OTLP_ENDPOINT", "").strip()


def reset_warning_state() -> None:
    """Re-arm the one-time fail-open warning (tests and long-lived processes)."""
    _WARNED[0] = False


def _warn_once(message: str) -> None:
    if not _WARNED[0]:
        _WARNED[0] = True
        sys.stderr.write(f"WARNING: agent-os telemetry disabled for this process: {message}\n")


def parse_traceparent(value: str | None) -> tuple[str, str] | None:
    """Parse a W3C `traceparent` into `(trace_id, span_id)`; None if malformed or all-zero."""
    match = _TRACEPARENT_RE.match((value or "").strip().lower())
    if not match or set(match.group(1)) == {"0"} or set(match.group(2)) == {"0"}:
        return None
    return match.group(1), match.group(2)


class Span:
    """One timed step. Mutate via `set`/`update`/`fail`; emitted when its scope closes."""

    def __init__(self, stage: str, name: str, parent: tuple[str, str] | None) -> None:
        self.trace_id = parent[0] if parent else os.urandom(16).hex()
        self.parent_span_id = parent[1] if parent else ""
        self.span_id = os.urandom(8).hex()
        self.name = name
        self.start_ns = time.time_ns()
        self.end_ns = self.start_ns
        self.status = "ok"
        self.status_message = ""
        self.attributes: dict[str, Any] = dict.fromkeys(SCHEMA_KEYS)
        self.attributes["agent_os.stage"] = stage

    def set_timing(self, start_ns: int, end_ns: int | None = None, *, span_id: str | None = None) -> Span:
        """Override timestamps (and optional deterministic `span_id`) for ingested/replayed spans."""
        self.start_ns = int(start_ns)
        self.end_ns = self.start_ns if end_ns is None else max(self.start_ns, int(end_ns))
        if span_id:
            self.span_id = span_id
        return self

    def set(self, key: str, value: Any) -> Span:
        """Set one attribute; legacy semconv aliases are normalized to the canonical key."""
        self.attributes[_ALIAS_TO_CANONICAL.get(key, key)] = value
        return self

    def update(self, attrs: Mapping[str, Any] | None) -> Span:
        """Set several attributes at once."""
        for key, value in (attrs or {}).items():
            self.set(key, value)
        return self

    def fail(self, category: str, *, error_type: str | None = None, message: str = "") -> Span:
        """Mark the span `error` with a normalized failure category."""
        self.status = "error"
        self.status_message = message[:500]
        self.attributes["agent_os.failure_category"] = category if category in FAILURE_CATEGORIES else "infra"
        self.attributes["error.type"] = error_type or category
        return self

    def traceparent(self) -> str:
        """Return this span's W3C `traceparent` header value."""
        return f"00-{self.trace_id}-{self.span_id}-01"

    def to_otlp(self) -> dict[str, Any]:
        """Render this span as an OTLP/JSON span object (aliases expanded)."""
        attrs = dict(self.attributes)
        for key, aliases in ATTRIBUTE_ALIASES.items():
            for alias in aliases:
                attrs[alias] = attrs.get(key)
        return {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "parentSpanId": self.parent_span_id,
            "name": self.name,
            "kind": 1,
            "startTimeUnixNano": str(self.start_ns),
            "endTimeUnixNano": str(self.end_ns),
            "attributes": [{"key": k, "value": _encode_value(v)} for k, v in attrs.items()],
            "status": {"code": 2 if self.status == "error" else 1, "message": self.status_message},
        }


def _encode_value(value: Any) -> dict[str, Any]:
    """Encode a Python value as an OTLP AnyValue (`{}` encodes an explicit null)."""
    if value is None:
        return {}
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, (list, tuple)):
        return {"arrayValue": {"values": [_encode_value(item) for item in value]}}
    return {"stringValue": str(value)}


def _decode_value(raw: Any) -> Any:
    """Decode an OTLP AnyValue back into a Python value."""
    if not isinstance(raw, dict) or not raw:
        return None
    if "intValue" in raw:
        return int(raw["intValue"])
    if "arrayValue" in raw:
        return [_decode_value(item) for item in raw["arrayValue"].get("values", [])]
    for key in ("stringValue", "boolValue", "doubleValue"):
        if key in raw:
            return raw[key]
    return None


def export_request(otlp_spans: list[dict[str, Any]]) -> dict[str, Any]:
    """Wrap OTLP spans in an `ExportTraceServiceRequest` envelope."""
    resource = {"attributes": [{"key": "service.name", "value": {"stringValue": "agent-os"}}]}
    scope = {"name": "agent_os.telemetry", "version": __version__}
    return {"resourceSpans": [{"resource": resource, "scopeSpans": [{"scope": scope, "spans": otlp_spans}]}]}


def export_otlp_http(
    otlp_spans: list[dict[str, Any]], endpoint: str | None = None, *, timeout_s: float = 2.0
) -> bool:
    """POST OTLP/JSON spans to an `http(s)://` endpoint; fails open and returns True on 2xx."""
    url = (endpoint if endpoint is not None else otlp_endpoint()).strip()
    if not url or not otlp_spans:
        return False
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        _warn_once(f"invalid OTLP endpoint URL: {url}")
        return False
    body = json.dumps(export_request(otlp_spans), separators=(",", ":"), default=str).encode("utf-8")
    target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn: http.client.HTTPConnection | None = None
    try:
        conn = conn_cls(parsed.hostname, port=parsed.port, timeout=timeout_s)
        conn.request("POST", target, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        if 200 <= resp.status < 300:
            return True
        _warn_once(f"OTLP endpoint returned HTTP {resp.status}")
        return False
    except (OSError, ValueError, ssl.SSLError, http.client.HTTPException) as error:
        _warn_once(f"OTLP export failed: {error}")
        return False
    finally:
        if conn is not None:
            conn.close()


def write_otlp_spans(
    otlp_spans: list[dict[str, Any]],
    *,
    endpoint: str | None = None,
    file_date: str | None = None,
    directory: Path | None = None,
) -> bool:
    """Append OTLP spans as one JSON line to today's store file (and optional OTLP HTTP); never raises."""
    if not enabled() or not otlp_spans:
        return False
    line = json.dumps(export_request(otlp_spans), separators=(",", ":"), default=str)
    day = file_date or time.strftime("%Y%m%d")
    wrote = False
    try:
        store = directory or telemetry_dir()
        store.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(store / f"spans-{day}.jsonl", "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        wrote = True
    except (OSError, ValueError) as error:
        _warn_once(str(error))
    target_endpoint = (endpoint if endpoint is not None else otlp_endpoint()).strip()
    if target_endpoint:
        export_otlp_http(otlp_spans, target_endpoint)
    return wrote


def _record_exception(sp: Span, exc: BaseException) -> None:
    if sp.status != "ok" or (isinstance(exc, SystemExit) and exc.code in (0, None)):
        return
    name = type(exc).__name__
    sp.fail("timeout" if name in _TIMEOUT_TYPES else "infra", error_type=name, message=str(exc))


@contextlib.contextmanager
def span(
    stage: str, attrs: Mapping[str, Any] | None = None, *, name: str | None = None, **short: Any
) -> Iterator[Span]:
    """Open a span for `stage` (context manager or decorator); see module docstring."""
    parent = _CURRENT.get()
    context = (parent.trace_id, parent.span_id) if parent else parse_traceparent(os.environ.get("TRACEPARENT"))
    sp = Span(stage, name or stage, context)
    sp.update(attrs)
    sp.update({f"agent_os.{key}": value for key, value in short.items()})
    token = _CURRENT.set(sp)
    previous_env = os.environ.get("TRACEPARENT")
    os.environ["TRACEPARENT"] = sp.traceparent()
    try:
        yield sp
    except BaseException as exc:
        _record_exception(sp, exc)
        raise
    finally:
        _CURRENT.reset(token)
        if previous_env is None:
            os.environ.pop("TRACEPARENT", None)
        else:
            os.environ["TRACEPARENT"] = previous_env
        sp.end_ns = time.time_ns()
        write_otlp_spans([sp.to_otlp()])


def current_span() -> Span | None:
    """Return the innermost open span in this context, if any."""
    return _CURRENT.get()


def child_env(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return `base` (default `os.environ`) plus `TRACEPARENT` of the current span."""
    env = dict(os.environ if base is None else base)
    sp = _CURRENT.get()
    if sp is not None:
        env["TRACEPARENT"] = sp.traceparent()
    return env


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _flatten(otlp_span: dict[str, Any]) -> dict[str, Any]:
    raw_attrs = otlp_span.get("attributes")
    attrs = {
        str(item["key"]): _decode_value(item.get("value"))
        for item in (raw_attrs if isinstance(raw_attrs, list) else ())
        if isinstance(item, dict) and "key" in item
    }
    start = _safe_int(otlp_span.get("startTimeUnixNano"), 0)
    end = _safe_int(otlp_span.get("endTimeUnixNano"), start)
    status_obj = otlp_span.get("status") if isinstance(otlp_span.get("status"), dict) else {}
    return {
        "trace_id": str(otlp_span.get("traceId") or ""),
        "span_id": str(otlp_span.get("spanId") or ""),
        "parent_span_id": str(otlp_span.get("parentSpanId") or ""),
        "name": str(otlp_span.get("name") or ""),
        "start_ns": start,
        "end_ns": end,
        "duration_ms": max(0.0, (end - start) / 1e6),
        "status": "error" if status_obj.get("code") == 2 else "ok",
        "status_message": str(status_obj.get("message") or ""),
        "attributes": attrs,
    }


def _iter_scope_spans(resource_spans: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for scope_spans in resource_spans.get("scopeSpans") or ():
        if not isinstance(scope_spans, dict):
            continue
        for item in scope_spans.get("spans") or ():
            if isinstance(item, dict) and item.get("traceId") and item.get("spanId"):
                yield item


def _iter_otlp_spans(line: str) -> Iterator[dict[str, Any]]:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return
    if not isinstance(payload, dict):
        return
    for resource_spans in payload.get("resourceSpans") or ():
        if isinstance(resource_spans, dict):
            yield from _iter_scope_spans(resource_spans)


def read_raw_otlp_spans(directory: Path | None = None) -> list[dict[str, Any]]:
    """Read raw stored OTLP span dicts across all JSONL files (skipping corrupt/unreadable lines)."""
    store = directory or telemetry_dir()
    raw_spans: list[dict[str, Any]] = []
    for path in sorted(store.glob("spans-*.jsonl")) if store.is_dir() else []:
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    raw_spans.extend(_iter_otlp_spans(line))
        except OSError as error:
            _warn_once(str(error))
    return raw_spans


def read_spans(directory: Path | None = None) -> list[dict[str, Any]]:
    """Read every stored span as flat dicts sorted by start time (malformed lines skipped)."""
    spans = [_flatten(item) for item in read_raw_otlp_spans(directory)]
    return sorted(spans, key=lambda item: item["start_ns"])


def validate_span(flat: Mapping[str, Any]) -> list[str]:
    """Return schema problems for a flat span (empty list means valid)."""
    attrs = flat.get("attributes") or {}
    problems = [f"missing schema key '{key}'" for key in SCHEMA_KEYS if key not in attrs]
    if not attrs.get("agent_os.stage"):
        problems.append("empty agent_os.stage")
    category = attrs.get("agent_os.failure_category")
    if flat.get("status") == "error" and category not in FAILURE_CATEGORIES:
        problems.append(f"error span has invalid failure category {category!r}")
    if flat.get("status") == "ok" and category is not None:
        problems.append("ok span must not carry a failure category")
    return problems
