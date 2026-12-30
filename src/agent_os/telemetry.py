"""Agent OS step-level telemetry: stdlib-only OTLP-JSON spans (one trace per run).

API: `telemetry.span("stage", ...)`, `sp.set(...)`, `sp.fail(...)`, `telemetry.child_env()`.
Emits W3C `TRACEPARENT`-linked spans with fixed `SCHEMA_KEYS` and `ATTRIBUTE_ALIASES`
to append-only JSONL under `$AGENT_OS_TELEMETRY_DIR` or `~/.local/state/agent-os/telemetry/`.
Always fail-open (never raises; warns once to stderr); `AGENT_OS_TELEMETRY=0` disables.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import math
import os
import re
import sys
import threading
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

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
_FILE_DATE_RE = re.compile(r"\d{8}")
_CRED_URI_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^/\s:@'\"]*:)(?:[^/\s@'\"]+)@")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}")
_SECRET_TOKEN_RE = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|sk-(?:ant-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,})\b|-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----"
)
_TIMEOUT_TYPES = frozenset({"TimeoutError", "TimeoutExpired"})
_CURRENT: contextvars.ContextVar[Span | None] = contextvars.ContextVar("agent_os_span", default=None)
_ENV_LOCK = threading.Lock()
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


def parse_otlp_headers(raw: str | None = None) -> dict[str, str]:
    """Parse comma-separated `key=value` OTLP HTTP headers (rejecting CR/LF injection)."""
    text = os.environ.get("AGENT_OS_OTLP_HEADERS", "") if raw is None else raw
    headers: dict[str, str] = {}
    for pair in text.split(","):
        if "=" not in pair:
            continue
        key, val = pair.split("=", 1)
        k, v = key.strip(), val.strip()
        if not k or "\r" in k or "\n" in k or "\r" in v or "\n" in v:
            continue
        headers[k] = v
    return headers


def reset_warning_state() -> None:
    """Re-arm the one-time fail-open warning (tests and long-lived processes)."""
    with _ENV_LOCK:
        _WARNED[0] = False


def warn_once(message: str) -> None:
    """Emit at most one fail-open stderr warning per process (thread-safe)."""
    with _ENV_LOCK:
        if _WARNED[0]:
            return
        _WARNED[0] = True
    sys.stderr.write(f"WARNING: agent-os telemetry disabled for this process: {message}\n")


_warn_once = warn_once


def parse_traceparent(value: str | None) -> tuple[str, str] | None:
    """Parse a W3C `traceparent` into `(trace_id, span_id)`; None if malformed or all-zero."""
    match = _TRACEPARENT_RE.match((value or "").strip().lower())
    if not match or set(match.group(1)) == {"0"} or set(match.group(2)) == {"0"}:
        return None
    return match.group(1), match.group(2)


def redact_secrets(message: str) -> str:
    """Redact common API tokens, Bearer headers, private-key markers, and credential URIs."""
    if not message:
        return ""
    cleaned = _CRED_URI_RE.sub(r"\1[REDACTED]@", message)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    return _SECRET_TOKEN_RE.sub("[REDACTED]", cleaned)


class Span:
    """One timed step. Mutate via `set`/`update`/`fail`; emitted when its scope closes."""

    def __init__(self, stage: str, name: str, parent: tuple[str, str] | None) -> None:
        self.trace_id = parent[0] if parent else os.urandom(16).hex()
        self.parent_span_id = parent[1] if parent else ""
        self.span_id = os.urandom(8).hex()
        self.name = name
        self.start_ns = time.time_ns()
        self.end_ns = self.start_ns
        self._timing_overridden = False
        self.status = "ok"
        self.status_message = ""
        self.attributes: dict[str, Any] = dict.fromkeys(SCHEMA_KEYS)
        self.attributes["agent_os.stage"] = stage

    def set_timing(self, start_ns: int, end_ns: int | None = None, *, span_id: str | None = None) -> Span:
        """Override timestamps (and optional deterministic `span_id`) for ingested/replayed spans."""
        self.start_ns = int(start_ns)
        self.end_ns = self.start_ns if end_ns is None else max(self.start_ns, int(end_ns))
        self._timing_overridden = True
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
        """Mark the span `error` with a normalized failure category and redacted message."""
        self.status = "error"
        self.status_message = redact_secrets(message)[:500]
        self.attributes["agent_os.failure_category"] = category if category in FAILURE_CATEGORIES else "infra"
        self.attributes["error.type"] = error_type or category
        return self

    def traceparent(self) -> str:
        """Return this span's W3C `traceparent` header value."""
        return f"00-{self.trace_id}-{self.span_id}-01"

    def to_otlp(self) -> dict[str, Any]:
        """Render this span as an OTLP/JSON span object (aliases expanded, nulls omitted)."""
        attrs = dict(self.attributes)
        for key, aliases in ATTRIBUTE_ALIASES.items():
            for alias in aliases:
                attrs[alias] = attrs.get(key)
        encoded_attrs = [
            {"key": k, "value": enc}
            for k, v in attrs.items()
            if v is not None and (enc := _encode_value(v))
        ]
        return {
            "traceId": self.trace_id, "spanId": self.span_id, "parentSpanId": self.parent_span_id,
            "name": self.name, "kind": 1, "startTimeUnixNano": str(self.start_ns), "endTimeUnixNano": str(self.end_ns),
            "attributes": encoded_attrs,
            "status": {"code": 2 if self.status == "error" else 1, "message": self.status_message},
        }


def _encode_value(value: Any) -> dict[str, Any]:
    """Encode a Python value as an OTLP AnyValue (`{}` marks unset/non-finite)."""
    if value is None:
        return {}
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value} if math.isfinite(value) else {}
    if isinstance(value, (list, tuple)):
        return {"arrayValue": {"values": [enc for item in value if (enc := _encode_value(item))]}}
    return {"stringValue": str(value)}


def _decode_value(raw: Any) -> Any:
    """Decode an OTLP AnyValue back into a Python value (never raises on corrupt entries)."""
    if not isinstance(raw, dict) or not raw:
        return None
    if "intValue" in raw:
        try:
            return int(raw["intValue"])
        except (TypeError, ValueError):
            return None
    if "arrayValue" in raw:
        arr = raw["arrayValue"]
        values = arr.get("values") if isinstance(arr, dict) else None
        return [_decode_value(item) for item in values] if isinstance(values, list) else None
    for key in ("stringValue", "boolValue", "doubleValue"):
        if key in raw:
            return raw[key]
    return None


def export_request(otlp_spans: list[dict[str, Any]]) -> dict[str, Any]:
    """Wrap OTLP spans in an `ExportTraceServiceRequest` envelope."""
    resource = {"attributes": [{"key": "service.name", "value": {"stringValue": "agent-os"}}]}
    scope = {"name": "agent_os.telemetry", "version": __version__}
    return {"resourceSpans": [{"resource": resource, "scopeSpans": [{"scope": scope, "spans": otlp_spans}]}]}


def __getattr__(name: str) -> Any:
    """Lazily expose `http` / `ssl` for callers or test mocks without paying startup cost."""
    if name == "http":
        import http.client as _http_client
        mod = sys.modules["http"]
        globals()["http"] = mod
        _ = _http_client
        return mod
    if name == "ssl":
        import ssl as _ssl
        globals()["ssl"] = _ssl
        return _ssl
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _redact_header_values(message: str, extra_headers: Mapping[str, str]) -> str:
    cleaned = redact_secrets(message)
    for val in extra_headers.values():
        if val and len(val) >= 6:
            cleaned = cleaned.replace(val, "[REDACTED]")
    return cleaned


def _post_otlp_payload(
    parsed: Any, body: bytes, timeout_s: float, extra_headers: Mapping[str, str] | None = None
) -> bool:
    http_mod = globals().get("http")
    if http_mod is None:
        import importlib
        importlib.import_module("http.client")
        http_mod = sys.modules["http"]
        globals()["http"] = http_mod
    ssl_mod = globals().get("ssl")
    if ssl_mod is None:
        import ssl as ssl_mod
        globals()["ssl"] = ssl_mod

    hdrs = {"Content-Type": "application/json", **dict(extra_headers or {})}
    target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    conn_cls = http_mod.client.HTTPSConnection if parsed.scheme == "https" else http_mod.client.HTTPConnection
    conn: Any = None
    try:
        conn = conn_cls(parsed.hostname, port=parsed.port, timeout=timeout_s)
        conn.request("POST", target, body=body, headers=hdrs)
        resp = conn.getresponse()
        resp.read()
        if 200 <= resp.status < 300:
            return True
        warn_once(f"OTLP endpoint returned HTTP {resp.status}")
        return False
    except (OSError, ValueError, ssl_mod.SSLError, http_mod.client.HTTPException) as error:
        warn_once(f"OTLP export failed: {_redact_header_values(str(error), hdrs)}")
        return False
    finally:
        if conn is not None:
            conn.close()


def export_otlp_http(
    otlp_spans: list[dict[str, Any]],
    endpoint: str | None = None,
    *,
    timeout_s: float = 2.0,
    headers: Mapping[str, str] | None = None,
) -> bool:
    """POST OTLP/JSON spans to an `http(s)://` endpoint; fails open and returns True on 2xx."""
    url = (endpoint if endpoint is not None else otlp_endpoint()).strip()
    if not url or not otlp_spans:
        return False
    from urllib.parse import urlsplit

    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        warn_once(f"invalid OTLP endpoint scheme/host ({parsed.scheme or 'missing'})")
        return False
    try:
        body = json.dumps(export_request(otlp_spans), separators=(",", ":"), default=str, allow_nan=False).encode("utf-8")
    except ValueError as error:
        warn_once(f"OTLP export failed: {redact_secrets(str(error))}")
        return False
    resolved_headers = parse_otlp_headers() if headers is None else dict(headers)
    return _post_otlp_payload(parsed, body, timeout_s, resolved_headers)


def _append_locked_line(path: Path, line: str) -> None:
    """Append one JSONL line with POSIX advisory locking so concurrent writers never interleave."""
    with open(path, "a", encoding="utf-8") as handle:
        if _fcntl is not None:
            _fcntl.flock(handle.fileno(), _fcntl.LOCK_EX)
        try:
            handle.write(line + "\n")
            handle.flush()
        finally:
            if _fcntl is not None:
                _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)


def write_otlp_spans(
    otlp_spans: list[dict[str, Any]], *, endpoint: str | None = None,
    file_date: str | None = None, directory: Path | None = None,
) -> bool:
    """Append OTLP spans as one JSON line to today's store file (and optional OTLP HTTP); never raises."""
    if not enabled() or not otlp_spans:
        return False
    day = file_date or time.strftime("%Y%m%d")
    if not isinstance(day, str) or "\n" in day or not _FILE_DATE_RE.fullmatch(day):
        warn_once(f"invalid telemetry file_date: {day!r}")
        return False
    wrote = False
    try:
        line = json.dumps(export_request(otlp_spans), separators=(",", ":"), default=str, allow_nan=False)
        store = directory or telemetry_dir()
        store.mkdir(parents=True, exist_ok=True, mode=0o700)
        _append_locked_line(store / f"spans-{day}.jsonl", line)
        wrote = True
    except (OSError, ValueError) as error:
        warn_once(str(error))
    target_endpoint = (endpoint if endpoint is not None else otlp_endpoint()).strip()
    if target_endpoint:
        export_otlp_http(otlp_spans, target_endpoint)
    return wrote


def _record_exception(sp: Span, exc: BaseException) -> None:
    if sp.status != "ok" or (isinstance(exc, SystemExit) and exc.code in (0, None)):
        return
    name = type(exc).__name__
    sp.fail("timeout" if name in _TIMEOUT_TYPES else "infra", error_type=name, message=str(exc))


def _enter_span(stage: str, name: str | None) -> tuple[Span, contextvars.Token[Span | None], int]:
    """Create a span strictly via ContextVar `_CURRENT` without mutating global `os.environ`."""
    parent = _CURRENT.get()
    context = (parent.trace_id, parent.span_id) if parent is not None else parse_traceparent(os.environ.get("TRACEPARENT"))
    sp = Span(stage, name or stage, context)
    return sp, _CURRENT.set(sp), time.monotonic_ns()


def _exit_span(sp: Span, token: contextvars.Token[Span | None], start_mono: int) -> None:
    """Reset ContextVar and emit the finished span without mutating `os.environ`."""
    _CURRENT.reset(token)
    if not sp._timing_overridden:
        sp.end_ns = sp.start_ns + max(0, time.monotonic_ns() - start_mono)
    write_otlp_spans([sp.to_otlp()])


@contextlib.contextmanager
def span(
    stage: str, attrs: Mapping[str, Any] | None = None, *, name: str | None = None, **short: Any
) -> Iterator[Span]:
    """Open a span for `stage` (context manager or decorator); see module docstring."""
    sp, token, start_mono = _enter_span(stage, name)
    sp.update(attrs)
    sp.update({f"agent_os.{key}": value for key, value in short.items()})
    try:
        yield sp
    except BaseException as exc:
        _record_exception(sp, exc)
        raise
    finally:
        _exit_span(sp, token, start_mono)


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


def _decode_attributes(raw_attrs: Any) -> dict[str, Any]:
    attrs: dict[str, Any] = dict.fromkeys(SCHEMA_KEYS)
    if not isinstance(raw_attrs, list):
        return attrs
    for item in raw_attrs:
        if not isinstance(item, dict) or "key" not in item:
            continue
        val = item.get("value")
        attrs[str(item["key"])] = None if not val else _decode_value(val)
    for alias, canonical in _ALIAS_TO_CANONICAL.items():
        if attrs.get(canonical) is None and (aval := attrs.get(alias)) is not None:
            attrs[canonical] = aval
    return attrs


def _flatten(otlp_span: dict[str, Any]) -> dict[str, Any]:
    attrs = _decode_attributes(otlp_span.get("attributes"))
    start = _safe_int(otlp_span.get("startTimeUnixNano"), 0)
    end = _safe_int(otlp_span.get("endTimeUnixNano"), start)
    status_obj = otlp_span.get("status") if isinstance(otlp_span.get("status"), dict) else {}
    return {
        "trace_id": str(otlp_span.get("traceId") or ""), "span_id": str(otlp_span.get("spanId") or ""),
        "parent_span_id": str(otlp_span.get("parentSpanId") or ""), "name": str(otlp_span.get("name") or ""),
        "start_ns": start, "end_ns": end, "duration_ms": max(0.0, (end - start) / 1e6),
        "status": "error" if status_obj.get("code") == 2 else "ok",
        "status_message": str(status_obj.get("message") or ""), "attributes": attrs,
    }


def _iter_scope_spans(resource_spans: dict[str, Any]) -> Iterator[dict[str, Any]]:
    scope_list = resource_spans.get("scopeSpans")
    if not isinstance(scope_list, list):
        return
    for scope_spans in scope_list:
        if not isinstance(scope_spans, dict):
            continue
        span_list = scope_spans.get("spans")
        if not isinstance(span_list, list):
            continue
        for item in span_list:
            if isinstance(item, dict) and item.get("traceId") and item.get("spanId"):
                yield item


def _iter_otlp_spans(line: str) -> Iterator[dict[str, Any]]:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return
    if not isinstance(payload, dict):
        return
    resource_list = payload.get("resourceSpans")
    if not isinstance(resource_list, list):
        return
    for resource_spans in resource_list:
        if isinstance(resource_spans, dict):
            yield from _iter_scope_spans(resource_spans)


def _parse_flat_line(line: str) -> list[dict[str, Any]]:
    return [_flatten(item) for item in _iter_otlp_spans(line)]


def _append_raw_otlp_file(path: Path, needle: str | None, out: list[dict[str, Any]]) -> None:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if needle is not None and needle not in line:
                    continue
                out.extend(item for item in _iter_otlp_spans(line) if needle is None or item.get("traceId") == needle)
    except OSError as error:
        _warn_once(str(error))


def _append_flat_span_file(path: Path, since_ns: int | None, out: list[dict[str, Any]]) -> None:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            items = (_flatten(item) for line in handle for item in _iter_otlp_spans(line))
            out.extend(flat for flat in items if since_ns is None or flat["start_ns"] >= since_ns)
    except OSError as error:
        _warn_once(str(error))


def read_raw_otlp_spans(directory: Path | None = None, *, trace_id: str | None = None) -> list[dict[str, Any]]:
    """Read raw stored OTLP span dicts across all JSONL files (skipping corrupt/unreadable lines)."""
    store = directory or telemetry_dir()
    raw_spans: list[dict[str, Any]] = []
    needle = trace_id.strip() if trace_id else None
    for path in sorted(store.glob("spans-*.jsonl")) if store.is_dir() else []:
        _append_raw_otlp_file(path, needle, raw_spans)
    return raw_spans


def read_spans(directory: Path | None = None, *, since_ns: int | None = None) -> list[dict[str, Any]]:
    """Read stored spans as flat dicts sorted by start time (incremental SQLite index + streaming fallback)."""
    store = directory or telemetry_dir()
    if not store.is_dir():
        return []
    from agent_os import telemetry_index

    indexed = telemetry_index.read_spans_indexed(store, _parse_flat_line, since_ns=since_ns)
    if indexed is not None:
        return indexed
    spans: list[dict[str, Any]] = []
    for path in telemetry_index.eligible_span_files(store, since_ns):
        _append_flat_span_file(path, since_ns, spans)
    return sorted(spans, key=lambda item: item["start_ns"])


_ORIG_READ_SPANS = read_spans


def find_trace_spans_fast(directory: Path | None, query: str) -> tuple[str | None, list[dict[str, Any]]]:
    """Resolve one trace directly via incremental index, falling back to `read_spans`."""
    from agent_os import telemetry_index

    if read_spans is not _ORIG_READ_SPANS:
        return telemetry_index.resolve_trace_spans_from_list(read_spans(directory), query)
    store = directory or telemetry_dir()
    if not store.is_dir():
        return None, []
    indexed = telemetry_index.query_trace_spans_indexed(store, query, _parse_flat_line)
    if indexed is not None:
        return indexed
    return telemetry_index.resolve_trace_spans_from_list(read_spans(store), query)


def existing_span_keys(directory: Path | None, trace_id: str) -> set[tuple[str, str]]:
    """Return existing `(trace_id, span_id)` pairs for one `trace_id` without decoding all history."""
    store = directory or telemetry_dir()
    if not store.is_dir():
        return set()
    from agent_os import telemetry_index

    indexed = telemetry_index.existing_span_keys_indexed(store, trace_id, _parse_flat_line)
    if indexed is not None:
        return indexed
    return {(str(s.get("traceId") or ""), str(s.get("spanId") or "")) for s in read_raw_otlp_spans(store, trace_id=trace_id)}


def parse_iso_ns(value: Any) -> int | None:
    """Parse an ISO-8601 timestamp string into Unix epoch nanoseconds, or None if invalid."""
    if not isinstance(value, str) or not value.strip():
        return None
    from datetime import datetime, timezone

    dt: datetime | None = None
    with contextlib.suppress(ValueError):
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1_000_000_000)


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
