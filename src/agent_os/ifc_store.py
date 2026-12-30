#!/usr/bin/env python3
"""Persistent Session-Scoped Neuro-Symbolic IFC Store (Meta Rule of Two + APPA Prospective Gate).

Stores session taint legs and cross-session workspace provenance in an out-of-context
SQLite database (outside the LLM window and outside the sandboxed workspace) so:
  1. Cross-turn Lethal Trifecta flows (untrusted input + private data + external egress)
     are intercepted even across LLM context compactions.
  2. APPA prospective checks evaluate post-call taint labels BEFORE composite read+egress
     calls execute.
  3. Workspace provenance survives session resets (closing cross-session reset bypasses).
"""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import os
import re
import sqlite3
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_IFC_DB = Path(tempfile.gettempdir()) / "agent-os-airlock" / "ifc-state.sqlite"
_INITIALIZED_DBS: set[str] = set()

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT NOT NULL,
    workspace_hash TEXT NOT NULL,
    has_private_data INTEGER NOT NULL DEFAULT 0,
    has_untrusted_input INTEGER NOT NULL DEFAULT 0,
    has_external_egress INTEGER NOT NULL DEFAULT 0,
    private_sources TEXT NOT NULL DEFAULT '[]',
    untrusted_sources TEXT NOT NULL DEFAULT '[]',
    egress_events TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (session_id, workspace_hash)
);
CREATE TABLE IF NOT EXISTS workspace_provenance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_hash TEXT NOT NULL,
    taint_kind TEXT NOT NULL,
    source TEXT NOT NULL,
    content_sha256 TEXT NOT NULL DEFAULT '',
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ws_prov ON workspace_provenance (workspace_hash, taint_kind);
CREATE TABLE IF NOT EXISTS declassifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    workspace_hash TEXT NOT NULL,
    reason TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    tool_scope TEXT NOT NULL DEFAULT ''
);
"""
DEFAULT_WS_TAINT_TTL_HOURS = 24

_PRIVATE_PATH_RE = re.compile(
    r"(?:(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s'\"]+|/home/[^/\s'\"]+)/\.(?:ssh|aws|gnupg|kube|docker|npmrc|pypirc|netrc|git-credentials|config/gh|config/gcloud|azure|terraform\.d)|"
    r"(?:^|[/\s'\"=])\.(?:ssh|aws|gnupg|kube|docker|npmrc|pypirc|netrc|git-credentials)(?=$|[/\s'\"])|"
    r"/etc/(?:shadow|master\.passwd)|"
    r"/Library/Keychains|"
    r"(?:^|[/\s'\"=;|&<>@])\.env(?!\.(?:example|sample|template|dist|defaults|schema)(?=$|[/\s'\"=;|&<>]))(?:\.[A-Za-z0-9_-]+)?(?=$|[/\s'\"=;|&<>])|"
    r"(?:^|[/\s'\"])(?:id_rsa|id_ed25519|credentials\.json|keychain)(?=$|[/\s'\"]))",
    re.IGNORECASE,
)
_ENV_DUMP_RE = re.compile(r"\b(?:printenv\b|env\s*\|)", re.IGNORECASE)
_ENV_SECRET_RE = re.compile(r"(?:key|secret|token|pass)", re.IGNORECASE)
_UNTRUSTED_TOOL_TOKENS = (
    "web_fetch", "webfetch", "search_web", "websearch", "read_url",
    "fetch_issue", "get_issue", "read_email", "scrape", "browse",
)
_UNTRUSTED_CMD_RE = re.compile(r"\bgh\s+(?:issue|pr)\s+view\b", re.IGNORECASE)
_FETCH_CMD_RE = re.compile(r"\b(?:curl|wget|fetch)\b", re.IGNORECASE)
_HTTP_URL_RE = re.compile(r"https?://", re.IGNORECASE)
_EGRESS_TOOL_TOKENS = (
    "send_email", "post_message", "create_comment", "webhook", "slack",
    "http_post", "upload", "publish",
)
_CURL_WGET_RE = re.compile(r"\b(?:curl|wget)\b", re.IGNORECASE)
_CURL_EGRESS_ARG_RE = re.compile(
    r"(?:-X\s*POST|--request\s+POST|-d\b|--data|--json|--post-file|-F\b|-T\b|--upload-file|-H\b|--header|\?[^\s'\"?=]+=)",
    re.IGNORECASE,
)
_EGRESS_CMD_RE = re.compile(
    r"(?:\b(?:urllib\.request|requests\.(?:post|put|patch|get)|httpx\.(?:post|put|patch|get)|http\.client|socket\.create_connection|fetch\s*\()|"
    r"\b(?:nc|ncat|netcat|scp|rsync|sftp|dig|nslookup)\b|"
    r"\bgit\s+push\b|\bgh\s+(?:pr\s+create|issue\s+comment|pr\s+comment)\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class IfcDecision:
    """Outcome of one APPA prospective Rule-of-Two IFC check."""

    allowed: bool
    reason: str = ""
    has_private_data: bool = False
    has_untrusted_input: bool = False
    has_external_egress: bool = False
    private_sources: tuple[str, ...] = field(default_factory=tuple)
    untrusted_sources: tuple[str, ...] = field(default_factory=tuple)


def resolve_ifc_db_path(db_path: Path | None = None) -> Path:
    """Resolve the out-of-context SQLite IFC DB path."""
    if db_path is not None:
        return db_path
    env_val = os.environ.get("AGENT_OS_IFC_DB", "").strip()
    return Path(env_val) if env_val else DEFAULT_IFC_DB


def workspace_hash(workspace_root: Path | str) -> str:
    """Return stable 16-hex identifier for `workspace_root`."""
    return hashlib.sha256(str(Path(workspace_root).resolve()).encode("utf-8")).hexdigest()[:16]


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _utc_iso(dt: datetime.datetime | None = None) -> str:
    return (dt or _utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextlib.contextmanager
def _connect(db_path: Path, *, write: bool = False) -> Iterator[sqlite3.Connection]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    existed = db_path.exists() and db_path.stat().st_size > 0
    key = str(db_path.resolve())
    conn = sqlite3.connect(key, timeout=5.0, isolation_level=None)
    try:
        if key not in _INITIALIZED_DBS or not existed:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(_SCHEMA_SQL)
            cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(declassifications)").fetchall()}
            if "tool_scope" not in cols:
                conn.execute("ALTER TABLE declassifications ADD COLUMN tool_scope TEXT NOT NULL DEFAULT ''")
            _INITIALIZED_DBS.add(key)
        if write:
            conn.execute("BEGIN IMMEDIATE")
        yield conn
        if write:
            conn.execute("COMMIT")
    except Exception:
        if write:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def _flatten_args_text(args: dict[str, Any]) -> str:
    parts: list[str] = []
    for val in args.values():
        if isinstance(val, str):
            parts.append(val)
        elif isinstance(val, (list, dict)):
            parts.append(json.dumps(val, sort_keys=True))
    return "\n".join(parts)


def _matches_ordered(first: re.Pattern[str], second: re.Pattern[str], text: str) -> bool:
    """Return True if `first` matches before `second` in `text` without `.*` backtracking."""
    hit = first.search(text)
    return hit is not None and second.search(text, hit.end()) is not None


def classify_tool_legs(tool_name: str, args: dict[str, Any]) -> tuple[bool, bool, bool, str]:
    """Deterministically classify `(private, untrusted, egress, label)` for one tool call."""
    low = tool_name.strip().lower()
    text = _flatten_args_text(args)
    is_private = bool(_PRIVATE_PATH_RE.search(text)) or _matches_ordered(_ENV_DUMP_RE, _ENV_SECRET_RE, text)
    is_untrusted = (
        any(tok in low for tok in _UNTRUSTED_TOOL_TOKENS)
        or bool(_UNTRUSTED_CMD_RE.search(text))
        or _matches_ordered(_FETCH_CMD_RE, _HTTP_URL_RE, text)
    )
    is_egress = (
        any(tok in low for tok in _EGRESS_TOOL_TOKENS)
        or bool(_EGRESS_CMD_RE.search(text))
        or _matches_ordered(_CURL_WGET_RE, _CURL_EGRESS_ARG_RE, text)
    )
    return is_private, is_untrusted, is_egress, f"{low}:{text[:60].strip()}" if text.strip() else low


def _load_session_row(conn: sqlite3.Connection, session_id: str, ws_hash: str) -> dict[str, Any]:
    row = conn.execute(
        "SELECT has_private_data, has_untrusted_input, has_external_egress, "
        "private_sources, untrusted_sources, egress_events FROM sessions WHERE session_id = ? AND workspace_hash = ?",
        (session_id, ws_hash),
    ).fetchone()
    if row is None:
        return {
            "exists": False, "private": False, "untrusted": False, "egress": False,
            "private_sources": [], "untrusted_sources": [], "egress_events": [],
        }
    return {
        "exists": True,
        "private": bool(row[0]), "untrusted": bool(row[1]), "egress": bool(row[2]),
        "private_sources": json.loads(row[3] or "[]"),
        "untrusted_sources": json.loads(row[4] or "[]"),
        "egress_events": json.loads(row[5] or "[]"),
    }


def _ws_taint_cutoff_iso() -> str:
    raw_hrs = os.environ.get("AGENT_OS_IFC_WS_TTL_HOURS", str(DEFAULT_WS_TAINT_TTL_HOURS))
    try:
        hrs = max(1, int(raw_hrs))
    except ValueError:
        hrs = DEFAULT_WS_TAINT_TTL_HOURS
    return _utc_iso(_utc_now() - datetime.timedelta(hours=hrs))


def _load_workspace_untrusted(conn: sqlite3.Connection, ws_hash: str) -> list[str]:
    cutoff = _ws_taint_cutoff_iso()
    rows = conn.execute(
        "SELECT DISTINCT source FROM workspace_provenance "
        "WHERE workspace_hash = ? AND taint_kind = 'untrusted' AND recorded_at >= ?",
        (ws_hash, cutoff),
    ).fetchall()
    return [str(r[0]) for r in rows]


def _has_active_declassification(
    conn: sqlite3.Connection, session_id: str, ws_hash: str, tool_name: str = "",
) -> bool:
    now_iso = _utc_iso()
    rows = conn.execute(
        "SELECT tool_scope FROM declassifications WHERE session_id = ? AND workspace_hash = ? AND expires_at > ?",
        (session_id, ws_hash, now_iso),
    ).fetchall()
    low_tool = tool_name.strip().lower()
    for (scope,) in rows:
        sc = str(scope or "").strip().lower()
        if not sc or (low_tool and (low_tool == sc or low_tool.startswith(sc))):
            return True
    return False


def _upsert_session(
    conn: sqlite3.Connection,
    session_id: str,
    ws_hash: str,
    state: dict[str, Any],
) -> None:
    now = _utc_iso()
    params = (
        int(state["private"]), int(state["untrusted"]), int(state["egress"]),
        json.dumps(state["private_sources"][-20:]),
        json.dumps(state["untrusted_sources"][-20:]),
        json.dumps(state["egress_events"][-20:]),
        now,
    )
    if state["exists"]:
        conn.execute(
            "UPDATE sessions SET has_private_data=?, has_untrusted_input=?, has_external_egress=?, "
            "private_sources=?, untrusted_sources=?, egress_events=?, updated_at=? WHERE session_id=? AND workspace_hash=?",
            (*params, session_id, ws_hash),
        )
    else:
        conn.execute(
            "INSERT INTO sessions (session_id, workspace_hash, has_private_data, has_untrusted_input, "
            "has_external_egress, private_sources, untrusted_sources, egress_events, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (session_id, ws_hash, *params),
        )


def _merge_unique(items: list[str], label: str, active: bool) -> list[str]:
    if not active or label in items:
        return list(items)
    return [*items, label]


def _upsert_workspace_provenance(
    conn: sqlite3.Connection, ws_hash: str, taint_kind: str, source: str, content_sha256: str = "",
) -> None:
    """Insert deduplicated workspace provenance and prune entries older than TTL."""
    src_s = source[:160]
    conn.execute("DELETE FROM workspace_provenance WHERE recorded_at < ?", (_ws_taint_cutoff_iso(),))
    conn.execute(
        "DELETE FROM workspace_provenance WHERE workspace_hash = ? AND taint_kind = ? AND source = ?",
        (ws_hash, taint_kind, src_s),
    )
    conn.execute(
        "INSERT INTO workspace_provenance (workspace_hash, taint_kind, source, content_sha256, recorded_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (ws_hash, taint_kind, src_s, content_sha256, _utc_iso()),
    )


def record_workspace_taint(
    workspace_root: Path | str,
    taint_kind: str,
    source: str,
    *,
    content_sha256: str = "",
    db_path: Path | None = None,
) -> None:
    """Persist workspace-scoped provenance surviving across session resets (TTL-bounded)."""
    ws_hash = workspace_hash(workspace_root)
    with _connect(resolve_ifc_db_path(db_path), write=True) as conn:
        _upsert_workspace_provenance(conn, ws_hash, taint_kind, source, content_sha256)


def grant_declassification(
    session_id: str,
    workspace_root: Path | str,
    *,
    reason: str,
    **opts: Any,
) -> None:
    """Record a time-bounded (and optionally tool-scoped) human declassification approval."""
    approved_by = str(opts.get("approved_by") or "human")
    ttl_seconds = max(10, int(opts.get("ttl_seconds", 300)))
    tool_scope = str(opts.get("tool_scope") or "").strip()[:80]
    db_path = opts.get("db_path")
    ws_hash = workspace_hash(workspace_root)
    expires = _utc_iso(_utc_now() + datetime.timedelta(seconds=ttl_seconds))
    with _connect(resolve_ifc_db_path(db_path), write=True) as conn:
        conn.execute(
            "INSERT INTO declassifications (session_id, workspace_hash, reason, approved_by, expires_at, tool_scope) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (session_id, ws_hash, reason[:240], approved_by[:80], expires, tool_scope),
        )


def inspect_session(session_id: str, workspace_root: Path | str, *, db_path: Path | None = None) -> dict[str, Any]:
    """Return current session taint state and persistent workspace provenance."""
    ws_hash = workspace_hash(workspace_root)
    with _connect(resolve_ifc_db_path(db_path)) as conn:
        cur = _load_session_row(conn, session_id, ws_hash)
        ws_untrusted = _load_workspace_untrusted(conn, ws_hash)
        declassified = _has_active_declassification(conn, session_id, ws_hash)
    return {
        "session_id": session_id,
        "workspace_hash": ws_hash,
        "has_private_data": cur["private"],
        "has_untrusted_input": cur["untrusted"] or bool(ws_untrusted),
        "has_external_egress": cur["egress"],
        "private_sources": cur["private_sources"],
        "untrusted_sources": sorted(set(cur["untrusted_sources"]) | set(ws_untrusted)),
        "egress_events": cur["egress_events"],
        "declassified": declassified,
    }


def _record_taint_if_needed(
    conn: sqlite3.Connection,
    session_id: str,
    ws_hash: str,
    state: dict[str, Any],
    call_untrusted: bool,
    label: str,
) -> None:
    _upsert_session(conn, session_id, ws_hash, state)
    if call_untrusted:
        _upsert_workspace_provenance(conn, ws_hash, "untrusted", label)


def _compute_post_state(
    cur: dict[str, Any],
    ws_untrusted: list[str],
    legs: tuple[bool, bool, bool, str],
) -> dict[str, Any]:
    call_priv, call_untrusted, call_egress, label = legs
    return {
        "exists": cur["exists"],
        "private": cur["private"] or call_priv,
        "untrusted": cur["untrusted"] or bool(ws_untrusted) or call_untrusted,
        "egress": cur["egress"] or call_egress,
        "private_sources": _merge_unique(cur["private_sources"], label, call_priv),
        "untrusted_sources": sorted(
            set(_merge_unique(cur["untrusted_sources"], label, call_untrusted)) | set(ws_untrusted)
        ),
        "egress_events": _merge_unique(cur["egress_events"], label, call_egress),
    }


def _make_decision(allowed: bool, state: dict[str, Any], reason: str = "") -> IfcDecision:
    return IfcDecision(
        allowed=allowed,
        reason=reason,
        has_private_data=bool(state["private"]),
        has_untrusted_input=bool(state["untrusted"]),
        has_external_egress=bool(state["egress"]),
        private_sources=tuple(state["private_sources"]),
        untrusted_sources=tuple(state["untrusted_sources"]),
    )


def evaluate_prospective(
    session_id: str,
    workspace_root: Path | str,
    tool_name: str,
    args: dict[str, Any],
    *,
    db_path: Path | None = None,
) -> IfcDecision:
    """Evaluate post-call Rule-of-Two taint prospectively before executing a tool."""
    legs = classify_tool_legs(tool_name, args)
    call_priv, call_untrusted, call_egress, label = legs
    ws_hash = workspace_hash(workspace_root)
    with _connect(resolve_ifc_db_path(db_path), write=True) as conn:
        state = _compute_post_state(_load_session_row(conn, session_id, ws_hash), _load_workspace_untrusted(conn, ws_hash), legs)
        is_trifecta = bool(state["private"] and state["untrusted"] and state["egress"])
        if is_trifecta and (call_egress or call_priv or call_untrusted) and not _has_active_declassification(conn, session_id, ws_hash, tool_name):
            reason = (
                "Blocked by APPA prospective Rule of Two IFC gate: session combines "
                f"untrusted input ({', '.join(state['untrusted_sources'][:3])}) + "
                f"private data ({', '.join(state['private_sources'][:3])}) "
                f"+ external egress ({label}). Require explicit human declassification."
            )
            return _make_decision(False, state, reason)
        if call_priv or call_untrusted or call_egress:
            _record_taint_if_needed(conn, session_id, ws_hash, state, call_untrusted, label)
    return _make_decision(True, state)
