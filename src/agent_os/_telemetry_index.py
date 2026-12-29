"""Fail-open, incremental SQLite index for append-only OTLP telemetry JSONL stores.

Indexes `spans-*.jsonl` files in a separate cache directory (never polluting
`telemetry_dir`), tracking `(filename, offset, size, mtime_ns, head_sig)` so:
  - Unchanged files cost one `stat()` call (~0.01ms).
  - Append-only growth parses ONLY newly appended bytes.
  - Truncated or rewritten files are detected via `size`/`head_sig` and re-indexed.
  - Any SQLite or filesystem error fails open (`None`), falling back to streaming.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

_SCHEMA_VER = "v2"
_HEAD_SIG_BYTES = 512


def index_enabled() -> bool:
    """Return False when `AGENT_OS_TELEMETRY_NO_INDEX` is set to a truthy value."""
    return os.environ.get("AGENT_OS_TELEMETRY_NO_INDEX", "").strip().lower() not in ("1", "true", "yes", "on")


def _index_root() -> Path:
    override = os.environ.get("AGENT_OS_CACHE_DIR", "").strip()
    if override:
        base = Path(override).expanduser() / "telemetry-index"
    else:
        base = Path.home() / ".cache" / "agent-os" / "telemetry-index"
    try:
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        return base
    except OSError:
        uid = getattr(os, "getuid", lambda: "user")()
        fb = Path(tempfile.gettempdir()) / f"agent-os-tel-index-{uid}"
        fb.mkdir(parents=True, exist_ok=True, mode=0o700)
        return fb


def _db_path_for(store: Path) -> Path:
    key = hashlib.sha256(str(store.resolve()).encode("utf-8")).hexdigest()[:24]
    return _index_root() / f"spans-{_SCHEMA_VER}-{key}.sqlite"


def _head_sig(path: Path) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read(_HEAD_SIG_BYTES)).hexdigest()[:20]


def _open_db(store: Path) -> sqlite3.Connection | None:
    if not index_enabled() or not store.is_dir():
        return None
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(str(_db_path_for(store)), timeout=2.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=2000")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS files (
                filename TEXT PRIMARY KEY,
                offset   INTEGER NOT NULL,
                size     INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL,
                head_sig TEXT NOT NULL,
                next_seq INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS spans (
                filename TEXT NOT NULL,
                seq      INTEGER NOT NULL,
                trace_id TEXT NOT NULL,
                span_id  TEXT NOT NULL,
                card_id  TEXT NOT NULL,
                start_ns INTEGER NOT NULL,
                end_ns   INTEGER NOT NULL,
                flat_json TEXT NOT NULL,
                PRIMARY KEY (filename, seq)
            );
            CREATE INDEX IF NOT EXISTS idx_spans_start ON spans(start_ns, filename, seq);
            CREATE INDEX IF NOT EXISTS idx_spans_trace ON spans(trace_id, start_ns, end_ns);
            CREATE INDEX IF NOT EXISTS idx_spans_trace_low ON spans(LOWER(trace_id), start_ns, seq);
            CREATE INDEX IF NOT EXISTS idx_spans_card ON spans(card_id, start_ns, seq);
            """
        )
        return conn
    except (sqlite3.Error, OSError):
        if conn is not None:
            conn.close()
        return None


def _read_delta_rows(
    path: Path,
    filename: str,
    start_offset: int,
    start_seq: int,
    parse_line: Callable[[str], list[dict[str, Any]]],
) -> tuple[list[tuple[Any, ...]], int, int]:
    rows: list[tuple[Any, ...]] = []
    seq = start_seq
    with open(path, "rb") as fh:
        if start_offset:
            fh.seek(start_offset)
        end_offset = fh.tell()
        while True:
            pos_before = fh.tell()
            raw = fh.readline()
            if not raw:
                end_offset = pos_before
                break
            text = raw.decode("utf-8", errors="replace")
            items = parse_line(text)
            if not raw.endswith(b"\n") and not items and text.strip():
                end_offset = pos_before
                break
            end_offset = fh.tell()
            for flat in items:
                card_id = str((flat.get("attributes") or {}).get("agent_os.card_id") or "")
                flat_json = json.dumps(flat, separators=(",", ":"))
                rows.append((
                    filename, seq, flat["trace_id"], flat["span_id"],
                    card_id, int(flat["start_ns"]), int(flat["end_ns"]), flat_json,
                ))
                seq += 1
    return rows, end_offset, seq


def _sync_one_file(
    conn: sqlite3.Connection,
    path: Path,
    prev: tuple[int, int, int, str, int] | None,
    parse_line: Callable[[str], list[dict[str, Any]]],
) -> None:
    st = path.stat()
    fname = path.name
    if prev is not None and prev[1] == st.st_size and prev[2] == st.st_mtime_ns:
        return
    sig = _head_sig(path)
    if prev is not None and prev[1] == st.st_size and prev[3] == sig:
        conn.execute("UPDATE files SET mtime_ns = ? WHERE filename = ?", (st.st_mtime_ns, fname))
        return
    if prev is not None and st.st_size > prev[1] and prev[3] == sig:
        start_off, start_seq = prev[0], prev[4]
    else:
        conn.execute("DELETE FROM spans WHERE filename = ?", (fname,))
        start_off, start_seq = 0, 0
    rows, new_off, new_seq = _read_delta_rows(path, fname, start_off, start_seq, parse_line)
    if rows:
        conn.executemany(
            "INSERT OR REPLACE INTO spans (filename, seq, trace_id, span_id, card_id, start_ns, end_ns, flat_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
    conn.execute(
        "INSERT OR REPLACE INTO files (filename, offset, size, mtime_ns, head_sig, next_seq) VALUES (?, ?, ?, ?, ?, ?)",
        (fname, new_off, st.st_size, st.st_mtime_ns, sig, new_seq),
    )


def _sync_store(
    conn: sqlite3.Connection, store: Path, parse_line: Callable[[str], list[dict[str, Any]]]
) -> None:
    disk_files = {p.name: p for p in sorted(store.glob("spans-*.jsonl")) if p.is_file()}
    cached = {
        r[0]: (r[1], r[2], r[3], r[4], r[5])
        for r in conn.execute("SELECT filename, offset, size, mtime_ns, head_sig, next_seq FROM files").fetchall()
    }
    stale = [fn for fn in cached if fn not in disk_files]
    with conn:
        for fn in stale:
            conn.execute("DELETE FROM spans WHERE filename = ?", (fn,))
            conn.execute("DELETE FROM files WHERE filename = ?", (fn,))
        for fn, path in disk_files.items():
            _sync_one_file(conn, path, cached.get(fn), parse_line)


def read_spans_indexed(
    store: Path,
    parse_line: Callable[[str], list[dict[str, Any]]],
    *,
    since_ns: int | None = None,
) -> list[dict[str, Any]] | None:
    """Return sorted flat spans from the incremental index, or None on fail-open error."""
    conn = _open_db(store)
    if conn is None:
        return None
    try:
        _sync_store(conn, store, parse_line)
        if since_ns is not None:
            cur = conn.execute(
                "SELECT flat_json FROM spans WHERE start_ns >= ? ORDER BY start_ns ASC, filename ASC, seq ASC",
                (int(since_ns),),
            )
        else:
            cur = conn.execute("SELECT flat_json FROM spans ORDER BY start_ns ASC, filename ASC, seq ASC")
        return [json.loads(r[0]) for r in cur.fetchall()]
    except (sqlite3.Error, json.JSONDecodeError, OSError):
        return None
    finally:
        conn.close()


def _resolve_trace_id_sql(conn: sqlite3.Connection, needle: str) -> str | None:
    if not needle or needle.lower() == "latest":
        row = conn.execute("SELECT trace_id FROM spans ORDER BY start_ns DESC, filename DESC, seq DESC LIMIT 1").fetchone()
        return str(row[0]) if row else None
    low = needle.lower()
    for sql, arg in (
        ("SELECT trace_id FROM spans WHERE LOWER(trace_id) = ? ORDER BY start_ns DESC, seq DESC LIMIT 1", low),
        ("SELECT trace_id FROM spans WHERE card_id = ? ORDER BY start_ns DESC, seq DESC LIMIT 1", needle),
        ("SELECT trace_id FROM spans WHERE LOWER(trace_id) LIKE ? ESCAPE '\\' ORDER BY start_ns DESC, seq DESC LIMIT 1",
         low.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"),
    ):
        row = conn.execute(sql, (arg,)).fetchone()
        if row:
            return str(row[0])
    return None


def query_trace_spans_indexed(
    store: Path,
    query: str,
    parse_line: Callable[[str], list[dict[str, Any]]],
) -> tuple[str | None, list[dict[str, Any]]] | None:
    """Resolve one trace directly via SQLite index, returning None on fail-open error."""
    conn = _open_db(store)
    if conn is None:
        return None
    try:
        _sync_store(conn, store, parse_line)
        tid = _resolve_trace_id_sql(conn, query.strip())
        if not tid:
            return None, []
        rows = conn.execute(
            "SELECT flat_json FROM spans WHERE trace_id = ? ORDER BY start_ns ASC, end_ns ASC",
            (tid,),
        ).fetchall()
        return tid, [json.loads(r[0]) for r in rows]
    except (sqlite3.Error, json.JSONDecodeError, OSError):
        return None
    finally:
        conn.close()


def existing_span_keys_indexed(
    store: Path,
    trace_id: str,
    parse_line: Callable[[str], list[dict[str, Any]]],
) -> set[tuple[str, str]] | None:
    """Return existing `(trace_id, span_id)` pairs for one `trace_id`, or None on fail-open."""
    conn = _open_db(store)
    if conn is None:
        return None
    try:
        _sync_store(conn, store, parse_line)
        rows = conn.execute("SELECT span_id FROM spans WHERE trace_id = ?", (trace_id,)).fetchall()
        return {(trace_id, str(r[0])) for r in rows}
    except (sqlite3.Error, OSError):
        return None
    finally:
        conn.close()


def resolve_trace_spans_from_list(spans: list[dict[str, Any]], query: str) -> tuple[str | None, list[dict[str, Any]]]:
    """Resolve `latest`, exact/prefix `trace_id`, or `card_id` from a flat span list."""
    if not spans:
        return None, []
    needle = query.strip()
    target_id: str | None = None
    if not needle or needle.lower() == "latest":
        target_id = spans[-1]["trace_id"]
    else:
        low = needle.lower()
        for pred in (
            lambda s: s["trace_id"].lower() == low,
            lambda s: str((s.get("attributes") or {}).get("agent_os.card_id") or "") == needle,
            lambda s: s["trace_id"].lower().startswith(low),
        ):
            matched = [s for s in spans if pred(s)]
            if matched:
                target_id = matched[-1]["trace_id"]
                break
    if not target_id:
        return None, []
    rows = [s for s in spans if s["trace_id"] == target_id]
    return target_id, sorted(rows, key=lambda s: (s["start_ns"], s["end_ns"]))


def eligible_span_files(store: Path, since_ns: int | None) -> list[Path]:
    """Return `spans-*.jsonl` files in `store`, pruning files strictly older than `since_ns - 1d`."""
    if not store.is_dir():
        return []
    files = sorted(store.glob("spans-*.jsonl"))
    if since_ns is None:
        return files
    cutoff_day = time.strftime("%Y%m%d", time.gmtime(max(0.0, (since_ns / 1e9) - 86400.0)))
    kept: list[Path] = []
    for path in files:
        stem_day = path.stem.removeprefix("spans-")
        if len(stem_day) == 8 and stem_day.isdigit() and stem_day < cutoff_day:
            continue
        kept.append(path)
    return kept
