"""Fail-open, incremental SQLite index for append-only OTLP telemetry JSONL stores.

Indexes `spans-*.jsonl` files in a separate cache directory (never polluting
`telemetry_dir`), tracking `(filename, offset, size, mtime_ns, head_sig, tail_sig)` so:
  - Unchanged files cost one `stat()` call and ZERO write locks (~0.01ms).
  - Append-only growth parses ONLY newly appended bytes when head & tail sigs match.
  - Truncated or in-place rewritten files (including same-size edits) are detected and re-indexed.
  - Multi-process writes serialize via `BEGIN IMMEDIATE` (no DEFERRED->WRITE deadlocks).
  - Any SQLite or filesystem error fails open (`None`), falling back to streaming.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_os import paths

_SCHEMA_VER = "v3"
_DB_USER_VER = 3
_HEAD_SIG_BYTES = 512
_TAIL_SIG_BYTES = 256


def index_enabled() -> bool:
    """Return False when `AGENT_OS_TELEMETRY_NO_INDEX` is set to a truthy value."""
    return os.environ.get("AGENT_OS_TELEMETRY_NO_INDEX", "").strip().lower() not in ("1", "true", "yes", "on")


def _index_root() -> Path:
    override = os.environ.get("AGENT_OS_CACHE_DIR", "").strip()
    base = Path(override).expanduser() / "telemetry-index" if override else (Path.home() / ".cache" / "agent-os" / "telemetry-index")
    try:
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        return base
    except OSError:
        uid = getattr(os, "getuid", lambda: "user")()
        return paths.ensure_private_dir(Path(tempfile.gettempdir()) / f"agent-os-tel-index-{uid}")


def _db_path_for(store: Path) -> Path:
    key = hashlib.sha256(str(store.resolve()).encode("utf-8")).hexdigest()[:24]
    return _index_root() / f"spans-{_SCHEMA_VER}-{key}.sqlite"


def _file_sigs(path: Path, tail_end: int) -> tuple[str, str]:
    with open(path, "rb") as fh:
        head = hashlib.sha256(fh.read(_HEAD_SIG_BYTES)).hexdigest()[:20]
        if tail_end <= 0:
            return head, ""
        start = max(0, tail_end - _TAIL_SIG_BYTES)
        fh.seek(start)
        tail = hashlib.sha256(fh.read(tail_end - start)).hexdigest()[:20]
        return head, tail


def _ensure_schema(conn: sqlite3.Connection) -> None:
    row = conn.execute("PRAGMA user_version").fetchone()
    if row and int(row[0]) == _DB_USER_VER:
        return
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("BEGIN IMMEDIATE")
    try:
        for stmt in (
            "CREATE TABLE IF NOT EXISTS files ("
            "filename TEXT PRIMARY KEY, offset INTEGER NOT NULL, size INTEGER NOT NULL, "
            "mtime_ns INTEGER NOT NULL, head_sig TEXT NOT NULL, next_seq INTEGER NOT NULL, tail_sig TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS spans ("
            "filename TEXT NOT NULL, seq INTEGER NOT NULL, trace_id TEXT NOT NULL, span_id TEXT NOT NULL, "
            "card_id TEXT NOT NULL, start_ns INTEGER NOT NULL, end_ns INTEGER NOT NULL, flat_json TEXT NOT NULL, "
            "PRIMARY KEY (filename, seq))",
            "CREATE INDEX IF NOT EXISTS idx_spans_start ON spans(start_ns, filename, seq)",
            "CREATE INDEX IF NOT EXISTS idx_spans_trace ON spans(trace_id, start_ns, end_ns)",
            "CREATE INDEX IF NOT EXISTS idx_spans_trace_low ON spans(LOWER(trace_id), start_ns, filename, seq)",
            "CREATE INDEX IF NOT EXISTS idx_spans_card ON spans(card_id, start_ns, filename, seq)",
            "PRAGMA user_version = 3",
        ):
            conn.execute(stmt)
        conn.execute("COMMIT")
    except sqlite3.Error:
        conn.execute("ROLLBACK")
        raise


def _open_db(store: Path) -> sqlite3.Connection | None:
    if not index_enabled() or not store.is_dir():
        return None
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(str(_db_path_for(store)), timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
        _ensure_schema(conn)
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


def _file_is_fresh(prev: tuple[int, int, int, str, int, str] | None, st: os.stat_result) -> bool:
    return prev is not None and prev[0] == st.st_size and prev[1] == st.st_size and prev[2] == st.st_mtime_ns


def _sync_one_file(
    conn: sqlite3.Connection,
    path: Path,
    prev: tuple[int, int, int, str, int, str] | None,
    parse_line: Callable[[str], list[dict[str, Any]]],
) -> None:
    st = path.stat()
    fname = path.name
    if _file_is_fresh(prev, st):
        return
    can_append = False
    if prev is not None and st.st_size > prev[1]:
        head_sig, prev_tail = _file_sigs(path, prev[0])
        can_append = prev[3] == head_sig and prev[5] == prev_tail
    if can_append and prev is not None:
        start_off, start_seq = prev[0], prev[4]
    else:
        conn.execute("DELETE FROM spans WHERE filename = ?", (fname,))
        start_off, start_seq = 0, 0
    rows, new_off, new_seq = _read_delta_rows(path, fname, start_off, start_seq, parse_line)
    new_head, new_tail = _file_sigs(path, new_off)
    if rows:
        conn.executemany(
            "INSERT OR REPLACE INTO spans (filename, seq, trace_id, span_id, card_id, start_ns, end_ns, flat_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
    conn.execute(
        "INSERT OR REPLACE INTO files (filename, offset, size, mtime_ns, head_sig, next_seq, tail_sig) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (fname, new_off, st.st_size, st.st_mtime_ns, new_head, new_seq, new_tail),
    )


def _fetch_cached_files(conn: sqlite3.Connection) -> dict[str, tuple[int, int, int, str, int, str]]:
    return {
        r[0]: (r[1], r[2], r[3], r[4], r[5], r[6])
        for r in conn.execute("SELECT filename, offset, size, mtime_ns, head_sig, next_seq, tail_sig FROM files").fetchall()
    }


def _needs_sync(
    disk_files: dict[str, Path], cached: dict[str, tuple[int, int, int, str, int, str]],
) -> bool:
    if any(fn not in disk_files for fn in cached):
        return True
    for fn, path in disk_files.items():
        try:
            st = path.stat()
        except OSError:
            return True
        if not _file_is_fresh(cached.get(fn), st):
            return True
    return False


def _sync_store(
    conn: sqlite3.Connection, store: Path, parse_line: Callable[[str], list[dict[str, Any]]]
) -> None:
    disk_files = {p.name: p for p in sorted(store.glob("spans-*.jsonl")) if p.is_file()}
    if not _needs_sync(disk_files, _fetch_cached_files(conn)):
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        cached = _fetch_cached_files(conn)
        for fn in [fn for fn in cached if fn not in disk_files]:
            conn.execute("DELETE FROM spans WHERE filename = ?", (fn,))
            conn.execute("DELETE FROM files WHERE filename = ?", (fn,))
        for fn, path in disk_files.items():
            if path.is_file():
                _sync_one_file(conn, path, cached.get(fn), parse_line)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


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


def _prefix_upper_bound(prefix: str) -> str | None:
    for idx in range(len(prefix) - 1, -1, -1):
        code = ord(prefix[idx])
        if code < 0x10FFFF:
            return prefix[:idx] + chr(code + 1)
    return None


_SQL_LATEST_TRACE = "SELECT trace_id FROM spans ORDER BY start_ns DESC, filename DESC, seq DESC LIMIT 1"
_SQL_EXACT_TRACE = "SELECT trace_id FROM spans WHERE LOWER(trace_id) = ? ORDER BY start_ns DESC, filename DESC, seq DESC LIMIT 1"
_SQL_CARD_TRACE = "SELECT trace_id FROM spans WHERE card_id = ? ORDER BY start_ns DESC, filename DESC, seq DESC LIMIT 1"
_SQL_PREFIX_RANGE = (
    "SELECT trace_id FROM spans WHERE LOWER(trace_id) >= ? AND LOWER(trace_id) < ? "
    "ORDER BY start_ns DESC, filename DESC, seq DESC LIMIT 1"
)
_SQL_PREFIX_OPEN = (
    "SELECT trace_id FROM spans WHERE LOWER(trace_id) >= ? "
    "ORDER BY start_ns DESC, filename DESC, seq DESC LIMIT 1"
)


def _resolve_trace_id_sql(conn: sqlite3.Connection, needle: str) -> str | None:
    if not needle or needle.lower() == "latest":
        row = conn.execute(_SQL_LATEST_TRACE).fetchone()
        return str(row[0]) if row else None
    low = needle.lower()
    upper = _prefix_upper_bound(low)
    prefix_query = (_SQL_PREFIX_RANGE, (low, upper)) if upper is not None else (_SQL_PREFIX_OPEN, (low,))
    for sql, args in ((_SQL_EXACT_TRACE, (low,)), (_SQL_CARD_TRACE, (needle,)), prefix_query):
        row = conn.execute(sql, args).fetchone()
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


def _pick_trace_id_from_list(spans: list[dict[str, Any]], needle: str) -> str | None:
    if not needle or needle.lower() == "latest":
        return str(spans[-1]["trace_id"])
    low = needle.lower()
    for pred in (
        lambda s: s["trace_id"].lower() == low,
        lambda s: str((s.get("attributes") or {}).get("agent_os.card_id") or "") == needle,
        lambda s: s["trace_id"].lower().startswith(low),
    ):
        for span in reversed(spans):
            if pred(span):
                return str(span["trace_id"])
    return None


def resolve_trace_spans_from_list(spans: list[dict[str, Any]], query: str) -> tuple[str | None, list[dict[str, Any]]]:
    """Resolve `latest`, exact/prefix `trace_id`, or `card_id` from a flat span list."""
    if not spans:
        return None, []
    target_id = _pick_trace_id_from_list(spans, query.strip())
    if not target_id:
        return None, []
    rows = [s for s in spans if s["trace_id"] == target_id]
    return target_id, sorted(rows, key=lambda s: (s["start_ns"], s["end_ns"]))


def eligible_span_files(store: Path, since_ns: int | None) -> list[Path]:
    """Return sorted `spans-*.jsonl` files in `store` (never skips files by filename date)."""
    _ = since_ns
    return sorted(store.glob("spans-*.jsonl")) if store.is_dir() else []


def _parse_span_file_date(filename: str) -> Any | None:
    import datetime
    import re

    match = re.match(r"^spans-(\d{8})\.jsonl$", filename)
    if not match:
        return None
    raw = match.group(1)
    try:
        return datetime.date.fromisoformat(f"{raw[:4]}-{raw[4:6]}-{raw[6:8]}")
    except ValueError:
        return None


def prune_span_files(
    store: Path,
    *,
    keep_days: int = 30,
    dry_run: bool = False,
    now_s: float | None = None,
) -> dict[str, Any]:
    """Delete `spans-YYYYMMDD.jsonl` files strictly older than `keep_days`."""
    if isinstance(keep_days, bool) or keep_days < 0:
        raise ValueError(f"invalid --keep-days value '{keep_days}' (must be >= 0)")
    import datetime

    ts = datetime.datetime.now(datetime.timezone.utc).timestamp() if now_s is None else now_s
    cutoff = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).date() - datetime.timedelta(days=keep_days)
    pruned: list[str] = []
    kept = freed = 0
    files = [p for p in sorted(store.glob("spans-*.jsonl")) if p.is_file() and not p.is_symlink()] if store.is_dir() else []
    for path in files:
        fdate = _parse_span_file_date(path.name)
        if fdate is None or fdate >= cutoff:
            kept += 1
            continue
        freed += path.stat().st_size
        if not dry_run:
            path.unlink()
        pruned.append(path.name)
    return {
        "directory": str(store), "keep_days": keep_days, "dry_run": dry_run,
        "cutoff_date": cutoff.isoformat(), "pruned_files": pruned, "kept_files": kept, "freed_bytes": freed,
    }
