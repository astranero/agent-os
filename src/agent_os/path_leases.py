#!/usr/bin/env python3
"""Repo-relative file path and glob lease overlap matching for Agent OS (A11c)."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Sequence
from functools import lru_cache

_GLOB_CHARS = frozenset("*?[")


def _norm_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/").lstrip("/")
    if not cleaned:
        return ""
    norm = posixpath.normpath(cleaned)
    return "" if norm == "." else norm


def _is_glob(path: str) -> bool:
    return any(ch in path for ch in _GLOB_CHARS)


def _glob_char_class(pattern: str, start: int) -> tuple[str, int]:
    j = start + 1
    if j < len(pattern) and pattern[j] in ("!", "^"):
        j += 1
    if j < len(pattern) and pattern[j] == "]":
        j += 1
    while j < len(pattern) and pattern[j] not in ("]", "/"):
        j += 1
    if j >= len(pattern) or pattern[j] != "]":
        return r"\[", start + 1
    body = pattern[start + 1 : j]
    neg = body[0] in ("!", "^")
    inner = (body[1:] if neg else body).replace("\\", r"\\")
    return f"(?!/)[{'^' if neg else ''}{inner}]", j + 1


@lru_cache(maxsize=256)
def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    parts, i, n = ["^"], 0, len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            parts.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        elif pattern[i] == "[":
            tok, i = _glob_char_class(pattern, i)
            parts.append(tok)
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(parts) + "$")


def _seg_matches(p_seg: str, c_seg: str) -> bool:
    return bool(_glob_to_regex(p_seg).match(c_seg)) if _is_glob(p_seg) else p_seg == c_seg


def _step_descend_states(p_segs: Sequence[str], states: set[int], c_seg: str) -> set[int]:
    nxt, seen, queue = set(), set(states), list(states)
    while queue:
        pi = queue.pop()
        if pi >= len(p_segs):
            continue
        if p_segs[pi] == "**":
            nxt.add(pi)
            if (pi + 1) not in seen:
                seen.add(pi + 1)
                queue.append(pi + 1)
        elif _seg_matches(p_segs[pi], c_seg):
            nxt.add(pi + 1)
    return nxt


def _pattern_can_descend(p_segs: Sequence[str], c_segs: Sequence[str]) -> bool:
    states = {0}
    for c_seg in c_segs:
        states = _step_descend_states(p_segs, states, c_seg)
        if not states:
            return False
    return any(pi < len(p_segs) for pi in states)


def _static_prefix(path: str) -> list[str]:
    out: list[str] = []
    for seg in path.split("/"):
        if _is_glob(seg):
            break
        out.append(seg)
    return out


def _literal_ext(path: str) -> str | None:
    tail = path.rsplit("/", 1)[-1]
    ext = ("." + tail.rsplit(".", 1)[1]) if "." in tail else None
    return None if not ext or _is_glob(ext) else ext.lower()


def _concrete_vs_glob(concrete: str, pattern: str) -> bool:
    return bool(_glob_to_regex(pattern).match(concrete)) or _pattern_can_descend(pattern.split("/"), concrete.split("/"))


def _segments_overlap(sa: str, sb: str) -> bool:
    ga, gb = _is_glob(sa), _is_glob(sb)
    if not ga and not gb:
        return sa == sb
    if ga != gb:
        return _seg_matches(sa if ga else sb, sb if ga else sa)
    ea, eb = _literal_ext(sa), _literal_ext(sb)
    return not (ea and eb and ea != eb)


def _globs_overlap(a: str, b: str) -> bool:
    if "**" not in a and "**" not in b:
        sa, sb = a.split("/"), b.split("/")
        return len(sa) == len(sb) and all(_segments_overlap(x, y) for x, y in zip(sa, sb))
    if any(sa != sb for sa, sb in zip(_static_prefix(a), _static_prefix(b))):
        return False
    ea, eb = _literal_ext(a), _literal_ext(b)
    return not (ea and eb and ea != eb)


def paths_overlap(pattern_a: str, pattern_b: str) -> bool:
    """Return True if two repo-relative paths or glob leases may write the same file."""
    a, b = _norm_path(pattern_a), _norm_path(pattern_b)
    if not a or not b:
        return False
    if a == b or a in ("*", "**") or b in ("*", "**"):
        return True
    ga, gb = _is_glob(a), _is_glob(b)
    if not ga and not gb:
        return a.startswith(b + "/") or b.startswith(a + "/")
    return _concrete_vs_glob(b if ga else a, a if ga else b) if ga != gb else _globs_overlap(a, b)
