#!/usr/bin/env python3
"""Repo-relative file path and glob lease overlap matching for Agent OS (A11c)."""

from __future__ import annotations

import posixpath
from collections.abc import Callable, Sequence
from functools import lru_cache
from typing import Any

_GLOB_CHARS = frozenset("*?[")


def _norm_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/").lstrip("/")
    if not cleaned:
        return ""
    norm = posixpath.normpath(cleaned)
    return "" if norm == "." else norm


def _is_glob(path: str) -> bool:
    return any(ch in path for ch in _GLOB_CHARS)


def _build_char_class(body: str, neg: bool) -> tuple[str, tuple[bool, frozenset[str], tuple[tuple[str, str], ...]]]:
    singles: set[str] = set()
    ranges: list[tuple[str, str]] = []
    k, m = 0, len(body)
    while k < m:
        if k + 2 < m and body[k + 1] == "-":
            ranges.append((body[k], body[k + 2]))
            k += 3
        else:
            singles.add(body[k])
            k += 1
    return ("cls", (neg, frozenset(singles), tuple(ranges)))


def _parse_char_class(pattern: str, start: int) -> tuple[tuple[str, Any], int]:
    n = len(pattern)
    j = start + 1
    neg = j < n and pattern[j] in ("!", "^")
    if neg:
        j += 1
    body_start = j
    if j < n and pattern[j] == "]":
        j += 1
    while j < n and pattern[j] not in ("]", "/"):
        j += 1
    if j >= n or pattern[j] != "]":
        return ("lit", "["), start + 1
    return _build_char_class(pattern[body_start:j], neg), j + 1


@lru_cache(maxsize=256)
def _compile_segment(seg: str, char_classes: bool = True) -> tuple[tuple[str, Any] | None, ...]:
    tokens: list[tuple[str, Any] | None] = []
    i, n = 0, len(seg)
    while i < n:
        ch = seg[i]
        if ch == "*":
            if not tokens or tokens[-1] is not None:
                tokens.append(None)
            i += 1
        elif ch == "?":
            tokens.append(("any", None))
            i += 1
        elif ch == "[" and char_classes:
            tok, i = _parse_char_class(seg, i)
            tokens.append(tok)
        else:
            tokens.append(("lit", ch))
            i += 1
    return tuple(tokens)


def _char_matches(tok: tuple[str, Any], ch: str) -> bool:
    kind, data = tok
    if kind == "any":
        return ch != "/"
    if kind == "lit":
        return ch == data
    if ch == "/":
        return False
    neg, singles, ranges = data
    hit = ch in singles or any(lo <= ch <= hi for lo, hi in ranges)
    return not hit if neg else hit


def _wildcard_match(
    pattern: Sequence[Any],
    items: Sequence[Any],
    is_star: Callable[[Any], bool],
    elem_matches: Callable[[Any, Any], bool],
) -> bool:
    pi = ci = 0
    star_pi, match_ci = -1, 0
    p_len, c_len = len(pattern), len(items)
    while ci < c_len:
        if pi < p_len and is_star(pattern[pi]):
            star_pi, match_ci = pi, ci
            pi += 1
        elif pi < p_len and elem_matches(pattern[pi], items[ci]):
            pi += 1
            ci += 1
        elif star_pi != -1:
            match_ci += 1
            ci, pi = match_ci, star_pi + 1
        else:
            return False
    while pi < p_len and is_star(pattern[pi]):
        pi += 1
    return pi == p_len


def _seg_matches(p_seg: str, c_seg: str, *, char_classes: bool = True) -> bool:
    has_glob = _is_glob(p_seg) if char_classes else ("*" in p_seg or "?" in p_seg)
    if not has_glob:
        return p_seg == c_seg
    return _wildcard_match(_compile_segment(p_seg, char_classes), c_seg, lambda tok: tok is None, _char_matches)


def _collapse_double_stars(segs: Sequence[str]) -> tuple[str, ...]:
    out: list[str] = []
    for seg in segs:
        if seg and not (seg == "**" and out and out[-1] == "**"):
            out.append(seg)
    return tuple(out)


def _next_full_glob_token(
    pattern: str, i: int, char_classes: bool,
) -> tuple[tuple[tuple[str, Any], ...], int]:
    if pattern[i : i + 3] == "**/":
        return (("skip2", None), ("dstar", None), ("lit", "/")), i + 3
    if pattern[i : i + 2] == "**":
        return (("dstar", None),), i + 2
    ch = pattern[i]
    if ch == "*":
        return (("star", None),), i + 1
    if ch == "?":
        return (("any", None),), i + 1
    if ch == "[" and char_classes:
        tok, nxt = _parse_char_class(pattern, i)
        return (tok,), nxt
    return (("lit", ch),), i + 1


@lru_cache(maxsize=256)
def _compile_full_glob(pattern: str, char_classes: bool = True) -> tuple[tuple[str, Any], ...]:
    tokens: list[tuple[str, Any]] = []
    i, n = 0, len(pattern)
    while i < n:
        emitted, i = _next_full_glob_token(pattern, i, char_classes)
        if len(emitted) == 1 and tokens:
            kind, prev = emitted[0][0], tokens[-1][0]
            if (kind == "dstar" and prev == "dstar") or (kind == "star" and prev in ("star", "dstar")):
                continue
        tokens.extend(emitted)
    return tuple(tokens)


def _nfa_epsilon_closure(tokens: Sequence[tuple[str, Any]], seeds: set[int]) -> set[int]:
    closed, stack = set(seeds), list(seeds)
    n = len(tokens)
    while stack:
        idx = stack.pop()
        if idx >= n:
            continue
        kind = tokens[idx][0]
        targets = (idx + 1, idx + 3) if kind == "skip2" else ((idx + 1,) if kind in ("star", "dstar") else ())
        for nxt in targets:
            if nxt not in closed:
                closed.add(nxt)
                stack.append(nxt)
    return closed


def _nfa_glob_matches(path: str, pattern: str, *, char_classes: bool = True) -> bool:
    """Linear/polynomial Thompson NFA matcher for patterns with embedded `**`."""
    tokens = _compile_full_glob(pattern, char_classes)
    n = len(tokens)
    states = _nfa_epsilon_closure(tokens, {0})
    for ch in path:
        nxt: set[int] = set()
        for idx in states:
            if idx >= n:
                continue
            kind = tokens[idx][0]
            if kind == "dstar" or (kind == "star" and ch != "/"):
                nxt.add(idx)
            elif kind in ("any", "lit", "cls") and _char_matches(tokens[idx], ch):
                nxt.add(idx + 1)
        if not nxt:
            return False
        states = _nfa_epsilon_closure(tokens, nxt)
    return n in states


def glob_matches(path: str, pattern: str, *, char_classes: bool = True) -> bool:
    """Match POSIX `path` against `pattern` without regex backtracking (`*` per-segment, `**` recursive)."""
    c_segs = [s for s in path.split("/") if s]
    p_segs = _collapse_double_stars(pattern.split("/"))
    if not c_segs or not p_segs:
        return False
    if any("**" in seg and seg != "**" for seg in p_segs):
        return _nfa_glob_matches("/".join(c_segs), "/".join(p_segs), char_classes=char_classes)
    return _wildcard_match(
        p_segs,
        c_segs,
        lambda seg: seg == "**",
        lambda p, c: _seg_matches(p, c, char_classes=char_classes),
    )


def _step_descend_states(p_segs: Sequence[str], states: set[int], c_seg: str) -> set[int]:
    nxt, seen, queue = set(), set(states), list(states)
    while queue:
        pi = queue.pop()
        if pi >= len(p_segs):
            continue
        seg = p_segs[pi]
        if seg == "**":
            nxt.add(pi)
            if (pi + 1) not in seen:
                seen.add(pi + 1)
                queue.append(pi + 1)
        elif "**" in seg:
            if _seg_matches(seg.split("**", 1)[0] + "*", c_seg):
                nxt.add(-1)
        elif _seg_matches(seg, c_seg):
            nxt.add(pi + 1)
    return nxt


def _pattern_can_descend(p_segs: Sequence[str], c_segs: Sequence[str]) -> bool:
    states = {0}
    for c_seg in c_segs:
        states = _step_descend_states(p_segs, states, c_seg)
        if not states:
            return False
        if -1 in states:
            return True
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
    ext = posixpath.splitext(tail)[1]
    return None if not ext or _is_glob(ext) else ext.lower()


def _concrete_vs_glob(concrete: str, pattern: str) -> bool:
    if glob_matches(concrete, pattern) or pattern.startswith(concrete + "/"):
        return True
    return _pattern_can_descend(_collapse_double_stars(pattern.split("/")), concrete.split("/"))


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
        return len(sa) == len(sb) and all(_segments_overlap(x, y) for x, y in zip(sa, sb, strict=True))
    if any(sa != sb for sa, sb in zip(_static_prefix(a), _static_prefix(b), strict=False)):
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
