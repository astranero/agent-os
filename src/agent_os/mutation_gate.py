#!/usr/bin/env python3
"""V2 diff-scoped mutation testing bridge for `mutmut` (Python) and `stryker` (TS/JS)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import yaml

from agent_os import telemetry

DEFAULT_MIN_SCORE, DEFAULT_TIMEOUT_S = 0.70, 120
_PY_EXTS, _JS_EXTS = frozenset({".py"}), frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
_SKIP_DIRS = frozenset({"tests", "test", "__tests__", "node_modules", ".venv", "venv"})
_TEST_SUFFIXES = ("_test.py", ".test.ts", ".spec.ts", ".test.js", ".spec.js", ".test.tsx", ".spec.tsx")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_MUTMUT_LINE_RE = re.compile(r"^([^\s:]+\.py):(\d+):\s*(killed|survived)\b(?:\s*\(?([^)]*)\)?)?", re.IGNORECASE)
_SUMMARY_RE = re.compile(r"(?:🎉\s*(\d+).*?🙁\s*(\d+))|(?:killed\s*[:=]\s*(\d+).*?survived\s*[:=]\s*(\d+))", re.IGNORECASE)


@dataclass(frozen=True)
class SurvivingMutant:
    """One surviving mutant mapped to a changed production line."""

    mutant_id: str
    file: str
    line: int
    description: str
    tool: str


@dataclass(frozen=True)
class MutationResult:
    """Structured result of the diff-scoped mutation testing gate."""

    status: str
    tool: str
    score: float | None
    threshold: float
    killed: int
    survived: int
    surviving_mutants: tuple[SurvivingMutant, ...]
    unverified_surface: str | None
    failure_digest: str
    duration_ms: int
    changed_files: tuple[str, ...] = ()


def load_mutation_threshold(repo_root: Path | str) -> float:
    """Read minimum mutation score threshold from `.ai/policies/context-budget.yaml` (default 0.70)."""
    policy = Path(repo_root).expanduser().resolve() / ".ai" / "policies" / "context-budget.yaml"
    try:
        data = yaml.safe_load(policy.read_text(encoding="utf-8")) if policy.is_file() else None
    except (OSError, yaml.YAMLError):
        return DEFAULT_MIN_SCORE
    mut = data.get("mutation") if isinstance(data, dict) and isinstance(data.get("mutation"), dict) else {}
    gates = data.get("gates") if isinstance(data, dict) and isinstance(data.get("gates"), dict) else {}
    raw = mut.get("min_score", mut.get("threshold", gates.get("mutation_min_score")))
    return DEFAULT_MIN_SCORE if isinstance(raw, bool) or not isinstance(raw, (int, float)) else min(1.0, max(0.0, float(raw) / 100.0 if float(raw) > 1.0 else float(raw)))


def _is_prod_file(rel: str) -> bool:
    p, low = Path(rel), Path(rel).name.lower()
    return p.suffix.lower() in (_PY_EXTS | _JS_EXTS) and not ({s.lower() for s in p.parts} & _SKIP_DIRS) and not (low.startswith("test_") or low.endswith(_TEST_SUFFIXES) or low == "conftest.py")


def parse_diff_changed_lines(diff_text: str) -> dict[str, set[int]]:
    """Parse `git diff -U0` output into `{rel_path: {1-based changed lines}}` for production files."""
    changed, current = {}, None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            current = rel if line.startswith("+++ b/") and _is_prod_file(rel := line[6:].strip()) else None
        elif current and (m := _HUNK_RE.match(line)):
            start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else "1")
            if count > 0:
                changed.setdefault(current, set()).update(range(start, start + count))
    return {k: v for k, v in changed.items() if v}


def extract_changed_production_lines(repo_root: Path | str, base_ref: str = "HEAD") -> dict[str, set[int]]:
    """Run `git diff <base_ref> -U0` and return changed production lines by file."""
    ref = str(base_ref or "").strip()
    if not ref or ref.startswith("-") or any(ch.isspace() for ch in ref):
        raise ValueError(f"invalid git base ref: {base_ref!r}")
    proc = subprocess.run(["git", "diff", ref, "-U0", "--no-color"], cwd=str(Path(repo_root).resolve()), capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git diff failed (exit {proc.returncode})")
    return parse_diff_changed_lines(proc.stdout)


def _decode_json_dict(text: str) -> dict[str, Any] | None:
    try:
        idx = text.find("{")
        obj = json.JSONDecoder().raw_decode(text, idx)[0] if idx >= 0 else None
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


def _collect_mutants(items: list[tuple[str, str, int, str, str]], tool: str, changed: dict[str, set[int]]) -> tuple[int, list[SurvivingMutant]]:
    killed, survivors = 0, []
    for mid, fpath, line, status, desc in items:
        norm = fpath.replace("\\", "/").lstrip("./")
        rel = next((k for k, ls in changed.items() if (norm == k or norm.endswith("/" + k)) and (line == 0 or line in ls)), None)
        if rel is not None and status.lower() in ("killed", "timeout"):
            killed += 1
        elif rel is not None and status.lower() in ("survived", "nocoverage"):
            survivors.append(SurvivingMutant(mid, rel, line, desc or "mutant survived", tool))
    return killed, survivors


def _parse_stryker_json(raw: str, changed: dict[str, set[int]]) -> tuple[int, list[SurvivingMutant]] | None:
    obj = _decode_json_dict(raw)
    files = obj.get("files") if isinstance(obj, dict) else None
    if not isinstance(files, dict):
        return None
    rows = [(str(m.get("id", "?")), str(fp), int(m.get("location", {}).get("start", {}).get("line", 0)), str(m.get("status", "")), f"{m.get('mutatorName', 'Mutator')}: {m.get('replacement', '')}".strip(": ")) for fp, fd in files.items() if isinstance(fd, dict) for m in fd.get("mutants", []) if isinstance(m, dict)]
    return _collect_mutants(rows, "stryker", changed)


def _parse_mutmut_text(stdout: str, changed: dict[str, set[int]]) -> tuple[int, list[SurvivingMutant]] | None:
    rows = [(f"{m.group(1)}:{m.group(2)}", m.group(1), int(m.group(2)), m.group(3), (m.group(4) or "").strip()) for ln in stdout.splitlines() if (m := _MUTMUT_LINE_RE.match(ln.strip()))]
    if rows:
        return _collect_mutants(rows, "mutmut", changed)
    if m := _SUMMARY_RE.search(stdout):
        return int(m.group(1) or m.group(3)), [SurvivingMutant(f"mutmut-{i + 1}", next(iter(changed), ""), 0, "mutant survived", "mutmut") for i in range(int(m.group(2) or m.group(4)))]
    return None


def _parse_mutmut_output(stdout: str, changed: dict[str, set[int]]) -> tuple[int, list[SurvivingMutant]] | None:
    obj = _decode_json_dict(stdout)
    if obj and isinstance(obj.get("mutants"), list):
        return _collect_mutants([(str(i.get("id", "?")), str(i.get("file", "")), int(i.get("line", 0)), str(i.get("status", "")), str(i.get("description", ""))) for i in obj["mutants"] if isinstance(i, dict)], "mutmut", changed)
    return _parse_mutmut_text(stdout, changed)


def format_mutation_digest(result: MutationResult) -> str:
    """Format surviving mutants into a concise failure digest for coder retry prompts."""
    if result.status != "failed":
        return ""
    head = f"Mutation score {(result.score or 0.0) * 100:.1f}% ({result.killed}/{result.killed + result.survived} killed) below threshold {result.threshold * 100:.1f}% [{result.tool}]:"
    return "\n".join([head, *(f"- {m.file}:{m.line} [id={m.mutant_id}]: {m.description}" for m in result.surviving_mutants[:20])])


def _exec_mutation_tool(repo: Path, tool: str, binary: str, scoped: dict[str, set[int]], timeout_s: int) -> tuple[int, list[SurvivingMutant]] | None:
    env = telemetry.child_env(dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    with tempfile.TemporaryDirectory(prefix="agent-os-mut-") as tmp:
        rep = Path(tmp) / "mutation.json"
        cmd = [binary, "run", "--paths-to-mutate", ",".join(sorted(scoped))] if tool == "mutmut" else [binary, "run", "--mutate", ",".join(f"{f}:{min(ls)}-{max(ls)}" for f, ls in sorted(scoped.items())), "--reporters", "json", "--jsonReporter.fileName", str(rep)]
        proc = subprocess.run(cmd, cwd=str(repo), env=env, capture_output=True, text=True, timeout=max(1, int(timeout_s)), check=False)
        return _parse_stryker_json(rep.read_text(encoding="utf-8") if rep.is_file() else proc.stdout, scoped) if tool == "stryker" else _parse_mutmut_output(proc.stdout, scoped)


def _resolve_target(repo: Path, changed: dict[str, set[int]], tool: str) -> tuple[str, dict[str, set[int]], str | None]:
    py_map = {k: v for k, v in changed.items() if Path(k).suffix.lower() in _PY_EXTS}
    js_map = {k: v for k, v in changed.items() if Path(k).suffix.lower() in _JS_EXTS}
    chosen, scoped = ("mutmut", py_map) if (tool == "mutmut" or (tool == "auto" and py_map)) else ("stryker", js_map)
    local_s = repo / "node_modules" / ".bin" / "stryker"
    return chosen, scoped, str(local_s) if (chosen == "stryker" and local_s.is_file()) else shutil.which(chosen)


def _unverified(sp: telemetry.Span, tool: str, min_score: float, surf: str, elapsed: int, files: tuple[str, ...] = ()) -> MutationResult:
    sp.set("agent_os.unverified_surface", surf)
    return MutationResult("unverified", tool, None, min_score, 0, 0, (), surf, "", elapsed, files)


def _score_result(sp: telemetry.Span, chosen: str, min_score: float, parsed: tuple[int, list[SurvivingMutant]], elapsed: int, files: tuple[str, ...]) -> MutationResult:
    killed, survivors = parsed
    score = (killed / (killed + len(survivors))) if (killed + len(survivors)) > 0 else 1.0
    res = MutationResult("passed" if score >= min_score else "failed", chosen, score, min_score, killed, len(survivors), tuple(survivors), None, "", elapsed, files)
    if res.status == "failed":
        sp.fail("mutation_survived", error_type="MutationScoreBelowThreshold", message=(digest := format_mutation_digest(res)).splitlines()[0])
        return replace(res, failure_digest=digest)
    return res


def run_mutation_gate(repo_root: Path | str, *, base_ref: str = "HEAD", tool: str = "auto", timeout_s: int = DEFAULT_TIMEOUT_S, threshold: float | None = None, **span_attrs: Any) -> MutationResult:
    """Run diff-scoped mutation testing on changed production lines and emit `gate.mutation` span."""
    repo, start = Path(repo_root).expanduser().resolve(), time.monotonic()
    min_score, ms = (load_mutation_threshold(repo) if threshold is None else float(threshold)), (lambda: int((time.monotonic() - start) * 1000))
    with telemetry.span("gate.mutation", **span_attrs) as sp:
        try:
            changed = extract_changed_production_lines(repo, base_ref)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            return _unverified(sp, "none", min_score, f"Mutation testing (git diff unavailable: {exc})", ms())
        chosen, scoped, binary = _resolve_target(repo, changed, tool)
        if not scoped:
            return MutationResult("passed", chosen, 1.0, min_score, 0, 0, (), None, "", ms())
        files = tuple(sorted(scoped))
        if not binary:
            return _unverified(sp, chosen, min_score, f"Mutation testing ({chosen} not installed)", ms(), files)
        try:
            parsed = _exec_mutation_tool(repo, chosen, binary, scoped, timeout_s)
        except subprocess.TimeoutExpired:
            sp.fail("timeout", error_type="TimeoutExpired", message=(surf := f"Mutation testing ({chosen} timed out after {timeout_s}s)"))
            return replace(_unverified(sp, chosen, min_score, surf, ms(), files), failure_digest=surf)
        if parsed is None:
            sp.fail("infra", error_type="MutationParseError", message=(surf := f"Mutation testing ({chosen} produced no parseable results)"))
            return replace(_unverified(sp, chosen, min_score, surf, ms(), files), failure_digest=surf)
        return _score_result(sp, chosen, min_score, parsed, ms(), files)
