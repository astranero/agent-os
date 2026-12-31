#!/usr/bin/env python3
"""V2 diff-scoped mutation testing bridge for `mutmut` (Python) and `stryker` (TS/JS)."""

from __future__ import annotations

import json
import math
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

from agent_os import service_build_sandbox, telemetry, yaml_fast

DEFAULT_MIN_SCORE, DEFAULT_TIMEOUT_S = 0.70, 120
_ORIG_SUBPROCESS_RUN = subprocess.run
_SHADOW_IGNORE = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv", "dist", "build")
_PY_EXTS, _JS_EXTS = frozenset({".py"}), frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
_SKIP_DIRS = frozenset({"tests", "test", "__tests__", "node_modules", ".venv", "venv"})
_TEST_SUFFIXES = (
    "_test.py", ".test.ts", ".spec.ts", ".test.js", ".spec.js",
    ".test.tsx", ".spec.tsx", ".test.jsx", ".spec.jsx", ".test.mjs", ".spec.mjs",
)
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_MUTMUT_LINE_RE = re.compile(r"^([^\s:]+\.py):(\d+):\s*(killed|survived)\b(?:\s*\(?([^)]*)\)?)?", re.IGNORECASE)
_SUMMARY_RE = re.compile(
    r"(?:🎉\s*(\d+)[^\n]{0,80}?🙁\s*(\d+))|(?:killed\s*[:=]\s*(\d+)[^\n]{0,80}?survived\s*[:=]\s*(\d+))",
    re.IGNORECASE,
)
_V3_SURVIVED_RE = re.compile(r"^(?:survived\s*:\s*(\S+)|(\S+?)\s*:\s*survived)\s*$", re.IGNORECASE)
_MAX_MUTMUT_SHOW = 50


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


def _normalize_threshold(raw: Any, *, strict: bool = False) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(float(raw)):
        if strict:
            raise ValueError(f"invalid mutation threshold: {raw!r}")
        return DEFAULT_MIN_SCORE
    val = float(raw)
    if strict and (val < 0.0 or val > 100.0):
        raise ValueError(f"mutation threshold out of range [0, 100]: {raw!r}")
    return min(1.0, max(0.0, val / 100.0 if val > 1.0 else val))


def load_mutation_threshold(repo_root: Path | str) -> float:
    """Read minimum mutation score threshold from `.ai/policies/context-budget.yaml` (default 0.70)."""
    policy = Path(repo_root).expanduser().resolve() / ".ai" / "policies" / "context-budget.yaml"
    try:
        data = yaml_fast.load_single(policy.read_text(encoding="utf-8")) if policy.is_file() else None
    except (OSError, yaml.YAMLError):
        return DEFAULT_MIN_SCORE
    mut = data.get("mutation") if isinstance(data, dict) and isinstance(data.get("mutation"), dict) else {}
    gates = data.get("gates") if isinstance(data, dict) and isinstance(data.get("gates"), dict) else {}
    raw = mut.get("min_score", mut.get("threshold", gates.get("mutation_min_score")))
    return _normalize_threshold(raw, strict=False)


def is_mutation_required(repo_root: Path | str) -> bool:
    """Return True if `.ai/policies/context-budget.yaml` explicitly marks mutation testing required."""
    policy = Path(repo_root).expanduser().resolve() / ".ai" / "policies" / "context-budget.yaml"
    try:
        data = yaml_fast.load_single(policy.read_text(encoding="utf-8")) if policy.is_file() else None
    except (OSError, yaml.YAMLError):
        return False
    mut = data.get("mutation") if isinstance(data, dict) and isinstance(data.get("mutation"), dict) else {}
    return bool(mut.get("required", False))


def _is_prod_file(rel: str) -> bool:
    p, low = Path(rel), Path(rel).name.lower()
    if low.endswith(".d.ts") or p.suffix.lower() not in (_PY_EXTS | _JS_EXTS):
        return False
    if {s.lower() for s in p.parts} & _SKIP_DIRS:
        return False
    return not (low.startswith("test_") or low.endswith(_TEST_SUFFIXES) or low == "conftest.py")


def parse_diff_changed_lines(diff_text: str) -> dict[str, set[int]]:
    """Parse `git diff -U0` output into `{rel_path: {1-based changed lines}}` for production files."""
    changed: dict[str, set[int]] = {}
    current: str | None = None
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
    proc = subprocess.run(
        [*service_build_sandbox.SAFE_GIT_PREFIX, "-c", "core.quotepath=false", "diff", "--no-ext-diff", ref, "-U0", "--no-color"],
        cwd=str(Path(repo_root).resolve()), capture_output=True, text=True, timeout=30, check=False,
    )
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


def _norm_rel_path(fpath: str, repo: Path | None) -> str:
    raw = fpath.strip().replace("\\", "/")
    if repo is not None and Path(raw).is_absolute():
        try:
            return Path(raw).resolve().relative_to(repo).as_posix()
        except ValueError:
            return raw
    while raw.startswith("./"):
        raw = raw[2:]
    return raw


def _collect_mutants(
    items: list[tuple[str, str, int, str, str]], tool: str, changed: dict[str, set[int]], repo: Path | None = None,
) -> tuple[int, list[SurvivingMutant]]:
    killed, survivors = 0, []
    for mid, fpath, line, status, desc in items:
        norm = _norm_rel_path(fpath, repo)
        lines = changed.get(norm)
        if lines is None or line <= 0 or line not in lines:
            continue
        low = status.lower()
        if low in ("killed", "timeout"):
            killed += 1
        elif low in ("survived", "nocoverage"):
            survivors.append(SurvivingMutant(mid, norm, line, desc or "mutant survived", tool))
    return killed, survivors


def _parse_stryker_json(raw: str, changed: dict[str, set[int]], repo: Path | None = None) -> tuple[int, list[SurvivingMutant]] | None:
    obj = _decode_json_dict(raw)
    files = obj.get("files") if isinstance(obj, dict) else None
    if not isinstance(files, dict):
        return None
    rows = [
        (str(m.get("id", "?")), str(fp), int(m.get("location", {}).get("start", {}).get("line", 0)),
         str(m.get("status", "")), f"{m.get('mutatorName', 'Mutator')}: {m.get('replacement', '')}".strip(": "))
        for fp, fd in files.items() if isinstance(fd, dict)
        for m in fd.get("mutants", []) if isinstance(m, dict)
    ]
    return _collect_mutants(rows, "stryker", changed, repo)


def _parse_mutmut_summary_counts(stdout: str) -> tuple[int, int] | None:
    matches = list(_SUMMARY_RE.finditer(stdout))
    if not matches:
        return None
    last = matches[-1]
    return int(last.group(1) or last.group(3)), int(last.group(2) or last.group(4))


def _parse_mutmut_structured(stdout: str, changed: dict[str, set[int]], repo: Path | None = None) -> tuple[int, list[SurvivingMutant]] | None:
    obj = _decode_json_dict(stdout)
    if obj and isinstance(obj.get("mutants"), list):
        rows = [
            (str(i.get("id", "?")), str(i.get("file", "")), int(i.get("line", 0)),
             str(i.get("status", "")), str(i.get("description", "")))
            for i in obj["mutants"] if isinstance(i, dict)
        ]
        return _collect_mutants(rows, "mutmut", changed, repo)
    text_rows = [
        (f"{m.group(1)}:{m.group(2)}", m.group(1), int(m.group(2)), m.group(3), (m.group(4) or "").strip())
        for ln in stdout.splitlines() if (m := _MUTMUT_LINE_RE.match(ln.strip()))
    ]
    return _collect_mutants(text_rows, "mutmut", changed, repo) if text_rows else None


def _parse_mutmut_output(stdout: str, changed: dict[str, set[int]], repo: Path | None = None) -> tuple[int, list[SurvivingMutant]] | None:
    structured = _parse_mutmut_structured(stdout, changed, repo)
    if structured is not None:
        return structured
    counts = _parse_mutmut_summary_counts(stdout)
    if counts is None:
        return None
    killed, survived = counts
    return killed, [SurvivingMutant(f"mutmut-{i + 1}", next(iter(changed), ""), 0, "mutant survived", "mutmut") for i in range(survived)]


def _expand_id_tokens(line: str) -> list[str]:
    ids: list[str] = []
    for tok in re.split(r"[,\s]+", line.strip()):
        if re.fullmatch(r"\d+", tok):
            ids.append(tok)
        elif m := re.fullmatch(r"(\d+)-(\d+)", tok):
            lo, hi = int(m.group(1)), int(m.group(2))
            ids.extend(str(n) for n in range(lo, min(hi, lo + _MAX_MUTMUT_SHOW) + 1))
    return ids


def _parse_mutmut_results_ids(text: str) -> list[str]:
    ids: list[str] = []
    in_survived = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if m := _V3_SURVIVED_RE.match(line):
            ids.append(m.group(1) or m.group(2))
            continue
        low = line.lower()
        if low.startswith("survived"):
            in_survived = True
            continue
        if in_survived and (low.startswith(("killed", "timeout", "suspicious", "skipped", "incompetent"))):
            in_survived = False
        elif in_survived and not line.startswith("----"):
            ids.extend(_expand_id_tokens(line))
    return ids[:_MAX_MUTMUT_SHOW]


def _first_diff_line(lines: list[str], prefix: str, skip: str) -> str:
    for raw in lines:
        if raw.startswith(prefix) and not raw.startswith(skip):
            return raw[1:].strip()
    return ""


def _parse_mutmut_show(mutant_id: str, diff_text: str) -> tuple[str, str, int, str, str] | None:
    lines = diff_text.splitlines()
    fpath, line = "", 0
    for raw in lines:
        if raw.startswith("+++ "):
            cand = raw[4:].strip().split("\t", 1)[0]
            fpath = "" if cand == "/dev/null" else cand.removeprefix("b/")
        elif m := _HUNK_RE.match(raw):
            line = int(m.group(1))
    if not fpath or line <= 0:
        return None
    old_ln = _first_diff_line(lines, "-", "--- ")
    new_ln = _first_diff_line(lines, "+", "+++ ")
    return (mutant_id, fpath, line, "survived", f"{old_ln} -> {new_ln}".strip(" ->") or "mutant survived")


class _MutationCancelled(RuntimeError):
    """Internal signal when `cancel_token` cancels a running mutation subprocess."""


def _run_mut_cmd(
    cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float,
    cancel_token: Any | None, *, unsafe_no_sandbox: bool,
) -> tuple[subprocess.CompletedProcess[str], str | None]:
    if subprocess.run is not _ORIG_SUBPROCESS_RUN and cancel_token is None:
        return subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout_s, check=False), None
    deny = service_build_sandbox.build_default_deny_reads(cwd)
    bin_path = Path(cmd[0]).resolve() if (cmd and Path(cmd[0]).is_file()) else None
    allow_reads = (bin_path,) if bin_path is not None else ()
    with service_build_sandbox.sandboxed_command(
        cmd, workspace=cwd, env=env, label="Mutation gate",
        no_network=True, allow_loopback=True, unsafe_no_sandbox=unsafe_no_sandbox,
        extra_deny_reads=deny, extra_allow_reads=allow_reads,
    ) as (eff_cmd, clean_env, surf):
        rc, out, timed_out = service_build_sandbox.run_cancellable_argv(eff_cmd, cwd, clean_env, timeout_s, cancel_token)
    if cancel_token is not None and cancel_token.is_cancelled() and rc == 130:
        raise _MutationCancelled("mutation cancelled")
    if timed_out:
        raise subprocess.TimeoutExpired(cmd, timeout_s)
    return subprocess.CompletedProcess(cmd, rc, out, ""), surf


def _query_mutmut_survivors(
    repo: Path, binary: str, env: dict[str, str], scoped: dict[str, set[int]], deadline: float,
    cancel_token: Any | None = None, *, unsafe_no_sandbox: bool = False,
) -> list[SurvivingMutant] | None:
    rem = max(1.0, deadline - time.monotonic())
    res_proc, _ = _run_mut_cmd([binary, "results"], repo, env, rem, cancel_token, unsafe_no_sandbox=unsafe_no_sandbox)
    ids = _parse_mutmut_results_ids(res_proc.stdout)
    if not ids:
        return None
    rows: list[tuple[str, str, int, str, str]] = []
    for mid in ids:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise subprocess.TimeoutExpired([binary, "show", mid], 0)
        show, _ = _run_mut_cmd([binary, "show", mid], repo, env, rem, cancel_token, unsafe_no_sandbox=unsafe_no_sandbox)
        if parsed := _parse_mutmut_show(mid, show.stdout):
            rows.append(parsed)
    return _collect_mutants(rows, "mutmut", scoped, repo)[1] if rows else None


def _contiguous_ranges(lines: set[int]) -> list[tuple[int, int]]:
    ordered = sorted(lines)
    if not ordered:
        return []
    ranges: list[tuple[int, int]] = []
    start = prev = ordered[0]
    for ln in ordered[1:]:
        if ln == prev + 1:
            prev = ln
        else:
            ranges.append((start, prev))
            start = prev = ln
    ranges.append((start, prev))
    return ranges


def _stryker_mutate_arg(scoped: dict[str, set[int]]) -> str:
    return ",".join(f"{f}:{lo}-{hi}" for f, ls in sorted(scoped.items()) for lo, hi in _contiguous_ranges(ls))


def format_mutation_digest(result: MutationResult) -> str:
    """Format surviving mutants into a concise failure digest for coder retry prompts."""
    if result.status != "failed":
        return ""
    head = f"Mutation score {(result.score or 0.0) * 100:.1f}% ({result.killed}/{result.killed + result.survived} killed) below threshold {result.threshold * 100:.1f}% [{result.tool}]:"
    return "\n".join([head, *(f"- {m.file}:{m.line} [id={m.mutant_id}]: {m.description}" for m in result.surviving_mutants[:20])])


def _make_shadow_worktree(repo: Path, tmp_dir: Path) -> Path:
    shadow = tmp_dir / "shadow"
    shutil.copytree(repo, shadow, symlinks=True, ignore=_SHADOW_IGNORE)
    for link_name in ("node_modules", ".venv", "venv"):
        src_dep = repo / link_name
        dst_dep = shadow / link_name
        if (src_dep.exists() or src_dep.is_symlink()) and not dst_dep.exists():
            try:
                dst_dep.symlink_to(src_dep.resolve(), target_is_directory=True)
            except OSError:
                pass
    return shadow


def _exec_mutation_tool(
    repo: Path, tool: str, binary: str, scoped: dict[str, set[int]], deadline: float,
    cancel_token: Any | None = None, *, unsafe_no_sandbox: bool = False,
) -> tuple[tuple[int, list[SurvivingMutant]] | None, str | None]:
    env = telemetry.child_env(dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    rem = max(1.0, deadline - time.monotonic())
    with tempfile.TemporaryDirectory(prefix="agent-os-mut-") as tmp:
        tmp_dir = Path(tmp).resolve()
        shadow = _make_shadow_worktree(repo, tmp_dir)
        rep = shadow / ".agent-os-mutation.json"
        cmd = (
            [binary, "run", "--paths-to-mutate", ",".join(sorted(scoped))]
            if tool == "mutmut"
            else [binary, "run", "--mutate", _stryker_mutate_arg(scoped), "--reporters", "json", "--jsonReporter.fileName", str(rep)]
        )
        proc, sb_surf = _run_mut_cmd(cmd, shadow, env, rem, cancel_token, unsafe_no_sandbox=unsafe_no_sandbox)
        if tool == "stryker":
            return _parse_stryker_json(rep.read_text(encoding="utf-8") if rep.is_file() else proc.stdout, scoped, shadow), sb_surf
        structured = _parse_mutmut_structured(proc.stdout, scoped, shadow)
        if structured is not None:
            return structured, sb_surf
        counts = _parse_mutmut_summary_counts(proc.stdout)
        if counts is None:
            return None, sb_surf
        killed, survived = counts
        if survived > 0:
            queried = _query_mutmut_survivors(shadow, binary, env, scoped, deadline, cancel_token, unsafe_no_sandbox=unsafe_no_sandbox)
            if queried is not None:
                return (killed, queried), sb_surf
        return (killed, [SurvivingMutant(f"mutmut-{i + 1}", next(iter(scoped), ""), 0, "mutant survived", "mutmut") for i in range(survived)]), sb_surf


def _tool_binary(repo: Path, chosen: str) -> str | None:
    local_s = repo / "node_modules" / ".bin" / "stryker"
    return str(local_s) if (chosen == "stryker" and local_s.is_file()) else shutil.which(chosen)


def _resolve_targets(repo: Path, changed: dict[str, set[int]], tool: str) -> list[tuple[str, dict[str, set[int]], str | None]]:
    if tool not in ("auto", "mutmut", "stryker"):
        raise ValueError(f"unsupported mutation tool: {tool!r} (expected 'auto', 'mutmut', or 'stryker')")
    py_map = {k: v for k, v in changed.items() if Path(k).suffix.lower() in _PY_EXTS}
    js_map = {k: v for k, v in changed.items() if Path(k).suffix.lower() in _JS_EXTS}
    if tool == "mutmut":
        return [("mutmut", py_map, _tool_binary(repo, "mutmut"))] if py_map else []
    if tool == "stryker":
        return [("stryker", js_map, _tool_binary(repo, "stryker"))] if js_map else []
    targets: list[tuple[str, dict[str, set[int]], str | None]] = []
    if py_map:
        targets.append(("mutmut", py_map, _tool_binary(repo, "mutmut")))
    if js_map:
        targets.append(("stryker", js_map, _tool_binary(repo, "stryker")))
    return targets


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


def _error_result(
    sp: telemetry.Span, label: str, min_score: float, surf: str, elapsed: int, files: tuple[str, ...], *, required: bool,
) -> MutationResult:
    sp.set("agent_os.unverified_surface", surf)
    status = "failed" if required else "unverified"
    return MutationResult(status, label, None, min_score, 0, 0, (), surf, surf, elapsed, files)


def _run_one_target(
    sp: telemetry.Span, repo: Path, target: tuple[str, dict[str, set[int]], str | None],
    deadline: float, meta: tuple[str, float, int, tuple[str, ...]],
    opts: tuple[Any | None, bool, bool], start: float,
) -> tuple[tuple[int, list[SurvivingMutant]] | None, str | None, MutationResult | None]:
    chosen, scoped, binary = target
    label, min_score, timeout_s, all_files = meta
    cancel_token, required, unsafe_no_sandbox = opts
    ms = lambda: int((time.monotonic() - start) * 1000)
    try:
        parsed, tool_surf = _exec_mutation_tool(repo, chosen, str(binary), scoped, deadline, cancel_token, unsafe_no_sandbox=unsafe_no_sandbox)
    except _MutationCancelled:
        return None, None, MutationResult("cancelled", label, None, min_score, 0, 0, (), None, "", ms(), all_files)
    except subprocess.TimeoutExpired:
        surf = f"Mutation testing ({chosen} timed out after {timeout_s}s)"
        sp.fail("timeout", error_type="TimeoutExpired", message=surf)
        return None, None, _error_result(sp, label, min_score, surf, ms(), all_files, required=required)
    if parsed is None:
        surf = f"Mutation testing ({chosen} produced no parseable results)"
        sp.fail("infra", error_type="MutationParseError", message=surf)
        return None, None, _error_result(sp, label, min_score, surf, ms(), all_files, required=required)
    return parsed, tool_surf, None


def _run_targets(
    sp: telemetry.Span, repo: Path, targets: list[tuple[str, dict[str, set[int]], str | None]],
    min_score: float, timeout_s: int, start: float,
    *, cancel_token: Any | None = None, required: bool = False, unsafe_no_sandbox: bool = False,
) -> MutationResult:
    ms = lambda: int((time.monotonic() - start) * 1000)
    label = "+".join(t[0] for t in targets)
    all_files = tuple(sorted({f for _, sc, _ in targets for f in sc}))
    missing = [t[0] for t in targets if not t[2]]
    if missing:
        surf = f"Mutation testing ({', '.join(missing)} not installed)"
        return _error_result(sp, label, min_score, surf, ms(), all_files, required=required) if required else _unverified(sp, label, min_score, surf, ms(), all_files)
    deadline, killed, survivors, sb_surf = start + max(1, int(timeout_s)), 0, [], None
    meta, opts = (label, min_score, timeout_s, all_files), (cancel_token, required, unsafe_no_sandbox)
    for target in targets:
        parsed, tool_surf, early = _run_one_target(sp, repo, target, deadline, meta, opts, start)
        if early is not None:
            return early
        assert parsed is not None
        sb_surf = sb_surf or tool_surf
        killed += parsed[0]
        survivors.extend(parsed[1])
    res = _score_result(sp, label, min_score, (killed, survivors), ms(), all_files)
    return replace(res, unverified_surface=sb_surf) if sb_surf else res


def run_mutation_gate(
    repo_root: Path | str, *, base_ref: str = "HEAD", tool: str = "auto", timeout_s: int = DEFAULT_TIMEOUT_S,
    threshold: float | None = None, cancel_token: Any | None = None, required: bool | None = None,
    unsafe_no_sandbox: bool = False, **span_attrs: Any,
) -> MutationResult:
    """Run diff-scoped mutation testing in a shadow worktree and emit `gate.mutation` span."""
    repo, start = Path(repo_root).expanduser().resolve(), time.monotonic()
    min_score = load_mutation_threshold(repo) if threshold is None else _normalize_threshold(threshold, strict=True)
    eff_required = is_mutation_required(repo) if required is None else bool(required)
    if tool not in ("auto", "mutmut", "stryker"):
        raise ValueError(f"unsupported mutation tool: {tool!r} (expected 'auto', 'mutmut', or 'stryker')")
    with telemetry.span("gate.mutation", **span_attrs) as sp:
        try:
            changed = extract_changed_production_lines(repo, base_ref)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            return _unverified(sp, "none", min_score, f"Mutation testing (git diff unavailable: {exc})", int((time.monotonic() - start) * 1000))
        targets = _resolve_targets(repo, changed, tool)
        if not targets:
            return MutationResult("passed", tool if tool != "auto" else "none", 1.0, min_score, 0, 0, (), None, "", int((time.monotonic() - start) * 1000))
        return _run_targets(sp, repo, targets, min_score, timeout_s, start, cancel_token=cancel_token, required=eff_required, unsafe_no_sandbox=unsafe_no_sandbox)
