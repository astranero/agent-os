#!/usr/bin/env python3
"""Parallel dependency-graph card scheduler and serial merge queue (A11c)."""

from __future__ import annotations

import concurrent.futures
import contextlib
import contextvars
import math
import re
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

from agent_os import quota_scheduler, run_ledger, telemetry, validate_card

DEFAULT_MAX_PARALLEL = 4
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_FRONT_MATTER_RE = re.compile(r"\A---\n(.*?)\n---(?:\n|\Z)", re.DOTALL)
_CARD_ID_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:[—–:]|\s-\s|$)")
_FIELD_RE = re.compile(
    r"^(service|depends_on|touches|modifies_contract|api|provides_apis|provides|"
    r"consumes_apis|consumes|estimated_ms):\s*(.+?)\s*$",
    re.MULTILINE | re.IGNORECASE,
)
_SVC_PATH_RE = re.compile(r"(?:^|/)services/([A-Za-z0-9][A-Za-z0-9._-]*)/")
_CONTRACT_PATH_RE = re.compile(r"(?:^|/)contracts/|^\.ai/contracts/|(?:^|/)(?:openapi|asyncapi)\.(?:ya?ml|json)$|\.proto$", re.IGNORECASE)
_GLOB_CHARS = frozenset("*?[")
_MERGE_LOCK_GUARD, _MERGE_THREAD_LOCKS = threading.Lock(), {}


class SchedulerError(ValueError):
    """Raised when card graph construction or scheduling configuration is invalid."""

class CycleError(SchedulerError):
    """Raised when explicit or contract-change dependencies form a cycle."""

@dataclass(frozen=True)
class CardSpec:
    card_id: str
    service: str | None = None
    depends_on: tuple[str, ...] = ()
    touches: tuple[str, ...] = ()
    modifies_contract: bool = False
    api: str | None = None
    consumes_apis: tuple[str, ...] = ()
    provides_apis: tuple[str, ...] = ()
    estimated_ms: float = 0.0
    card_path: str | None = None

@dataclass(frozen=True)
class CriticalPath:
    card_ids: tuple[str, ...]
    total_weight_ms: float
    earliest_start_ms: dict[str, float]

@dataclass(frozen=True)
class SchedulePlan:
    cards: dict[str, CardSpec]
    dependencies: dict[str, tuple[str, ...]]
    implicit_contract_edges: tuple[tuple[str, str, str], ...]
    waves: tuple[tuple[str, ...], ...]
    critical_path: CriticalPath
    max_parallel: int

@dataclass(frozen=True)
class MergeResult:
    card_id: str
    branch: str
    merged: bool
    reason: str
    detail: str = ""
    merged_sha: str | None = None
    regenerated: bool = False
    lock_wait_ms: int = 0

@dataclass(frozen=True)
class CardExecutionResult:
    card_id: str
    status: str
    output: Any = None
    merge_result: MergeResult | None = None
    error: str = ""
    queue_wait_ms: int = 0
    lock_wait_ms: int = 0
    quota_wait_ms: int = 0
    duration_ms: float = 0.0

@dataclass(frozen=True)
class ScheduleRunResult:
    status: str
    completed: tuple[str, ...]
    failed: tuple[str, ...]
    paused: tuple[str, ...]
    blocked: tuple[str, ...]
    results: dict[str, CardExecutionResult]
    critical_path: CriticalPath
    max_concurrency_observed: int
    concurrency_history: tuple[int, ...]
    total_queue_wait_ms: int
    total_lock_wait_ms: int
    total_quota_wait_ms: int


def _ns_to_ms(ns: int) -> int:
    return int(math.ceil(ns / 1_000_000)) if ns > 0 else 0

def _norm_api(raw: Any) -> str | None:
    cleaned = str(raw).strip().strip("`\"'") if raw is not None else ""
    if not cleaned or cleaned.lower() in ("none", "null", "n/a"):
        return None
    cleaned = cleaned.split(":", 1)[-1].rsplit("/", 1)[-1].strip()
    return cleaned or None

def _parse_list(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(s for x in raw if (s := str(x).strip().strip("`\"'")))
    text = str(raw).strip() if raw is not None else ""
    if not text or text.lower() in ("none", "null", "[]"):
        return ()
    inner = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    return tuple(s for p in inner.split(",") if (s := p.strip().strip("`\"'")))

def _extract_fields(card_text: str, sections: Mapping[str, str]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    if (fm := _FRONT_MATTER_RE.match(card_text.replace("\r\n", "\n"))) and isinstance(parsed := yaml.safe_load(fm.group(1)), dict):
        fields.update({str(k).lower(): v for k, v in parsed.items()})
    for sec in ("Contract", "Dependencies"):
        for m in _FIELD_RE.finditer(_COMMENT_RE.sub("", sections.get(sec, ""))):
            fields[m.group(1).lower()] = m.group(2).strip()
    return fields

def _infer_service(explicit: Any, touches: tuple[str, ...], contract: str) -> str | None:
    if isinstance(explicit, str) and (val := explicit.strip().strip("`\"'")) and val.lower() != "none":
        return val
    found = {m.group(1) for p in touches if (m := _SVC_PATH_RE.search(p.replace("\\", "/")))} or {m.group(1) for m in _SVC_PATH_RE.finditer(contract)}
    return next(iter(found)) if len(found) == 1 else None

def _catalog_apis(catalog_index: Any, service: str | None) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if catalog_index is None or not service:
        return (), ()
    services = getattr(catalog_index, "services", None)
    if isinstance(services, Mapping) and service in services:
        raw_p, raw_c = getattr(services[service], "provides_apis", ()), getattr(services[service], "consumes_apis", ())
    elif isinstance(catalog_index, Mapping):
        raw_p, raw_c = (catalog_index.get("provides") or {}).get(service, ()), (catalog_index.get("consumes") or {}).get(service, ())
    else:
        return (), ()
    return tuple(a for x in raw_p if (a := _norm_api(x))), tuple(a for x in raw_c if (a := _norm_api(x)))

def parse_card_metadata(
    card_text: str, *, card_id: str | None = None, card_path: str | Path | None = None, catalog_index: Any = None
) -> CardSpec:
    """Parse scheduling metadata (`depends_on`, `touches`, `service`, `modifies_contract`, `api`) from a card."""
    title, sections = validate_card.split_sections(_FRONT_MATTER_RE.sub("", card_text.replace("\r\n", "\n"), count=1))
    fields, path_obj = _extract_fields(card_text, sections), (Path(card_path) if card_path is not None else None)
    cid = next((c.strip() for c in (card_id, fields.get("card_id")) if isinstance(c, str) and c.strip()), None)
    cid = cid or (m.group(1) if title and (m := _CARD_ID_RE.match(title.strip())) else (path_obj.stem if path_obj else None))
    if not cid:
        raise SchedulerError("unable to determine card_id from card metadata or path")
    touches = _parse_list(fields.get("touches"))
    service = _infer_service(fields.get("service"), touches, sections.get("Contract", ""))
    cat_p, cat_c = _catalog_apis(catalog_index, service)
    provides = tuple(dict.fromkeys([*(a for x in _parse_list(fields.get("provides_apis") or fields.get("provides")) if (a := _norm_api(x))), *cat_p]))
    consumes = tuple(dict.fromkeys([*(a for x in _parse_list(fields.get("consumes_apis") or fields.get("consumes")) if (a := _norm_api(x))), *cat_c]))
    raw_mod = fields.get("modifies_contract")
    exp_mod = raw_mod if isinstance(raw_mod, bool) else ({"true": True, "yes": True, "1": True, "false": False, "no": False, "0": False}.get(str(raw_mod).strip().lower()) if raw_mod is not None else None)
    mod = exp_mod if exp_mod is not None else any(_CONTRACT_PATH_RE.search(p.replace("\\", "/")) for p in touches)
    api = _norm_api(fields.get("api")) or (provides[0] if mod and len(provides) == 1 else None)
    provides = (*provides, api) if (api and api not in provides) else provides
    est = max(0.0, float(fields["estimated_ms"])) if "estimated_ms" in fields else 0.0
    return CardSpec(cid, service, _parse_list(fields.get("depends_on")), touches, mod, api, consumes, provides, est, str(path_obj) if path_obj else None)

def load_card_spec(path: Path, *, catalog_index: Any = None) -> CardSpec:
    """Read and parse scheduling metadata from a Markdown card file on disk."""
    card_path = Path(path)
    return parse_card_metadata(card_path.read_text(encoding="utf-8"), card_path=card_path, catalog_index=catalog_index)

def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    mapping = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
    return re.compile("^" + "".join(mapping.get(t, re.escape(t)) for t in re.split(r"(\*\*/|\*\*|\*|\?)", pattern)) + "$")

def _static_prefix(path: str) -> list[str]:
    out: list[str] = []
    for seg in path.split("/"):
        if any(ch in seg for ch in _GLOB_CHARS):
            break
        out.append(seg)
    return out

def _literal_ext(path: str) -> str | None:
    tail = path.rsplit("/", 1)[-1]
    ext = ("." + tail.rsplit(".", 1)[1]) if "." in tail else None
    return None if not ext or any(ch in ext for ch in _GLOB_CHARS) else ext.lower()

def paths_overlap(pattern_a: str, pattern_b: str) -> bool:
    """Return True if two repo-relative paths or glob leases may write the same file."""
    a, b = re.sub(r"^(?:\./)+", "", pattern_a.strip().replace("\\", "/")).rstrip("/"), re.sub(r"^(?:\./)+", "", pattern_b.strip().replace("\\", "/")).rstrip("/")
    if not a or not b:
        return False
    if a == b or a in ("*", "**") or b in ("*", "**"):
        return True
    ga, gb = any(c in a for c in _GLOB_CHARS), any(c in b for c in _GLOB_CHARS)
    if not ga and not gb:
        return a.startswith(b + "/") or b.startswith(a + "/")
    if ga != gb:
        concrete, pat = (b, a) if ga else (a, b)
        pref = "/".join(_static_prefix(pat))
        return bool(_glob_to_regex(pat).match(concrete)) or (bool(pref) and (pref == concrete or pref.startswith(concrete + "/")))
    if any(sa != sb for sa, sb in zip(_static_prefix(a), _static_prefix(b))):
        return False
    ea, eb = _literal_ext(a), _literal_ext(b)
    return (not (ea and eb and ea != eb)) and ("**" in a or "**" in b or len(a.split("/")) == len(b.split("/")))

def _modified_apis(card: CardSpec) -> set[str]:
    return (({card.api} if card.api else set()) | {a for a in card.provides_apis if a}) if card.modifies_contract else set()

def leases_conflict(card_a: CardSpec, card_b: CardSpec) -> bool:
    """Return True when two cards share overlapping file leases or modify the same API contract."""
    if card_a.card_id == card_b.card_id or (_modified_apis(card_a) & _modified_apis(card_b)):
        return True
    return any(paths_overlap(pa, pb) for pa in card_a.touches for pb in card_b.touches)

def _topo_order(dependencies: Mapping[str, Sequence[str]]) -> tuple[list[str], list[str]]:
    indeg = {cid: len(deps) for cid, deps in dependencies.items()}
    children: dict[str, list[str]] = {cid: [] for cid in dependencies}
    for cid, deps in dependencies.items():
        for dep in deps:
            if dep in children:
                children[dep].append(cid)
    queue, order = deque(sorted(cid for cid, deg in indeg.items() if deg == 0)), []
    while queue:
        cur = queue.popleft()
        order.append(cur)
        for nxt in sorted(children[cur]):
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                queue.append(nxt)
    return order, sorted(cid for cid, deg in indeg.items() if deg > 0)

def build_dependency_graph(
    cards: Sequence[CardSpec], *, completed_ids: Iterable[str] = ()
) -> tuple[dict[str, CardSpec], dict[str, tuple[str, ...]], tuple[tuple[str, str, str], ...]]:
    """Build validated dependency DAG including implicit `modifies_contract` provider->consumer edges."""
    done, by_id = {str(c).strip() for c in completed_ids if str(c).strip()}, {}
    for card in cards:
        if card.card_id in by_id:
            raise SchedulerError(f"duplicate card_id '{card.card_id}'")
        by_id[card.card_id] = card
    dep_sets: dict[str, set[str]] = {cid: set() for cid in by_id}
    for cid, card in by_id.items():
        for dep in card.depends_on:
            if dep not in done:
                if dep not in by_id:
                    raise SchedulerError(f"card '{cid}' depends on unknown card '{dep}'")
                dep_sets[cid].add(dep)
    implicit: list[tuple[str, str, str]] = []
    for pid, prov in sorted(by_id.items()):
        if mod_apis := _modified_apis(prov):
            for cid, cons in sorted(by_id.items()):
                if cid != pid and (shared := sorted(mod_apis & set(cons.consumes_apis))):
                    dep_sets[cid].add(pid)
                    implicit.append((pid, cid, shared[0]))
    deps = {cid: tuple(sorted(vals)) for cid, vals in dep_sets.items()}
    if cycle := _topo_order(deps)[1]:
        raise CycleError(f"dependency cycle detected involving cards: {', '.join(cycle)}")
    return by_id, deps, tuple(implicit)

def compute_critical_path(
    cards: Mapping[str, CardSpec], dependencies: Mapping[str, Sequence[str]],
    *, durations_ms: Mapping[str, float] | None = None,
) -> CriticalPath:
    """Compute the longest weighted chain through the DAG (topological DP)."""
    if not cards:
        return CriticalPath((), 0.0, {})
    start_ms, finish_ms, pred_map = {}, {}, {}
    for cid in _topo_order(dependencies)[0]:
        deps = [d for d in dependencies.get(cid, ()) if d in finish_ms]
        pred = max(deps, key=lambda d: (finish_ms[d], d)) if deps else None
        start = finish_ms[pred] if pred is not None else 0.0
        override = durations_ms.get(cid) if durations_ms else None
        weight = float(override) if override is not None else (cards[cid].estimated_ms or 1.0)
        start_ms[cid], finish_ms[cid], pred_map[cid] = start, start + max(0.0, weight), pred
    end = max(finish_ms, key=lambda c: (finish_ms[c], c))
    chain, cur = [], end
    while cur is not None:
        chain.append(cur)
        cur = pred_map.get(cur)
    return CriticalPath(tuple(reversed(chain)), round(finish_ms[end], 3), start_ms)

def select_ready_batch(
    cards: Mapping[str, CardSpec], dependencies: Mapping[str, Sequence[str]], *,
    completed: set[str], running: set[str], failed: set[str] | frozenset[str] = frozenset(),
    max_slots: int = DEFAULT_MAX_PARALLEL,
) -> tuple[list[str], list[str], list[str]]:
    """Partition dependency-ready cards into `(selected, lease_blocked, slot_queued)`."""
    ready = sorted(
        cid for cid in cards if cid not in completed and cid not in running and cid not in failed
        and all(dep in completed for dep in dependencies.get(cid, ()))
    )
    selected, lease_blocked, slot_queued = [], [], []
    active = [cards[cid] for cid in running if cid in cards]
    for cid in ready:
        cand = cards[cid]
        if any(leases_conflict(cand, other) for other in active):
            lease_blocked.append(cid)
        elif len(running) + len(selected) < max_slots:
            selected.append(cid)
            active.append(cand)
        else:
            slot_queued.append(cid)
    return selected, lease_blocked, slot_queued

def plan_schedule(
    cards: Sequence[CardSpec], *, max_parallel: int = DEFAULT_MAX_PARALLEL,
    quota_slots_limit: int | None = None, completed_ids: Iterable[str] = (),
) -> SchedulePlan:
    """Validate DAG, compute conflict-free waves and critical path, and emit `scheduler.plan` span."""
    if isinstance(max_parallel, bool) or max_parallel < 1:
        raise SchedulerError("max_parallel must be a positive integer")
    by_id, deps, implicit = build_dependency_graph(cards, completed_ids=completed_ids)
    eff = min(max_parallel, max(0, int(quota_slots_limit))) if quota_slots_limit is not None else max_parallel
    waves, done = [], set()
    while eff > 0 and len(done) < len(by_id):
        sel, _, _ = select_ready_batch(by_id, deps, completed=done, running=set(), max_slots=eff)
        if not sel:
            break
        waves.append(tuple(sel))
        done.update(sel)
    critical = compute_critical_path(by_id, deps)
    with telemetry.span("scheduler.plan") as sp:
        sp.update({
            "agent_os.total_cards": len(by_id), "agent_os.max_parallel": max_parallel, "agent_os.quota_slots": eff,
            "agent_os.waves": len(waves), "agent_os.critical_path": list(critical.card_ids),
            "agent_os.critical_path_ms": critical.total_weight_ms,
            "agent_os.queue_wait_ms": 0, "agent_os.lock_wait_ms": 0, "agent_os.quota_wait_ms": 0,
        })
    return SchedulePlan(by_id, deps, implicit, tuple(waves), critical, max_parallel)

def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=False)

@contextlib.contextmanager
def _merge_lock(repo_root: Path) -> Iterator[int]:
    lock_file = run_ledger.runs_dir(repo_root) / ".merge-queue.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with _MERGE_LOCK_GUARD:
        tlock = _MERGE_THREAD_LOCKS.setdefault(lock_file.as_posix(), threading.Lock())
    t0 = time.monotonic_ns()
    with tlock, open(lock_file, "a+", encoding="utf-8") as handle:
        if _fcntl is not None:
            _fcntl.flock(handle.fileno(), _fcntl.LOCK_EX)
        try:
            yield _ns_to_ms(time.monotonic_ns() - t0)
        finally:
            if _fcntl is not None:
                _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)

def _eval_reverify(reverify_fn: Callable[[Path], Any] | None, wt: Path) -> tuple[bool, str]:
    if reverify_fn is None:
        return True, ""
    try:
        res = reverify_fn(wt)
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)
    if isinstance(res, tuple) and len(res) >= 2:
        return bool(res[0]), str(res[1])
    return (bool(res.get("passed", False)), str(res.get("detail", ""))) if isinstance(res, Mapping) else (bool(res), "")

def _apply_regenerate(repo: Path, card_id: str, fn: Callable[[Path], Any]) -> tuple[bool, bool, str, str | None]:
    pre = {ln[3:] for ln in _run_git(repo, "status", "--porcelain").stdout.splitlines() if ln.startswith("?? ")}
    try:
        returned = fn(repo)
    except Exception as exc:  # noqa: BLE001
        for ln in _run_git(repo, "status", "--porcelain").stdout.splitlines():
            if ln.startswith("?? ") and ln[3:] not in pre:
                with contextlib.suppress(OSError):
                    (repo / ln[3:]).unlink()
        return False, False, f"regenerate failed: {exc}", None
    if not _run_git(repo, "status", "--porcelain").stdout.strip():
        return True, False, "", _run_git(repo, "rev-parse", "HEAD").stdout.strip()
    is_paths = isinstance(returned, Sequence) and not isinstance(returned, (str, bytes)) and bool(returned)
    add_args = ["add", "--", *[str(p) for p in returned]] if is_paths else ["add", "-A"]
    if _run_git(repo, *add_args).returncode != 0:
        return False, False, "failed to stage regenerated artifacts", None
    commit = _run_git(repo, "commit", "-m", f"chore: regenerate compiled artifacts after {card_id}")
    return (True, True, "", _run_git(repo, "rev-parse", "HEAD").stdout.strip()) if commit.returncode == 0 else (False, False, commit.stderr.strip() or commit.stdout.strip(), None)

def _merge_fail(sp: telemetry.Span, cid: str, br: str, reason: str, cat: str, err: str, detail: str, wait_ms: int) -> MergeResult:
    sp.fail(cat, error_type=err, message=detail or reason)
    return MergeResult(cid, br, False, reason, detail, None, False, wait_ms)

def _ff_or_rollback(repo: Path, base_branch: str, target_sha: str, old_sha: str, *, rollback: bool = False) -> tuple[bool, str]:
    on_base = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == base_branch
    cmd = (["reset", "--hard", old_sha] if on_base else ["update-ref", f"refs/heads/{base_branch}", old_sha]) if rollback else (
        ["merge", "--ff-only", target_sha] if on_base else ["update-ref", f"refs/heads/{base_branch}", target_sha, old_sha]
    )
    proc = _run_git(repo, *cmd)
    return proc.returncode == 0, (proc.stderr.strip() or proc.stdout.strip())

def merge_completed_worktree(
    repo_root: Path, worktree_path: Path, *, card_id: str, base_branch: str = "main",
    branch: str | None = None, service: str | None = None,
    reverify_fn: Callable[[Path], Any] | None = None, regenerate_fn: Callable[[Path], Any] | None = None,
) -> MergeResult:
    """Serially rebase `worktree_path` onto `base_branch`, re-verify gates, and fast-forward."""
    repo, wt = Path(repo_root).resolve(), Path(worktree_path).resolve()
    with _merge_lock(repo) as wait_ms, telemetry.span("scheduler.merge", card_id=card_id, service=service) as sp:
        sp.set("agent_os.lock_wait_ms", wait_ms)
        br = branch or _run_git(wt, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        base_p, orig_p = _run_git(repo, "rev-parse", f"refs/heads/{base_branch}"), _run_git(wt, "rev-parse", "HEAD")
        if base_p.returncode != 0 or orig_p.returncode != 0:
            return _merge_fail(sp, card_id, br, "merge_conflict", "infra", "InvalidGitRef", base_p.stderr.strip() or orig_p.stderr.strip(), wait_ms)
        base_sha, orig_sha = base_p.stdout.strip(), orig_p.stdout.strip()
        if (rebase := _run_git(wt, "rebase", base_branch)).returncode != 0:
            _run_git(wt, "rebase", "--abort")
            return _merge_fail(sp, card_id, br, "merge_conflict", "infra", "MergeConflict", rebase.stderr.strip() or rebase.stdout.strip(), wait_ms)
        ok, detail = _eval_reverify(reverify_fn, wt)
        if not ok:
            _run_git(wt, "reset", "--hard", orig_sha)
            return _merge_fail(sp, card_id, br, "gate_failed", "test_fail", "PostRebaseGateFailed", detail, wait_ms)
        rebased_sha = _run_git(wt, "rev-parse", "HEAD").stdout.strip()
        ff_ok, ff_detail = _ff_or_rollback(repo, base_branch, rebased_sha, base_sha)
        if not ff_ok:
            _run_git(wt, "reset", "--hard", orig_sha)
            return _merge_fail(sp, card_id, br, "merge_conflict", "infra", "FastForwardFailed", ff_detail, wait_ms)
        final_sha, regen = rebased_sha, False
        if regenerate_fn is not None:
            reg_ok, regen, reg_detail, reg_sha = _apply_regenerate(repo, card_id, regenerate_fn)
            if not reg_ok:
                _ff_or_rollback(repo, base_branch, rebased_sha, base_sha, rollback=True)
                _run_git(wt, "reset", "--hard", orig_sha)
                return _merge_fail(sp, card_id, br, "gate_failed", "infra", "RegenerateFailed", reg_detail, wait_ms)
            final_sha = reg_sha or final_sha
        sp.set("agent_os.regenerated", regen)
        return MergeResult(card_id, br, True, "merged", "", final_sha, regen, wait_ms)

class MergeQueue:
    """Cohesive serial merge queue bound to one repository and post-rebase gate hooks."""
    def __init__(self, repo_root: Path, *, base_branch: str = "main", reverify_fn: Callable[[Path], Any] | None = None, regenerate_fn: Callable[[Path], Any] | None = None) -> None:
        self.repo_root, self.base_branch, self.reverify_fn, self.regenerate_fn = Path(repo_root).resolve(), base_branch, reverify_fn, regenerate_fn
    def merge(self, worktree_path: Path, *, card_id: str, branch: str | None = None, service: str | None = None) -> MergeResult:
        return merge_completed_worktree(self.repo_root, worktree_path, card_id=card_id, base_branch=self.base_branch, branch=branch, service=service, reverify_fn=self.reverify_fn, regenerate_fn=self.regenerate_fn)


def _resolve_quota_slots(quota_fn: Callable[[], Any] | None, max_parallel: int) -> int:
    if quota_fn is None:
        return max_parallel
    raw = quota_fn()
    if isinstance(raw, quota_scheduler.QuotaDecision):
        return 0 if raw.action == "pause" else min(max_parallel, max(0, int(raw.slots)))
    if isinstance(raw, tuple) and len(raw) == 2:
        return quota_scheduler.quota_slots(raw[0], raw[1], max_parallel=max_parallel)
    if isinstance(raw, int) and not isinstance(raw, bool):
        return min(max_parallel, max(0, raw))
    raise SchedulerError(f"unsupported quota_fn return value: {raw!r}")

def _extract_wt(output: Any) -> Path | None:
    if isinstance(output, Path):
        return output
    val = output.get("worktree_path") if isinstance(output, Mapping) else getattr(output, "worktree_path", None)
    return Path(str(val)) if val else None

def _execute_one_card(
    card: CardSpec, worker_fn: Callable[[CardSpec], Any], merge_queue: MergeQueue | None,
    waits: tuple[int, int, int], slot_info: tuple[int, int, int],
) -> CardExecutionResult:
    q_ms, l_ms, qa_ms = waits
    active_slots, max_par, q_slots = slot_info
    t0 = time.monotonic_ns()
    with telemetry.span("scheduler.dispatch", card_id=card.card_id, service=card.service) as sp:
        sp.update({
            "agent_os.queue_wait_ms": q_ms, "agent_os.lock_wait_ms": l_ms, "agent_os.quota_wait_ms": qa_ms,
            "agent_os.active_slots": active_slots, "agent_os.max_parallel": max_par,
            "agent_os.quota_slots": q_slots, "agent_os.touches": list(card.touches),
        })
        try:
            output = worker_fn(card)
        except Exception as exc:  # noqa: BLE001
            sp.fail("infra", error_type=type(exc).__name__, message=str(exc))
            return CardExecutionResult(card.card_id, "failed", None, None, str(exc), q_ms, l_ms, qa_ms, (time.monotonic_ns() - t0) / 1e6)
        merge_res = merge_queue.merge(wt, card_id=card.card_id, service=card.service) if (merge_queue and (wt := _extract_wt(output))) else None
        dur = (time.monotonic_ns() - t0) / 1e6
        if merge_res is not None and not merge_res.merged:
            sp.fail("test_fail" if merge_res.reason == "gate_failed" else "infra", error_type=merge_res.reason, message=merge_res.detail)
            return CardExecutionResult(card.card_id, merge_res.reason, output, merge_res, merge_res.detail, q_ms, l_ms + merge_res.lock_wait_ms, qa_ms, dur)
        return CardExecutionResult(card.card_id, "completed", output, merge_res, "", q_ms, l_ms + (merge_res.lock_wait_ms if merge_res else 0), qa_ms, dur)


class _WaitTracker:
    def __init__(self) -> None:
        self._state: dict[str, tuple[str, int]] = {}
        self._totals: dict[str, dict[str, int]] = {}

    def mark(self, cid: str, kind: str, now_ns: int) -> None:
        if (prev := self._state.get(cid)) is None or prev[0] != kind:
            if (old := self._state.pop(cid, None)) is not None:
                self._totals.setdefault(cid, {"queue": 0, "lock": 0, "quota": 0})[old[0]] += max(0, now_ns - old[1])
            self._state[cid] = (kind, now_ns)

    def consume_ms(self, cid: str, now_ns: int) -> tuple[int, int, int]:
        if (old := self._state.pop(cid, None)) is not None:
            self._totals.setdefault(cid, {"queue": 0, "lock": 0, "quota": 0})[old[0]] += max(0, now_ns - old[1])
        b = self._totals.pop(cid, {"queue": 0, "lock": 0, "quota": 0})
        return _ns_to_ms(b["queue"]), _ns_to_ms(b["lock"]), _ns_to_ms(b["quota"])

def _mark_blocked(plan: SchedulePlan, completed: set[str], failed: set[str], blocked: set[str]) -> None:
    while added := [c for c, ds in plan.dependencies.items() if c not in completed and c not in failed and c not in blocked and any(d in failed or d in blocked for d in ds)]:
        blocked.update(added)

def _pause_unresolved(unresolved: set[str], cards: Mapping[str, CardSpec], tracker: _WaitTracker) -> dict[str, CardExecutionResult]:
    now_ns, out = time.monotonic_ns(), {}
    for cid in sorted(unresolved):
        q_ms, l_ms, qa_ms = tracker.consume_ms(cid, now_ns)
        qa_ms = max(qa_ms, 1)
        with telemetry.span("scheduler.dispatch", card_id=cid, service=cards[cid].service) as sp:
            sp.update({"agent_os.queue_wait_ms": q_ms, "agent_os.lock_wait_ms": l_ms, "agent_os.quota_wait_ms": qa_ms})
            sp.fail("quota_pause", error_type="QuotaPause", message="paused due to zero available quota slots")
        out[cid] = CardExecutionResult(cid, "paused_quota", None, None, "quota_pause", q_ms, l_ms, qa_ms, 0.0)
    return out

def _finalize_run(plan: SchedulePlan, results: dict[str, CardExecutionResult], completed: set[str], failed: set[str], paused: set[str], blocked: set[str], max_obs: int, history: list[int]) -> ScheduleRunResult:
    for cid in sorted(blocked):
        results.setdefault(cid, CardExecutionResult(cid, "blocked", error="upstream dependency failed"))
    durs = {cid: r.duration_ms for cid, r in results.items() if r.duration_ms > 0}
    status = "quota_pause" if paused else ("partial" if failed and completed else ("failed" if failed else "completed"))
    return ScheduleRunResult(status, tuple(sorted(completed)), tuple(sorted(failed)), tuple(sorted(paused)), tuple(sorted(blocked)), results, compute_critical_path(plan.cards, plan.dependencies, durations_ms=durs), max_obs, tuple(history), sum(r.queue_wait_ms for r in results.values()), sum(r.lock_wait_ms for r in results.values()), sum(r.quota_wait_ms for r in results.values()))

def run_schedule(
    cards: Sequence[CardSpec], worker_fn: Callable[[CardSpec], Any], *,
    max_parallel: int = DEFAULT_MAX_PARALLEL, quota_fn: Callable[[], Any] | None = None,
    merge_queue: MergeQueue | None = None, completed_ids: Iterable[str] = (),
) -> ScheduleRunResult:
    """Execute a card DAG in parallel respecting leases, contract changes, and quota slots."""
    plan = plan_schedule(cards, max_parallel=max_parallel, completed_ids=completed_ids)
    completed, failed, blocked, paused, results = set(), set(), set(), set(), {}
    running: dict[concurrent.futures.Future[CardExecutionResult], str] = {}
    tracker, history, max_obs = _WaitTracker(), [], 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_parallel) as pool:
        while True:
            _mark_blocked(plan, completed, failed, blocked)
            unresolved = set(plan.cards) - completed - failed - blocked - set(running.values())
            if not unresolved and not running:
                break
            q_slots = _resolve_quota_slots(quota_fn, max_parallel)
            eff = min(max_parallel, q_slots)
            if eff == 0 and not running:
                paused.update(unresolved)
                results.update(_pause_unresolved(unresolved, plan.cards, tracker))
                history.append(0)
                break
            sel, l_blk, s_q = select_ready_batch(plan.cards, plan.dependencies, completed=completed, running=set(running.values()), failed=failed | blocked, max_slots=eff)
            now_ns = time.monotonic_ns()
            for cid in l_blk:
                tracker.mark(cid, "lock", now_ns)
            for cid in s_q:
                tracker.mark(cid, "quota" if q_slots < max_parallel else "queue", now_ns)
            if sel:
                history.append(eff)
                max_obs = max(max_obs, len(running) + len(sel))
            for cid in sel:
                args = (plan.cards[cid], worker_fn, merge_queue, tracker.consume_ms(cid, now_ns), (len(running) + 1, max_parallel, q_slots))
                if max_parallel == 1:
                    res = _execute_one_card(*args)
                    results[cid] = res
                    (completed if res.status == "completed" else failed).add(cid)
                else:
                    running[pool.submit(contextvars.copy_context().run, _execute_one_card, *args)] = cid
            if not running:
                if not sel:
                    break
                continue
            for fut in concurrent.futures.wait(running, return_when=concurrent.futures.FIRST_COMPLETED)[0]:
                cid, res = running.pop(fut), fut.result()
                results[cid] = res
                (completed if res.status == "completed" else failed).add(cid)
    return _finalize_run(plan, results, completed, failed, paused, blocked, max_obs, history)
