#!/usr/bin/env python3
"""Parallel dependency-graph card scheduler and serial merge queue (A11c)."""

from __future__ import annotations

import concurrent.futures
import contextvars
import math
import re
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agent_os import _yaml_fast, quota_scheduler, service_catalog_schema, telemetry, validate_card
from agent_os.merge_queue import MergeOptions, MergeQueue, MergeResult, merge_completed_worktree
from agent_os.path_leases import paths_overlap

__all__ = [
    "DEFAULT_MAX_PARALLEL", "CardExecutionResult", "CardSpec", "CriticalPath", "CycleError",
    "MergeOptions", "MergeQueue", "MergeResult", "SchedulePlan", "ScheduleRunResult",
    "SchedulerError", "build_dependency_graph", "compute_critical_path", "leases_conflict",
    "load_card_spec", "merge_completed_worktree", "parse_card_metadata", "paths_overlap",
    "plan_schedule", "run_schedule", "select_ready_batch",
]

DEFAULT_MAX_PARALLEL = 4
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_FRONT_MATTER_RE = re.compile(r"\A---\n(.*?)\n---(?:\n|\Z)", re.DOTALL)
_CARD_ID_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:[—–:]|\s-\s|$)")
_FIELD_RE = re.compile(
    r"^[ \t]*(?:[-*+]\s+)?(?:\*\*)?"
    r"(card_id|service|depends_on|touches|modifies_contract|api|provides_apis|provides|"
    r"consumes_apis|consumes|estimated_ms)"
    r"(?:\*\*)?:\s*(?:\*\*)?\s*(.+?)\s*$",
    re.MULTILINE | re.IGNORECASE,
)
_SVC_PATH_RE = re.compile(r"(?:^|/)services/([A-Za-z0-9][A-Za-z0-9._-]*)/")
_CONTRACT_PATH_RE = re.compile(
    r"(?:^|/)contracts/|^\.ai/contracts/|(?:^|/)(?:openapi|asyncapi)\.(?:ya?ml|json)$|\.proto$",
    re.IGNORECASE,
)
_BOOL_MAP = {"true": True, "yes": True, "1": True, "false": False, "no": False, "0": False}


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
    return cleaned.split(":", 1)[-1].rsplit("/", 1)[-1].strip() or None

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
    normalized = card_text.replace("\r\n", "\n").replace("\r", "\n")
    fm = _FRONT_MATTER_RE.match(normalized)
    if fm:
        try:
            parsed = _yaml_fast.load_single(fm.group(1))
        except yaml.YAMLError as exc:
            raise SchedulerError(f"invalid YAML frontmatter in card: {exc}") from exc
        if isinstance(parsed, dict):
            fields.update({str(k).lower(): v for k, v in parsed.items()})
    for sec in ("Contract", "Dependencies"):
        for match in _FIELD_RE.finditer(_COMMENT_RE.sub("", sections.get(sec, ""))):
            fields[match.group(1).lower()] = match.group(2).strip()
    return fields

def _is_valid_service_name(val: str) -> bool:
    return "\n" not in val and "\r" not in val and service_catalog_schema.NAME_PATTERN.fullmatch(val) is not None

def _infer_service(explicit: Any, touches: tuple[str, ...], contract: str) -> str | None:
    if isinstance(explicit, str) and (val := explicit.strip().strip("`\"'")) and val.lower() != "none":
        if not _is_valid_service_name(val):
            raise SchedulerError(f"invalid service name: {val!r}")
        return val
    found = {m.group(1) for p in touches if (m := _SVC_PATH_RE.search(p.replace("\\", "/"))) and _is_valid_service_name(m.group(1))}
    if not found:
        found = {m.group(1) for m in _SVC_PATH_RE.finditer(contract) if _is_valid_service_name(m.group(1))}
    return next(iter(found)) if len(found) == 1 else None

def _catalog_apis(catalog_index: Any, service: str | None) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if catalog_index is None or not service:
        return (), ()
    services = getattr(catalog_index, "services", None)
    if isinstance(services, Mapping) and service in services:
        rec = services[service]
        raw_p, raw_c = getattr(rec, "provides_apis", ()), getattr(rec, "consumes_apis", ())
    elif isinstance(catalog_index, Mapping):
        raw_p = (catalog_index.get("provides") or {}).get(service, ())
        raw_c = (catalog_index.get("consumes") or {}).get(service, ())
    else:
        return (), ()
    return tuple(a for x in raw_p if (a := _norm_api(x))), tuple(a for x in raw_c if (a := _norm_api(x)))

def _resolve_card_id(explicit: str | None, fields: Mapping[str, Any], title: str | None, path: Path | None) -> str:
    for candidate in (explicit, fields.get("card_id")):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    if title and (match := _CARD_ID_RE.match(title.strip())):
        return match.group(1)
    if path is not None:
        return path.stem
    raise SchedulerError("unable to determine card_id from card metadata or path")

def _resolve_modifies_contract(fields: Mapping[str, Any], touches: tuple[str, ...]) -> bool:
    raw = fields.get("modifies_contract")
    if isinstance(raw, bool):
        return raw
    if raw is not None and (mapped := _BOOL_MAP.get(str(raw).strip().lower())) is not None:
        return mapped
    return any(_CONTRACT_PATH_RE.search(p.replace("\\", "/")) for p in touches)

def _resolve_api_sets(
    fields: Mapping[str, Any], service: str | None, catalog_index: Any, modifies_contract: bool
) -> tuple[str | None, tuple[str, ...], tuple[str, ...]]:
    cat_p, cat_c = _catalog_apis(catalog_index, service)
    raw_p = _parse_list(fields.get("provides_apis") or fields.get("provides"))
    raw_c = _parse_list(fields.get("consumes_apis") or fields.get("consumes"))
    provides = tuple(dict.fromkeys([*(a for x in raw_p if (a := _norm_api(x))), *cat_p]))
    consumes = tuple(dict.fromkeys([*(a for x in raw_c if (a := _norm_api(x))), *cat_c]))
    api = _norm_api(fields.get("api"))
    if api is None and modifies_contract and len(provides) == 1:
        api = provides[0]
    if api and api not in provides:
        provides = (*provides, api)
    return api, provides, consumes

def _parse_estimated_ms(raw: Any) -> float:
    if raw is None:
        return 0.0
    if isinstance(raw, bool):
        raise SchedulerError(f"invalid estimated_ms: {raw!r}")
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise SchedulerError(f"invalid estimated_ms: {raw!r}") from exc
    if not math.isfinite(val) or val < 0.0:
        raise SchedulerError(f"estimated_ms must be a finite non-negative number, got {raw!r}")
    return val

def parse_card_metadata(
    card_text: str, *, card_id: str | None = None, card_path: str | Path | None = None, catalog_index: Any = None
) -> CardSpec:
    """Parse scheduling metadata (`depends_on`, `touches`, `service`, `modifies_contract`, `api`) from a card."""
    norm_text = card_text.replace("\r\n", "\n").replace("\r", "\n")
    title, sections = validate_card.split_sections(_FRONT_MATTER_RE.sub("", norm_text, count=1))
    fields, path_obj = _extract_fields(norm_text, sections), (Path(card_path) if card_path is not None else None)
    cid, touches = _resolve_card_id(card_id, fields, title, path_obj), _parse_list(fields.get("touches"))
    service = _infer_service(fields.get("service"), touches, sections.get("Contract", ""))
    mod = _resolve_modifies_contract(fields, touches)
    api, provides, consumes = _resolve_api_sets(fields, service, catalog_index, mod)
    est = _parse_estimated_ms(fields.get("estimated_ms")) if "estimated_ms" in fields else 0.0
    return CardSpec(cid, service, _parse_list(fields.get("depends_on")), touches, mod, api, consumes, provides, est, str(path_obj) if path_obj else None)

def load_card_spec(path: Path, *, catalog_index: Any = None) -> CardSpec:
    """Read and parse scheduling metadata from a Markdown card file on disk."""
    card_path = Path(path)
    return parse_card_metadata(card_path.read_text(encoding="utf-8"), card_path=card_path, catalog_index=catalog_index)

def _modified_apis(card: CardSpec) -> set[str]:
    if not card.modifies_contract:
        return set()
    return {card.api} if card.api else {a for a in card.provides_apis if a}

def leases_conflict(card_a: CardSpec, card_b: CardSpec) -> bool:
    """Return True when two cards share overlapping file leases or modify the same API contract."""
    if card_a.card_id == card_b.card_id or (_modified_apis(card_a) & _modified_apis(card_b)):
        return True
    return any(paths_overlap(pa, pb) for pa in card_a.touches for pb in card_b.touches)

def _build_children(dependencies: Mapping[str, Sequence[str]]) -> dict[str, list[str]]:
    children: dict[str, list[str]] = {cid: [] for cid in dependencies}
    for cid, deps in dependencies.items():
        for dep in deps:
            if dep in children:
                children[dep].append(cid)
    return children

def _topo_order(dependencies: Mapping[str, Sequence[str]]) -> tuple[list[str], list[str]]:
    indeg, children = {cid: len(deps) for cid, deps in dependencies.items()}, _build_children(dependencies)
    queue, order = deque(sorted(cid for cid, deg in indeg.items() if deg == 0)), []
    while queue:
        cur = queue.popleft()
        order.append(cur)
        for nxt in sorted(children[cur]):
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                queue.append(nxt)
    return order, sorted(cid for cid, deg in indeg.items() if deg > 0)

def _collect_explicit_deps(by_id: Mapping[str, CardSpec], done: set[str]) -> dict[str, set[str]]:
    dep_sets: dict[str, set[str]] = {cid: set() for cid in by_id}
    for cid, card in by_id.items():
        for dep in card.depends_on:
            if dep in done:
                continue
            if dep not in by_id:
                raise SchedulerError(f"card '{cid}' depends on unknown card '{dep}'")
            dep_sets[cid].add(dep)
    return dep_sets

def _collect_contract_edges(by_id: Mapping[str, CardSpec], dep_sets: dict[str, set[str]]) -> tuple[tuple[str, str, str], ...]:
    implicit: list[tuple[str, str, str]] = []
    for pid, prov in sorted(by_id.items()):
        if not (mod_apis := _modified_apis(prov)):
            continue
        for cid, cons in sorted(by_id.items()):
            shared = sorted(mod_apis & set(cons.consumes_apis)) if cid != pid else []
            if shared:
                dep_sets[cid].add(pid)
                implicit.append((pid, cid, shared[0]))
    return tuple(implicit)

def build_dependency_graph(
    cards: Sequence[CardSpec], *, completed_ids: Iterable[str] = ()
) -> tuple[dict[str, CardSpec], dict[str, tuple[str, ...]], tuple[tuple[str, str, str], ...]]:
    """Build validated dependency DAG including implicit `modifies_contract` provider->consumer edges."""
    done = {str(c).strip() for c in completed_ids if str(c).strip()}
    seen, by_id = set(), {}
    for card in cards:
        if card.card_id in seen:
            raise SchedulerError(f"duplicate card_id '{card.card_id}'")
        seen.add(card.card_id)
        if card.card_id not in done:
            by_id[card.card_id] = card
    dep_sets = _collect_explicit_deps(by_id, done)
    implicit = _collect_contract_edges(by_id, dep_sets)
    deps = {cid: tuple(sorted(vals)) for cid, vals in dep_sets.items()}
    _, cycle = _topo_order(deps)
    if cycle:
        raise CycleError(f"dependency cycle detected involving cards: {', '.join(cycle)}")
    return by_id, deps, implicit

def _card_weight(card: CardSpec, override: float | None) -> float:
    raw = float(override) if override is not None else (card.estimated_ms or 1.0)
    return raw if (math.isfinite(raw) and raw >= 0.0) else 1.0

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
        start_ms[cid], finish_ms[cid], pred_map[cid] = start, start + _card_weight(cards[cid], override), pred
    end = max(finish_ms, key=lambda c: (finish_ms[c], c))
    chain, cur = [], end
    while cur is not None:
        chain.append(cur)
        cur = pred_map.get(cur)
    return CriticalPath(tuple(reversed(chain)), round(finish_ms[end], 3), start_ms)

def _ready_card_ids(
    cards: Mapping[str, CardSpec], dependencies: Mapping[str, Sequence[str]],
    completed: set[str], unavailable: set[str] | frozenset[str],
) -> list[str]:
    return sorted(cid for cid in cards if cid not in unavailable and all(dep in completed for dep in dependencies.get(cid, ())))

def select_ready_batch(
    cards: Mapping[str, CardSpec], dependencies: Mapping[str, Sequence[str]], *,
    completed: set[str], running: set[str], failed: set[str] | frozenset[str] = frozenset(),
    max_slots: int = DEFAULT_MAX_PARALLEL,
) -> tuple[list[str], list[str], list[str]]:
    """Partition dependency-ready cards into `(selected, lease_blocked, slot_queued)`."""
    ready = _ready_card_ids(cards, dependencies, completed, completed | running | set(failed))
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

def _snapshot_slots(snap: quota_scheduler.QuotaSnapshot, max_parallel: int) -> int:
    g = None if snap.is_family_exhausted("gemini") else snap.remaining_pct("gemini", "five_hour")
    c = None if snap.is_family_exhausted("claude") else snap.remaining_pct("claude", "five_hour")
    return quota_scheduler.quota_slots(g, c, max_parallel=max_parallel)

def _resolve_quota_slots(quota_fn: Callable[[], Any] | None, max_parallel: int) -> int:
    if quota_fn is None:
        return max_parallel
    try:
        raw = quota_fn()
    except quota_scheduler.QuotaProbeError:
        return 0
    if isinstance(raw, quota_scheduler.QuotaDecision):
        return 0 if raw.action == "pause" else min(max_parallel, max(0, int(raw.slots)))
    if isinstance(raw, quota_scheduler.QuotaSnapshot):
        return _snapshot_slots(raw, max_parallel)
    if isinstance(raw, tuple) and len(raw) == 2:
        return quota_scheduler.quota_slots(raw[0], raw[1], max_parallel=max_parallel)
    if isinstance(raw, int) and not isinstance(raw, bool):
        return min(max_parallel, max(0, raw))
    raise SchedulerError(f"unsupported quota_fn return value: {raw!r}")

def _extract_wt_and_branch(output: Any) -> tuple[Path | None, str | None]:
    if isinstance(output, Path):
        return output, None
    wt_val = output.get("worktree_path") if isinstance(output, Mapping) else getattr(output, "worktree_path", None)
    br_val = output.get("branch") if isinstance(output, Mapping) else getattr(output, "branch", None)
    return (Path(str(wt_val)) if wt_val else None), (str(br_val) if br_val else None)

def _fail_worker_card(
    sp: telemetry.Span, card: CardSpec, exc: Exception, waits: tuple[int, int, int], t0: int
) -> CardExecutionResult:
    q_ms, l_ms, qa_ms = waits
    cat = str(getattr(exc, "failure_category", "") or "infra")
    status = "paused_quota" if cat == "quota_pause" else "failed"
    eff_qa = max(qa_ms, 1) if status == "paused_quota" else qa_ms
    if eff_qa != qa_ms:
        sp.set("agent_os.quota_wait_ms", eff_qa)
    sp.fail(cat, error_type=type(exc).__name__, message=str(exc))
    return CardExecutionResult(card.card_id, status, None, None, str(exc), q_ms, l_ms, eff_qa, (time.monotonic_ns() - t0) / 1e6)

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
            return _fail_worker_card(sp, card, exc, waits, t0)
        wt, branch = _extract_wt_and_branch(output) if merge_queue is not None else (None, None)
        merge_res = merge_queue.merge(wt, card_id=card.card_id, branch=branch, service=card.service) if (merge_queue and wt) else None
        dur = (time.monotonic_ns() - t0) / 1e6
        if merge_res is not None and not merge_res.merged:
            sp.fail("test_fail" if merge_res.reason == "gate_failed" else "infra", error_type=merge_res.reason, message=merge_res.detail)
            return CardExecutionResult(card.card_id, merge_res.reason, output, merge_res, merge_res.detail, q_ms, l_ms + merge_res.lock_wait_ms, qa_ms, dur)
        extra_lock = merge_res.lock_wait_ms if merge_res else 0
        return CardExecutionResult(card.card_id, "completed", output, merge_res, "", q_ms, l_ms + extra_lock, qa_ms, dur)

class _WaitTracker:
    def __init__(self) -> None:
        self._state: dict[str, tuple[str, int]] = {}
        self._totals: dict[str, dict[str, int]] = {}

    def mark(self, cid: str, kind: str, now_ns: int) -> None:
        prev = self._state.get(cid)
        if prev is None or prev[0] != kind:
            self._flush(cid, now_ns)
            self._state[cid] = (kind, now_ns)

    def _flush(self, cid: str, now_ns: int) -> None:
        if (old := self._state.pop(cid, None)) is not None:
            self._totals.setdefault(cid, {"queue": 0, "lock": 0, "quota": 0})[old[0]] += max(0, now_ns - old[1])

    def consume_ms(self, cid: str, now_ns: int) -> tuple[int, int, int]:
        self._flush(cid, now_ns)
        b = self._totals.pop(cid, {"queue": 0, "lock": 0, "quota": 0})
        return _ns_to_ms(b["queue"]), _ns_to_ms(b["lock"]), _ns_to_ms(b["quota"])

@dataclass
class _RunState:
    plan: SchedulePlan
    completed: set[str] = field(default_factory=set)
    failed: set[str] = field(default_factory=set)
    blocked: set[str] = field(default_factory=set)
    paused: set[str] = field(default_factory=set)
    results: dict[str, CardExecutionResult] = field(default_factory=dict)
    running: dict[concurrent.futures.Future[CardExecutionResult], str] = field(default_factory=dict)
    tracker: _WaitTracker = field(default_factory=_WaitTracker)
    history: list[int] = field(default_factory=list)
    max_obs: int = 0

    def mark_blocked(self) -> None:
        while True:
            done_or_bad = self.completed | self.failed | self.blocked
            added = [c for c, ds in self.plan.dependencies.items() if c not in done_or_bad and any(d in self.failed or d in self.blocked for d in ds)]
            if not added:
                return
            self.blocked.update(added)

    def unresolved(self) -> set[str]:
        return set(self.plan.cards) - self.completed - self.failed - self.blocked - self.paused - set(self.running.values())

    def record_result(self, cid: str, res: CardExecutionResult) -> None:
        self.results[cid] = res
        bucket = self.completed if res.status == "completed" else (self.paused if res.status == "paused_quota" else self.failed)
        bucket.add(cid)

    def pause_remaining(self, unresolved: set[str]) -> None:
        now_ns = time.monotonic_ns()
        self.paused.update(unresolved)
        if not self.history or self.history[-1] != 0:
            self.history.append(0)
        for cid in sorted(unresolved):
            q_ms, l_ms, qa_ms = self.tracker.consume_ms(cid, now_ns)
            qa_ms = max(qa_ms, 1)
            with telemetry.span("scheduler.dispatch", card_id=cid, service=self.plan.cards[cid].service) as sp:
                sp.update({"agent_os.queue_wait_ms": q_ms, "agent_os.lock_wait_ms": l_ms, "agent_os.quota_wait_ms": qa_ms})
                sp.fail("quota_pause", error_type="QuotaPause", message="paused due to zero available quota slots")
            self.results[cid] = CardExecutionResult(cid, "paused_quota", None, None, "quota_pause", q_ms, l_ms, qa_ms, 0.0)

    def finalize(self) -> ScheduleRunResult:
        for cid in sorted(self.blocked):
            self.results.setdefault(cid, CardExecutionResult(cid, "blocked", error="upstream dependency failed"))
        durs = {cid: r.duration_ms for cid, r in self.results.items() if r.duration_ms > 0}
        cp = compute_critical_path(self.plan.cards, self.plan.dependencies, durations_ms=durs)
        status = "quota_pause" if self.paused else ("partial" if self.failed and self.completed else ("failed" if self.failed else "completed"))
        return ScheduleRunResult(
            status, tuple(sorted(self.completed)), tuple(sorted(self.failed)), tuple(sorted(self.paused)),
            tuple(sorted(self.blocked)), self.results, cp, self.max_obs, tuple(self.history),
            sum(r.queue_wait_ms for r in self.results.values()), sum(r.lock_wait_ms for r in self.results.values()),
            sum(r.quota_wait_ms for r in self.results.values()),
        )

def _dispatch_selected(
    state: _RunState, pool: concurrent.futures.ThreadPoolExecutor, selected: Sequence[str],
    worker_fn: Callable[[CardSpec], Any], merge_queue: MergeQueue | None, slot_meta: tuple[int, int, int],
) -> None:
    max_par, q_slots, now_ns = slot_meta
    for cid in selected:
        waits = state.tracker.consume_ms(cid, now_ns)
        args = (state.plan.cards[cid], worker_fn, merge_queue, waits, (len(state.running) + 1, max_par, q_slots))
        if max_par == 1:
            state.record_result(cid, _execute_one_card(*args))
        else:
            state.running[pool.submit(contextvars.copy_context().run, _execute_one_card, *args)] = cid

def _record_wait_states(
    tracker: _WaitTracker, lease_blocked: Sequence[str], slot_queued: Sequence[str], quota_capped: bool, now_ns: int
) -> None:
    for cid in lease_blocked:
        tracker.mark(cid, "lock", now_ns)
    kind = "quota" if quota_capped else "queue"
    for cid in slot_queued:
        tracker.mark(cid, kind, now_ns)

def _drain_or_pause(state: _RunState, sel: Sequence[str]) -> bool:
    if not state.running:
        if not sel and state.paused and (rem := state.unresolved()):
            state.pause_remaining(rem)
        return bool(sel)
    for fut in concurrent.futures.wait(state.running, return_when=concurrent.futures.FIRST_COMPLETED)[0]:
        state.record_result(state.running.pop(fut), fut.result())
    return True

def _step_schedule(
    state: _RunState, pool: concurrent.futures.ThreadPoolExecutor, worker_fn: Callable[[CardSpec], Any],
    merge_queue: MergeQueue | None, quota_fn: Callable[[], Any] | None, max_parallel: int,
) -> bool:
    state.mark_blocked()
    unresolved = state.unresolved()
    if not unresolved and not state.running:
        return False
    q_slots = _resolve_quota_slots(quota_fn, max_parallel)
    eff = min(max_parallel, q_slots)
    if not state.history or state.history[-1] != eff:
        state.history.append(eff)
    if eff == 0 and not state.running:
        state.pause_remaining(unresolved)
        return False
    sel, l_blk, s_q = select_ready_batch(
        state.plan.cards, state.plan.dependencies, completed=state.completed,
        running=set(state.running.values()), failed=state.failed | state.blocked | state.paused, max_slots=eff,
    )
    now_ns = time.monotonic_ns()
    _record_wait_states(state.tracker, l_blk, s_q, q_slots < max_parallel, now_ns)
    if sel:
        state.max_obs = max(state.max_obs, len(state.running) + len(sel))
        _dispatch_selected(state, pool, sel, worker_fn, merge_queue, (max_parallel, q_slots, now_ns))
    return _drain_or_pause(state, sel)

def run_schedule(
    cards: Sequence[CardSpec], worker_fn: Callable[[CardSpec], Any], *,
    max_parallel: int = DEFAULT_MAX_PARALLEL, quota_fn: Callable[[], Any] | None = None,
    merge_queue: MergeQueue | None = None, completed_ids: Iterable[str] = (),
) -> ScheduleRunResult:
    """Execute a card DAG in parallel respecting leases, contract changes, and quota slots."""
    state = _RunState(plan_schedule(cards, max_parallel=max_parallel, completed_ids=completed_ids))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_parallel) as pool:
        while _step_schedule(state, pool, worker_fn, merge_queue, quota_fn, max_parallel):
            pass
    return state.finalize()
