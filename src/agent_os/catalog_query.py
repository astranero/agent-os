"""Deterministic catalog query, static-first Context Pack builder, and graph CLI (A3)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agent_os import catalog_extract as ce
from agent_os import context_fit, paths, service_catalog, telemetry

CACHE_BREAKPOINT = "--- [CACHE BREAKPOINT] ---"
DEFAULT_BUDGET_TOKENS = 3000
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in",
    "into", "is", "it", "of", "on", "or", "that", "the", "to", "with",
})


@dataclass(frozen=True)
class ContextPack:
    """Budgeted, static-first cache-ordered Context Pack returned by `query_catalog`."""

    task: str
    service: str | None
    budget_tokens: int
    tokens_used: int
    counter_method: str
    truncated: bool
    omitted_count: int
    services_in_scope: tuple[str, ...]
    operations: tuple[ce.OperationEntry, ...]
    schemas: tuple[ce.SchemaEntry, ...]
    events: tuple[ce.EventEntry, ...]
    wiring: tuple[dict[str, Any], ...]
    affected_consumers: tuple[dict[str, Any], ...]
    adrs: tuple[ce.AdrEntry, ...]
    verify_commands: tuple[dict[str, Any], ...]
    gaps: tuple[str, ...]
    markdown: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _PackDraft:
    scope_names: tuple[str, ...]
    ops: list[ce.OperationEntry]
    schemas: list[ce.SchemaEntry]
    events: list[ce.EventEntry]
    adrs: list[ce.AdrEntry]
    wiring: tuple[dict[str, Any], ...]
    affected: tuple[dict[str, Any], ...]
    verify_cmds: tuple[dict[str, Any], ...]
    base_gaps: list[str]


def _terms(text: str) -> set[str]:
    return {tok for tok in _TOKEN_RE.findall(text.lower()) if len(tok) > 1 and tok not in _STOPWORDS}


def _overlap_score(query_terms: set[str], *haystacks: str) -> int:
    if not query_terms:
        return 0
    blob = _terms(" ".join(haystacks))
    return sum(2 for t in query_terms if t in blob)


def _service_text_blob(search: ce.CatalogSearchIndex, name: str) -> str:
    svc, det = search.catalog_index.services[name], search.service_details[name]
    parts = [name, svc.system or "", svc.entity.description, det.purpose, det.owns_data, *svc.provides_apis, *svc.consumes_apis]
    parts.extend(f"{o.operation_id} {o.path} {o.summary}" for o in search.operations if o.api_name in svc.provides_apis)
    parts.extend(f"{s.name} {' '.join(s.properties)}" for s in search.schemas if s.api_name in svc.provides_apis)
    parts.extend(f"{e.name} {e.address} {e.summary} {' '.join(e.messages)}" for e in search.events if e.api_name in svc.provides_apis)
    return " ".join(parts)


def _select_scope_services(
    search: ce.CatalogSearchIndex, query_terms: set[str], service: str | None
) -> tuple[dict[str, int], list[str]]:
    idx = search.catalog_index
    if service is not None:
        if service not in idx.services:
            return {}, [f"Service '{service}' is not registered in catalog-info.yaml; route to `service-contracts`."]
        svc = idx.services[service]
        scope: dict[str, int] = {service: 0}
        for provider in svc.depends_on_services:
            scope.setdefault(provider, 1)
        return scope, []
    scored = [(sc, name) for name in idx.services if (sc := _overlap_score(query_terms, _service_text_blob(search, name))) > 0]
    scope = {}
    for _, name in sorted(scored, key=lambda pair: (-pair[0], pair[1])):
        scope[name] = 0
        for dep in idx.services[name].depends_on_services:
            scope.setdefault(dep, 1)
    gaps = [] if scope else ["No catalog services matched query; route to `service-contracts` before assuming undocumented APIs."]
    return scope, gaps


def _collect_scope_apis(idx: service_catalog.CatalogIndex, scope: dict[str, int], anchor: str | None) -> set[str]:
    apis: set[str] = set()
    primary = [anchor] if (anchor is not None and anchor in idx.services) else [n for n, dist in scope.items() if dist == 0]
    for svc_name in primary:
        svc = idx.services[svc_name]
        apis.update(svc.provides_apis)
        apis.update(svc.consumes_apis)
    return apis


def _api_proximity(idx: service_catalog.CatalogIndex, scope: dict[str, int], api_name: str) -> int:
    api = idx.apis.get(api_name)
    prov = api.provider if api else None
    if prov not in scope:
        return 0
    return 6 if scope[prov] == 0 else 3


def _rank_adrs(
    search: ce.CatalogSearchIndex, query_terms: set[str], scope: dict[str, int], apis: set[str], anchor: str | None
) -> list[ce.AdrEntry]:
    idx = search.catalog_index
    systems = [idx.services[n].system or "" for n in scope if n in idx.services]
    scope_terms = _terms(" ".join((*scope, *systems, *apis)))
    adr_filter = scope_terms if anchor is not None else (scope_terms | query_terms)
    return sorted(
        (a for a in search.adrs if _overlap_score(adr_filter, a.title, a.path) > 0),
        key=lambda a: (-_overlap_score(query_terms | scope_terms, a.title, a.path), a.path),
    )


def _rank_candidates(
    search: ce.CatalogSearchIndex, query_terms: set[str], scope: dict[str, int], apis: set[str], anchor: str | None
) -> tuple[list[ce.OperationEntry], list[ce.SchemaEntry], list[ce.EventEntry], list[ce.AdrEntry]]:
    idx = search.catalog_index
    ops = sorted(
        (o for o in search.operations if o.api_name in apis),
        key=lambda o: (-(_overlap_score(query_terms, o.api_name, o.operation_id, o.path, o.summary) + _api_proximity(idx, scope, o.api_name)), o.api_name, o.path, o.method),
    )
    schemas = sorted(
        (s for s in search.schemas if s.api_name in apis),
        key=lambda s: (-(_overlap_score(query_terms, s.api_name, s.name, " ".join(s.properties)) + _api_proximity(idx, scope, s.api_name)), s.api_name, s.name),
    )
    events = sorted(
        (e for e in search.events if e.api_name in apis),
        key=lambda e: (-(_overlap_score(query_terms, e.api_name, e.name, e.address, e.summary) + _api_proximity(idx, scope, e.api_name)), e.api_name, e.name),
    )
    return ops, schemas, events, _rank_adrs(search, query_terms, scope, apis, anchor)


def _record_api_consumers(
    idx: service_catalog.CatalogIndex, api_name: str, consumers: dict[str, dict[str, Any]]
) -> None:
    api = idx.apis.get(api_name)
    if api is None:
        return
    for consumer in api.consumers:
        c_svc = idx.services.get(consumer)
        entry = consumers.setdefault(
            consumer, {"service": consumer, "apis": [], "base_url_env": c_svc.base_url_env if c_svc else None}
        )
        if api_name not in entry["apis"]:
            entry["apis"].append(api_name)


def _collect_affected_consumers(
    idx: service_catalog.CatalogIndex, primary_names: tuple[str, ...]
) -> tuple[dict[str, Any], ...]:
    consumers: dict[str, dict[str, Any]] = {}
    for name in primary_names:
        for api_name in idx.services[name].provides_apis:
            _record_api_consumers(idx, api_name, consumers)
    for item in consumers.values():
        item["apis"].sort()
    return tuple(consumers[k] for k in sorted(consumers))


def _service_wiring_and_gaps(
    svc: service_catalog.ServiceRecord, det: ce.ServiceDetail
) -> tuple[dict[str, Any], dict[str, Any] | None, list[str]]:
    owns_src = f"{det.readme_rel}:{det.owns_data_line}" if det.readme_rel and det.owns_data_line else None
    wiring = {
        "service": svc.name, "base_url_env": svc.base_url_env,
        "client_paths": list(det.client_paths), "owns_data": det.owns_data or None, "owns_data_source": owns_src,
    }
    gaps: list[str] = []
    if svc.consumes_apis and not svc.base_url_env:
        gaps.append(f"Service '{svc.name}' consumes APIs without `agent-os.dev/base-url-env`; route to `service-contracts`.")
    if not det.owns_data:
        gaps.append(f"Service '{svc.name}' is missing `## Owns data` details; route to `service-contracts`.")
    verify_entry: dict[str, Any] | None = None
    if det.verify_commands:
        v_src = f"{det.readme_rel}:{det.verify_line}" if det.readme_rel and det.verify_line else None
        verify_entry = {"service": svc.name, "commands": list(det.verify_commands), "source": v_src}
    else:
        gaps.append(f"Service '{svc.name}' has no documented `## Run/Test` command; route to `service-contracts`.")
    return wiring, verify_entry, gaps


def _collect_wiring_and_verify(
    search: ce.CatalogSearchIndex, scope_names: tuple[str, ...]
) -> tuple[tuple[dict[str, Any], ...], tuple[dict[str, Any], ...], list[str]]:
    wiring, verify_cmds, gaps = [], [], []
    for name in scope_names:
        w_entry, v_entry, svc_gaps = _service_wiring_and_gaps(search.catalog_index.services[name], search.service_details[name])
        wiring.append(w_entry)
        if v_entry is not None:
            verify_cmds.append(v_entry)
        gaps.extend(svc_gaps)
    return tuple(wiring), tuple(verify_cmds), gaps


def _format_op_line(op: ce.OperationEntry, compact: bool) -> str:
    refs = f" req={list(op.request_schemas)} resp={list(op.response_schemas)}" if (op.request_schemas or op.response_schemas) else ""
    summary = f" — {op.summary}" if (op.summary and not compact) else ""
    return f"- `{op.api_name}` `{op.method} {op.path}` (`{op.operation_id}`, `{op.source}:{op.line}`){refs}{summary}"


def _format_service_line(idx: service_catalog.CatalogIndex, det: ce.ServiceDetail, name: str) -> str:
    svc = idx.services[name]
    desc = det.purpose or svc.entity.description or "undocumented"
    return (
        f"- `{name}` ({svc.topology}, system=`{svc.system or 'none'}`, "
        f"provides={list(svc.provides_apis)}, consumes={list(svc.consumes_apis)}): {desc}"
    )


def _format_wiring_line(w: dict[str, Any], compact: bool) -> str:
    owns = "" if compact else f", owns={w['owns_data'] or 'undocumented'}"
    return f"- `{w['service']}`: base-url-env=`{w['base_url_env'] or 'none'}`, clients={w['client_paths']}{owns}"


def _render_ops_and_events(draft: _PackDraft, compact: bool) -> list[str]:
    ops_s = sorted(draft.ops, key=lambda o: (o.api_name, o.path, o.method))
    sch_s = sorted(draft.schemas, key=lambda s: (s.api_name, s.name))
    op_lines = [_format_op_line(o, compact) for o in ops_s] + [
        f"- schema `{s.api_name}.{s.name}` (`{s.source}:{s.line}`): required={list(s.required)} props={list(s.properties)}"
        for s in sch_s
    ]
    ev_s = sorted(draft.events, key=lambda e: (e.api_name, e.name))
    ev_lines = [f"- `{e.api_name}` `{e.name}` (`{e.address}`, {e.action}, msgs={list(e.messages)}, `{e.source}:{e.line}`)" for e in ev_s]
    return ["", "## Operations & Schemas", *(op_lines or ["None."]), "", "## Events", *(ev_lines or ["None."])]


def _section(title: str, items: list[str]) -> list[str]:
    return ["", f"## {title}", *(items or ["None."])]


def _render_static_sections(search: ce.CatalogSearchIndex, draft: _PackDraft, *, compact: bool = False) -> list[str]:
    svc_lines = [_format_service_line(search.catalog_index, search.service_details[n], n) for n in draft.scope_names]
    w_lines = [_format_wiring_line(w, compact) for w in draft.wiring]
    c_lines = [f"- `{c['service']}` consumes {c['apis']} (base-url-env=`{c['base_url_env'] or 'none'}`)" for c in draft.affected]
    adr_lines = [f"- `{a.path}` ({a.status}): {a.title}" for a in sorted(draft.adrs, key=lambda a: a.path)]
    v_lines = [f"- `{v['service']}` (`{v['source'] or 'README.md'}`): `{'; '.join(v['commands'])}`" for v in draft.verify_cmds]
    return [
        "# Context Pack",
        *_section("Services in Scope", svc_lines),
        *_render_ops_and_events(draft, compact),
        *_section("Wiring", w_lines),
        *_section("Affected Consumers", c_lines),
        *_section("ADRs", adr_lines),
        *_section("Verify Commands", v_lines),
    ]


def _render_dynamic_tail(task: str, service: str | None, budget_line: str, gaps: list[str]) -> list[str]:
    return [
        "", CACHE_BREAKPOINT, "", "## Query",
        f"- Task: {task}", f"- Scope service: {service or 'auto'}", f"- Budget: {budget_line}",
        "", "## Gaps", *([f"- {g}" for g in gaps] or ["None."]),
    ]


def _trim_head_to_budget(
    head: str, tail: str, budget_cfg: tuple[int, context_fit.ContextBudgetPolicy, bool, str]
) -> tuple[str, int]:
    budget, policy, prefer_bpe, _ = budget_cfg
    count_md = lambda text: context_fit.count_tokens(text, file_type="markdown", policy=policy, prefer_bpe=prefer_bpe)
    tail_clean = tail.lstrip("\n")
    if count_md(tail_clean) >= budget:
        return tail_clean, count_md(tail_clean)
    lines = head.rstrip().splitlines()
    lo, hi = 0, len(lines)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        candidate = "\n".join(lines[:mid]).rstrip() + "\n\n" + tail_clean
        if count_md(candidate) <= budget:
            lo = mid
        else:
            hi = mid - 1
    md = ("\n".join(lines[:lo]).rstrip() + "\n\n" + tail_clean) if lo > 0 else tail_clean
    return md, count_md(md)


def _render_budgeted_pack(
    search: ce.CatalogSearchIndex, draft: _PackDraft, query_meta: tuple[str, str | None],
    budget_cfg: tuple[int, context_fit.ContextBudgetPolicy, bool, str], trim_state: tuple[int, bool, bool],
) -> tuple[str, int, list[str]]:
    task, service = query_meta
    budget, policy, prefer_bpe, method = budget_cfg
    omitted, compact, head_trimmed = trim_state
    gaps = list(draft.base_gaps)
    if omitted:
        gaps.append(f"Omitted {omitted} lower-ranked item(s) to fit --budget {budget} tokens; rerun with higher --budget.")
    elif compact or head_trimmed:
        gaps.append(f"Truncated Context Pack sections to fit --budget {budget} tokens; rerun with higher --budget.")
    trunc = omitted > 0 or compact or head_trimmed
    bline = f"limit={budget} tokens ({method}, truncated={'yes' if trunc else 'no'})"
    md = "\n".join([*_render_static_sections(search, draft, compact=compact), *_render_dynamic_tail(task, service, bline, gaps)]) + "\n"
    return md, context_fit.count_tokens(md, file_type="markdown", policy=policy, prefer_bpe=prefer_bpe), gaps


def _fit_to_budget(
    search: ce.CatalogSearchIndex, draft: _PackDraft, task: str, service: str | None,
    budget_cfg: tuple[int, context_fit.ContextBudgetPolicy, bool, str],
) -> tuple[str, int, bool, int, list[str]]:
    budget, _, _, method = budget_cfg
    qmeta = (task, service)
    omitted, compact, head_trimmed = 0, False, False
    md, tokens, gaps = _render_budgeted_pack(search, draft, qmeta, budget_cfg, (omitted, compact, head_trimmed))
    for bucket in (draft.adrs, draft.schemas, draft.events, draft.ops):
        while tokens > budget and bucket:
            bucket.pop()
            omitted += 1
            md, tokens, gaps = _render_budgeted_pack(search, draft, qmeta, budget_cfg, (omitted, compact, head_trimmed))
    if tokens > budget:
        compact = True
        md, tokens, gaps = _render_budgeted_pack(search, draft, qmeta, budget_cfg, (omitted, compact, head_trimmed))
    if tokens > budget:
        head_trimmed = True
        md, tokens, gaps = _render_budgeted_pack(search, draft, qmeta, budget_cfg, (omitted, compact, head_trimmed))
        tail = "\n".join(_render_dynamic_tail(task, service, f"limit={budget} tokens ({method}, truncated=yes)", gaps)) + "\n"
        md, tokens = _trim_head_to_budget(md.split(CACHE_BREAKPOINT, 1)[0], tail, budget_cfg)
    return md, tokens, (omitted > 0 or compact or head_trimmed), omitted, gaps


def _resolve_search_index(
    target: ce.CatalogSearchIndex | service_catalog.CatalogIndex | service_catalog.Catalog | Path | str,
    service: str | None,
) -> ce.CatalogSearchIndex:
    if isinstance(target, ce.CatalogSearchIndex):
        return target
    idx = target if isinstance(target, service_catalog.CatalogIndex) else service_catalog.build_index(target)
    if service is None:
        return ce.extract_search_index(idx)
    if service not in idx.services:
        return ce.extract_scoped_search_index(idx, (), ())
    svc = idx.services[service]
    scope_names = (service, *svc.depends_on_services)
    apis = set(svc.provides_apis) | set(svc.consumes_apis)
    return ce.extract_scoped_search_index(idx, scope_names, apis)


def query_catalog(
    target: ce.CatalogSearchIndex | service_catalog.CatalogIndex | service_catalog.Catalog | Path | str,
    task: str, *, service: str | None = None, budget: int = DEFAULT_BUDGET_TOKENS, prefer_bpe: bool = True,
) -> ContextPack:
    """Query a service catalog and build a static-first, budget-bounded Context Pack."""
    if budget <= 0:
        raise ValueError(f"budget must be > 0, got {budget}")
    search = _resolve_search_index(target, service)
    policy = context_fit.load_budget_policy(search.catalog_index.root)
    method = context_fit.active_counter_method(policy, prefer_bpe=prefer_bpe)
    q_terms = _terms(task)
    scope, scope_gaps = _select_scope_services(search, q_terms, service)
    scope_names = tuple(sorted(scope))
    primary_names = tuple(sorted(n for n, dist in scope.items() if dist == 0))
    apis = _collect_scope_apis(search.catalog_index, scope, service)
    ops, schemas, events, adrs = _rank_candidates(search, q_terms, scope, apis, service)
    wiring, verify_cmds, detail_gaps = _collect_wiring_and_verify(search, scope_names)
    affected = _collect_affected_consumers(search.catalog_index, primary_names)
    parse_gaps = [g for api_name in sorted(apis) for g in search.api_parse_gaps.get(api_name, ())]
    missing_api_gaps = [
        f"API '{a}' referenced by scope service is not defined in catalog-info.yaml; route to `service-contracts`."
        for a in sorted(apis) if a not in search.catalog_index.apis
    ]
    draft = _PackDraft(scope_names, ops, schemas, events, adrs, wiring, affected, verify_cmds, list(dict.fromkeys([*scope_gaps, *detail_gaps, *missing_api_gaps, *parse_gaps])))
    md, tokens_used, truncated, omitted, final_gaps = _fit_to_budget(search, draft, task, service, (budget, policy, prefer_bpe, method))
    return ContextPack(
        task, service, budget, tokens_used, method, truncated, omitted, scope_names,
        tuple(sorted(draft.ops, key=lambda o: (o.api_name, o.path, o.method))),
        tuple(sorted(draft.schemas, key=lambda s: (s.api_name, s.name))),
        tuple(sorted(draft.events, key=lambda e: (e.api_name, e.name))),
        wiring, affected, tuple(sorted(draft.adrs, key=lambda a: a.path)), verify_cmds, tuple(final_gaps), md,
    )


def build_graph_report(target: service_catalog.CatalogIndex | service_catalog.Catalog | Path | str) -> dict[str, Any]:
    """Build a deterministic service dependency graph report."""
    idx = target if isinstance(target, service_catalog.CatalogIndex) else service_catalog.build_index(target)
    return {
        "root": idx.root.as_posix(),
        "systems": [{"name": s.name, "domain": s.domain, "topology": s.topology, "services": list(s.services), "apis": list(s.apis)} for s in idx.systems.values()],
        "services": [
            {"name": s.name, "system": s.system, "topology": s.topology, "base_url_env": s.base_url_env,
             "provides": list(s.provides_apis), "consumes": list(s.consumes_apis), "fan_out": len(s.consumes_apis), "fan_in": len(s.consumed_by_services)}
            for s in idx.services.values()
        ],
        "apis": [{"name": a.name, "type": a.api_type, "provider": a.provider, "consumers": list(a.consumers)} for a in idx.apis.values()],
        "edges": [{"consumer": c, "api": a, "provider": p} for c, a, p in idx.edges],
    }


def render_graph_markdown(graph: dict[str, Any]) -> str:
    """Render a concise Markdown view of the service dependency graph."""
    lines = ["# Service Catalog Graph", "", "## Systems"]
    lines.extend([f"- `{s['name']}` ({s['topology']}): {len(s['services'])} service(s) {s['services']}" for s in graph["systems"]] or ["None."])
    lines.extend(("", "## Services"))
    lines.extend([f"- `{s['name']}`: provides={s['provides']} consumes={s['consumes']} (fan_out={s['fan_out']}, fan_in={s['fan_in']})" for s in graph["services"]] or ["None."])
    lines.extend(("", "## Edges"))
    lines.extend([f"- `{e['consumer']} --[{e['api']}]--> {e['provider']}`" for e in graph["edges"]] or ["None."])
    return "\n".join(lines) + "\n"


def _emit_json_or_text(payload: Any, text: str, as_json: bool) -> None:
    print(json.dumps(payload, indent=2) if as_json else text.rstrip())


def _record_validate_span(
    sp: telemetry.Span, issues: list[service_catalog.CatalogIssue], index: service_catalog.CatalogIndex, fit_rep: context_fit.CatalogFitReport | None
) -> None:
    sp.update({
        "agent_os.catalog.issues_count": len(issues),
        "agent_os.catalog.service_count": len(index.services),
        "agent_os.catalog.fit_status": fit_rep.status if fit_rep else None,
    })
    if issues:
        sp.fail("contract_break", error_type="CatalogValidationFailed", message=str(issues[0]))
    elif fit_rep is not None and not fit_rep.passed:
        msg = fit_rep.findings[0].message if fit_rep.findings else "context fit red"
        sp.fail("fit_red", error_type="ContextFitExceeded", message=msg)


def _format_validate_text(
    issues: list[service_catalog.CatalogIssue], service_count: int, fit_rep: context_fit.CatalogFitReport | None
) -> str:
    status = "PASS" if not issues else f"FAIL ({len(issues)} issue(s))"
    lines = [f"Catalog validation: {status} ({service_count} service(s))", *(f"  - {i}" for i in issues)]
    if fit_rep is not None:
        lines.append(context_fit.render_fit_report(fit_rep))
    return "\n".join(lines)


def _cmd_validate(opts: argparse.Namespace) -> int:
    root = paths.resolve_project_root(opts.root)
    with telemetry.span("catalog.validate") as sp:
        sp.set("agent_os.catalog.fit_enabled", bool(opts.fit))
        try:
            catalog = service_catalog.load_catalog(root)
            issues = service_catalog.validate_catalog(catalog)
            index = service_catalog.build_index(catalog)
            fit_rep = context_fit.evaluate_catalog_fit(index) if opts.fit else None
        except (service_catalog.CatalogError, ValueError, OSError) as err:
            sp.fail("infra", error_type=type(err).__name__, message=str(err))
            print(f"ERROR: {err}", file=sys.stderr)
            return 1
        _record_validate_span(sp, issues, index, fit_rep)
        passed = not issues and (fit_rep is None or fit_rep.passed)
        payload: dict[str, Any] = {
            "root": catalog.root.as_posix(), "passed": passed,
            "issues": [asdict(i) for i in issues], "fit": fit_rep.to_dict() if fit_rep else None,
        }
        _emit_json_or_text(payload, _format_validate_text(issues, len(index.services), fit_rep), bool(opts.as_json))
        return 0 if passed else 1


def _cmd_query(opts: argparse.Namespace) -> int:
    root = paths.resolve_project_root(opts.root)
    with telemetry.span("catalog.query", service=opts.service) as sp:
        sp.set("agent_os.catalog.budget_tokens", int(opts.budget))
        try:
            pack = query_catalog(root, opts.task, service=opts.service, budget=int(opts.budget))
        except (service_catalog.CatalogError, ValueError) as err:
            sp.fail("infra", error_type=type(err).__name__, message=str(err))
            print(f"ERROR: {err}", file=sys.stderr)
            return 1
        sp.update({
            "agent_os.catalog.pack_tokens": pack.tokens_used,
            "agent_os.catalog.gap_count": len(pack.gaps),
            "agent_os.catalog.services_in_scope": len(pack.services_in_scope),
            "agent_os.catalog.truncated": pack.truncated,
            "agent_os.catalog.counter_method": pack.counter_method,
        })
        _emit_json_or_text(pack.to_dict(), pack.markdown, bool(opts.as_json))
        return 0


def _cmd_graph(opts: argparse.Namespace) -> int:
    root = paths.resolve_project_root(opts.root)
    with telemetry.span("catalog.graph") as sp:
        try:
            graph = build_graph_report(root)
        except service_catalog.CatalogError as err:
            sp.fail("infra", error_type="CatalogError", message=str(err))
            print(f"ERROR: {err}", file=sys.stderr)
            return 1
        sp.update({
            "agent_os.catalog.system_count": len(graph["systems"]),
            "agent_os.catalog.service_count": len(graph["services"]),
            "agent_os.catalog.api_count": len(graph["apis"]),
            "agent_os.catalog.edge_count": len(graph["edges"]),
        })
        _emit_json_or_text(graph, render_graph_markdown(graph), bool(opts.as_json))
        return 0


def build_catalog_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for `agent-os catalog`."""
    parser = argparse.ArgumentParser(prog="agent-os catalog", description="Validate, query, and inspect contract-first service catalogs.")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_val = sub.add_parser("validate", help="Validate catalog-info.yaml descriptors and optional context-fit budgets")
    p_val.add_argument("--fit", action="store_true", help="also evaluate context-rot fit budgets")
    p_val.add_argument("--root", type=Path, default=None, help="project root directory")
    p_val.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    p_q = sub.add_parser("query", help="Build a budgeted static-first Context Pack for a task")
    p_q.add_argument("task", help="task description or search query")
    p_q.add_argument("--service", default=None, help="anchor service name")
    p_q.add_argument("--budget", type=int, default=DEFAULT_BUDGET_TOKENS, help="token budget ceiling")
    p_q.add_argument("--root", type=Path, default=None, help="project root directory")
    p_q.add_argument("--json", action="store_true", dest="as_json", help="output JSON")

    p_g = sub.add_parser("graph", help="Render service dependency graph")
    p_g.add_argument("--root", type=Path, default=None, help="project root directory")
    p_g.add_argument("--json", action="store_true", dest="as_json", help="output JSON")
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os catalog validate|query|graph`."""
    opts = build_catalog_parser().parse_args(list(arguments) if arguments is not None else None)
    handlers = {"validate": _cmd_validate, "query": _cmd_query, "graph": _cmd_graph}
    return handlers[opts.subcommand](opts)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
