"""Deterministic contract, README, client, and ADR extractor for catalog queries (A3)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agent_os import _yaml_fast, context_fit, paths, service_catalog
from agent_os.service_catalog_schema import H2_HEADING_PATTERN

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace"})
_CLIENT_DIRS = frozenset({"client", "clients", "sdk", "sdks"})
_ADR_DIRS = (".ai/architecture/adr", "docs/adr", "adr")
_ADR_STATUS_RE = re.compile(r"^\s*[-*]?\s*Status:\s*(.+)$", re.IGNORECASE)
_ATX_CLOSING_HASH_RE = re.compile(r"[ \t]+#+$")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_PROTO_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_PROTO_SVC_RE = re.compile(r"^\s*service\s+(\w+)\s*\{?")
_PROTO_RPC_RE = re.compile(r"\brpc\s+(\w+)\s*\(\s*(?:stream\s+)?([\w.]+)\s*\)\s*returns\s*\(\s*(?:stream\s+)?([\w.]+)\s*\)")
_PROTO_MSG_RE = re.compile(r"^\s*message\s+(\w+)\s*\{?")
_PROTO_SKIP_PREFIXES = ("option ", "reserved ", "extensions ", "extend ", "import ", "package ", "syntax ", "enum ", "oneof ", "rpc ", "service ", "message ")
_PROTO_FIELD_RE = re.compile(r"^\s*(?:optional|repeated|required)?\s*(?:map\s*<[^>]+>|[\w.]+)\s+(\w+)\s*=\s*\d+")


@dataclass(frozen=True)
class OperationEntry:
    """One OpenAPI operation or gRPC RPC extracted from a contract."""

    api_name: str
    method: str
    path: str
    operation_id: str
    summary: str
    request_schemas: tuple[str, ...]
    response_schemas: tuple[str, ...]
    source: str
    line: int


@dataclass(frozen=True)
class SchemaEntry:
    """One OpenAPI schema, AsyncAPI message payload, or protobuf message."""

    api_name: str
    name: str
    required: tuple[str, ...]
    properties: tuple[str, ...]
    source: str
    line: int


@dataclass(frozen=True)
class EventEntry:
    """One AsyncAPI channel/event extracted from an event contract."""

    api_name: str
    name: str
    address: str
    action: str
    summary: str
    messages: tuple[str, ...]
    source: str
    line: int


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return path.as_posix()


def _mapping_children(node: yaml.Node | None) -> dict[str, tuple[int, yaml.Node]]:
    if not isinstance(node, yaml.MappingNode):
        return {}
    return {
        str(k.value): (k.start_mark.line + 1, v)
        for k, v in node.value
        if isinstance(k, yaml.ScalarNode)
    }


def _nested_children(root_node: yaml.Node | None, *keys: str) -> dict[str, tuple[int, yaml.Node]]:
    current = root_node
    for key in keys:
        children = _mapping_children(current)
        if key not in children:
            return {}
        current = children[key][1]
    return _mapping_children(current)


def _unescape_pointer(segment: str) -> str:
    return segment.replace("~1", "/").replace("~0", "~")


def _ref_name(obj: Any) -> str | None:
    if not isinstance(obj, dict) or not isinstance(obj.get("$ref"), str):
        return None
    ref = obj["$ref"]
    if "#" in ref:
        frag = ref.split("#", 1)[1].strip("/")
        return _unescape_pointer(frag.rsplit("/", 1)[-1]) if frag else None
    return Path(ref).stem or None


def _resolve_pointer(doc: Any, pointer: str) -> Any:
    current = doc
    for raw_part in pointer.lstrip("/").split("/"):
        if not raw_part:
            continue
        key = _unescape_pointer(raw_part)
        if isinstance(current, dict) and key in current:
            current = current[key]
        else:
            return None
    return current


@dataclass(frozen=True)
class _ContractCtx:
    api_name: str
    doc: dict[str, Any]
    root_node: yaml.Node | None
    source: str
    base_dir: Path
    root: Path


def _resolve_schema_ref(raw: Any, ctx: _ContractCtx, depth: int = 0) -> Any:
    if depth >= 5 or not isinstance(raw, dict) or not isinstance(raw.get("$ref"), str):
        return raw
    file_part, _, pointer = raw["$ref"].partition("#")
    target_doc: Any = ctx.doc
    next_base = ctx.base_dir
    if file_part:
        candidate = (ctx.base_dir / file_part).resolve()
        if not paths.is_within_root(candidate, ctx.root) or not candidate.is_file():
            return raw
        try:
            target_doc = _yaml_fast.load_file_cached(candidate)
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            return raw
        next_base = candidate.parent
    resolved = _resolve_pointer(target_doc, pointer) if pointer else target_doc
    if resolved is None:
        return raw
    next_ctx = _ContractCtx(ctx.api_name, target_doc if isinstance(target_doc, dict) else ctx.doc, None, ctx.source, next_base, ctx.root)
    return _resolve_schema_ref(resolved, next_ctx, depth + 1)


def _collect_schema_refs(obj: Any) -> tuple[str, ...]:
    found: set[str] = set()

    def _walk(item: Any) -> None:
        if isinstance(item, dict):
            if (name := _ref_name(item)) is not None:
                found.add(name)
            for val in item.values():
                _walk(val)
        elif isinstance(item, list):
            for el in item:
                _walk(el)

    _walk(obj)
    return tuple(sorted(found))


def _schema_from_dict(api_name: str, name: str, raw: Any, source: str, line: int) -> SchemaEntry:
    req = tuple(str(x) for x in raw.get("required", []) if isinstance(x, str)) if isinstance(raw, dict) else ()
    props_raw = raw.get("properties") if isinstance(raw, dict) else None
    props = tuple(sorted(str(k) for k in props_raw)) if isinstance(props_raw, dict) else ()
    return SchemaEntry(api_name, name, req, props, source, line)


def _first_line(value: Any) -> str:
    text = str(value or "").strip()
    return text.splitlines()[0].strip() if text else ""


def _extract_openapi_ops(api_name: str, doc: dict[str, Any], root_node: yaml.Node | None, source: str) -> list[OperationEntry]:
    ops: list[OperationEntry] = []
    path_nodes = _nested_children(root_node, "paths")
    raw_paths = doc.get("paths")
    if not isinstance(raw_paths, dict):
        return ops
    for path_str in sorted(raw_paths):
        path_item = raw_paths[path_str]
        if not isinstance(path_item, dict):
            continue
        p_line, p_node = path_nodes.get(path_str, (1, None))
        method_nodes = _mapping_children(p_node)
        for method in sorted(k for k in path_item if str(k).lower() in _HTTP_METHODS):
            op = path_item[method]
            if not isinstance(op, dict):
                continue
            line = method_nodes[method][0] if method in method_nodes else p_line
            op_id = str(op.get("operationId") or f"{method.upper()} {path_str}")
            summary = _first_line(op.get("summary") or op.get("description"))
            req_refs = _collect_schema_refs((op.get("requestBody"), op.get("parameters")))
            ops.append(OperationEntry(api_name, method.upper(), str(path_str), op_id, summary, req_refs, _collect_schema_refs(op.get("responses")), source, line))
    return ops


def _extract_component_schemas(ctx: _ContractCtx, section: str, payload_key: str | None = None) -> list[SchemaEntry]:
    comps = ctx.doc.get("components")
    raw_items = comps.get(section) if isinstance(comps, dict) else None
    if not isinstance(raw_items, dict):
        return []
    nodes = _nested_children(ctx.root_node, "components", section)
    result: list[SchemaEntry] = []
    for name in sorted(raw_items):
        raw = _resolve_schema_ref(raw_items[name], ctx)
        body = raw.get(payload_key) if (payload_key and isinstance(raw, dict)) else raw
        body = _resolve_schema_ref(body, ctx)
        line = nodes[name][0] if name in nodes else 1
        result.append(_schema_from_dict(ctx.api_name, str(name), body, ctx.source, line))
    return result


def _asyncapi_op_map(doc: dict[str, Any]) -> dict[str, tuple[str, str]]:
    raw_ops = doc.get("operations")
    if not isinstance(raw_ops, dict):
        return {}
    return {
        ch_ref: (str(op.get("action") or ""), _first_line(op.get("summary") or op.get("description")))
        for op in raw_ops.values()
        if isinstance(op, dict) and (ch_ref := _ref_name(op.get("channel")))
    }


def _legacy_channel_meta(ch: dict[str, Any]) -> tuple[str, str, tuple[str, ...]]:
    actions = [k for k in ("publish", "subscribe") if isinstance(ch.get(k), dict)]
    summary = ""
    msg_sources: list[Any] = []
    for act in actions:
        op_obj = ch[act]
        summary = summary or _first_line(op_obj.get("summary") or op_obj.get("description"))
        if "message" in op_obj:
            msg_sources.append(op_obj["message"])
    return "/".join(actions), summary, _collect_schema_refs(msg_sources)


def _channel_event(
    api_name: str, ch_name: str, ch: dict[str, Any], op_map: dict[str, tuple[str, str]], source: str, line: int
) -> EventEntry:
    action, summary = op_map.get(ch_name, ("", _first_line(ch.get("description"))))
    leg_action, leg_summary, leg_msgs = _legacy_channel_meta(ch)
    action = action or leg_action or "channel"
    summary = summary or leg_summary
    raw_msgs = ch.get("messages")
    msgs = tuple(sorted(set(_collect_schema_refs(raw_msgs)) | set(leg_msgs)))
    if not msgs and isinstance(raw_msgs, dict):
        msgs = tuple(sorted(str(k) for k in raw_msgs))
    return EventEntry(api_name, str(ch_name), str(ch.get("address") or ch_name), action, summary, msgs, source, line)


def _extract_asyncapi_events(api_name: str, doc: dict[str, Any], root_node: yaml.Node | None, source: str) -> list[EventEntry]:
    raw_channels = doc.get("channels")
    if not isinstance(raw_channels, dict):
        return []
    ch_nodes = _nested_children(root_node, "channels")
    op_map = _asyncapi_op_map(doc)
    return [
        _channel_event(api_name, str(name), ch, op_map, source, ch_nodes[name][0] if name in ch_nodes else 1)
        for name in sorted(raw_channels)
        if isinstance((ch := raw_channels[name]), dict)
    ]


def _strip_proto_comments(text: str) -> list[str]:
    no_blocks = _PROTO_BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    return [line.split("//", 1)[0] for line in no_blocks.splitlines()]


def _active_proto_block(stack: list[dict[str, Any]], kind: str) -> dict[str, Any] | None:
    return stack[-1] if (stack and stack[-1]["kind"] == kind) else None


def _qualified_msg_name(stack: list[dict[str, Any]], name: str) -> str:
    parents = [b["short_name"] for b in stack if b["kind"] == "message"]
    return ".".join([*parents, name])


@dataclass
class _ProtoState:
    api_name: str
    source: str
    ops: list[OperationEntry] = field(default_factory=list)
    schemas: list[SchemaEntry] = field(default_factory=list)
    stack: list[dict[str, Any]] = field(default_factory=list)
    pending: dict[str, Any] | None = None
    rpc_buf: str = ""
    rpc_line: int = 1


def _consume_proto_rpc(st: _ProtoState, line: str, lineno: int, svc_name: str) -> None:
    if not (st.rpc_buf or line.lstrip().startswith("rpc ")):
        return
    if not st.rpc_buf:
        st.rpc_line = lineno
    st.rpc_buf = (st.rpc_buf + " " + line.strip()).strip()
    if (m_rpc := _PROTO_RPC_RE.search(st.rpc_buf)):
        rpc, req, resp = m_rpc.group(1), m_rpc.group(2), m_rpc.group(3)
        st.ops.append(OperationEntry(st.api_name, "RPC", f"{svc_name}/{rpc}", f"{svc_name}.{rpc}", f"{req} -> {resp}", (req,), (resp,), st.source, st.rpc_line))
        st.rpc_buf = ""
    elif ";" in line or "{" in line:
        st.rpc_buf = ""


def _update_proto_stack(st: _ProtoState, line: str) -> None:
    for _ in range(line.count("{")):
        st.stack.append(st.pending if st.pending is not None else {"kind": "other"})
        st.pending = None
    for _ in range(line.count("}")):
        if not st.stack:
            break
        popped = st.stack.pop()
        if popped["kind"] == "message":
            st.schemas.append(SchemaEntry(st.api_name, popped["name"], (), tuple(sorted(set(popped["fields"]))), st.source, popped["line"]))


def _extract_proto(api_name: str, text: str, source: str) -> tuple[list[OperationEntry], list[SchemaEntry]]:
    st = _ProtoState(api_name, source)
    for lineno, line in enumerate(_strip_proto_comments(text), 1):
        stripped = line.strip()
        if (m_svc := _PROTO_SVC_RE.match(stripped)):
            st.pending = {"kind": "service", "name": m_svc.group(1)}
        elif (m_msg := _PROTO_MSG_RE.match(stripped)):
            st.pending = {"kind": "message", "short_name": m_msg.group(1), "name": _qualified_msg_name(st.stack, m_msg.group(1)), "line": lineno, "fields": []}
        elif (svc_blk := _active_proto_block(st.stack, "service")) is not None:
            _consume_proto_rpc(st, stripped, lineno, svc_blk["name"])
        elif (msg_blk := _active_proto_block(st.stack, "message")) is not None and not stripped.startswith(_PROTO_SKIP_PREFIXES):
            if (m_fld := _PROTO_FIELD_RE.match(stripped)):
                msg_blk["fields"].append(m_fld.group(1))
        _update_proto_stack(st, stripped)
    st.schemas.sort(key=lambda s: (s.line, s.name))
    return st.ops, st.schemas


def _load_api_contract(api: service_catalog.ApiRecord, root: Path) -> tuple[str | None, str, str | None]:
    if api.definition_path is not None and api.definition_path.is_file():
        try:
            return api.definition_path.read_text(encoding="utf-8"), _rel(api.definition_path, root), None
        except (OSError, UnicodeDecodeError) as err:
            return None, _rel(api.definition_path, root), f"API '{api.name}' contract unreadable ({err}); route to `service-contracts`."
    defn = api.entity.spec.get("definition")
    if isinstance(defn, str) and defn.strip():
        return defn, _rel(api.entity.source, root), None
    return None, _rel(api.entity.source, root), f"API '{api.name}' has no readable contract file; route to `service-contracts`."


def parse_api_contract(api: service_catalog.ApiRecord, root: Path) -> tuple[list[OperationEntry], list[SchemaEntry], list[EventEntry], list[str]]:
    """Extract operations, schemas, events, and parse gaps from one `ApiRecord`."""
    text, source, gap = _load_api_contract(api, root)
    if text is None:
        return [], [], [], [gap] if gap else []
    if api.api_type == "grpc" or source.endswith(".proto"):
        ops, schemas = _extract_proto(api.name, text, source)
        return ops, schemas, [], []
    try:
        doc, node = _yaml_fast.compose_and_load(text)
    except yaml.YAMLError as err:
        return [], [], [], [f"API '{api.name}' contract '{source}' has invalid YAML ({err}); route to `service-contracts`."]
    if not isinstance(doc, dict):
        return [], [], [], [f"API '{api.name}' contract '{source}' is empty or non-mapping; route to `service-contracts`."]
    base_dir = api.definition_path.parent if api.definition_path is not None else api.entity.source.parent
    ctx = _ContractCtx(api.name, doc, node, source, base_dir, root)
    if api.api_type == "asyncapi" or "asyncapi" in doc:
        return [], _extract_component_schemas(ctx, "messages", payload_key="payload"), _extract_asyncapi_events(api.name, doc, node, source), []
    return _extract_openapi_ops(api.name, doc, node, source), _extract_component_schemas(ctx, "schemas"), [], []


@dataclass(frozen=True)
class ServiceDetail:
    """Extracted README sections, wiring metadata, and client paths for one service."""

    name: str
    readme_rel: str | None
    purpose: str
    owns_data: str
    owns_data_line: int | None
    verify_commands: tuple[str, ...]
    verify_line: int | None
    client_paths: tuple[str, ...]
    missing_sections: tuple[str, ...]


@dataclass(frozen=True)
class AdrEntry:
    """One Architecture Decision Record discovered inside the repository."""

    path: str
    title: str
    status: str


@dataclass(frozen=True)
class CatalogSearchIndex:
    """Deterministic in-memory search index over a loaded service catalog."""

    catalog_index: service_catalog.CatalogIndex
    operations: tuple[OperationEntry, ...]
    schemas: tuple[SchemaEntry, ...]
    events: tuple[EventEntry, ...]
    service_details: dict[str, ServiceDetail]
    adrs: tuple[AdrEntry, ...]
    parse_gaps: tuple[str, ...]
    api_parse_gaps: dict[str, tuple[str, ...]] = field(default_factory=dict)


def _next_fence_state(line: str, fence_char: str, fence_len: int) -> tuple[str, int, bool]:
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3:
        return fence_char, fence_len, False
    if fence_char:
        closes = stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char + " \t") == ""
        return ("", 0, True) if closes else (fence_char, fence_len, False)
    if stripped.startswith(("```", "~~~")):
        ch = stripped[0]
        run = len(stripped) - len(stripped.lstrip(ch))
        if ch == "~" or "`" not in stripped[run:]:
            return ch, run, True
    return "", 0, False


def _extract_readme(readme_path: Path | None) -> tuple[dict[str, tuple[int, str, tuple[str, ...]]], tuple[str, ...]]:
    if readme_path is None or not readme_path.is_file():
        return {}, service_catalog.README_REQUIRED_SECTIONS
    sections: dict[str, tuple[int, list[str], list[str]]] = {}
    current, fence_char, fence_len = "", "", 0
    for lineno, line in enumerate(readme_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        fence_char, fence_len, is_delim = _next_fence_state(line, fence_char, fence_len)
        if is_delim:
            continue
        if not fence_char and (match := H2_HEADING_PATTERN.match(line)):
            current = _ATX_CLOSING_HASH_RE.sub("", match.group(1)).strip(" \t")
            sections[current] = (lineno, [], [])
        elif current:
            sections[current][1].append(line)
            if fence_char:
                sections[current][2].append(line)
    parsed = {k: (ln, "\n".join(body).strip(), tuple(code)) for k, (ln, body, code) in sections.items()}
    return parsed, tuple(s for s in service_catalog.README_REQUIRED_SECTIONS if s not in parsed)


def _match_client_file(entry: os.DirEntry[str], root: Path, rel_parts: tuple[str, ...]) -> str | None:
    if entry.name in context_fit.EXCLUDED_FILE_NAMES:
        return None
    p = Path(entry.path)
    if p.suffix.lower() in context_fit.BINARY_EXTENSIONS:
        return None
    if entry.is_symlink() and not p.resolve().is_relative_to(root):
        return None
    if any(part in _CLIENT_DIRS for part in rel_parts) or "client" in p.stem.lower():
        return _rel(p, root)
    return None


def _resolve_client_subdir(entry: os.DirEntry[str], root: Path) -> Path | None:
    target = Path(entry.path)
    if not entry.is_symlink():
        return target
    resolved = target.resolve()
    return resolved if resolved.is_relative_to(root) else None


def _walk_client_dir(
    cur_dir: Path, root: Path, rel_parts: tuple[str, ...], found: list[str], visited_dirs: set[Path]
) -> None:
    if cur_dir in visited_dirs:
        return
    visited_dirs.add(cur_dir)
    try:
        with os.scandir(cur_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        return
    for entry in entries:
        if entry.name in context_fit.EXCLUDED_DIR_NAMES:
            continue
        if entry.is_dir(follow_symlinks=True):
            sub = _resolve_client_subdir(entry, root)
            if sub is not None:
                _walk_client_dir(sub, root, (*rel_parts, entry.name.lower()), found, visited_dirs)
            continue
        if entry.is_file(follow_symlinks=True) and (hit := _match_client_file(entry, root, rel_parts)) is not None:
            found.append(hit)


def _find_client_paths(svc: service_catalog.ServiceRecord, root: Path) -> tuple[str, ...]:
    base = svc.service_dir.resolve()
    resolved_root = root.resolve()
    if not base.is_dir() or not base.is_relative_to(resolved_root):
        return ()
    found: list[str] = []
    _walk_client_dir(base, resolved_root, (), found, set())
    return tuple(sorted(found))


def _discover_adrs(root: Path) -> tuple[AdrEntry, ...]:
    adrs: list[AdrEntry] = []
    for rel_dir in _ADR_DIRS:
        adr_dir = root / rel_dir
        if not adr_dir.is_dir() or not paths.is_within_root(adr_dir, root):
            continue
        for md in sorted(adr_dir.glob("*.md")):
            if not md.is_file() or not paths.is_within_root(md, root):
                continue
            lines = md.read_text(encoding="utf-8", errors="replace").splitlines()
            title = next((ln.lstrip("# ").strip() for ln in lines if ln.startswith("# ")), md.stem)
            status = next((m.group(1).strip() for ln in lines[:20] if (m := _ADR_STATUS_RE.match(ln))), "unknown")
            adrs.append(AdrEntry(_rel(md, root), title, status))
    return tuple(sorted(adrs, key=lambda a: a.path))


def _strip_html_comments(text: str) -> str:
    return _HTML_COMMENT_RE.sub("", text).strip()


def _build_service_detail(svc: service_catalog.ServiceRecord, root: Path) -> ServiceDetail:
    secs, missing = _extract_readme(svc.readme_path)
    purpose = _first_line(_strip_html_comments(secs["Purpose"][1])) if "Purpose" in secs else ""
    owns_line, owns_body, _ = secs.get("Owns data", (None, "", ()))
    run_line, run_body, run_code = secs.get("Run/Test", (None, "", ()))
    cmd_source = run_code if any(ln.strip() and not ln.strip().startswith("#") for ln in run_code) else run_body.splitlines()
    cmds = tuple(ln.strip() for ln in cmd_source if ln.strip() and not ln.strip().startswith("#"))[:6]
    return ServiceDetail(
        svc.name, _rel(svc.readme_path, root) if svc.readme_path else None,
        purpose, " ".join(_strip_html_comments(owns_body).split()), owns_line, cmds, run_line,
        _find_client_paths(svc, root), missing,
    )


def extract_scoped_search_index(
    index: service_catalog.CatalogIndex,
    service_names: tuple[str, ...] | set[str],
    api_names: tuple[str, ...] | set[str],
) -> CatalogSearchIndex:
    """Build a deterministic search index restricted to `service_names` and `api_names`."""
    ops, schemas, events, gaps = [], [], [], []
    api_gaps: dict[str, tuple[str, ...]] = {}
    for api_name in sorted(a for a in api_names if a in index.apis):
        a_ops, a_schemas, a_events, a_gaps = parse_api_contract(index.apis[api_name], index.root)
        ops.extend(a_ops)
        schemas.extend(a_schemas)
        events.extend(a_events)
        gaps.extend(a_gaps)
        if a_gaps:
            api_gaps[api_name] = tuple(a_gaps)
    details = {
        name: _build_service_detail(index.services[name], index.root)
        for name in sorted(s for s in service_names if s in index.services)
    }
    return CatalogSearchIndex(index, tuple(ops), tuple(schemas), tuple(events), details, _discover_adrs(index.root), tuple(gaps), api_gaps)


def extract_search_index(target: service_catalog.CatalogIndex | service_catalog.Catalog | Path | str) -> CatalogSearchIndex:
    """Build a deterministic in-memory search index over contracts, READMEs, clients, and ADRs."""
    index = target if isinstance(target, service_catalog.CatalogIndex) else service_catalog.build_index(target)
    return extract_scoped_search_index(index, tuple(index.services), tuple(index.apis))
