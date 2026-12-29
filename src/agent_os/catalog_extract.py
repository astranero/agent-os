"""Deterministic contract, README, client, and ADR extractor for catalog queries (A3)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from agent_os import service_catalog

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace"})
_PROTO_SVC_RE = re.compile(r"^\s*service\s+(\w+)\s*\{")
_PROTO_RPC_RE = re.compile(r"^\s*rpc\s+(\w+)\s*\(\s*(?:stream\s+)?([\w.]+)\s*\)\s*returns\s*\(\s*(?:stream\s+)?([\w.]+)\s*\)")
_PROTO_MSG_RE = re.compile(r"^\s*message\s+(\w+)\s*\{")
_PROTO_FIELD_RE = re.compile(r"^\s*(?:optional|repeated|required)?\s*[\w.<>,\s]+\s+(\w+)\s*=\s*\d+")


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


def _ref_name(obj: Any) -> str | None:
    if isinstance(obj, dict) and isinstance(obj.get("$ref"), str):
        return obj["$ref"].rsplit("/", 1)[-1]
    return None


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
            ops.append(OperationEntry(api_name, method.upper(), str(path_str), op_id, summary, _collect_schema_refs(op.get("requestBody")), _collect_schema_refs(op.get("responses")), source, line))
    return ops


def _extract_component_schemas(
    api_name: str, doc: dict[str, Any], root_node: yaml.Node | None, source: str, section: str, payload_key: str | None = None
) -> list[SchemaEntry]:
    comps = doc.get("components")
    raw_items = comps.get(section) if isinstance(comps, dict) else None
    if not isinstance(raw_items, dict):
        return []
    nodes = _nested_children(root_node, "components", section)
    result: list[SchemaEntry] = []
    for name in sorted(raw_items):
        raw = raw_items[name]
        body = raw.get(payload_key) if (payload_key and isinstance(raw, dict)) else raw
        line = nodes[name][0] if name in nodes else 1
        result.append(_schema_from_dict(api_name, str(name), body, source, line))
    return result


def _asyncapi_op_map(doc: dict[str, Any]) -> dict[str, tuple[str, str]]:
    raw_ops = doc.get("operations")
    if not isinstance(raw_ops, dict):
        return {}
    return {
        ch_ref: (str(op.get("action") or ""), _first_line(op.get("summary")))
        for op in raw_ops.values()
        if isinstance(op, dict) and (ch_ref := _ref_name(op.get("channel")))
    }


def _channel_event(
    api_name: str, ch_name: str, ch: dict[str, Any], op_map: dict[str, tuple[str, str]], source: str, line: int
) -> EventEntry:
    action, summary = op_map.get(ch_name, ("", _first_line(ch.get("description"))))
    if not action:
        legacy = [k for k in ("publish", "subscribe") if k in ch]
        action = "/".join(legacy) if legacy else "channel"
    raw_msgs = ch.get("messages")
    msgs = _collect_schema_refs(raw_msgs)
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


def _extract_proto(api_name: str, text: str, source: str) -> tuple[list[OperationEntry], list[SchemaEntry]]:
    ops: list[OperationEntry] = []
    schemas: list[SchemaEntry] = []
    cur_svc, cur_msg, msg_line, msg_fields, depth = "", "", 1, [], 0
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("//", 1)[0]
        if (m_svc := _PROTO_SVC_RE.match(line)):
            cur_svc = m_svc.group(1)
        elif (m_rpc := _PROTO_RPC_RE.match(line)) and cur_svc:
            rpc, req, resp = m_rpc.group(1), m_rpc.group(2), m_rpc.group(3)
            ops.append(OperationEntry(api_name, "RPC", f"{cur_svc}/{rpc}", f"{cur_svc}.{rpc}", f"{req} -> {resp}", (req,), (resp,), source, lineno))
        elif (m_msg := _PROTO_MSG_RE.match(line)):
            cur_msg, msg_line, msg_fields = m_msg.group(1), lineno, []
        elif cur_msg and (m_fld := _PROTO_FIELD_RE.match(line)):
            msg_fields.append(m_fld.group(1))
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            if cur_msg:
                schemas.append(SchemaEntry(api_name, cur_msg, (), tuple(sorted(set(msg_fields))), source, msg_line))
            cur_svc, cur_msg, depth = "", "", 0
    return ops, schemas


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
        doc = yaml.safe_load(text)
        node = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as err:
        return [], [], [], [f"API '{api.name}' contract '{source}' has invalid YAML ({err}); route to `service-contracts`."]
    if not isinstance(doc, dict):
        return [], [], [], [f"API '{api.name}' contract '{source}' is empty or non-mapping; route to `service-contracts`."]
    if api.api_type == "asyncapi" or "asyncapi" in doc:
        return [], _extract_component_schemas(api.name, doc, node, source, "messages", "payload"), _extract_asyncapi_events(api.name, doc, node, source), []
    return _extract_openapi_ops(api.name, doc, node, source), _extract_component_schemas(api.name, doc, node, source, "schemas"), [], []
