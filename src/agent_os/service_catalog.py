"""Backstage-compatible service catalog loader, validator, and graph indexer (ADR-001).

Loads multi-document `catalog-info.yaml` descriptors (`Domain`, `System`,
`Component`, `API`, `Location`), follows `Location` file targets inside the
catalog root, resolves `$text` contract references, enforces structural and
cross-document rules with hand-coded checks (PyYAML + stdlib only), and builds
a structured graph index for downstream query, budget, and scaffold modules.
"""

from __future__ import annotations

import glob as globlib
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agent_os import _yaml_fast, paths
from agent_os.service_catalog_schema import (
    API_TYPES, API_VERSION, BASE_URL_ENV_ANNOTATION, DEFAULT_CATALOG_FILE, DEFAULT_TOPOLOGY,
    ENV_VAR_PATTERN, H2_HEADING_PATTERN, MAX_NAME_LENGTH, NAME_PATTERN, README_REQUIRED_SECTIONS,
    SUPPORTED_KINDS, SUPPORTED_TOPOLOGIES, TOPOLOGY_ANNOTATION,
    CatalogError, CatalogIssue, extract_h2_headings, is_nonempty_str, parse_entity_ref, validate_document,
)

__all__ = [
    "API_TYPES", "API_VERSION", "BASE_URL_ENV_ANNOTATION", "DEFAULT_CATALOG_FILE",
    "DEFAULT_TOPOLOGY", "ENV_VAR_PATTERN", "H2_HEADING_PATTERN", "MAX_NAME_LENGTH",
    "NAME_PATTERN", "README_REQUIRED_SECTIONS", "SUPPORTED_KINDS", "SUPPORTED_TOPOLOGIES",
    "TOPOLOGY_ANNOTATION", "ApiRecord", "Catalog", "CatalogError", "CatalogIndex",
    "CatalogIssue", "Entity", "ServiceRecord", "SystemRecord",
    "build_index", "load_catalog", "parse_entity_ref", "validate_catalog", "validate_document",
]


@dataclass(frozen=True)
class Entity:
    """One parsed Backstage catalog entity with its origin file."""

    kind: str
    name: str
    source: Path
    ref: str
    service_dir: Path
    api_version: str = API_VERSION
    description: str = ""
    annotations: dict[str, str] = field(default_factory=dict)
    spec: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Catalog:
    """Loaded service catalog containing all discovered entities and load issues."""

    root: Path
    entry_file: Path
    entities: tuple[Entity, ...]
    files: tuple[Path, ...] = ()
    load_issues: tuple[CatalogIssue, ...] = ()

    def by_kind(self, kind: str) -> list[Entity]:
        """Return all entities matching `kind` (case-insensitive) in load order."""
        target = kind.lower()
        return [entity for entity in self.entities if entity.kind.lower() == target]

    def get(self, kind: str, name: str) -> Entity | None:
        """Return the first entity matching `(kind, name)`, or None if absent."""
        return next((e for e in self.by_kind(kind) if e.name == name), None)

    def _require_api(self, api: Entity | str) -> Entity:
        if isinstance(api, str):
            kind, name = parse_entity_ref(api, default_kind="API")
            entity = self.get("API", name) if kind == "api" else None
        elif isinstance(api, Entity) and api.kind.lower() == "api":
            entity = api
        else:
            entity = None
        if entity is None:
            raise CatalogError(f"unknown API entity: {api}")
        return entity

    def definition_path(self, api: Entity | str) -> Path | None:
        """Resolve an API entity's `$text` contract path inside `self.root`, or None if inline."""
        entity = self._require_api(api)
        defn = entity.spec.get("definition")
        if not isinstance(defn, dict) or not isinstance(defn.get("$text"), str):
            return None
        resolved = _resolve_inside_root(entity.source.parent, defn["$text"], self.root)
        if resolved is None:
            raise CatalogError(f"API '{entity.name}' $text path escapes catalog root: {defn['$text']}")
        return resolved

    def definition_text(self, api: Entity | str) -> str:
        """Return the contract text for an API entity (`$text` file or inline string)."""
        entity = self._require_api(api)
        path = self.definition_path(entity)
        if path is not None:
            if not path.is_file():
                raise CatalogError(f"API '{entity.name}' $text file not found: {path}")
            try:
                return path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as err:
                raise CatalogError(f"API '{entity.name}' $text file unreadable: {err}") from err
        defn = entity.spec.get("definition")
        if is_nonempty_str(defn):
            return defn
        raise CatalogError(f"API '{entity.name}' has no readable definition")


def _rel_source(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.resolve().relative_to(root.resolve()).as_posix() if paths.is_within_root(path, root) else path.as_posix()


def _resolve_inside_root(base_dir: Path, raw_ref: str, root: Path) -> Path | None:
    candidate = (base_dir / raw_ref).resolve()
    return candidate if (candidate.is_relative_to(root) or paths.is_within_root(candidate, root)) else None


def _location_targets(entity: Entity) -> list[str]:
    if entity.kind != "Location" or entity.spec.get("type", "file") != "file":
        return []
    if isinstance(entity.spec.get("target"), str) and entity.spec["target"]:
        return [entity.spec["target"]]
    targets = entity.spec.get("targets")
    if isinstance(targets, list):
        return [item for item in targets if isinstance(item, str) and item]
    return []


def _target_escapes_root(base_dir: Path, target_ref: str, root: Path) -> bool:
    if _resolve_inside_root(base_dir, target_ref, root) is None:
        return True
    parts = Path(target_ref).parts
    if "**" in parts:
        kept = [p for p in parts if p != "**"]
        collapsed = str(Path(*kept)) if kept else "."
        return _resolve_inside_root(base_dir, collapsed, root) is None
    return False


def _expand_location_target(
    base_dir: Path, target_ref: str, root: Path, source: str, entity_ref: str | None
) -> tuple[list[Path], list[CatalogIssue]]:
    if _target_escapes_root(base_dir, target_ref, root):
        return [], [CatalogIssue("path-outside-root", f"target '{target_ref}' escapes root", source, entity_ref)]
    if not globlib.has_magic(target_ref):
        resolved = (base_dir / target_ref).resolve()
        if resolved.is_file():
            return [resolved], []
        return [], [CatalogIssue("location-target-missing", f"target not found: '{target_ref}'", source, entity_ref)]
    found, issues = [], []
    for raw_match in sorted(globlib.glob(target_ref, root_dir=base_dir, recursive=True)):
        resolved = (base_dir / raw_match).resolve()
        if not paths.is_within_root(resolved, root):
            issues.append(CatalogIssue("path-outside-root", f"match '{raw_match}' escapes root", source, entity_ref))
        elif resolved.is_file():
            found.append(resolved)
    if not found and not issues:
        issues.append(CatalogIssue("location-target-missing", f"no files matched '{target_ref}'", source, entity_ref))
    return found, issues


def _str_field(mapping: dict[str, Any], key: str) -> str:
    val = mapping.get(key)
    return val if isinstance(val, str) else ""


def _dict_field(mapping: dict[str, Any], key: str) -> dict[str, Any]:
    val = mapping.get(key)
    return val if isinstance(val, dict) else {}


def _parse_entity(doc: dict[str, Any], file_path: Path) -> Entity:
    kind = _str_field(doc, "kind")
    meta = _dict_field(doc, "metadata")
    name = _str_field(meta, "name")
    raw_ann = _dict_field(meta, "annotations")
    anns = {k: v for k, v in raw_ann.items() if isinstance(k, str) and isinstance(v, str)}
    ref = f"{kind.lower()}:{name}" if kind and name else ""
    return Entity(
        kind, name, file_path, ref, file_path.parent,
        _str_field(doc, "apiVersion"), _str_field(meta, "description"),
        anns, _dict_field(doc, "spec"), doc,
    )


def _resolve_entry_file(root_or_file: Path | str) -> tuple[Path, Path]:
    raw = Path(root_or_file)
    if raw.is_dir():
        root = raw.resolve()
        entry = root / DEFAULT_CATALOG_FILE
    elif raw.suffix in (".yaml", ".yml") or raw.is_file():
        root = raw.parent.resolve()
        entry = root / raw.name
    else:
        root = raw.resolve()
        entry = root / DEFAULT_CATALOG_FILE
    if not entry.is_file() or not paths.is_within_root(entry, root):
        raise CatalogError(f"catalog root file not found: {entry}")
    return root, entry.resolve()


def _load_single_file(file_path: Path, root: Path) -> tuple[list[Entity], list[Path], list[CatalogIssue]]:
    rel = _rel_source(file_path, root)
    try:
        docs = _yaml_fast.load_all(file_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as err:
        return [], [], [CatalogIssue("yaml-error", f"invalid YAML: {err}", rel)]
    except (OSError, UnicodeDecodeError) as err:
        return [], [], [CatalogIssue("read-error", f"failed to read catalog file: {err}", rel)]
    entities, next_files, issues = [], [], []
    for doc in (d for d in docs if d is not None):
        if not isinstance(doc, dict):
            issues.extend(validate_document(doc, source=rel))
            continue
        entity = _parse_entity(doc, file_path)
        entities.append(entity)
        for target_ref in _location_targets(entity):
            matched, target_issues = _expand_location_target(
                file_path.parent, target_ref, root, rel, entity.ref or None
            )
            next_files.extend(matched)
            issues.extend(target_issues)
    return entities, next_files, issues


def load_catalog(root_or_file: Path | str) -> Catalog:
    """Load a Backstage catalog starting from a repo directory or root `catalog-info.yaml`."""
    root, entry = _resolve_entry_file(root_or_file)
    queue, visited = deque([entry]), set()
    entities, loaded_files, load_issues = [], [], []
    while queue:
        current = queue.popleft()
        if current in visited:
            continue
        visited.add(current)
        loaded_files.append(current)
        file_entities, next_files, file_issues = _load_single_file(current, root)
        entities.extend(file_entities)
        load_issues.extend(file_issues)
        queue.extend(t for t in next_files if t not in visited)
    return Catalog(root, entry, tuple(entities), tuple(loaded_files), tuple(load_issues))


def _check_api_definitions(catalog: Catalog) -> list[CatalogIssue]:
    issues: list[CatalogIssue] = []
    for entity in catalog.by_kind("API"):
        defn = entity.spec.get("definition")
        if not isinstance(defn, dict) or not is_nonempty_str(defn.get("$text")):
            continue
        rel, ref = _rel_source(entity.source, catalog.root), entity.ref or None
        resolved = _resolve_inside_root(entity.source.parent, defn["$text"], catalog.root)
        if resolved is None:
            issues.append(CatalogIssue("path-outside-root", f"$text '{defn['$text']}' escapes root", rel, ref))
        elif not resolved.is_file():
            issues.append(CatalogIssue("text-missing", f"$text file not found: '{defn['$text']}'", rel, ref))
        else:
            try:
                resolved.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as err:
                issues.append(CatalogIssue("read-error", f"$text file unreadable: {err}", rel, ref))
    return issues


def _check_duplicates(catalog: Catalog) -> list[CatalogIssue]:
    seen: dict[tuple[str, str], Entity] = {}
    issues: list[CatalogIssue] = []
    for entity in catalog.entities:
        if not entity.kind or not entity.name:
            continue
        key = (entity.kind.lower(), entity.name.lower())
        if key in seen:
            first = _rel_source(seen[key].source, catalog.root)
            msg = f"duplicate {entity.kind} name '{entity.name}' (first defined in {first})"
            issues.append(CatalogIssue("duplicate-name", msg, _rel_source(entity.source, catalog.root), entity.ref))
        else:
            seen[key] = entity
    return issues


def _check_single_ref(
    raw_ref: Any, default_kind: str, known: set[str], field_name: str, source: str, entity_ref: str | None
) -> tuple[str | None, CatalogIssue | None]:
    if not is_nonempty_str(raw_ref):
        return None, None
    ref_kind, ref_name = parse_entity_ref(raw_ref, default_kind=default_kind)
    if ref_kind != default_kind.lower() or ref_name not in known:
        msg = f"unresolved {field_name} reference '{raw_ref}'"
        return None, CatalogIssue("unresolved-ref", msg, source, entity_ref or None)
    return ref_name, None


def _check_parent_ref(
    entity: Entity, domains: set[str], systems: set[str], rel: str
) -> list[CatalogIssue]:
    ref = entity.ref or None
    if entity.kind == "System":
        _, issue = _check_single_ref(entity.spec.get("domain"), "Domain", domains, "domain", rel, ref)
        return [issue] if issue else []
    if entity.kind in ("Component", "API"):
        _, issue = _check_single_ref(entity.spec.get("system"), "System", systems, "system", rel, ref)
        return [issue] if issue else []
    return []


def _check_duplicate_providers(providers: dict[str, list[Entity]], root: Path) -> list[CatalogIssue]:
    issues: list[CatalogIssue] = []
    for api_name, owners in sorted(providers.items()):
        for extra in owners[1:]:
            msg = f"API '{api_name}' provided by multiple components (first: {owners[0].name})"
            rel = _rel_source(extra.source, root)
            issues.append(CatalogIssue("api-multiple-providers", msg, rel, extra.ref or None))
    return issues


def _check_references(catalog: Catalog) -> list[CatalogIssue]:
    domains = {e.name for e in catalog.by_kind("Domain") if e.name}
    systems = {e.name for e in catalog.by_kind("System") if e.name}
    apis = {e.name for e in catalog.by_kind("API") if e.name}
    providers: dict[str, list[Entity]] = {}
    issues: list[CatalogIssue] = []
    for entity in catalog.entities:
        rel = _rel_source(entity.source, catalog.root)
        issues.extend(_check_parent_ref(entity, domains, systems, rel))
        if entity.kind == "Component":
            issues.extend(_check_component_api_refs(entity, apis, providers, rel))
    issues.extend(_check_duplicate_providers(providers, catalog.root))
    return issues


def _check_component_api_refs(
    entity: Entity, apis: set[str], providers: dict[str, list[Entity]], rel: str
) -> list[CatalogIssue]:
    issues: list[CatalogIssue] = []
    seen_provided: set[str] = set()
    for field_name in ("providesApis", "consumesApis"):
        raw_list = entity.spec.get(field_name)
        if not isinstance(raw_list, list):
            continue
        for raw_ref in raw_list:
            resolved_name, issue = _check_single_ref(raw_ref, "API", apis, field_name, rel, entity.ref)
            if issue:
                issues.append(issue)
            elif field_name == "providesApis" and resolved_name and resolved_name not in seen_provided:
                seen_provided.add(resolved_name)
                providers.setdefault(resolved_name, []).append(entity)
    return issues


def _check_component_readme(entity: Entity, root: Path, rel: str) -> list[CatalogIssue]:
    ref = entity.ref or None
    readme_path = entity.source.parent / "README.md"
    if (readme_path.exists() or readme_path.is_symlink()) and not paths.is_within_root(readme_path, root):
        return [CatalogIssue("path-outside-root", "service README.md escapes catalog root", rel, ref)]
    if not readme_path.is_file():
        return [CatalogIssue("readme-missing", "missing required service README.md", rel, ref)]
    try:
        text = readme_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        return [CatalogIssue("read-error", f"failed to read service README.md: {err}", rel, ref)]
    headings = extract_h2_headings(text)
    return [
        CatalogIssue("readme-section-missing", f"README.md missing required section '## {section}'", rel, ref)
        for section in README_REQUIRED_SECTIONS
        if section not in headings
    ]


def _check_components(catalog: Catalog) -> list[CatalogIssue]:
    issues: list[CatalogIssue] = []
    for entity in catalog.by_kind("Component"):
        rel = _rel_source(entity.source, catalog.root)
        issues.extend(_check_component_readme(entity, catalog.root, rel))
        consumes = entity.spec.get("consumesApis")
        if isinstance(consumes, list) and consumes:
            raw_meta = entity.raw.get("metadata")
            raw_ann = raw_meta.get("annotations") if isinstance(raw_meta, dict) else None
            if not (isinstance(raw_ann, dict) and BASE_URL_ENV_ANNOTATION in raw_ann):
                msg = f"component consumes APIs but omits annotation '{BASE_URL_ENV_ANNOTATION}'"
                issues.append(CatalogIssue("base-url-env-missing", msg, rel, entity.ref or None))
    return issues


@dataclass(frozen=True)
class ServiceRecord:
    """Indexed view of one Component (service) with resolved API and graph links."""

    name: str
    entity: Entity
    service_dir: Path
    readme_path: Path | None
    system: str | None
    topology: str
    base_url_env: str | None
    provides_apis: tuple[str, ...]
    consumes_apis: tuple[str, ...]
    depends_on_services: tuple[str, ...]
    consumed_by_services: tuple[str, ...]


@dataclass(frozen=True)
class ApiRecord:
    """Indexed view of one API entity with provider, consumers, and contract path."""

    name: str
    entity: Entity
    api_type: str
    system: str | None
    provider: str | None
    consumers: tuple[str, ...]
    definition_path: Path | None


@dataclass(frozen=True)
class SystemRecord:
    """Indexed view of one System entity with topology and member services/APIs."""

    name: str
    entity: Entity
    domain: str | None
    topology: str
    services: tuple[str, ...]
    apis: tuple[str, ...]


@dataclass(frozen=True)
class CatalogIndex:
    """Structured graph index over a Catalog for query, context-fit, and scaffold tools."""

    root: Path
    domains: dict[str, Entity]
    systems: dict[str, SystemRecord]
    services: dict[str, ServiceRecord]
    apis: dict[str, ApiRecord]
    edges: tuple[tuple[str, str, str], ...]


def _first_by_name(entities: list[Entity]) -> dict[str, Entity]:
    result: dict[str, Entity] = {}
    for entity in entities:
        if entity.name:
            result.setdefault(entity.name, entity)
    return dict(sorted(result.items()))


def _canonical_ref_name(raw_ref: Any, default_kind: str) -> str | None:
    if not is_nonempty_str(raw_ref):
        return None
    ref_kind, ref_name = parse_entity_ref(raw_ref, default_kind=default_kind)
    return ref_name if ref_kind == default_kind.lower() else None


def _canonical_api_list(raw_list: Any) -> tuple[str, ...]:
    if not isinstance(raw_list, list):
        return ()
    refs = (parse_entity_ref(r, default_kind="API") for r in raw_list if is_nonempty_str(r))
    return tuple(sorted({name if kind == "api" else f"{kind}:{name}" for kind, name in refs}))


def _safe_readme_path(entity: Entity, root: Path) -> Path | None:
    candidate = entity.source.parent / "README.md"
    return candidate.resolve() if (candidate.is_file() and paths.is_within_root(candidate, root)) else None


def _safe_definition_path(entity: Entity, root: Path) -> Path | None:
    defn = entity.spec.get("definition")
    if not isinstance(defn, dict) or not is_nonempty_str(defn.get("$text")):
        return None
    resolved = _resolve_inside_root(entity.source.parent, defn["$text"], root)
    return resolved if (resolved is not None and resolved.is_file()) else None


def _system_topology(entity: Entity | None) -> str:
    topo = entity.annotations.get(TOPOLOGY_ANNOTATION) if entity else None
    return topo if topo in SUPPORTED_TOPOLOGIES else DEFAULT_TOPOLOGY


@dataclass(frozen=True)
class _GraphLinks:
    provides: dict[str, tuple[str, ...]]
    consumes: dict[str, tuple[str, ...]]
    api_provider: dict[str, str]
    api_consumers: dict[str, set[str]]
    depends_on: dict[str, set[str]]
    consumed_by: dict[str, set[str]]
    edges: tuple[tuple[str, str, str], ...]


def _collect_graph_links(components: dict[str, Entity], known_apis: set[str]) -> _GraphLinks:
    provides, consumes = {}, {}
    api_provider: dict[str, str] = {}
    api_consumers: dict[str, set[str]] = {}
    for name, entity in components.items():
        provides[name] = _canonical_api_list(entity.spec.get("providesApis"))
        consumes[name] = _canonical_api_list(entity.spec.get("consumesApis"))
        for api_name in provides[name]:
            if api_name in known_apis:
                api_provider.setdefault(api_name, name)
        for api_name in consumes[name]:
            if api_name in known_apis:
                api_consumers.setdefault(api_name, set()).add(name)
    edges, depends_on, consumed_by = _build_dependency_edges(components, consumes, api_provider)
    return _GraphLinks(provides, consumes, api_provider, api_consumers, depends_on, consumed_by, edges)


def _build_dependency_edges(
    components: dict[str, Entity], consumes: dict[str, tuple[str, ...]], api_provider: dict[str, str]
) -> tuple[tuple[tuple[str, str, str], ...], dict[str, set[str]], dict[str, set[str]]]:
    edges: set[tuple[str, str, str]] = set()
    depends_on: dict[str, set[str]] = {name: set() for name in components}
    consumed_by: dict[str, set[str]] = {name: set() for name in components}
    for svc_name, consumed in consumes.items():
        for api_name in consumed:
            if (provider := api_provider.get(api_name)) is None:
                continue
            edges.add((svc_name, api_name, provider))
            if provider != svc_name:
                depends_on[svc_name].add(provider)
                consumed_by[provider].add(svc_name)
    return tuple(sorted(edges)), depends_on, consumed_by


def _index_services(
    root: Path, components: dict[str, Entity], systems_raw: dict[str, Entity], links: _GraphLinks
) -> tuple[dict[str, ServiceRecord], dict[str, list[str]]]:
    services: dict[str, ServiceRecord] = {}
    sys_services: dict[str, list[str]] = {name: [] for name in systems_raw}
    for name, entity in components.items():
        sys_name = _canonical_ref_name(entity.spec.get("system"), "System")
        if sys_name in sys_services:
            sys_services[sys_name].append(name)
        topo = _system_topology(systems_raw.get(sys_name) if sys_name else None)
        services[name] = ServiceRecord(
            name, entity, entity.service_dir, _safe_readme_path(entity, root), sys_name, topo,
            entity.annotations.get(BASE_URL_ENV_ANNOTATION), links.provides[name], links.consumes[name],
            tuple(sorted(links.depends_on[name])), tuple(sorted(links.consumed_by[name])),
        )
    return services, sys_services


def _index_apis(
    root: Path, apis_raw: dict[str, Entity], systems_raw: dict[str, Entity], links: _GraphLinks
) -> tuple[dict[str, ApiRecord], dict[str, list[str]]]:
    apis: dict[str, ApiRecord] = {}
    sys_apis: dict[str, list[str]] = {name: [] for name in systems_raw}
    for name, entity in apis_raw.items():
        sys_name = _canonical_ref_name(entity.spec.get("system"), "System")
        if sys_name in sys_apis:
            sys_apis[sys_name].append(name)
        apis[name] = ApiRecord(
            name, entity, _str_field(entity.spec, "type"), sys_name, links.api_provider.get(name),
            tuple(sorted(links.api_consumers.get(name, set()))), _safe_definition_path(entity, root),
        )
    return apis, sys_apis


def build_index(target: Catalog | Path | str) -> CatalogIndex:
    """Build a deterministic entity and dependency graph index over a catalog."""
    catalog = target if isinstance(target, Catalog) else load_catalog(target)
    domains = _first_by_name(catalog.by_kind("Domain"))
    systems_raw = _first_by_name(catalog.by_kind("System"))
    components = _first_by_name(catalog.by_kind("Component"))
    apis_raw = _first_by_name(catalog.by_kind("API"))
    links = _collect_graph_links(components, set(apis_raw))
    services, sys_services = _index_services(catalog.root, components, systems_raw, links)
    apis, sys_apis = _index_apis(catalog.root, apis_raw, systems_raw, links)
    systems = {
        name: SystemRecord(
            name, entity, _canonical_ref_name(entity.spec.get("domain"), "Domain"),
            _system_topology(entity), tuple(sorted(sys_services[name])), tuple(sorted(sys_apis[name])),
        )
        for name, entity in systems_raw.items()
    }
    return CatalogIndex(catalog.root, domains, systems, services, apis, links.edges)


def validate_catalog(target: Catalog | Path | str) -> list[CatalogIssue]:
    """Validate every document, `$text` file, reference, README, and env annotation."""
    catalog = target if isinstance(target, Catalog) else load_catalog(target)
    issues = list(catalog.load_issues)
    for entity in catalog.entities:
        issues.extend(validate_document(entity.raw, source=_rel_source(entity.source, catalog.root)))
    issues.extend(_check_duplicates(catalog))
    issues.extend(_check_references(catalog))
    issues.extend(_check_api_definitions(catalog))
    issues.extend(_check_components(catalog))
    return issues
