"""Backstage-compatible service catalog loader, validator, and graph indexer (ADR-001).

Loads multi-document `catalog-info.yaml` descriptors (`Domain`, `System`,
`Component`, `API`, `Location`), follows `Location` file targets inside the
catalog root, resolves `$text` contract references, enforces structural and
cross-document rules with hand-coded checks (PyYAML + stdlib only), and builds
a structured graph index for downstream query, budget, and scaffold modules.
"""

from __future__ import annotations

import glob as globlib
import re
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agent_os import paths

API_VERSION = "backstage.io/v1alpha1"
SUPPORTED_KINDS: tuple[str, ...] = ("Domain", "System", "Component", "API", "Location")
API_TYPES: tuple[str, ...] = ("openapi", "asyncapi", "grpc", "graphql")
SUPPORTED_TOPOLOGIES: tuple[str, ...] = ("modular-monolith", "microservices")
DEFAULT_TOPOLOGY = "modular-monolith"
DEFAULT_CATALOG_FILE = "catalog-info.yaml"

TOPOLOGY_ANNOTATION = "agent-os.dev/topology"
BASE_URL_ENV_ANNOTATION = "agent-os.dev/base-url-env"

MAX_NAME_LENGTH = 63
NAME_PATTERN = re.compile(r"^[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)*$")
ENV_VAR_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]*$")
H2_HEADING_PATTERN = re.compile(r"^##\s+(.+?)\s*$", re.MULTILINE)

README_REQUIRED_SECTIONS: tuple[str, ...] = (
    "Purpose",
    "Owns data",
    "Provides",
    "Consumes",
    "Invariants",
    "Failure modes",
    "Run/Test",
)


class CatalogError(ValueError):
    """Raised when a service catalog cannot be located or dereferenced safely."""


@dataclass(frozen=True)
class CatalogIssue:
    """One validation or load diagnostic for a service catalog."""

    code: str
    message: str
    source: str
    entity: str | None = None
    severity: str = "error"

    def __str__(self) -> str:
        prefix = f"{self.source}: {self.severity} [{self.code}]"
        if self.entity:
            return f"{prefix} {self.entity}: {self.message}"
        return f"{prefix}: {self.message}"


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
        entity = self.get("API", api) if isinstance(api, str) else api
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
            return path.read_text(encoding="utf-8")
        if isinstance(entity.spec.get("definition"), str):
            return entity.spec["definition"]
        raise CatalogError(f"API '{entity.name}' has no readable definition")


def parse_entity_ref(raw_ref: str, *, default_kind: str) -> tuple[str, str]:
    """Parse `[kind:][namespace/]name` into `(lowercase_kind, name)`."""
    if ":" in raw_ref:
        kind_part, rest = raw_ref.split(":", 1)
    else:
        kind_part, rest = default_kind, raw_ref
    name_part = rest.split("/", 1)[1] if "/" in rest else rest
    return kind_part.lower(), name_part


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and len(value) >= 1


def _matches_pattern(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and "\n" not in value and pattern.fullmatch(value) is not None


def _entity_label(doc: dict[str, Any]) -> str | None:
    kind = doc.get("kind")
    meta = doc.get("metadata")
    name = meta.get("name") if isinstance(meta, dict) else None
    if isinstance(kind, str) and kind and isinstance(name, str) and name:
        return f"{kind.lower()}:{name}"
    return None


def _invalid(message: str, source: str, entity: str | None) -> CatalogIssue:
    return CatalogIssue("invalid-field", message, source, entity)


def _check_str_fields(
    mapping: dict[str, Any],
    keys: Sequence[str],
    *,
    required: bool,
    source: str,
    entity: str | None,
) -> list[CatalogIssue]:
    issues: list[CatalogIssue] = []
    for key in keys:
        if key not in mapping:
            if required:
                issues.append(_invalid(f"spec.{key} is required", source, entity))
            continue
        if not _is_nonempty_str(mapping[key]):
            issues.append(_invalid(f"spec.{key} must be a non-empty string", source, entity))
    return issues


def _check_ref_list(
    spec: dict[str, Any], key: str, source: str, entity: str | None
) -> list[CatalogIssue]:
    if key not in spec:
        return []
    val = spec[key]
    if not isinstance(val, list) or not all(_is_nonempty_str(item) for item in val):
        return [_invalid(f"spec.{key} must be a list of non-empty strings", source, entity)]
    return []


def _validate_annotations(
    annotations: Any, kind: Any, source: str, entity: str | None
) -> list[CatalogIssue]:
    if not isinstance(annotations, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in annotations.items()
    ):
        return [_invalid("metadata.annotations must map strings to strings", source, entity)]
    issues: list[CatalogIssue] = []
    if kind == "System" and TOPOLOGY_ANNOTATION in annotations:
        if annotations[TOPOLOGY_ANNOTATION] not in SUPPORTED_TOPOLOGIES:
            msg = f"{TOPOLOGY_ANNOTATION} must be one of {SUPPORTED_TOPOLOGIES}"
            issues.append(_invalid(msg, source, entity))
    if kind == "Component" and BASE_URL_ENV_ANNOTATION in annotations:
        if not _matches_pattern(annotations[BASE_URL_ENV_ANNOTATION], ENV_VAR_PATTERN):
            issues.append(_invalid(f"{BASE_URL_ENV_ANNOTATION} must be UPPER_SNAKE_CASE", source, entity))
    return issues


def _validate_metadata(metadata: Any, kind: Any, source: str, entity: str | None) -> list[CatalogIssue]:
    if not isinstance(metadata, dict):
        return [_invalid("metadata must be a mapping", source, entity)]
    issues: list[CatalogIssue] = []
    name = metadata.get("name")
    if not _matches_pattern(name, NAME_PATTERN) or len(name) > MAX_NAME_LENGTH:
        issues.append(_invalid("metadata.name must match entityName (<=63 chars)", source, entity))
    if "description" in metadata and not isinstance(metadata["description"], str):
        issues.append(_invalid("metadata.description must be a string", source, entity))
    if "annotations" in metadata:
        issues.extend(_validate_annotations(metadata["annotations"], kind, source, entity))
    return issues


def _validate_api_spec(spec: dict[str, Any], source: str, entity: str | None) -> list[CatalogIssue]:
    issues = _check_str_fields(spec, ("lifecycle", "owner"), required=True, source=source, entity=entity)
    issues.extend(_check_str_fields(spec, ("system",), required=False, source=source, entity=entity))
    if spec.get("type") not in API_TYPES:
        issues.append(_invalid(f"spec.type must be one of {API_TYPES}", source, entity))
    defn = spec.get("definition")
    is_text_ref = isinstance(defn, dict) and set(defn) == {"$text"} and _is_nonempty_str(defn["$text"])
    if not (_is_nonempty_str(defn) or is_text_ref):
        issues.append(_invalid("spec.definition must be a non-empty string or {$text: path}", source, entity))
    return issues


def _validate_location_spec(spec: dict[str, Any], source: str, entity: str | None) -> list[CatalogIssue]:
    issues: list[CatalogIssue] = []
    if "type" in spec and spec["type"] != "file":
        issues.append(_invalid("Location spec.type must be 'file'", source, entity))
    has_target, has_targets = "target" in spec, "targets" in spec
    if has_target == has_targets:
        issues.append(_invalid("Location spec requires exactly one of target or targets", source, entity))
    if has_target and not _is_nonempty_str(spec["target"]):
        issues.append(_invalid("Location spec.target must be a non-empty string", source, entity))
    if has_targets:
        targets = spec["targets"]
        if not isinstance(targets, list) or not targets or not all(_is_nonempty_str(t) for t in targets):
            issues.append(_invalid("Location spec.targets must be a non-empty list of strings", source, entity))
    return issues


def _validate_kind_spec(kind: str, spec: dict[str, Any], source: str, entity: str | None) -> list[CatalogIssue]:
    if kind == "Domain":
        return _check_str_fields(spec, ("owner",), required=True, source=source, entity=entity)
    if kind == "System":
        return (
            _check_str_fields(spec, ("owner",), required=True, source=source, entity=entity)
            + _check_str_fields(spec, ("domain",), required=False, source=source, entity=entity)
        )
    if kind == "Component":
        return (
            _check_str_fields(spec, ("type", "lifecycle", "owner"), required=True, source=source, entity=entity)
            + _check_str_fields(spec, ("system",), required=False, source=source, entity=entity)
            + _check_ref_list(spec, "providesApis", source, entity)
            + _check_ref_list(spec, "consumesApis", source, entity)
        )
    if kind == "API":
        return _validate_api_spec(spec, source, entity)
    return _validate_location_spec(spec, source, entity)


def validate_document(doc: Any, *, source: str = "<document>") -> list[CatalogIssue]:
    """Validate one parsed YAML catalog document against the Backstage schema subset."""
    if not isinstance(doc, dict):
        return [CatalogIssue("invalid-field", "catalog document must be a YAML mapping", source)]
    entity = _entity_label(doc)
    issues: list[CatalogIssue] = []
    if doc.get("apiVersion") != API_VERSION:
        issues.append(CatalogIssue("invalid-field", f"apiVersion must be '{API_VERSION}'", source, entity))
    kind = doc.get("kind")
    if not isinstance(kind, str) or kind not in SUPPORTED_KINDS:
        issues.append(CatalogIssue("invalid-field", f"kind must be one of {SUPPORTED_KINDS}", source, entity))
    issues.extend(_validate_metadata(doc.get("metadata"), kind, source, entity))
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        issues.append(CatalogIssue("invalid-field", "spec must be a mapping", source, entity))
    elif isinstance(kind, str) and kind in SUPPORTED_KINDS:
        issues.extend(_validate_kind_spec(kind, spec, source, entity))
    return issues


def _rel_source(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _resolve_inside_root(base_dir: Path, raw_ref: str, root: Path) -> Path | None:
    candidate = (base_dir / raw_ref).resolve()
    return candidate if paths.is_within_root(candidate, root) else None


def _location_targets(entity: Entity) -> list[str]:
    if entity.kind != "Location" or entity.spec.get("type", "file") != "file":
        return []
    if isinstance(entity.spec.get("target"), str) and entity.spec["target"]:
        return [entity.spec["target"]]
    targets = entity.spec.get("targets")
    if isinstance(targets, list):
        return [item for item in targets if isinstance(item, str) and item]
    return []


def _expand_location_target(
    base_dir: Path, target_ref: str, root: Path, source: str, entity_ref: str | None
) -> tuple[list[Path], list[CatalogIssue]]:
    if _resolve_inside_root(base_dir, target_ref, root) is None:
        return [], [CatalogIssue("path-outside-root", f"target '{target_ref}' escapes root", source, entity_ref)]
    if not globlib.has_magic(target_ref):
        resolved = (base_dir / target_ref).resolve()
        if resolved.is_file():
            return [resolved], []
        return [], [CatalogIssue("location-target-missing", f"target not found: '{target_ref}'", source, entity_ref)]
    found, issues = [], []
    for raw_match in sorted(globlib.glob(str(base_dir / target_ref), recursive=True)):
        resolved = Path(raw_match).resolve()
        if not paths.is_within_root(resolved, root):
            issues.append(CatalogIssue("path-outside-root", f"match '{raw_match}' escapes root", source, entity_ref))
        elif resolved.is_file():
            found.append(resolved)
    if not found and not issues:
        issues.append(CatalogIssue("location-target-missing", f"no files matched '{target_ref}'", source, entity_ref))
    return found, issues


def _parse_entity(doc: dict[str, Any], file_path: Path) -> Entity:
    kind = doc.get("kind") if isinstance(doc.get("kind"), str) else ""
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = meta.get("name") if isinstance(meta.get("name"), str) else ""
    raw_ann = meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}
    anns = {k: v for k, v in raw_ann.items() if isinstance(k, str) and isinstance(v, str)}
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    desc = meta.get("description") if isinstance(meta.get("description"), str) else ""
    ver = doc.get("apiVersion") if isinstance(doc.get("apiVersion"), str) else ""
    return Entity(kind, name, file_path, f"{kind.lower()}:{name}" if kind and name else "",
                  file_path.parent, ver, desc, anns, spec, doc)


def _resolve_entry_file(root_or_file: Path | str) -> tuple[Path, Path]:
    candidate = Path(root_or_file).resolve()
    if not candidate.is_dir() and candidate.suffix in (".yaml", ".yml"):
        root, entry = candidate.parent, candidate
    else:
        root, entry = candidate, candidate / DEFAULT_CATALOG_FILE
    if not entry.is_file() or not paths.is_within_root(entry, root):
        raise CatalogError(f"catalog root file not found: {entry}")
    return root, entry.resolve()


def _load_single_file(file_path: Path, root: Path) -> tuple[list[Entity], list[Path], list[CatalogIssue]]:
    rel = _rel_source(file_path, root)
    try:
        docs = list(yaml.safe_load_all(file_path.read_text(encoding="utf-8")))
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


def validate_catalog(target: Catalog | Path | str) -> list[CatalogIssue]:
    """Validate every document and catalog rule; return all issues."""
    catalog = target if isinstance(target, Catalog) else load_catalog(target)
    issues = list(catalog.load_issues)
    for entity in catalog.entities:
        issues.extend(validate_document(entity.raw, source=_rel_source(entity.source, catalog.root)))
    return issues
