"""Stateless Backstage service-catalog schema constants and document validator (ADR-001).

Enforces the structural rules of `.ai/policies/service-catalog.schema.json`
using stdlib only so PyYAML remains the sole runtime dependency of `agent-os`.
Cross-document, `$text`, README, and graph checks live in `service_catalog.py`.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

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
H2_HEADING_PATTERN = re.compile(r"^##[ \t]+(.+?)[ \t]*$", re.MULTILINE)
_ATX_CLOSING_HASH_RE = re.compile(r"[ \t]+#+$")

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


def parse_entity_ref(raw_ref: str, *, default_kind: str) -> tuple[str, str]:
    """Parse `[kind:][default/]name` into `(lowercase_kind, name)`.

    Preserves non-default or empty namespaces (e.g. `other/foo`, `/foo`) in the
    returned name so cross-namespace and malformed refs never silently match
    `default`-namespace entities.
    """
    if ":" in raw_ref:
        kind_part, rest = raw_ref.split(":", 1)
    else:
        kind_part, rest = default_kind, raw_ref
    if "/" in rest:
        ns_part, tail = rest.split("/", 1)
        name_part = tail if ns_part.lower() == "default" else rest
    else:
        name_part = rest
    return kind_part.lower(), name_part


def _next_fence_state(line: str, fence_char: str, fence_len: int) -> tuple[str, int, bool]:
    """Track CommonMark fenced code blocks; return `(char, len, skip_line)`."""
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3:
        return fence_char, fence_len, bool(fence_char)
    if fence_char:
        closes = stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char + " \t") == ""
        return ("", 0, True) if closes else (fence_char, fence_len, True)
    if stripped.startswith(("```", "~~~")):
        ch = stripped[0]
        run = len(stripped) - len(stripped.lstrip(ch))
        if ch == "~" or "`" not in stripped[run:]:
            return ch, run, True
    return "", 0, False


def extract_h2_headings(text: str) -> set[str]:
    """Extract level-2 ATX heading texts outside fenced code blocks."""
    headings: set[str] = set()
    fence_char, fence_len = "", 0
    for line in text.splitlines():
        fence_char, fence_len, skip = _next_fence_state(line, fence_char, fence_len)
        if skip:
            continue
        match = H2_HEADING_PATTERN.match(line)
        if match:
            headings.add(_ATX_CLOSING_HASH_RE.sub("", match.group(1)).strip(" \t"))
    return headings


def is_nonempty_str(value: Any) -> bool:
    """Return True when `value` is a non-empty string."""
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
        if not is_nonempty_str(mapping[key]):
            issues.append(_invalid(f"spec.{key} must be a non-empty string", source, entity))
    return issues


def _check_ref_list(
    spec: dict[str, Any], key: str, source: str, entity: str | None
) -> list[CatalogIssue]:
    if key not in spec:
        return []
    val = spec[key]
    if not isinstance(val, list) or not all(is_nonempty_str(item) for item in val):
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
    is_text_ref = isinstance(defn, dict) and set(defn) == {"$text"} and is_nonempty_str(defn["$text"])
    if not (is_nonempty_str(defn) or is_text_ref):
        issues.append(_invalid("spec.definition must be a non-empty string or {$text: path}", source, entity))
    return issues


def _validate_location_spec(spec: dict[str, Any], source: str, entity: str | None) -> list[CatalogIssue]:
    issues: list[CatalogIssue] = []
    if "type" in spec and spec["type"] != "file":
        issues.append(_invalid("Location spec.type must be 'file'", source, entity))
    has_target, has_targets = "target" in spec, "targets" in spec
    if has_target == has_targets:
        issues.append(_invalid("Location spec requires exactly one of target or targets", source, entity))
    if has_target and not is_nonempty_str(spec["target"]):
        issues.append(_invalid("Location spec.target must be a non-empty string", source, entity))
    if has_targets:
        targets = spec["targets"]
        if not isinstance(targets, list) or not targets or not all(is_nonempty_str(t) for t in targets):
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
        issues.append(_invalid(f"apiVersion must be '{API_VERSION}'", source, entity))
    kind = doc.get("kind")
    if not isinstance(kind, str) or kind not in SUPPORTED_KINDS:
        issues.append(_invalid(f"kind must be one of {SUPPORTED_KINDS}", source, entity))
    issues.extend(_validate_metadata(doc.get("metadata"), kind, source, entity))
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        issues.append(_invalid("spec must be a mapping", source, entity))
    elif isinstance(kind, str) and kind in SUPPORTED_KINDS:
        issues.extend(_validate_kind_spec(kind, spec, source, entity))
    return issues
