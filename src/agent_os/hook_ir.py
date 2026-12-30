#!/usr/bin/env python3
"""Stdlib-only compiled JSON Hook IR for Agent OS lifecycle hooks.

Compiles `.ai/policies/role-permissions.yaml` and constitutional human-only
boundaries into a deterministic, SHA-256-digest-pinned JSON artifact at
`.agents/hook-policy.json`. Lifecycle hooks read only this pre-compiled JSON
file using Python's standard library (zero PyYAML parsing on the hot path) and
fail closed if the file exists but fails schema or digest verification.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HOOK_IR_REL = ".agents/hook-policy.json"
SCHEMA_VERSION = 1


@dataclass(frozen=True)
class HookIrResult:
    """Result of loading `.agents/hook-policy.json` (absent, verified, or fail-closed error)."""

    roles: dict[str, dict[str, set[str]]] | None = None
    error: str | None = None


def _canonical_digest(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest over the policy payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_hook_ir(
    roles: list[dict[str, Any]],
    never_grantables: Iterable[str],
) -> dict[str, Any]:
    """Build a schema-versioned, digest-stamped Hook IR dictionary."""
    role_map: dict[str, dict[str, list[str]]] = {}
    for entry in roles:
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        can_list = sorted({str(item).strip() for item in (entry.get("can") or ()) if str(item).strip()})
        cannot_list = sorted({str(item).strip() for item in (entry.get("cannot") or ()) if str(item).strip()})
        role_map[name] = {"can": can_list, "cannot": cannot_list}

    body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "never_grantable": sorted({str(cap).strip() for cap in never_grantables if str(cap).strip()}),
        "roles": dict(sorted(role_map.items())),
    }
    return {**body, "digest": _canonical_digest(body)}


def render_hook_ir_json(
    roles: list[dict[str, Any]],
    never_grantables: Iterable[str],
) -> str:
    """Serialize compiled Hook IR into deterministic formatted JSON."""
    return json.dumps(build_hook_ir(roles, never_grantables), indent=2, sort_keys=True) + "\n"


def _is_str_list(value: Any) -> bool:
    """Return True if `value` is a list containing only strings."""
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _validate_envelope(data: Any) -> str | None:
    """Validate Hook IR top-level schema version, never_grantable list, and canonical SHA-256 digest."""
    if not isinstance(data, dict):
        return "schema_version mismatch"
    ver = data.get("schema_version")
    if isinstance(ver, bool) or ver != SCHEMA_VERSION:
        return "schema_version mismatch"
    expected_digest = data.get("digest")
    if not isinstance(expected_digest, str) or len(expected_digest) != 64:
        return "missing or malformed digest"
    body = {k: v for k, v in data.items() if k != "digest"}
    if _canonical_digest(body) != expected_digest:
        return "digest mismatch"
    if not _is_str_list(data.get("never_grantable")):
        return "invalid never_grantable list"
    return None if isinstance(data.get("roles"), dict) else "missing roles map"


def _parse_role_spec(role_name: str, spec: Any) -> dict[str, set[str]]:
    """Validate and convert one role capability spec, raising ValueError on corruption."""
    if not isinstance(spec, dict):
        raise ValueError(f"invalid role spec for '{role_name}'")
    can, cannot = spec.get("can"), spec.get("cannot")
    if not isinstance(can, list) or not isinstance(cannot, list):
        raise ValueError(f"invalid capabilities for '{role_name}'")
    if not all(isinstance(item, str) for item in can) or not all(isinstance(item, str) for item in cannot):
        raise ValueError(f"non-string capability for '{role_name}'")
    return {"can": set(can), "cannot": set(cannot)}


def _parse_verified_roles(data: Any) -> HookIrResult:
    """Validate schema version, SHA-256 digest, and role structure of Hook IR."""
    err = _validate_envelope(data)
    if err is not None:
        return HookIrResult(error=err)
    try:
        roles = {str(name): _parse_role_spec(str(name), spec) for name, spec in data["roles"].items()}
    except ValueError as exc:
        return HookIrResult(error=str(exc))
    return HookIrResult(roles=roles)


def load_hook_ir(repo_root: Path) -> HookIrResult:
    """Load and verify `.agents/hook-policy.json` if present (fail-closed on corruption or broken symlink)."""
    ir_path = repo_root / HOOK_IR_REL
    if not ir_path.exists() and not ir_path.is_symlink():
        return HookIrResult()
    if not ir_path.is_file():
        return HookIrResult(
            error=f"Blocked write: {HOOK_IR_REL} is not a regular file (broken symlink or directory). Run `agent-os compile`."
        )
    try:
        parsed = json.loads(ir_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return HookIrResult(
            error=(
                f"Blocked write: failed to read compiled {HOOK_IR_REL} ({exc}). "
                "Run `agent-os compile` to regenerate hook policy."
            )
        )
    result = _parse_verified_roles(parsed)
    if result.error is not None:
        return HookIrResult(
            error=(
                f"Blocked write: invalid or tampered compiled {HOOK_IR_REL} ({result.error}). "
                "Run `agent-os compile` to regenerate hook policy."
            )
        )
    return result
