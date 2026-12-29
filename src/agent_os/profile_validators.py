#!/usr/bin/env python3
"""Fail-closed validation, secret-refusal, and audited tree-copy helpers for `profile`."""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path
from typing import Any

import yaml

from agent_os import _yaml_fast, audit_agent_surface, harness_adapters, paths, shell_safety

SAFE_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
ENV_PLACEHOLDER_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")
INLINE_AUTH_PLACEHOLDER_RE = re.compile(
    r"^(?:Bearer|Basic|Token)\s+\$\{[A-Za-z_][A-Za-z0-9_]*\}$", re.IGNORECASE
)
SENSITIVE_KEY_RE = re.compile(
    r"(?:token|secret|password|passwd|api[_-]?key|auth|credential|private[_-]?key)",
    re.IGNORECASE,
)
SAFE_BIN_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SKIP_COPY_NAMES = frozenset({"__pycache__", ".DS_Store", ".git"})
ALLOWED_TOP_KEYS = frozenset({
    "schema_version", "name", "description", "harnesses", "repo_guard",
    "companion_tools", "extra_skills", "extra_plugins", "mcp_servers",
})
URL_CRED_RE = re.compile(r"://[^/\s@]+:[^/\s@]+@|[?&](?:api[_-]?key|token|secret|password|key)=([^&\s]+)", re.I)


class ProfileError(ValueError):
    """Raised when a machine profile manifest is malformed or invalid."""


class ProfileSecurityError(ProfileError):
    """Raised when a profile violates secret-refusal or pre-copy security audits."""


def validate_mcp_env(server_name: str, env: Any) -> None:
    """Require every `mcp_servers[].env` value to be a `${ENV_VAR}` placeholder."""
    if env is None:
        return
    if not isinstance(env, dict):
        raise ProfileError(f"mcp_servers '{server_name}' field 'env' must be a mapping")
    for key, value in env.items():
        if not isinstance(key, str) or not ENV_VAR_NAME_RE.match(key):
            raise ProfileError(f"mcp_servers '{server_name}' has invalid env key '{key}'")
        if not isinstance(value, str) or not ENV_PLACEHOLDER_RE.match(value.strip()):
            raise ProfileSecurityError(
                f"mcp_servers '{server_name}' env '{key}' contains a literal value; "
                "only ${ENV_VAR} placeholders are allowed"
            )


def validate_mcp_headers(server_name: str, headers: Any) -> None:
    """Refuse literal credentials or secrets inside `mcp_servers[].headers`."""
    if headers is None:
        return
    if not isinstance(headers, dict):
        raise ProfileError(f"mcp_servers '{server_name}' field 'headers' must be a mapping")
    for key, value in headers.items():
        val_str = str(value).strip()
        if shell_safety.find_live_secret(val_str):
            raise ProfileSecurityError(f"mcp_servers '{server_name}' header '{key}' contains a live secret")
        if SENSITIVE_KEY_RE.search(str(key)):
            if not (ENV_PLACEHOLDER_RE.match(val_str) or INLINE_AUTH_PLACEHOLDER_RE.match(val_str)):
                raise ProfileSecurityError(
                    f"mcp_servers '{server_name}' sensitive header '{key}' must use a ${{ENV_VAR}} placeholder"
                )


def _validate_single_mcp_arg(server_name: str, arg: str, next_arg: str | None) -> None:
    """Check one MCP CLI argument (and optional following value) for literal secrets."""
    if shell_safety.find_live_secret(arg):
        raise ProfileSecurityError(f"mcp_servers '{server_name}' args contain a live secret")
    if "=" in arg:
        flag, val = arg.split("=", 1)
        if SENSITIVE_KEY_RE.search(flag) and not ENV_PLACEHOLDER_RE.match(val.strip()):
            raise ProfileSecurityError(
                f"mcp_servers '{server_name}' arg '{flag}' must use a ${{ENV_VAR}} placeholder"
            )
        return
    if arg.startswith("-") and SENSITIVE_KEY_RE.search(arg) and next_arg is not None:
        if not ENV_PLACEHOLDER_RE.match(next_arg.strip()):
            raise ProfileSecurityError(
                f"mcp_servers '{server_name}' flag '{arg}' must use a ${{ENV_VAR}} placeholder"
            )


def validate_mcp_args(server_name: str, args: Any) -> None:
    """Refuse literal secrets or sensitive flag values passed via `mcp_servers[].args`."""
    if args is None:
        return
    if not isinstance(args, list):
        raise ProfileError(f"mcp_servers '{server_name}' field 'args' must be a list")
    str_args = [str(item) for item in args]
    for idx, arg in enumerate(str_args):
        next_arg = str_args[idx + 1] if idx + 1 < len(str_args) else None
        _validate_single_mcp_arg(server_name, arg, next_arg)


def validate_required_env(server_name: str, raw_req: Any) -> list[str]:
    """Validate `required_env` variable names for one MCP server entry."""
    if raw_req is None:
        return []
    if not isinstance(raw_req, list):
        raise ProfileError(f"mcp_servers '{server_name}' required_env must be a list")
    valid_vars: list[str] = []
    for var in raw_req:
        var_name = str(var).strip()
        if not ENV_VAR_NAME_RE.match(var_name):
            raise ProfileError(f"mcp_servers '{server_name}' invalid required_env name '{var_name}'")
        valid_vars.append(var_name)
    return valid_vars


def validate_mcp_url_and_cmd(server_name: str, entry: dict[str, Any]) -> None:
    """Refuse literal secrets or embedded credentials in `mcp_servers[].url` or `command`."""
    for field in ("url", "command"):
        val = entry.get(field)
        if not isinstance(val, str) or not val.strip():
            continue
        if shell_safety.find_live_secret(val):
            raise ProfileSecurityError(f"mcp_servers '{server_name}' {field} contains a live secret")
        if field == "url" and (m := URL_CRED_RE.search(val)):
            qval = (m.group(1) or "").strip()
            if not qval or not ENV_PLACEHOLDER_RE.match(qval):
                raise ProfileSecurityError(f"mcp_servers '{server_name}' url embeds literal credentials")


def validate_single_mcp_server(entry: Any) -> dict[str, Any]:
    """Validate one `mcp_servers` entry and return its non-secret environment checklist."""
    if not isinstance(entry, dict) or not str(entry.get("name") or "").strip():
        raise ProfileError("each mcp_servers entry must be a mapping with a non-empty 'name'")
    name = str(entry["name"]).strip()
    validate_mcp_url_and_cmd(name, entry)
    validate_mcp_env(name, entry.get("env"))
    validate_mcp_headers(name, entry.get("headers"))
    validate_mcp_args(name, entry.get("args"))
    valid_vars = validate_required_env(name, entry.get("required_env"))
    present = [v for v in valid_vars if os.environ.get(v)]
    missing = [v for v in valid_vars if not os.environ.get(v)]
    return {"name": name, "required_env": valid_vars, "present_env": present, "missing_env": missing}


def validate_mcp_servers(raw_servers: Any) -> list[dict[str, Any]]:
    """Validate `mcp_servers` entries, refusing literal secrets and building env checklist."""
    if raw_servers is None:
        return []
    if not isinstance(raw_servers, list):
        raise ProfileError("'mcp_servers' must be a list")
    return [validate_single_mcp_server(entry) for entry in raw_servers]


def resolve_local_source(raw_source: str, manifest_dir: Path) -> Path:
    """Resolve a profile `source` path relative to `manifest_dir` (or user home)."""
    candidate = Path(raw_source).expanduser()
    return candidate.resolve() if candidate.is_absolute() else (manifest_dir / candidate).resolve()


def audit_external_source(kind: str, name: str, source_path: Path) -> dict[str, Any]:
    """Run fail-closed `audit_agent_surface` on an external skill or plugin directory."""
    report = audit_agent_surface.audit_surface_directory(source_path, include_mcp=True)
    if report["status"] != "PASS":
        first = report["findings"][0] if report["findings"] else {"category": "audit", "message": "failed"}
        raise ProfileSecurityError(
            f"blocked {kind} '{name}' from '{source_path}': failed security audit "
            f"({report['blocking_count']} blocking finding(s), first: [{first['category']}] {first['message']})"
        )
    return report


def _validate_single_extra_skill(
    entry: Any, manifest_dir: Path, default_harnesses: list[str]
) -> dict[str, Any]:
    """Validate and security-audit one `extra_skills` entry before copying."""
    if not isinstance(entry, dict):
        raise ProfileError("each extra_skills entry must be a mapping")
    name = str(entry.get("name") or "").strip()
    if not SAFE_NAME_RE.match(name):
        raise ProfileError(f"invalid extra_skills name '{name}' (must be kebab-case)")
    target_harnesses = [harness_adapters.get_adapter(str(h)).spec.name for h in (entry.get("harnesses") or default_harnesses)]
    raw_source = str(entry.get("source") or "").strip()
    if not raw_source:
        return {"name": name, "source": None, "harnesses": target_harnesses, "install_hint": entry.get("install_hint")}
    source_path = resolve_local_source(raw_source, manifest_dir)
    if not source_path.is_dir() or not (source_path / "SKILL.md").is_file():
        raise ProfileError(f"extra skill '{name}' source '{source_path}' must be a directory containing SKILL.md")
    audit = audit_external_source("extra_skill", name, source_path)
    return {
        "name": name,
        "source": source_path,
        "harnesses": target_harnesses,
        "files_audited": audit["files_scanned"],
    }


def validate_extra_skills(
    raw_skills: Any, manifest_dir: Path, default_harnesses: list[str]
) -> list[dict[str, Any]]:
    """Validate and security-audit all `extra_skills` before any file is copied."""
    if raw_skills is None:
        return []
    if not isinstance(raw_skills, list):
        raise ProfileError("'extra_skills' must be a list")
    return [_validate_single_extra_skill(entry, manifest_dir, default_harnesses) for entry in raw_skills]


def validate_extra_plugins(raw_plugins: Any, manifest_dir: Path) -> list[dict[str, Any]]:
    """Validate and security-audit all `extra_plugins` before any file is copied."""
    if raw_plugins is None:
        return []
    if not isinstance(raw_plugins, list):
        raise ProfileError("'extra_plugins' must be a list")
    validated: list[dict[str, Any]] = []
    for entry in raw_plugins:
        if not isinstance(entry, dict):
            raise ProfileError("each extra_plugins entry must be a mapping")
        name = str(entry.get("name") or "").strip()
        if not SAFE_NAME_RE.match(name) or name == "agent-os":
            raise ProfileError(f"invalid extra_plugins name '{name}' (must be kebab-case and not 'agent-os')")
        raw_source = str(entry.get("source") or "").strip()
        if not raw_source:
            validated.append({"name": name, "source": None, "install_hint": entry.get("install_hint")})
            continue
        source_path = resolve_local_source(raw_source, manifest_dir)
        if not source_path.is_dir() or not (source_path / "plugin.json").is_file():
            raise ProfileError(f"extra plugin '{name}' source '{source_path}' must contain plugin.json")
        audit = audit_external_source("extra_plugin", name, source_path)
        validated.append({"name": name, "source": source_path, "files_audited": audit["files_scanned"]})
    return validated


def check_companion_tools(raw_tools: Any) -> list[dict[str, Any]]:
    """Check presence of declared `companion_tools` executables on PATH."""
    if raw_tools is None:
        return []
    if not isinstance(raw_tools, list):
        raise ProfileError("'companion_tools' must be a list")
    results: list[dict[str, Any]] = []
    for entry in raw_tools:
        if not isinstance(entry, dict) or not str(entry.get("name") or "").strip():
            raise ProfileError("each companion_tools entry must be a mapping with 'name'")
        name = str(entry["name"]).strip()
        cmd = str(entry.get("check_command") or name).strip()
        if not SAFE_BIN_RE.match(cmd):
            raise ProfileError(f"companion tool '{name}' has unsafe check_command '{cmd}'")
        found = shutil.which(cmd)
        results.append(
            {
                "name": name,
                "command": cmd,
                "installed": bool(found),
                "path": found,
                "install_hint": entry.get("install_hint"),
            }
        )
    return results


def copy_audited_tree(source: Path, dest: Path, base_root: Path, *, dry_run: bool) -> int:
    """Copy regular non-symlink files from an audited directory safely inside `base_root`."""
    if not paths.is_within_root(dest, base_root):
        raise ProfileSecurityError(f"refused copy outside target root: '{dest}'")
    copied = 0
    for src_file in sorted(source.rglob("*")):
        if src_file.is_symlink() or not src_file.is_file():
            continue
        if any(part in SKIP_COPY_NAMES for part in src_file.parts):
            continue
        if src_file.name == ".env" or src_file.name.startswith(".env."):
            continue
        rel = src_file.relative_to(source)
        target = dest / rel
        if not paths.is_within_root(target, dest):
            raise ProfileSecurityError(f"refused path traversal target '{target}'")
        if not dry_run:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, target)
        copied += 1
    return copied


def load_profile_manifest(manifest_path: Path) -> dict[str, Any]:
    """Read, secret-scan, and parse a YAML machine profile manifest."""
    if not manifest_path.is_file():
        raise ProfileError(f"profile manifest not found: {manifest_path}")
    raw_text = manifest_path.read_text(encoding="utf-8")
    live_secret = shell_safety.find_live_secret(raw_text)
    if live_secret:
        raise ProfileSecurityError(
            f"profile manifest contains live secret material ({live_secret}); use ${{ENV_VAR}} placeholders only"
        )
    try:
        parsed = _yaml_fast.load_single(raw_text)
    except yaml.YAMLError as error:
        raise ProfileError(f"invalid YAML in '{manifest_path}': {error}") from error
    if not isinstance(parsed, dict):
        raise ProfileError("profile manifest root must be a YAML mapping")
    if unknown := sorted(set(parsed) - ALLOWED_TOP_KEYS):
        raise ProfileError(f"unknown top-level profile key(s): {', '.join(unknown)}")
    return parsed
