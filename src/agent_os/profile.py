#!/usr/bin/env python3
"""Declarative Personal Machine Profile manager (`agent-os profile apply|export`).

Keeps public `agent-os` 100% universal while making personal harness selections,
companion tools, extra skills/plugins, and non-secret MCP environment checklists
1-command restorable on any fresh machine:

* `profile apply <manifest.yaml>`: hard-refuses literal secrets/tokens in
  `mcp_servers` (only `${ENV_VAR}` placeholders allowed), audits every external
  skill/plugin via `audit_agent_surface` BEFORE copying (fail-closed), and
  applies harness setup idempotently.
* `profile export`: inventories installed harnesses, non-core skill names, and
  companion plugin names/versions ONLY — strictly NEVER reading `mcp_config.json`,
  `settings.json`, credentials, or tokens.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from agent_os import (
    audit_agent_surface,
    companion_setup,
    compile_providers,
    harness_adapters,
    paths,
    resources,
    shell_safety,
)

PROFILE_SCHEMA_VERSION = 1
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

HARNESS_USER_SKILL_DIRS: dict[str, str] = {
    "antigravity": ".gemini/config/skills",
    "claude": ".claude/skills",
    "codex": ".codex/skills",
    "cursor": ".cursor/skills",
    "copilot": ".copilot/skills",
}


class ProfileError(ValueError):
    """Raised when a machine profile manifest is malformed or invalid."""


class ProfileSecurityError(ProfileError):
    """Raised when a profile violates secret-refusal or pre-copy security audits."""


def _validate_mcp_env(server_name: str, env: Any) -> None:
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


def _validate_mcp_headers(server_name: str, headers: Any) -> None:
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


def _validate_mcp_args(server_name: str, args: Any) -> None:
    """Refuse literal secrets or sensitive flag values passed via `mcp_servers[].args`."""
    if args is None:
        return
    if not isinstance(args, list):
        raise ProfileError(f"mcp_servers '{server_name}' field 'args' must be a list")
    str_args = [str(item) for item in args]
    for idx, arg in enumerate(str_args):
        next_arg = str_args[idx + 1] if idx + 1 < len(str_args) else None
        _validate_single_mcp_arg(server_name, arg, next_arg)


def _validate_required_env(server_name: str, raw_req: Any) -> list[str]:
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


_ALLOWED_TOP_KEYS = frozenset({"schema_version", "name", "description", "harnesses", "repo_guard", "companion_tools", "extra_skills", "extra_plugins", "mcp_servers"})
_URL_CRED_RE = re.compile(r"://[^/\s@]+:[^/\s@]+@|[?&](?:api[_-]?key|token|secret|password|key)=([^&\s]+)", re.I)


def _validate_mcp_url_and_cmd(server_name: str, entry: dict[str, Any]) -> None:
    for field in ("url", "command"):
        val = entry.get(field)
        if not isinstance(val, str) or not val.strip():
            continue
        if shell_safety.find_live_secret(val):
            raise ProfileSecurityError(f"mcp_servers '{server_name}' {field} contains a live secret")
        if field == "url" and (m := _URL_CRED_RE.search(val)):
            qval = (m.group(1) or "").strip()
            if not qval or not ENV_PLACEHOLDER_RE.match(qval):
                raise ProfileSecurityError(f"mcp_servers '{server_name}' url embeds literal credentials")


def _validate_single_mcp_server(entry: Any) -> dict[str, Any]:
    """Validate one `mcp_servers` entry and return its non-secret environment checklist."""
    if not isinstance(entry, dict) or not str(entry.get("name") or "").strip():
        raise ProfileError("each mcp_servers entry must be a mapping with a non-empty 'name'")
    name = str(entry["name"]).strip()
    _validate_mcp_url_and_cmd(name, entry)
    _validate_mcp_env(name, entry.get("env"))
    _validate_mcp_headers(name, entry.get("headers"))
    _validate_mcp_args(name, entry.get("args"))
    valid_vars = _validate_required_env(name, entry.get("required_env"))
    present = [v for v in valid_vars if os.environ.get(v)]
    missing = [v for v in valid_vars if not os.environ.get(v)]
    return {"name": name, "required_env": valid_vars, "present_env": present, "missing_env": missing}


def _validate_mcp_servers(raw_servers: Any) -> list[dict[str, Any]]:
    """Validate `mcp_servers` entries, refusing literal secrets and building env checklist."""
    if raw_servers is None:
        return []
    if not isinstance(raw_servers, list):
        raise ProfileError("'mcp_servers' must be a list")
    return [_validate_single_mcp_server(entry) for entry in raw_servers]


def _resolve_local_source(raw_source: str, manifest_dir: Path) -> Path:
    """Resolve a profile `source` path relative to `manifest_dir` (or user home)."""
    candidate = Path(raw_source).expanduser()
    return candidate.resolve() if candidate.is_absolute() else (manifest_dir / candidate).resolve()


def _audit_external_source(kind: str, name: str, source_path: Path) -> dict[str, Any]:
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
    source_path = _resolve_local_source(raw_source, manifest_dir)
    if not source_path.is_dir() or not (source_path / "SKILL.md").is_file():
        raise ProfileError(f"extra skill '{name}' source '{source_path}' must be a directory containing SKILL.md")
    audit = _audit_external_source("extra_skill", name, source_path)
    return {
        "name": name,
        "source": source_path,
        "harnesses": target_harnesses,
        "files_audited": audit["files_scanned"],
    }


def _validate_extra_skills(
    raw_skills: Any, manifest_dir: Path, default_harnesses: list[str]
) -> list[dict[str, Any]]:
    """Validate and security-audit all `extra_skills` before any file is copied."""
    if raw_skills is None:
        return []
    if not isinstance(raw_skills, list):
        raise ProfileError("'extra_skills' must be a list")
    return [_validate_single_extra_skill(entry, manifest_dir, default_harnesses) for entry in raw_skills]


def _validate_extra_plugins(raw_plugins: Any, manifest_dir: Path) -> list[dict[str, Any]]:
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
        source_path = _resolve_local_source(raw_source, manifest_dir)
        if not source_path.is_dir() or not (source_path / "plugin.json").is_file():
            raise ProfileError(f"extra plugin '{name}' source '{source_path}' must contain plugin.json")
        audit = _audit_external_source("extra_plugin", name, source_path)
        validated.append({"name": name, "source": source_path, "files_audited": audit["files_scanned"]})
    return validated


def _check_companion_tools(raw_tools: Any) -> list[dict[str, Any]]:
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


def _copy_audited_tree(source: Path, dest: Path, base_root: Path, *, dry_run: bool) -> int:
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


def _load_profile_manifest(manifest_path: Path) -> dict[str, Any]:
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
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as error:
        raise ProfileError(f"invalid YAML in '{manifest_path}': {error}") from error
    if not isinstance(parsed, dict):
        raise ProfileError("profile manifest root must be a YAML mapping")
    if unknown := sorted(set(parsed) - _ALLOWED_TOP_KEYS):
        raise ProfileError(f"unknown top-level profile key(s): {', '.join(unknown)}")
    return parsed


def _install_validated_skills(
    validated_skills: list[dict[str, Any]], resolved_home: Path, *, dry_run: bool
) -> list[dict[str, Any]]:
    """Copy audited extra skills into their target harness skill directories."""
    results: list[dict[str, Any]] = []
    for item in validated_skills:
        if item["source"] is None:
            results.append({"name": item["name"], "status": "manual_hint", "install_hint": item.get("install_hint")})
            continue
        destinations: list[str] = []
        for h_name in item["harnesses"]:
            rel_dir = HARNESS_USER_SKILL_DIRS.get(h_name)
            if not rel_dir:
                continue
            base_root = resolved_home / rel_dir
            dest = base_root / item["name"]
            _copy_audited_tree(item["source"], dest, base_root, dry_run=dry_run)
            destinations.append(str(dest))
        results.append(
            {
                "name": item["name"],
                "status": "planned" if dry_run else "installed",
                "files_audited": item["files_audited"],
                "destinations": destinations,
            }
        )
    return results


def _install_validated_plugins(
    validated_plugins: list[dict[str, Any]], resolved_home: Path, *, dry_run: bool
) -> list[dict[str, Any]]:
    """Copy audited extra plugins into `<home>/.gemini/config/plugins/<name>`."""
    plugins_root = resolved_home / ".gemini" / "config" / "plugins"
    results: list[dict[str, Any]] = []
    for item in validated_plugins:
        if item["source"] is None:
            results.append({"name": item["name"], "status": "manual_hint", "install_hint": item.get("install_hint")})
            continue
        dest = plugins_root / item["name"]
        _copy_audited_tree(item["source"], dest, plugins_root, dry_run=dry_run)
        results.append(
            {
                "name": item["name"],
                "status": "planned" if dry_run else "installed",
                "files_audited": item["files_audited"],
                "destination": str(dest),
            }
        )
    return results


def _resolve_profile_harnesses(
    data: dict[str, Any], resolved_home: Path, harnesses_override: Sequence[str] | None
) -> list[str]:
    """Resolve and validate target harnesses from CLI override, manifest, or detection."""
    if harnesses_override is not None:
        return [harness_adapters.get_adapter(str(h)).spec.name for h in harnesses_override]
    raw_harnesses = data.get("harnesses")
    if raw_harnesses is None:
        return harness_adapters.detect_harnesses(resolved_home)
    if not isinstance(raw_harnesses, list):
        raise ProfileError("'harnesses' must be a list of harness names")
    return [harness_adapters.get_adapter(str(h)).spec.name for h in raw_harnesses]


def apply_profile(
    manifest_path: Path | str,
    *,
    home: Path | str | None = None,
    dry_run: bool = False,
    harnesses_override: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Validate, security-audit, and apply a declarative machine profile under `home`."""
    resolved_manifest = Path(manifest_path).expanduser().resolve()
    resolved_home = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
    data = _load_profile_manifest(resolved_manifest)
    harnesses = _resolve_profile_harnesses(data, resolved_home, harnesses_override)

    # Fail-closed validation & security audit of ALL sections before writing anything.
    mcp_checklist = _validate_mcp_servers(data.get("mcp_servers"))
    companion_tools = _check_companion_tools(data.get("companion_tools"))
    validated_skills = _validate_extra_skills(data.get("extra_skills"), resolved_manifest.parent, harnesses)
    validated_plugins = _validate_extra_plugins(data.get("extra_plugins"), resolved_manifest.parent)
    try:
        rg_cfg = companion_setup.validate_repo_guard_profile_config(
            data.get("repo_guard"), harnesses, require_existing_local=(not dry_run)
        )
    except companion_setup.CompanionSetupError as error:
        raise ProfileError(str(error)) from error

    bundle = harness_adapters.build_user_bundle() if harnesses else None
    harness_results = [
        harness_adapters.get_adapter(name).install_user(resolved_home, dry_run=dry_run, bundle=bundle)
        for name in harnesses
    ]
    return {
        "status": "OK",
        "dry_run": dry_run,
        "manifest": str(resolved_manifest),
        "home": str(resolved_home),
        "harnesses": harnesses,
        "harness_results": harness_results,
        "companion_tools": companion_tools,
        "repo_guard": companion_setup.apply_profile_repo_guard(rg_cfg, harnesses, resolved_home, dry_run=dry_run),
        "extra_skills": _install_validated_skills(validated_skills, resolved_home, dry_run=dry_run),
        "extra_plugins": _install_validated_plugins(validated_plugins, resolved_home, dry_run=dry_run),
        "mcp_servers": mcp_checklist,
    }


def _core_bundled_skill_names() -> set[str]:
    """Return the set of canonical workflow skill names shipped by Agent OS."""
    with resources.bundled_ai_root() as ai_root:
        return {wf["name"] for wf in compile_providers.load_workflows(ai_root)}


def _scan_non_secret_skills(home: Path, core_skills: set[str]) -> list[dict[str, Any]]:
    """Inventory non-core user skill directory names ONLY across known harnesses."""
    found: dict[str, list[str]] = {}
    for harness_name, rel_dir in HARNESS_USER_SKILL_DIRS.items():
        skills_dir = home / rel_dir
        if not skills_dir.is_dir():
            continue
        for skill_md in sorted(skills_dir.glob("*/SKILL.md")):
            skill_name = skill_md.parent.name
            if skill_name in core_skills or not SAFE_NAME_RE.match(skill_name):
                continue
            found.setdefault(skill_name, []).append(harness_name)
    return [
        {
            "name": name,
            "harnesses": sorted(set(harnesses)),
            "install_hint": f"Set source: /path/to/your-skills/{name}",
        }
        for name, harnesses in sorted(found.items())
    ]


def _scan_non_secret_plugins(home: Path) -> list[dict[str, Any]]:
    """Inventory companion Antigravity plugin names/versions ONLY (never secrets/MCP)."""
    plugins_dir = home / ".gemini" / "config" / "plugins"
    if not plugins_dir.is_dir():
        return []
    plugins: list[dict[str, Any]] = []
    for manifest in sorted(plugins_dir.glob("*/plugin.json")):
        folder = manifest.parent.name
        if folder == "agent-os" or not SAFE_NAME_RE.match(folder):
            continue
        version = ""
        try:
            parsed = json.loads(manifest.read_text(encoding="utf-8"))
            if isinstance(parsed, dict) and isinstance(parsed.get("version"), str):
                ver_candidate = parsed["version"].strip()
                if not shell_safety.find_live_secret(ver_candidate):
                    version = ver_candidate
        except (OSError, json.JSONDecodeError):
            version = ""
        entry: dict[str, Any] = {
            "name": folder,
            "install_hint": f"Set source: /path/to/your-plugins/{folder}",
        }
        if version:
            entry["version"] = version
        plugins.append(entry)
    return plugins


def export_profile(home: Path | str | None = None, output: Path | str | None = None) -> str:
    """Export non-secret harness, skill-name, and plugin-name inventory to starter YAML."""
    resolved_home = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
    core_skills = _core_bundled_skill_names()
    harnesses = harness_adapters.detect_harnesses(resolved_home)
    companion_tools = [
        {
            "name": tool,
            "check_command": tool,
            "install_hint": hint,
        }
        for tool, hint in (
            ("repo-guard", "Install repo-guard for static quality/security gates"),
            ("agy", "Install Antigravity CLI"),
        )
        if shutil.which(tool)
    ]
    payload: dict[str, Any] = {
        "schema_version": PROFILE_SCHEMA_VERSION,
        "name": "my-machine-profile",
        "harnesses": harnesses,
        "repo_guard": companion_setup.inspect_repo_guard_export_state(resolved_home),
        "companion_tools": companion_tools,
        "extra_skills": _scan_non_secret_skills(resolved_home, core_skills),
        "extra_plugins": _scan_non_secret_plugins(resolved_home),
        "mcp_servers": [],
    }
    header = (
        "# Agent OS Machine Profile (exported metadata only — ZERO secrets, tokens, or MCP credentials)\n"
        "# Add non-secret MCP templates under `mcp_servers` using ${ENV_VAR} placeholders only.\n"
    )
    rendered = header + yaml.safe_dump(payload, sort_keys=False, allow_unicode=False)
    if shell_safety.find_live_secret(rendered):
        raise ProfileSecurityError("export aborted: unexpected secret pattern in generated metadata")
    if output is not None:
        out_path = Path(output).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    return rendered


def format_apply_report(report: dict[str, Any]) -> str:
    """Render concise human-readable summary of a `profile apply` execution."""
    prefix = "[DRY-RUN] " if report["dry_run"] else ""
    lines = [
        f"{prefix}Agent OS profile applied from {report['manifest']} -> {report['home']}",
        f"  Harnesses: {', '.join(report['harnesses']) or 'none'}",
        f"  Extra skills: {len(report['extra_skills'])} | Extra plugins: {len(report['extra_plugins'])}",
    ]
    for tool in report["companion_tools"]:
        state = "OK" if tool["installed"] else f"MISSING ({tool.get('install_hint') or 'install manually'})"
        lines.append(f"  Companion tool `{tool['name']}`: {state}")
    if isinstance(report.get("repo_guard"), dict):
        lines.append(companion_setup.format_companion_report(report["repo_guard"]))
    for srv in report["mcp_servers"]:
        missing = ", ".join(srv["missing_env"]) if srv["missing_env"] else "all required env vars set"
        lines.append(f"  MCP `{srv['name']}` env checklist: {missing}")
    return "\n".join(lines)


def build_profile_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for `agent-os profile apply|export`."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)

    apply_p = sub.add_parser("apply", help="Apply a declarative machine-profile.yaml")
    apply_p.add_argument("manifest", type=Path, help="path to machine-profile.yaml")
    apply_p.add_argument("--home", type=Path, default=None, help="override user home directory")
    apply_p.add_argument("--dry-run", action="store_true", help="audit and preview without writing files")
    apply_p.add_argument("--json", action="store_true", dest="as_json", help="emit JSON report")

    export_p = sub.add_parser("export", help="Export non-secret harness, skill, and plugin names")
    export_p.add_argument("--home", type=Path, default=None, help="override user home directory")
    export_p.add_argument("--output", "-o", type=Path, default=None, help="write YAML output to file")
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os profile`."""
    options = build_profile_parser().parse_args(list(arguments) if arguments is not None else None)
    try:
        if options.action == "apply":
            report = apply_profile(options.manifest, home=options.home, dry_run=options.dry_run)
            if options.as_json:
                print(json.dumps(report, indent=2))
            else:
                print(format_apply_report(report))
            return 0
        rendered = export_profile(home=options.home, output=options.output)
        if options.output is not None:
            print(f"OK: exported non-secret machine profile to {options.output}")
        else:
            sys.stdout.write(rendered)
        return 0
    except (OSError, ProfileError, companion_setup.CompanionSetupError, harness_adapters.AdapterError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
