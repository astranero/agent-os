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
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from agent_os import (
    companion_setup,
    compile_providers,
    harness_adapters,
    profile_validators,
    resources,
    shell_safety,
)
from agent_os.profile_validators import (
    ENV_PLACEHOLDER_RE,
    ENV_VAR_NAME_RE,
    INLINE_AUTH_PLACEHOLDER_RE,
    ProfileError,
    ProfileSecurityError,
    SAFE_BIN_RE,
    SAFE_NAME_RE,
    SENSITIVE_KEY_RE,
    SKIP_COPY_NAMES,
)

PROFILE_SCHEMA_VERSION = 1

HARNESS_USER_SKILL_DIRS: dict[str, str] = {
    "antigravity": ".gemini/config/skills",
    "claude": ".claude/skills",
    "codex": ".codex/skills",
    "cursor": ".cursor/skills",
    "copilot": ".copilot/skills",
}

# Backwards-compatible aliases for callers importing validation helpers from `profile`.
_validate_mcp_env = profile_validators.validate_mcp_env
_validate_mcp_headers = profile_validators.validate_mcp_headers
_validate_mcp_args = profile_validators.validate_mcp_args
_validate_required_env = profile_validators.validate_required_env
_validate_mcp_url_and_cmd = profile_validators.validate_mcp_url_and_cmd
_validate_single_mcp_server = profile_validators.validate_single_mcp_server
_validate_mcp_servers = profile_validators.validate_mcp_servers
_validate_extra_skills = profile_validators.validate_extra_skills
_validate_extra_plugins = profile_validators.validate_extra_plugins
_check_companion_tools = profile_validators.check_companion_tools
_copy_audited_tree = profile_validators.copy_audited_tree
_load_profile_manifest = profile_validators.load_profile_manifest

__all__ = [
    "ENV_PLACEHOLDER_RE",
    "ENV_VAR_NAME_RE",
    "HARNESS_USER_SKILL_DIRS",
    "INLINE_AUTH_PLACEHOLDER_RE",
    "PROFILE_SCHEMA_VERSION",
    "ProfileError",
    "ProfileSecurityError",
    "SAFE_BIN_RE",
    "SAFE_NAME_RE",
    "SENSITIVE_KEY_RE",
    "SKIP_COPY_NAMES",
    "apply_profile",
    "build_profile_parser",
    "export_profile",
    "format_apply_report",
    "main",
]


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
            profile_validators.copy_audited_tree(item["source"], dest, base_root, dry_run=dry_run)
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
        profile_validators.copy_audited_tree(item["source"], dest, plugins_root, dry_run=dry_run)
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
    data = profile_validators.load_profile_manifest(resolved_manifest)
    harnesses = _resolve_profile_harnesses(data, resolved_home, harnesses_override)

    # Fail-closed validation & security audit of ALL sections before writing anything.
    mcp_checklist = profile_validators.validate_mcp_servers(data.get("mcp_servers"))
    companion_tools = profile_validators.check_companion_tools(data.get("companion_tools"))
    validated_skills = profile_validators.validate_extra_skills(data.get("extra_skills"), resolved_manifest.parent, harnesses)
    validated_plugins = profile_validators.validate_extra_plugins(data.get("extra_plugins"), resolved_manifest.parent)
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
