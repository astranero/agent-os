#!/usr/bin/env python3
"""Extensible Harness Adapter Registry for Agent OS global and repo-level setup.

Supports Antigravity, Claude Code, Codex CLI, Cursor, Gemini CLI, and GitHub
Copilot through a declarative `HarnessSpec` registry:

* `detect(home)` auto-detects installed harnesses under `home`
* `install_user(home, dry_run=False)` non-destructively merges hooks (atomic
  write + `.bak` backup, never touching credentials/MCP secrets), syncs skills,
  role agents, and marker-delimited global rules idempotently
* `install_repo(root, dry_run=False)` compiles harness-specific repo artifacts
* `verify_hook(home)` delegates to `agent_os.hook_probe` to prove fail-closed
  enforcement in each harness's native stdin JSON protocol
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_os import (
    __version__,
    compile_providers,
    harness_templates,
    hook_probe,
    plugin_agents,
    plugin_bundle,
    resources,
)
from agent_os import validate_constitution as constitution

HARNESS_ORDER: tuple[str, ...] = ("antigravity", "claude", "codex", "cursor", "gemini", "copilot")
USER_HOOK_REL = Path(".agent-os") / "hooks" / "run_hook.py"


class AdapterError(ValueError):
    """Raised when harness detection, config merging, or installation fails safely."""


@dataclass(frozen=True)
class UserBundle:
    """Compiled workspace-agnostic rules, skills, role agents, and Antigravity plugin files."""

    global_rules_md: str
    managed_global_block: str
    skills: dict[str, str]
    agents: dict[str, str]
    plugin_files: dict[str, str]


@dataclass(frozen=True)
class HarnessSpec:
    """Declarative specification for one supported AI coding harness."""

    name: str
    display_name: str
    detect_rel: str
    repo_targets: tuple[str, ...]
    hook_format: str | None
    hook_config_rel: str | None
    hook_event_key: str | None
    skills_rel: str | None
    agents_rel: str | None
    rules_rel: str | None
    is_plugin: bool = False
    detect_binary: str | None = None


def build_user_bundle(ai_root: Path | None = None) -> UserBundle:
    """Compile global rules, skills, role agents, and plugin files from `.ai/` or wheel data."""
    if ai_root is not None:
        return _compile_user_bundle(Path(ai_root))
    with resources.bundled_ai_root() as packaged_ai:
        return _compile_user_bundle(packaged_ai)


def _compile_user_bundle(ai_root: Path) -> UserBundle:
    """Build a `UserBundle` from a resolved `.ai/` directory."""
    _, roles = compile_providers.load_roles(ai_root)
    workflows = compile_providers.load_workflows(ai_root)
    global_rules = plugin_bundle.render_global_rules_md(
        __version__, constitution.NEVER_GRANTABLE_CAPABILITIES, workflows
    )
    managed_block = (
        f"{harness_templates.AGENTS_START_MARKER}\n"
        f"{global_rules.strip()}\n"
        f"{harness_templates.AGENTS_END_MARKER}"
    )
    skills = {wf["name"]: compile_providers.render_skill_md(wf) for wf in workflows}
    agents = {role["name"]: compile_providers.render_github_agent(role) for role in roles}
    for rel, content in plugin_agents.render_claude_agent_files(ai_root).items():
        agents[Path(rel).stem] = content
    raw_plugin = plugin_bundle.render_plugin_files(global_rules, skills, compile_providers.TOOL_MATCHER)
    raw_plugin.update(plugin_agents.render_agent_files(ai_root))
    prefix = f"{plugin_bundle.PLUGIN_PREFIX}/"
    plugin_files = {
        rel[len(prefix) :]: content for rel, content in raw_plugin.items() if rel.startswith(prefix)
    }
    return UserBundle(
        global_rules_md=global_rules,
        managed_global_block=managed_block,
        skills=skills,
        agents=agents,
        plugin_files=plugin_files,
    )


def _replace_file_atomically(path: Path, content: str) -> None:
    """Atomically write `content` to `path` via a sibling tempfile and `os.replace`."""
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_name, path)
    except OSError:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _atomic_write_text(
    path: Path,
    content: str,
    *,
    dry_run: bool,
    backup_existing: bool = False,
) -> dict[str, Any]:
    """Write UTF-8 text atomically with optional `.bak` backup and full idempotency."""
    existed = path.is_file()
    if existed and path.read_text(encoding="utf-8") == content:
        return {"path": str(path), "action": "unchanged", "backup": None}

    action = "update" if existed else "create"
    backup_path = path.with_name(path.name + ".bak") if (existed and backup_existing) else None
    backup_str = str(backup_path) if backup_path else None
    if dry_run:
        return {"path": str(path), "action": action, "backup": backup_str}

    path.parent.mkdir(parents=True, exist_ok=True)
    if backup_path is not None:
        shutil.copy2(path, backup_path)
    _replace_file_atomically(path, content)
    return {"path": str(path), "action": action, "backup": backup_str}


def _user_hook_prefix(home: Path) -> str:
    """Return the quoted command prefix invoking the standalone user hook launcher."""
    return f"PYTHONDONTWRITEBYTECODE=1 python3 {shlex.quote(str(home / USER_HOOK_REL))}"


def _is_managed_hook_entry(entry: Any) -> bool:
    """Return True if a hook list item is owned by Agent OS."""
    if not isinstance(entry, dict):
        return False
    if hook_probe.is_managed_command(entry.get("command")) or str(entry.get("name") or "").startswith("agent-os-"):
        return True
    nested = entry.get("hooks")
    return isinstance(nested, list) and any(
        isinstance(item, dict)
        and (hook_probe.is_managed_command(item.get("command")) or str(item.get("name") or "").startswith("agent-os-"))
        for item in nested
    )


def _merge_hook_event_list(existing_items: Any, desired_items: list[dict[str, Any]]) -> list[Any]:
    """Preserve non-Agent-OS hooks and replace or append Agent OS entries idempotently."""
    items = list(existing_items) if isinstance(existing_items, list) else []
    preserved: list[Any] = []
    inserted = False
    for item in items:
        if _is_managed_hook_entry(item):
            if not inserted:
                preserved.extend(desired_items)
                inserted = True
            continue
        preserved.append(item)
    if not inserted:
        preserved.extend(desired_items)
    return preserved


def merge_hooks_json_file(
    path: Path, desired_payload: dict[str, Any], *, dry_run: bool = False
) -> dict[str, Any]:
    """Non-destructively merge Agent OS hooks into an existing JSON config with `.bak` backup."""
    existing_data: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise AdapterError(f"cannot parse existing JSON config '{path}': {error}") from error
        if not isinstance(loaded, dict):
            raise AdapterError(f"existing JSON config '{path}' must be a JSON object")
        existing_data = loaded

    merged = dict(existing_data)
    if "version" in desired_payload and "version" not in merged:
        merged["version"] = desired_payload["version"]

    raw_hooks = merged.get("hooks")
    if raw_hooks is not None and not isinstance(raw_hooks, dict):
        raise AdapterError(f"existing JSON config '{path}' has non-object 'hooks' field")
    merged_hooks: dict[str, Any] = dict(raw_hooks or {})
    for event_name, desired_entries in (desired_payload.get("hooks") or {}).items():
        merged_hooks[event_name] = _merge_hook_event_list(merged_hooks.get(event_name), list(desired_entries))
    merged["hooks"] = merged_hooks

    rendered = json.dumps(merged, indent=2) + "\n"
    return _atomic_write_text(path, rendered, dry_run=dry_run, backup_existing=True)


def sync_managed_markdown(
    path: Path, managed_block: str, *, dry_run: bool = False
) -> dict[str, Any]:
    """Inject or update the marker-delimited Agent OS block inside a user Markdown file."""
    existing = path.read_text(encoding="utf-8") if path.is_file() else ""
    try:
        updated = harness_templates.inject_agents_managed_block(existing, managed_block)
    except harness_templates.MarkerError as error:
        raise AdapterError(f"malformed Agent OS markers in '{path}': {error}") from error
    return _atomic_write_text(path, updated, dry_run=dry_run, backup_existing=True)


def _prune_orphaned_plugin_files(
    plugin_root: Path, pattern: str, expected: set[str], *, dry_run: bool
) -> list[dict[str, Any]]:
    """Remove obsolete compiled files matching `pattern` inside `plugins/agent-os/` only."""
    if not plugin_root.is_dir():
        return []
    actions: list[dict[str, Any]] = []
    for existing in sorted(plugin_root.glob(pattern)):
        if not (existing.is_file() or existing.is_symlink()):
            continue
        rel = existing.relative_to(plugin_root).as_posix()
        if rel in expected:
            continue
        actions.append({"path": str(existing), "action": "prune", "backup": None})
        if not dry_run:
            existing.unlink()
            if existing.parent.is_dir() and not any(existing.parent.iterdir()):
                existing.parent.rmdir()
    return actions


def _sync_antigravity_plugin(home: Path, bundle: UserBundle, *, dry_run: bool) -> list[dict[str, Any]]:
    """Install standalone `plugins/agent-os/` under `<home>/.gemini/config/plugins/agent-os/`."""
    plugin_root = home / ".gemini" / "config" / "plugins" / "agent-os"
    actions = [
        _atomic_write_text(plugin_root / rel, content, dry_run=dry_run)
        for rel, content in sorted(bundle.plugin_files.items())
    ]
    expected_skills = {rel for rel in bundle.plugin_files if rel.startswith("skills/")}
    expected_agents = {rel for rel in bundle.plugin_files if rel.startswith("agents/")}
    actions.extend(_prune_orphaned_plugin_files(plugin_root, "skills/*/SKILL.md", expected_skills, dry_run=dry_run))
    actions.extend(_prune_orphaned_plugin_files(plugin_root, "agents/*.md", expected_agents, dry_run=dry_run))
    return actions


HOOK_PAYLOAD_BUILDERS: dict[str, Callable[[str], dict[str, Any]]] = {
    "claude": harness_templates.build_claude_hooks_payload,
    "codex": harness_templates.build_codex_hooks_payload,
    "cursor": harness_templates.build_cursor_hooks_payload,
    "gemini": harness_templates.build_gemini_hooks_payload,
}


def _install_standard_harness(
    spec: HarnessSpec, home: Path, bundle: UserBundle, *, dry_run: bool
) -> list[dict[str, Any]]:
    """Install hooks, skills, role agents, and marker-delimited rules for a non-plugin harness."""
    actions: list[dict[str, Any]] = []
    if spec.hook_config_rel and spec.name in HOOK_PAYLOAD_BUILDERS:
        actions.append(_atomic_write_text(home / USER_HOOK_REL, plugin_bundle.RUN_HOOK_SHIM, dry_run=dry_run))
        desired = HOOK_PAYLOAD_BUILDERS[spec.name](_user_hook_prefix(home))
        actions.append(merge_hooks_json_file(home / spec.hook_config_rel, desired, dry_run=dry_run))
    if spec.skills_rel:
        skills_root = home / spec.skills_rel
        for name, content in sorted(bundle.skills.items()):
            actions.append(_atomic_write_text(skills_root / name / "SKILL.md", content, dry_run=dry_run))
    if spec.agents_rel:
        agents_root = home / spec.agents_rel
        for name, content in sorted(bundle.agents.items()):
            actions.append(_atomic_write_text(agents_root / f"{name}.md", content, dry_run=dry_run))
    if spec.rules_rel:
        actions.append(sync_managed_markdown(home / spec.rules_rel, bundle.managed_global_block, dry_run=dry_run))
    return actions


class HarnessAdapter:
    """Cohesive adapter exposing detection, user/repo install, and hook verification."""

    def __init__(self, spec: HarnessSpec) -> None:
        self.spec = spec

    def detect(self, home: Path | str) -> bool:
        """Return True if this harness's binary is on PATH (when declared) or its user dir exists."""
        if self.spec.detect_binary:
            return shutil.which(self.spec.detect_binary) is not None
        return (Path(home).expanduser() / self.spec.detect_rel).is_dir()

    def install_user(
        self,
        home: Path | str,
        *,
        dry_run: bool = False,
        bundle: UserBundle | None = None,
    ) -> dict[str, Any]:
        """Install or update user-level rules, skills, agents, and hooks for this harness."""
        resolved_home = Path(home).expanduser().resolve()
        active_bundle = bundle or build_user_bundle()
        if self.spec.is_plugin:
            actions = _sync_antigravity_plugin(resolved_home, active_bundle, dry_run=dry_run)
        else:
            actions = _install_standard_harness(self.spec, resolved_home, active_bundle, dry_run=dry_run)
        return {
            "harness": self.spec.name,
            "display_name": self.spec.display_name,
            "scope": "user",
            "dry_run": dry_run,
            "actions": actions,
        }

    def install_repo(self, root: Path | str, *, dry_run: bool = False) -> dict[str, Any]:
        """Compile this harness's repository-level artifacts under `root`."""
        repo_root = Path(root).resolve()
        if not (repo_root / ".ai").is_dir():
            raise AdapterError(
                f"no `.ai/` directory found under '{repo_root}'; run `agent-os init` or `agent-os adopt` first"
            )
        targets = list(self.spec.repo_targets)
        if self.spec.name == "antigravity" and (repo_root / plugin_bundle.PLUGIN_PREFIX).exists():
            targets.append("plugin")
        if dry_run:
            files, symlinks = compile_providers.expected_outputs(repo_root, targets)
            planned = sorted([*files.keys(), *symlinks.keys()])
            actions = [{"path": str(repo_root / rel), "action": "compile", "backup": None} for rel in planned]
        else:
            written = compile_providers.write_all(repo_root, targets)
            actions = [{"path": str(repo_root / rel), "action": "write", "backup": None} for rel in written]
        if self.spec.name == "claude":
            for rel, content in sorted(plugin_agents.render_claude_agent_files(repo_root / ".ai").items()):
                actions.append(_atomic_write_text(repo_root / rel, content, dry_run=dry_run))
        return {
            "harness": self.spec.name,
            "display_name": self.spec.display_name,
            "scope": "repo",
            "dry_run": dry_run,
            "targets": targets,
            "actions": actions,
        }

    def verify_hook(self, home: Path | str) -> dict[str, Any]:
        """Actively test this harness's configured hook for fail-closed denial."""
        target = hook_probe.HookTarget(
            name=self.spec.name,
            display_name=self.spec.display_name,
            home=Path(home).expanduser().resolve(),
            hook_config_rel=self.spec.hook_config_rel,
            hook_format=self.spec.hook_format,
            hook_event_key=self.spec.hook_event_key,
            is_plugin=self.spec.is_plugin,
        )
        return hook_probe.verify_harness_hook(target)


HARNESS_SPECS: dict[str, HarnessSpec] = {
    "antigravity": HarnessSpec(
        name="antigravity",
        display_name="Antigravity",
        detect_rel=".gemini/config",
        repo_targets=("agents-md", "skills", "hooks"),
        hook_format="antigravity",
        hook_config_rel=".gemini/config/plugins/agent-os/hooks.json",
        hook_event_key="PreToolUse",
        skills_rel=".gemini/config/plugins/agent-os/skills",
        agents_rel=None,
        rules_rel=".gemini/config/plugins/agent-os/rules/AGENTS.md",
        is_plugin=True,
    ),
    "claude": HarnessSpec(
        name="claude",
        display_name="Claude Code",
        detect_rel=".claude",
        repo_targets=("agents-md", "claude-hooks", "claude-plugin"),
        hook_format="claude",
        hook_config_rel=".claude/settings.json",
        hook_event_key="PreToolUse",
        skills_rel=".claude/skills",
        agents_rel=".claude/agents",
        rules_rel=".claude/CLAUDE.md",
    ),
    "codex": HarnessSpec(
        name="codex",
        display_name="Codex CLI",
        detect_rel=".codex",
        repo_targets=("agents-md", "skills", "codex-hooks"),
        hook_format="claude",
        hook_config_rel=".codex/hooks.json",
        hook_event_key="PreToolUse",
        skills_rel=".codex/skills",
        agents_rel=None,
        rules_rel=".codex/AGENTS.md",
    ),
    "cursor": HarnessSpec(
        name="cursor",
        display_name="Cursor",
        detect_rel=".cursor",
        repo_targets=("cursor", "cursor-hooks"),
        hook_format="cursor",
        hook_config_rel=".cursor/hooks.json",
        hook_event_key="beforeShellExecution",
        skills_rel=".cursor/skills",
        agents_rel=None,
        rules_rel=None,
    ),
    "gemini": HarnessSpec(
        name="gemini",
        display_name="Gemini CLI",
        detect_rel=".gemini",
        repo_targets=("agents-md", "gemini", "gemini-extension"),
        hook_format="gemini",
        hook_config_rel=".gemini/settings.json",
        hook_event_key="BeforeTool",
        skills_rel=None,
        agents_rel=None,
        rules_rel=".gemini/GEMINI.md",
        # `~/.gemini` (and even leftover `tmp/`, `installation_id`, `google_accounts.json`)
        # exists on every Antigravity install, so only the `gemini` binary proves Gemini CLI.
        detect_binary="gemini",
    ),
    "copilot": HarnessSpec(
        name="copilot",
        display_name="GitHub Copilot",
        detect_rel=".copilot",
        repo_targets=("github",),
        hook_format=None,
        hook_config_rel=None,
        hook_event_key=None,
        skills_rel=".copilot/skills",
        agents_rel=None,
        rules_rel=None,
    ),
}

ADAPTER_REGISTRY: dict[str, HarnessAdapter] = {
    name: HarnessAdapter(HARNESS_SPECS[name]) for name in HARNESS_ORDER
}


def get_adapter(name: str) -> HarnessAdapter:
    """Return the registered `HarnessAdapter` for `name`, or raise `AdapterError`."""
    normalized = name.strip().lower()
    adapter = ADAPTER_REGISTRY.get(normalized)
    if adapter is None:
        valid = ", ".join(HARNESS_ORDER)
        raise AdapterError(f"unknown harness '{name}' (valid: {valid})")
    return adapter


def list_adapters() -> list[HarnessAdapter]:
    """Return all registered harness adapters in canonical display order."""
    return [ADAPTER_REGISTRY[name] for name in HARNESS_ORDER]


def detect_harnesses(home: Path | str) -> list[str]:
    """Auto-detect installed harness names under `home`."""
    return [adapter.spec.name for adapter in list_adapters() if adapter.detect(home)]


def _write_or_remove(path: Path, content: str, *, dry_run: bool) -> dict[str, Any]:
    """Rewrite `path` with `.bak` backup, or remove it (keeping `.bak`) when nothing remains."""
    if content:
        return _atomic_write_text(path, content, dry_run=dry_run, backup_existing=True)
    backup = path.with_name(path.name + ".bak")
    if not dry_run:
        shutil.copy2(path, backup)
        path.unlink()
    return {"path": str(path), "action": "remove", "backup": str(backup)}


def _strip_managed_block(text: str) -> str:
    """Return `text` without its single Agent OS marker block (raises `MarkerError` if malformed)."""
    start_marker, end_marker = harness_templates.AGENTS_START_MARKER, harness_templates.AGENTS_END_MARKER
    if text.count(start_marker) != 1 or text.count(end_marker) != 1:
        raise harness_templates.MarkerError("expected exactly one Agent OS start and end marker")
    start, end = text.index(start_marker), text.index(end_marker)
    if end < start:
        raise harness_templates.MarkerError("end marker before start marker")
    remaining = f"{text[:start].rstrip()}\n\n{text[end + len(end_marker):].lstrip()}".strip()
    return remaining + "\n" if remaining else ""


def _cleanup_gemini_md(path: Path, *, dry_run: bool) -> dict[str, Any] | None:
    """Remove the stale Agent OS block from `~/.gemini/GEMINI.md` (Antigravity reads it too)."""
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    if not harness_templates.has_agents_markers(text):
        return None
    try:
        remaining = _strip_managed_block(text)
    except harness_templates.MarkerError as error:
        return {"path": str(path), "action": "skip", "backup": None, "reason": str(error)}
    return _write_or_remove(path, remaining, dry_run=dry_run)


def _drop_managed_hooks(hooks: dict[str, Any]) -> dict[str, Any]:
    """Return `hooks` without Agent OS entries, dropping events that become empty."""
    kept_hooks: dict[str, Any] = {}
    for event, items in hooks.items():
        kept = [item for item in items if not _is_managed_hook_entry(item)] if isinstance(items, list) else items
        if kept:
            kept_hooks[event] = kept
    return kept_hooks


def _cleanup_gemini_settings(path: Path, *, dry_run: bool) -> dict[str, Any] | None:
    """Remove Agent OS hook entries from `~/.gemini/settings.json`, preserving everything else."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return {"path": str(path), "action": "skip", "backup": None, "reason": f"unparseable JSON: {error}"}
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if not isinstance(hooks, dict):
        return None
    kept_hooks = _drop_managed_hooks(hooks)
    if kept_hooks == hooks:
        return None
    cleaned = {key: value for key, value in data.items() if key != "hooks"}
    if kept_hooks:
        cleaned["hooks"] = kept_hooks
    content = json.dumps(cleaned, indent=2) + "\n" if cleaned else ""
    return _write_or_remove(path, content, dry_run=dry_run)


def cleanup_stale_gemini(home: Path | str, *, dry_run: bool = False) -> list[dict[str, Any]]:
    """Migrate away stale Gemini CLI artifacts written by the old `~/.gemini` misdetection.

    No-op when Gemini CLI is actually installed. Never raises on malformed files (reports `skip`).
    """
    resolved_home = Path(home).expanduser()
    if ADAPTER_REGISTRY["gemini"].detect(resolved_home):
        return []
    gemini_root = resolved_home / ".gemini"
    results = [
        _cleanup_gemini_md(gemini_root / "GEMINI.md", dry_run=dry_run),
        _cleanup_gemini_settings(gemini_root / "settings.json", dry_run=dry_run),
    ]
    return [item for item in results if item is not None]
