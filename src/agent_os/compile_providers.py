#!/usr/bin/env python3
"""Compile canonical `.ai/` governance sources into provider-specific artifacts.

`.ai/` is the single canonical source of truth. This compiler deterministically
materializes and drift-checks:

* `AGENTS.md` (<= 120 lines / < 8 KB, full or marker-delimited) and `CLAUDE.md -> AGENTS.md`
* `.agents/skills/<name>/SKILL.md` (progressive-disclosure workflow skills)
* `.agents/hooks.json` (Antigravity camelCase protojson lifecycle hooks)
* `.github/copilot-instructions.md` and `.github/agents/<role>.md`
* `.cursor/rules/*.mdc` (frontmatter-scoped Cursor rules)
* Optional targets: `plugin`, `package-data`, `gemini`, `gemini-extension`,
  `claude-hooks`, `codex-hooks`, `cursor-hooks`, `multi-hooks`, `claude-plugin`

Usage:
    python3 tools/compile_providers.py [--check] [--targets LIST] [--root DIR]
"""

from __future__ import annotations

import argparse
import difflib
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_os import __version__, compile_renderers, harness_templates, plugin_agents, plugin_bundle, resources, telemetry
from agent_os import validate_constitution as constitution
from agent_os.compile_renderers import (
    AGENTS_MD_MAX_BYTES,
    AGENTS_MD_MAX_LINES,
    BULLET_PATTERN,
    COMPILER_PATH,
    CompilationError,
    FRONT_MATTER_PATTERN,
    NUMBERED_RULE_PATTERN,
    SKILL_MAX_BYTES,
    SKILL_MAX_LINES,
    THIN_VERIFY_COMMANDS,
    TOOL_MATCHER,
    VERIFY_COMMANDS,
    generated_comment,
    render_agents_managed_block,
    render_agents_md,
    render_copilot_instructions,
    render_cursor_rules,
    render_github_agent,
    render_hooks_json,
    render_skill_md,
    strip_front_matter,
)
from agent_os.harness_templates import (
    AGENTS_END_MARKER,
    AGENTS_START_MARKER,
    MarkerError,
    has_agents_markers,
    merge_agents_md,
)
from agent_os.paths import resolve_project_root

ALL_TARGETS = ("agents-md", "skills", "hooks", "github", "cursor")
OPTIONAL_TARGETS = (
    "plugin",
    "package-data",
    "gemini",
    "gemini-extension",
    "claude-hooks",
    "codex-hooks",
    "cursor-hooks",
    "multi-hooks",
    "claude-plugin",
)
VALID_TARGETS = (*ALL_TARGETS, *OPTIONAL_TARGETS)

# Backwards-compatible re-exports for callers importing helpers from compile_providers.
_positive_summary = compile_renderers.positive_summary
_extract_first_paragraph = compile_renderers.extract_first_paragraph
_extract_core_rule_titles = compile_renderers.extract_core_rule_titles
_extract_bullets = compile_renderers.extract_bullets
_agents_md_invariants = compile_renderers.agents_md_invariants
_verify_commands_for_root = compile_renderers.verify_commands_for_root
_compile_hint_for_root = compile_renderers.compile_hint_for_root
_render_cursor_mdc = compile_renderers.render_cursor_mdc

__all__ = [
    "AGENTS_END_MARKER",
    "AGENTS_MD_MAX_BYTES",
    "AGENTS_MD_MAX_LINES",
    "AGENTS_START_MARKER",
    "ALL_TARGETS",
    "BULLET_PATTERN",
    "COMPILER_PATH",
    "CompilationError",
    "FRONT_MATTER_PATTERN",
    "NUMBERED_RULE_PATTERN",
    "OPTIONAL_TARGETS",
    "SKILL_MAX_BYTES",
    "SKILL_MAX_LINES",
    "THIN_VERIFY_COMMANDS",
    "TOOL_MATCHER",
    "VALID_TARGETS",
    "VERIFY_COMMANDS",
    "build_argument_parser",
    "default_targets",
    "expected_outputs",
    "find_drift",
    "generated_comment",
    "load_roles",
    "load_workflows",
    "main",
    "parse_targets",
    "render_agents_managed_block",
    "render_agents_md",
    "render_copilot_instructions",
    "render_cursor_rules",
    "render_github_agent",
    "render_hooks_json",
    "render_skill_md",
    "strip_front_matter",
    "write_all",
]


def default_targets(root: Path | None = None) -> tuple[str, ...]:
    """Return default targets, auto-including `plugin` and `package-data` when present."""
    selected = list(ALL_TARGETS)
    if root is not None:
        repo = Path(root)
        if (repo / plugin_bundle.PLUGIN_PREFIX).exists():
            selected.append("plugin")
        if (repo / "src" / "agent_os" / "resources.py").is_file():
            selected.append("package-data")
    return tuple(selected)


def parse_targets(raw: str | None, root: Path | None = None) -> tuple[str, ...]:
    """Parse a comma-separated target list into validated canonical target names."""
    if not raw:
        return default_targets(root)
    selected = tuple(part.strip() for part in raw.split(",") if part.strip())
    unknown = [name for name in selected if name not in VALID_TARGETS]
    if unknown:
        valid = ", ".join(VALID_TARGETS)
        raise CompilationError(f"unknown target(s): {', '.join(unknown)} (valid: {valid})")
    if not selected:
        raise CompilationError("at least one compiler target must be selected")
    return selected


def load_workflows(ai_root: Path) -> list[dict[str, Any]]:
    """Read and parse all canonical `.ai/workflows/*.md` playbooks."""
    workflows_dir = ai_root / "workflows"
    if not workflows_dir.is_dir():
        return []
    workflows: list[dict[str, Any]] = []
    for path in sorted(workflows_dir.glob("*.md")):
        meta = constitution.read_front_matter(path)
        workflows.append(
            {
                "name": str(meta.get("name") or path.stem),
                "description": " ".join(str(meta.get("description") or "").split()),
                "source": f".ai/workflows/{path.name}",
                "body": strip_front_matter(path.read_text(encoding="utf-8")),
            }
        )
    return workflows


def load_roles(ai_root: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Load the role capability manifest and each role's Markdown profile."""
    manifest, errors = constitution.load_manifest(ai_root / constitution.MANIFEST_RELATIVE_PATH)
    if manifest is None:
        raise CompilationError("; ".join(errors))
    roles: list[dict[str, Any]] = []
    for role_name, entry in (manifest.get("roles") or {}).items():
        profile_rel = str(entry.get("profile") or f"roles/{role_name}.md")
        body = strip_front_matter((ai_root / profile_rel).read_text(encoding="utf-8"))
        roles.append(
            {
                "name": role_name,
                "profile": f".ai/{profile_rel}",
                "mission": compile_renderers.extract_first_paragraph(body, "Mission"),
                "body": body,
                "can": list(entry.get("can") or []),
                "cannot": list(entry.get("cannot") or []),
                "escalates_to": list(entry.get("escalates_to") or []),
            }
        )
    return manifest, roles


def _resolve_agents_md_output(
    root: Path, ai_root: Path, roles: list[dict[str, Any]], workflows: list[dict[str, Any]]
) -> str:
    """Render full `AGENTS.md` or update only the marker-delimited managed block if present."""
    agents_path = root / "AGENTS.md"
    if agents_path.is_file() and not agents_path.is_symlink():
        existing = agents_path.read_text(encoding="utf-8")
        if has_agents_markers(existing):
            try:
                return merge_agents_md(existing, render_agents_managed_block(ai_root, roles, workflows))
            except MarkerError as error:
                raise CompilationError(str(error)) from error
    return render_agents_md(ai_root, roles, workflows, root=root)


def _add_optional_harness_outputs(
    root: Path,
    selected: set[str],
    workflows: list[dict[str, Any]],
    files: dict[str, str],
    symlinks: dict[str, str],
) -> None:
    """Populate optional harness hook templates, Gemini/Claude manifests, plugin, and package data."""
    harness_templates.add_optional_harness_files(selected, files, symlinks)
    if "plugin" in selected:
        global_rules = plugin_bundle.render_global_rules_md(
            __version__, constitution.NEVER_GRANTABLE_CAPABILITIES, workflows
        )
        skill_map = {wf["name"]: render_skill_md(wf) for wf in workflows}
        files.update(plugin_bundle.render_plugin_files(global_rules, skill_map, TOOL_MATCHER))
        try:
            files.update(plugin_agents.render_agent_files(root / ".ai"))
        except plugin_agents.AgentValidationError as error:
            raise CompilationError(str(error)) from error
    if "package-data" in selected:
        files.update(resources.expected_package_data(root))


def expected_outputs(
    root: Path, targets: Sequence[str] = ALL_TARGETS
) -> tuple[dict[str, str], dict[str, str]]:
    """Return `(expected_files, expected_symlinks)` relative to `root`."""
    root = Path(root)
    ai_root = root / ".ai"
    selected = set(targets)
    _, roles = load_roles(ai_root)
    workflows = load_workflows(ai_root)

    files: dict[str, str] = {}
    symlinks: dict[str, str] = {}
    if "agents-md" in selected:
        files["AGENTS.md"] = _resolve_agents_md_output(root, ai_root, roles, workflows)
        symlinks["CLAUDE.md"] = "AGENTS.md"
    if "skills" in selected:
        for wf in workflows:
            files[f".agents/skills/{wf['name']}/SKILL.md"] = render_skill_md(wf)
    if "hooks" in selected:
        from agent_os import hook_ir
        files[".agents/hooks.json"] = render_hooks_json(root)
        files[hook_ir.HOOK_IR_REL] = hook_ir.render_hook_ir_json(roles, constitution.NEVER_GRANTABLE_CAPABILITIES)
    if "github" in selected:
        files[".github/copilot-instructions.md"] = render_copilot_instructions(ai_root, roles, workflows, root=root)
        for role in roles:
            files[f".github/agents/{role['name']}.md"] = render_github_agent(role)
    if "cursor" in selected:
        files.update(render_cursor_rules(ai_root))
    _add_optional_harness_outputs(root, selected, workflows, files, symlinks)
    return files, symlinks


def _managed_stale_paths(
    root: Path, targets: Sequence[str], expected_files: dict[str, str]
) -> list[str]:
    """Find leftover compiled files inside managed subdirectories that are no longer expected."""
    selected = set(targets)
    globs: list[str] = []
    if "skills" in selected:
        globs.append(".agents/skills/*/SKILL.md")
    if "github" in selected:
        globs.append(".github/agents/*.md")
    if "cursor" in selected:
        globs.append(".cursor/rules/*.mdc")
    if "plugin" in selected:
        globs.append(f"{plugin_bundle.PLUGIN_PREFIX}/skills/*/SKILL.md")
        globs.append(f"{plugin_bundle.PLUGIN_PREFIX}/agents/*.md")
    if "package-data" in selected:
        globs.append(f"{resources.DATA_PACKAGE_PREFIX}/**/*")

    extras: list[str] = []
    for pattern in globs:
        for path in sorted(root.glob(pattern)):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            rel = path.relative_to(root).as_posix()
            if rel not in expected_files:
                extras.append(rel)
    return extras


def write_all(root: Path, targets: Sequence[str] = ALL_TARGETS) -> list[str]:
    """Write all selected compiled artifacts and symlinks, removing orphaned outputs."""
    root = Path(root).resolve()
    files, symlinks = expected_outputs(root, targets)
    written: list[str] = []
    for relative_path, content in sorted(files.items()):
        target = root / relative_path
        if target.is_symlink():
            target.unlink()
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.parent.resolve().is_relative_to(root):
            raise CompilationError(f"refused symlink-escaped write target: {relative_path}")
        target.write_text(content, encoding="utf-8")
        written.append(relative_path)

    for link_rel, link_target in sorted(symlinks.items()):
        link_path = root / link_rel
        if link_path.is_symlink() or link_path.exists():
            link_path.unlink()
        link_path.symlink_to(link_target)
        written.append(link_rel)

    for extra_rel in _managed_stale_paths(root, targets, files):
        extra_path = root / extra_rel
        extra_path.unlink()
        if extra_path.parent.is_dir() and not any(extra_path.parent.iterdir()):
            extra_path.parent.rmdir()
    return written


def find_drift(
    root: Path, targets: Sequence[str] = ALL_TARGETS
) -> list[tuple[str, str]]:
    """Return `(relative_path, detail)` entries for every missing, extra, or stale artifact."""
    root = Path(root)
    files, symlinks = expected_outputs(root, targets)
    drift: list[tuple[str, str]] = []
    for relative_path, expected in sorted(files.items()):
        path = root / relative_path
        if not path.is_file() or path.is_symlink():
            drift.append((relative_path, "missing file"))
            continue
        actual = path.read_text(encoding="utf-8")
        if actual != expected:
            diff_lines = list(
                difflib.unified_diff(
                    actual.splitlines(), expected.splitlines(),
                    fromfile=f"a/{relative_path}", tofile=f"b/{relative_path}", lineterm="",
                )
            )
            drift.append((relative_path, "\n".join(diff_lines[:24])))

    for link_rel, expected_target in sorted(symlinks.items()):
        link_path = root / link_rel
        if not link_path.is_symlink() or os.readlink(link_path) != expected_target:
            drift.append((link_rel, f"expected symlink -> {expected_target}"))

    for extra_rel in _managed_stale_paths(root, targets, files):
        drift.append((extra_rel, "orphaned generated file"))
    return drift


def build_argument_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the multi-provider compiler."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if artifacts are missing or stale")
    parser.add_argument(
        "--targets",
        default=None,
        help=f"comma-separated targets to compile (valid: {','.join(VALID_TARGETS)})",
    )
    parser.add_argument("--root", type=Path, default=None)
    return parser


def _report_drift(root: Path, targets: Sequence[str], sp: telemetry.Span) -> int:
    drift = find_drift(root, targets)
    for relative_path, detail in drift:
        print(f"STALE: {relative_path} (run {COMPILER_PATH})")
        if detail:
            print(detail)
    if not drift:
        print("OK: compiled provider artifacts match .ai/")
        return 0
    sp.fail("infra", error_type="ProviderDrift", message=f"{len(drift)} stale artifact(s)")
    return 1


def main(arguments: Sequence[str]) -> int:
    """CLI entrypoint for compiling or drift-checking provider artifacts."""
    options = build_argument_parser().parse_args(list(arguments))
    root = resolve_project_root(options.root)
    stage = "compile.check" if options.check else "compile"
    with telemetry.span(stage) as sp:
        try:
            targets = parse_targets(options.targets, root=root)
            if options.check:
                return _report_drift(root, targets, sp)
            written = write_all(root, targets)
        except (OSError, CompilationError) as error:
            sp.fail("infra", error_type=type(error).__name__, message=str(error))
            print(f"ERROR: {error}", file=sys.stderr)
            return 1
        print(f"OK: compiled {len(written)} provider artifact(s) under {root}")
        return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
