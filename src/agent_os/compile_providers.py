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
import re
import sys
import textwrap
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from agent_os import __version__, harness_templates, plugin_bundle, resources
from agent_os import validate_constitution as constitution
from agent_os.harness_templates import (
    AGENTS_END_MARKER,
    AGENTS_START_MARKER,
    MarkerError,
    has_agents_markers,
    merge_agents_md,
)
from agent_os.paths import resolve_project_root

COMPILER_PATH = "tools/compile_providers.py"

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
AGENTS_MD_MAX_LINES = 120
AGENTS_MD_MAX_BYTES = 8000
SKILL_MAX_LINES = 250
SKILL_MAX_BYTES = 24000

TOOL_MATCHER = (
    "run_command|write_file|write_to_file|edit_file|"
    "replace_file_content|multi_replace_file_content"
)

VERIFY_COMMANDS = (
    "PYTHONDONTWRITEBYTECODE=1 python3 tools/verify_harness.py",
    "PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v",
    "PYTHONDONTWRITEBYTECODE=1 python3 tools/validate_constitution.py",
    "PYTHONDONTWRITEBYTECODE=1 python3 tools/generate_github_templates.py --check",
    "PYTHONDONTWRITEBYTECODE=1 python3 tools/compile_providers.py --check",
    "PYTHONDONTWRITEBYTECODE=1 python3 tools/validate_repository_rules.py",
    "PYTHONDONTWRITEBYTECODE=1 python3 tools/audit_agent_surface.py",
)

FRONT_MATTER_PATTERN = re.compile(r"\A---\n.*?\n---\n\n?", re.DOTALL)
BULLET_PATTERN = re.compile(r"^[-*]\s+(.+)$")
NUMBERED_RULE_PATTERN = re.compile(r"^\d+\.\s+\*\*(.+?)\*\*\s*(.*)$")


class CompilationError(ValueError):
    """Raised when canonical `.ai/` inputs violate provider compilation bounds."""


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


def strip_front_matter(text: str) -> str:
    """Remove a leading YAML frontmatter block from Markdown text."""
    return FRONT_MATTER_PATTERN.sub("", text, count=1).strip()


def generated_comment(source: str) -> str:
    """Return the standard non-editable generated-file HTML comment."""
    return (
        f"<!-- Generated from {source} by {COMPILER_PATH}. "
        "Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->"
    )


def _positive_summary(description: str) -> str:
    """Return the positive trigger summary preceding any negative-trigger clause."""
    summary = description.split(" Do not use", 1)[0].strip()
    return summary.rstrip(".") + "." if summary else ""


def _extract_first_paragraph(markdown_body: str, section: str) -> str:
    """Return the first prose paragraph under a named H2 section."""
    pattern = re.compile(
        rf"^##\s+{re.escape(section)}\s*\n+(.*?)(?:\n+##\s+|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(markdown_body)
    if not match:
        return ""
    return " ".join(match.group(1).strip().split("\n\n", 1)[0].split())


def _extract_core_rule_titles(constitution_text: str) -> list[str]:
    """Extract numbered bold rule titles from `.ai/principles/constitution.md`."""
    titles: list[str] = []
    for line in constitution_text.splitlines():
        match = NUMBERED_RULE_PATTERN.match(line.strip())
        if match:
            titles.append(match.group(1).rstrip("."))
    return titles


def _extract_bullets(markdown_text: str, limit: int = 8) -> list[str]:
    """Return up to `limit` clean single-line top-level Markdown bullet items."""
    bullets: list[str] = []
    current: list[str] = []
    for raw_line in strip_front_matter(markdown_text).splitlines():
        match = BULLET_PATTERN.match(raw_line)
        if match:
            if current:
                bullets.append(" ".join(current))
            current = [match.group(1).strip()]
        elif current and raw_line.startswith("  ") and raw_line.strip():
            current.append(raw_line.strip())
        elif current:
            bullets.append(" ".join(current))
            current = []
    if current:
        bullets.append(" ".join(current))
    clean = [item for item in bullets if not item.endswith(":")]
    return clean[:limit]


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
                "mission": _extract_first_paragraph(body, "Mission"),
                "body": body,
                "can": list(entry.get("can") or []),
                "cannot": list(entry.get("cannot") or []),
                "escalates_to": list(entry.get("escalates_to") or []),
            }
        )
    return manifest, roles


def _agents_md_invariants(rule_count: int) -> list[str]:
    """Build the core invariants bullet block for `AGENTS.md`."""
    forbidden = ", ".join(f"`{cap}`" for cap in sorted(constitution.NEVER_GRANTABLE_CAPABILITIES))
    return [
        "- **Generator != Verifier:** Never self-certify with prose; run deterministic oracles and emit a Verification Receipt naming any Unverified Surface.",
        "- **3-Strike Self-Healing Cap:** Test at most 3 distinct hypotheses per failure, then stop and escalate with reproducer, raw output, and `git diff --stat`.",
        "- **Small Batches:** Target <= 300 net LOC and <= 5 files; hard PR ceiling is 400 changed lines (excluding lockfiles & generated files) unless `size/waived` has rationale.",
        "- **Code Bounds:** Functions <= 60 lines (CC <= 12, CogC <= 15), modules <= 600 lines, cohesive classes (`LCOM4 == 1`), list-form `subprocess`, zero secrets.",
        f"- **Hard-Forbidden Capabilities (human-only):** {forbidden}.",
        f"- **Constitution Rules Loaded:** {rule_count} active rules in `.ai/principles/constitution.md`.",
    ]


def render_agents_managed_block(
    ai_root: Path, roles: list[dict[str, Any]], workflows: list[dict[str, Any]]
) -> str:
    """Compile a marker-delimited Agent OS governance block for adopted custom `AGENTS.md`."""
    const_path = ai_root / "principles" / "constitution.md"
    version = str(constitution.read_front_matter(const_path).get("version", __version__))
    rules = _extract_core_rule_titles(const_path.read_text(encoding="utf-8"))
    role_names = ", ".join(f"`{role['name']}`" for role in roles)
    skill_names = ", ".join(f"`{wf['name']}`" for wf in workflows)
    lines = [
        AGENTS_START_MARKER,
        generated_comment(".ai/"),
        "",
        f"## Agent OS Governance (v{version})",
        "",
        "Canonical governance lives in `.ai/`. Run `agent-os verify` and `agent-os compile --check` after changes.",
        "",
        *_agents_md_invariants(len(rules)),
        f"- **Roles (`.github/agents/*.md`):** {role_names}.",
        f"- **Workflow Skills (`.agents/skills/*/SKILL.md`):** {skill_names}.",
        "",
        AGENTS_END_MARKER,
    ]
    return "\n".join(lines)


THIN_VERIFY_COMMANDS = (
    "PYTHONDONTWRITEBYTECODE=1 agent-os verify",
    "PYTHONDONTWRITEBYTECODE=1 agent-os compile --check",
    "PYTHONDONTWRITEBYTECODE=1 agent-os audit",
    "PYTHONDONTWRITEBYTECODE=1 python3 -m agent_os.validate_repository_rules",
)


def _verify_commands_for_root(root: Path | None) -> tuple[str, ...]:
    if root is not None and not (Path(root) / "tools" / "verify_harness.py").is_file():
        return THIN_VERIFY_COMMANDS
    return VERIFY_COMMANDS


def _compile_hint_for_root(root: Path | None) -> str:
    if root is not None and not (Path(root) / "tools" / "compile_providers.py").is_file():
        return "PYTHONDONTWRITEBYTECODE=1 agent-os compile"
    return "PYTHONDONTWRITEBYTECODE=1 python3 tools/compile_providers.py"


def render_agents_md(
    ai_root: Path, roles: list[dict[str, Any]], workflows: list[dict[str, Any]], *, root: Path | None = None
) -> str:
    """Compile concise root `AGENTS.md` (<= 120 lines, < 8 KB) from `.ai/`."""
    const_path = ai_root / "principles" / "constitution.md"
    version = str(constitution.read_front_matter(const_path).get("version", __version__))
    rules = _extract_core_rule_titles(const_path.read_text(encoding="utf-8"))
    role_names = ", ".join(f"`{role['name']}`" for role in roles)
    skill_lines = [
        f"- `{wf['name']}` (`.agents/skills/{wf['name']}/SKILL.md`) — {_positive_summary(wf['description'])}"
        for wf in workflows
    ]
    vcmds, compile_cmd = _verify_commands_for_root(root), _compile_hint_for_root(root)
    lines = [
        generated_comment(".ai/"), "", f"# AGENTS.md — Agent OS (v{version})", "",
        "Canonical governance lives in `.ai/`. Never edit compiled provider files by hand;",
        f"update `.ai/` and run `{compile_cmd}`.", "",
        "## Verify & Test Commands", "", "Run all deterministic gates after the final edit before handoff:", "",
        "```bash", *vcmds, "```", "", "## Core Invariants", "",
        *_agents_md_invariants(len(rules)), "", "## Layout & Roles", "",
        f"- `.ai/` — Canonical principles (`v{version}`), roles, policies, templates, and workflows (do NOT delete).",
        "- `.agents/` — Compiled progressive-disclosure skills and Antigravity lifecycle hooks.",
        "- `tools/` & `tests/` — Validators, compilers, review-packet generators, and `unittest` suite.",
        f"- **Roles (`.github/agents/*.md`):** {role_names}.", "",
        "## Progressive-Disclosure Skills", "", *skill_lines, "",
    ]
    rendered = "\n".join(lines)
    line_count, byte_count = len(rendered.splitlines()), len(rendered.encode("utf-8"))
    if line_count > AGENTS_MD_MAX_LINES or byte_count >= AGENTS_MD_MAX_BYTES:
        raise CompilationError(
            f"AGENTS.md exceeds budget ({line_count} lines / {byte_count} bytes; "
            f"max {AGENTS_MD_MAX_LINES} lines / {AGENTS_MD_MAX_BYTES} bytes)"
        )
    return rendered


def render_skill_md(workflow: dict[str, Any]) -> str:
    """Compile one `.ai/workflows/<name>.md` into `.agents/skills/<name>/SKILL.md`."""
    wrapped_desc = textwrap.fill(workflow["description"], width=76, subsequent_indent="  ")
    rendered = (
        f"---\nname: {workflow['name']}\ndescription: >-\n  {wrapped_desc}\n---\n\n"
        f"{generated_comment(workflow['source'])}\n\n{workflow['body']}\n"
    )
    meta = yaml.safe_load(rendered.split("---\n", 2)[1])
    if not isinstance(meta, dict) or meta.get("name") != workflow["name"]:
        raise CompilationError(f"compiled SKILL.md for '{workflow['name']}' has invalid frontmatter")
    line_count, byte_count = len(rendered.splitlines()), len(rendered.encode("utf-8"))
    if line_count >= SKILL_MAX_LINES or byte_count >= SKILL_MAX_BYTES:
        raise CompilationError(
            f"SKILL.md for '{workflow['name']}' exceeds budget ({line_count} lines / {byte_count} bytes)"
        )
    return rendered


def render_hooks_json(root: Path | None = None) -> str:
    """Render Antigravity strict camelCase protojson `.agents/hooks.json`."""
    if root is not None and not (Path(root) / "tools" / "hook_runtime.py").is_file():
        return plugin_bundle.build_hooks_json("", TOOL_MATCHER, command_prefix="PYTHONDONTWRITEBYTECODE=1 agent-os hook")
    return plugin_bundle.build_hooks_json("../tools/hook_runtime.py", TOOL_MATCHER)


def render_copilot_instructions(
    ai_root: Path, roles: list[dict[str, Any]], workflows: list[dict[str, Any]], *, root: Path | None = None
) -> str:
    """Compile concise `.github/copilot-instructions.md` from `.ai/`."""
    rules = _extract_core_rule_titles(
        (ai_root / "principles" / "constitution.md").read_text(encoding="utf-8")
    )
    lines = [
        generated_comment(".ai/principles/constitution.md"), "",
        "# GitHub Copilot Repository Instructions", "",
        "Canonical rules live in `.ai/` (never hand-edit compiled files under `.agents/`, `.cursor/rules/`, or `.github/agents/`).", "",
        "## Core engineering rules", "", *(f"- {title}" for title in rules), "",
        "## Required local verification", "", "```bash", *_verify_commands_for_root(root), "```", "",
        "## Available roles and workflow playbooks", "",
        f"- **Roles:** {', '.join(role['name'] for role in roles)} (see `.github/agents/<role>.md`)",
        f"- **Workflows:** {', '.join(wf['name'] for wf in workflows)} (see `.agents/skills/<name>/SKILL.md`)", "",
    ]
    return "\n".join(lines)


def render_github_agent(role: dict[str, Any]) -> str:
    """Compile one role profile + capability policy into `.github/agents/<role>.md`."""
    mission = role["mission"] or f"Agent OS {role['name']} role."
    escaped_desc = mission.replace("\\", "\\\\").replace('"', '\\"')
    can_lines = [f"- `{cap}`" for cap in role["can"]] or ["- None"]
    cannot_lines = [f"- `{cap}`" for cap in role["cannot"]] or ["- None"]
    escalate = ", ".join(f"`{target}`" for target in role["escalates_to"]) or "None"
    never_list = ", ".join(f"`{cap}`" for cap in sorted(constitution.NEVER_GRANTABLE_CAPABILITIES))
    lines = [
        "---", f"name: {role['name']}", f'description: "{escaped_desc}"', "---", "",
        generated_comment(role["profile"]), "", role["body"], "",
        "## Capability policy (compiled from `.ai/policies/role-permissions.yaml`)", "",
        "### Allowed capabilities (`can`)", "", *can_lines, "",
        "### Forbidden capabilities (`cannot`)", "", *cannot_lines, "",
        f"- **Escalates to:** {escalate}",
        f"- **Never grantable to any role (hard-enforced):** {never_list}", "",
    ]
    return "\n".join(lines)


def _render_cursor_mdc(
    description: str,
    source: str,
    title: str,
    bullets: list[str],
    *,
    always_apply: bool,
    globs: list[str] | None = None,
) -> str:
    """Render one `.cursor/rules/*.mdc` file with valid frontmatter."""
    escaped_desc = description.replace("\\", "\\\\").replace('"', '\\"')
    header = ["---", f'description: "{escaped_desc}"']
    if globs:
        header.append("globs: [" + ", ".join(f'"{g}"' for g in globs) + "]")
    header.extend((f"alwaysApply: {'true' if always_apply else 'false'}", "---"))
    lines = [*header, "", generated_comment(source), "", f"# {title}", "", *(f"- {item}" for item in bullets), ""]
    return "\n".join(lines)


def render_cursor_rules(ai_root: Path) -> dict[str, str]:
    """Compile `.cursor/rules/*.mdc` from `.ai/principles/*.md`."""
    principles = ai_root / "principles"
    read_p = lambda name: (principles / name).read_text(encoding="utf-8")
    return {
        ".cursor/rules/00-constitution.mdc": _render_cursor_mdc(
            "Agent OS constitutional invariants, Generator != Verifier, 3-strike cap, and human-only boundaries.",
            ".ai/principles/constitution.md", "Agent OS Constitution",
            _extract_core_rule_titles(read_p("constitution.md")), always_apply=True,
        ),
        ".cursor/rules/10-engineering-and-testing.mdc": _render_cursor_mdc(
            "Small-batch vertical slices, code complexity bounds, RED-GREEN-REFACTOR TDD, and test integrity.",
            ".ai/principles/engineering.md + testing.md", "Engineering & Testing Standards",
            _extract_bullets(read_p("engineering.md"), 6) + _extract_bullets(read_p("testing.md"), 5),
            always_apply=False, globs=["**/*.py", "**/*.ts", "**/*.tsx", "**/*.js", "**/*.go", "**/*.rs"],
        ),
        ".cursor/rules/20-security-and-architecture.mdc": _render_cursor_mdc(
            "OWASP ASI01-ASI10 agentic security, secure defaults, ADR governance, and module boundaries.",
            ".ai/principles/security.md + architecture.md", "Security & Architecture Boundaries",
            _extract_bullets(read_p("security.md"), 6) + _extract_bullets(read_p("architecture.md"), 5),
            always_apply=True,
        ),
        ".cursor/rules/30-frontend.mdc": _render_cursor_mdc(
            "Frontend component contracts, required UI states, Storybook previews, and WCAG 2.2 AA accessibility.",
            ".ai/principles/frontend.md", "Frontend Standards",
            _extract_bullets(read_p("frontend.md"), 8),
            always_apply=False, globs=["**/*.tsx", "**/*.jsx", "**/*.css", "**/*.html", "**/*.vue", "**/*.svelte"],
        ),
    }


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


def main(arguments: Sequence[str]) -> int:
    """CLI entrypoint for compiling or drift-checking provider artifacts."""
    options = build_argument_parser().parse_args(list(arguments))
    root = resolve_project_root(options.root)
    try:
        targets = parse_targets(options.targets, root=root)
        if options.check:
            drift = find_drift(root, targets)
            for relative_path, detail in drift:
                print(f"STALE: {relative_path} (run {COMPILER_PATH})")
                if detail:
                    print(detail)
            if not drift:
                print("OK: compiled provider artifacts match .ai/")
            return 1 if drift else 0
        written = write_all(root, targets)
    except (OSError, CompilationError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"OK: compiled {len(written)} provider artifact(s) under {root}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
