#!/usr/bin/env python3
"""Deterministic Markdown, JSON, and Cursor-rule renderers for `compile_providers`.

Separated from `compile_providers.py` so rendering templates stay cleanly bounded
under 400 lines while keeping `compile_providers.py` focused on target loading,
orchestration, atomic writes, and drift detection.
"""

from __future__ import annotations

import re
import textwrap
from pathlib import Path
from typing import Any

from agent_os import __version__, plugin_bundle, yaml_fast
from agent_os import validate_constitution as constitution
from agent_os.harness_templates import AGENTS_END_MARKER, AGENTS_START_MARKER

COMPILER_PATH = "tools/compile_providers.py"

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

THIN_VERIFY_COMMANDS = (
    "PYTHONDONTWRITEBYTECODE=1 agent-os verify",
    "PYTHONDONTWRITEBYTECODE=1 agent-os compile --check",
    "PYTHONDONTWRITEBYTECODE=1 agent-os audit",
    "PYTHONDONTWRITEBYTECODE=1 python3 -m agent_os.validate_repository_rules",
)

FRONT_MATTER_PATTERN = re.compile(r"\A---\n.*?\n---\n\n?", re.DOTALL)
BULLET_PATTERN = re.compile(r"^[-*]\s+(.+)$")
NUMBERED_RULE_PATTERN = re.compile(r"^\d+\.\s+\*\*(.+?)\*\*\s*(.*)$")


class CompilationError(ValueError):
    """Raised when canonical `.ai/` inputs violate provider compilation bounds."""


def strip_front_matter(text: str) -> str:
    """Remove a leading YAML frontmatter block from Markdown text."""
    return FRONT_MATTER_PATTERN.sub("", text, count=1).strip()


def generated_comment(source: str) -> str:
    """Return the standard non-editable generated-file HTML comment."""
    return (
        f"<!-- Generated from {source} by {COMPILER_PATH}. "
        "Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->"
    )


def positive_summary(description: str) -> str:
    """Return the positive trigger summary preceding any negative-trigger clause."""
    summary = description.split(" Do not use", 1)[0].strip()
    return summary.rstrip(".") + "." if summary else ""


def extract_first_paragraph(markdown_body: str, section: str) -> str:
    """Return the first prose paragraph under a named H2 section."""
    pattern = re.compile(
        rf"^##\s+{re.escape(section)}\s*\n+(.*?)(?:\n+##\s+|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(markdown_body)
    if not match:
        return ""
    return " ".join(match.group(1).strip().split("\n\n", 1)[0].split())


def extract_core_rule_titles(constitution_text: str) -> list[str]:
    """Extract numbered bold rule titles from `.ai/principles/constitution.md`."""
    titles: list[str] = []
    for line in constitution_text.splitlines():
        match = NUMBERED_RULE_PATTERN.match(line.strip())
        if match:
            titles.append(match.group(1).rstrip("."))
    return titles


def extract_bullets(markdown_text: str, limit: int = 8) -> list[str]:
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


def agents_md_invariants(rule_count: int) -> list[str]:
    """Build the core invariants bullet block for `AGENTS.md`."""
    forbidden = ", ".join(f"`{cap}`" for cap in sorted(constitution.NEVER_GRANTABLE_CAPABILITIES))
    return [
        "- **Generator != Verifier:** Never self-certify with prose; run deterministic oracles and emit a Verification Receipt naming any Unverified Surface.",
        "- **3-Strike Self-Healing Cap:** Test at most 3 distinct hypotheses per failure, then stop and escalate with reproducer, raw output, and `git diff --stat`.",
        "- **Small Batches:** Target <= 300 net LOC and <= 5 files; hard PR ceiling is 400 changed lines (excluding lockfiles & generated files) unless `size/waived` has rationale.",
        "- **Code Bounds:** Functions <= 60 lines (CC <= 12, CogC <= 15), modules <= 600 lines, cohesive classes (`LCOM4 == 1`), list-form `subprocess`, zero secrets.",
        "- **Version-Grounded APIs:** Check installed lockfile/manifest versions and verify unfamiliar library/SDK APIs against local types or official docs/MCP before coding; flag unverified signatures.",
        f"- **Hard-Forbidden Capabilities (human-only):** {forbidden}.",
        f"- **Constitution Rules Loaded:** {rule_count} active rules in `.ai/principles/constitution.md`.",
    ]


def verify_commands_for_root(root: Path | None) -> tuple[str, ...]:
    """Select vendored `tools/` or thin `agent-os` verification commands for `root`."""
    if root is not None and not (Path(root) / "tools" / "verify_harness.py").is_file():
        return THIN_VERIFY_COMMANDS
    return VERIFY_COMMANDS


def compile_hint_for_root(root: Path | None) -> str:
    """Select vendored or thin compiler regeneration hint for `root`."""
    if root is not None and not (Path(root) / "tools" / "compile_providers.py").is_file():
        return "PYTHONDONTWRITEBYTECODE=1 agent-os compile"
    return "PYTHONDONTWRITEBYTECODE=1 python3 tools/compile_providers.py"


def render_agents_managed_block(
    ai_root: Path, roles: list[dict[str, Any]], workflows: list[dict[str, Any]]
) -> str:
    """Compile a marker-delimited Agent OS governance block for adopted custom `AGENTS.md`."""
    const_path = ai_root / "principles" / "constitution.md"
    version = str(constitution.read_front_matter(const_path).get("version", __version__))
    rules = extract_core_rule_titles(const_path.read_text(encoding="utf-8"))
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
        *agents_md_invariants(len(rules)),
        f"- **Roles (`.github/agents/*.md`):** {role_names}.",
        f"- **Workflow Skills (`.agents/skills/*/SKILL.md`):** {skill_names}.",
        "",
        AGENTS_END_MARKER,
    ]
    return "\n".join(lines)


def render_agents_md(
    ai_root: Path, roles: list[dict[str, Any]], workflows: list[dict[str, Any]], *, root: Path | None = None
) -> str:
    """Compile concise root `AGENTS.md` (<= 120 lines, < 8 KB) from `.ai/`."""
    const_path = ai_root / "principles" / "constitution.md"
    version = str(constitution.read_front_matter(const_path).get("version", __version__))
    rules = extract_core_rule_titles(const_path.read_text(encoding="utf-8"))
    role_names = ", ".join(f"`{role['name']}`" for role in roles)
    skill_lines = [
        f"- `{wf['name']}` (`.agents/skills/{wf['name']}/SKILL.md`) — {positive_summary(wf['description'])}"
        for wf in workflows
    ]
    vcmds, compile_cmd = verify_commands_for_root(root), compile_hint_for_root(root)
    lines = [
        generated_comment(".ai/"), "", f"# AGENTS.md — Agent OS (v{version})", "",
        "Canonical governance lives in `.ai/`. Never edit compiled provider files by hand;",
        f"update `.ai/` and run `{compile_cmd}`.", "",
        "## Verify & Test Commands", "", "Run all deterministic gates after the final edit before handoff:", "",
        "```bash", *vcmds, "```", "", "## Core Invariants", "",
        *agents_md_invariants(len(rules)), "", "## Layout & Roles", "",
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
    meta = yaml_fast.load_single(rendered.split("---\n", 2)[1])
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
    rules = extract_core_rule_titles(
        (ai_root / "principles" / "constitution.md").read_text(encoding="utf-8")
    )
    lines = [
        generated_comment(".ai/principles/constitution.md"), "",
        "# GitHub Copilot Repository Instructions", "",
        "Canonical rules live in `.ai/` (never hand-edit compiled files under `.agents/`, `.cursor/rules/`, or `.github/agents/`).", "",
        "## Core engineering rules", "", *(f"- {title}" for title in rules), "",
        "## Required local verification", "", "```bash", *verify_commands_for_root(root), "```", "",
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


def render_cursor_mdc(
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
        ".cursor/rules/00-constitution.mdc": render_cursor_mdc(
            "Agent OS constitutional invariants, Generator != Verifier, 3-strike cap, and human-only boundaries.",
            ".ai/principles/constitution.md", "Agent OS Constitution",
            extract_core_rule_titles(read_p("constitution.md")), always_apply=True,
        ),
        ".cursor/rules/10-engineering-and-testing.mdc": render_cursor_mdc(
            "Small-batch vertical slices, code complexity bounds, RED-GREEN-REFACTOR TDD, and test integrity.",
            ".ai/principles/engineering.md + testing.md", "Engineering & Testing Standards",
            extract_bullets(read_p("engineering.md"), 6) + extract_bullets(read_p("testing.md"), 5),
            always_apply=False, globs=["**/*.py", "**/*.ts", "**/*.tsx", "**/*.js", "**/*.go", "**/*.rs"],
        ),
        ".cursor/rules/20-security-and-architecture.mdc": render_cursor_mdc(
            "OWASP ASI01-ASI10 agentic security, secure defaults, ADR governance, and module boundaries.",
            ".ai/principles/security.md + architecture.md", "Security & Architecture Boundaries",
            extract_bullets(read_p("security.md"), 6) + extract_bullets(read_p("architecture.md"), 5),
            always_apply=True,
        ),
        ".cursor/rules/30-frontend.mdc": render_cursor_mdc(
            "Frontend component contracts, required UI states, Storybook previews, and WCAG 2.2 AA accessibility.",
            ".ai/principles/frontend.md", "Frontend Standards",
            extract_bullets(read_p("frontend.md"), 8),
            always_apply=False, globs=["**/*.tsx", "**/*.jsx", "**/*.css", "**/*.html", "**/*.vue", "**/*.svelte"],
        ),
    }
