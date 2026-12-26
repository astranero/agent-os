"""Multi-harness repo hook/manifest templates and marker-delimited `AGENTS.md` helpers."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from agent_os import __version__

AGENTS_START_MARKER = "<!-- agent-os:start -->"
AGENTS_END_MARKER = "<!-- agent-os:end -->"

CLAUDE_TOOL_MATCHER = "Bash|Write|Edit|MultiEdit"
CODEX_TOOL_MATCHER = "Bash|shell_command|exec_command|apply_patch"
GEMINI_TOOL_MATCHER = "run_shell_command|write_file|replace"
DEFAULT_HOOK_PREFIX = "PYTHONDONTWRITEBYTECODE=1 agent-os hook"


class MarkerError(ValueError):
    """Raised when `AGENTS.md` contains unbalanced or malformed Agent OS markers."""


def has_agents_markers(text: str) -> bool:
    """Return True if `text` contains either the Agent OS start or end marker."""
    return AGENTS_START_MARKER in text or AGENTS_END_MARKER in text


def merge_agents_md(existing_text: str, managed_block: str) -> str:
    """Replace only the `<!-- agent-os:start -->...<!-- agent-os:end -->` span in `existing_text`."""
    start_count = existing_text.count(AGENTS_START_MARKER)
    end_count = existing_text.count(AGENTS_END_MARKER)
    if start_count != 1 or end_count != 1:
        raise MarkerError(
            "AGENTS.md has malformed Agent OS markers (expected exactly one "
            f"{AGENTS_START_MARKER} and one {AGENTS_END_MARKER})"
        )
    start_idx = existing_text.index(AGENTS_START_MARKER)
    end_idx = existing_text.index(AGENTS_END_MARKER)
    if end_idx < start_idx:
        raise MarkerError("AGENTS.md has end marker before start marker")

    before = existing_text[:start_idx]
    after = existing_text[end_idx + len(AGENTS_END_MARKER) :]
    normalized_block = managed_block.strip()
    if after and not after.startswith("\n"):
        after = "\n" + after
    merged = f"{before}{normalized_block}{after}"
    return merged if merged.endswith("\n") else merged + "\n"


def inject_agents_managed_block(existing_text: str, managed_block: str) -> str:
    """Update an existing marked block or append a new managed block preserving custom prose."""
    if has_agents_markers(existing_text):
        return merge_agents_md(existing_text, managed_block)
    prefix = existing_text.rstrip()
    block = managed_block.strip()
    if not prefix:
        return block + "\n"
    return f"{prefix}\n\n{block}\n"


def _command_hook(command: str, timeout: int) -> dict[str, Any]:
    """Build a Claude/Codex command hook entry."""
    return {"type": "command", "command": command, "timeout": timeout}


def build_tool_hooks_payload(matcher: str, hook_prefix: str = DEFAULT_HOOK_PREFIX) -> dict[str, Any]:
    """Build a Claude-protocol `hooks` payload dictionary parameterized by tool `matcher`."""
    return {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": matcher,
                    "hooks": [_command_hook(f"{hook_prefix} pre-tool --format claude", 10)],
                }
            ],
            "PostToolUse": [
                {
                    "matcher": matcher,
                    "hooks": [_command_hook(f"{hook_prefix} post-tool --format claude", 15)],
                }
            ],
            "Stop": [
                {"hooks": [_command_hook(f"{hook_prefix} stop --format claude", 5)]}
            ],
        }
    }


def build_claude_hooks_payload(hook_prefix: str = DEFAULT_HOOK_PREFIX) -> dict[str, Any]:
    """Build the `hooks` payload dictionary for `.claude/settings.json`."""
    return build_tool_hooks_payload(CLAUDE_TOOL_MATCHER, hook_prefix)


def render_claude_settings_json(hook_prefix: str = DEFAULT_HOOK_PREFIX) -> str:
    """Render `.claude/settings.json` for Claude Code lifecycle hooks."""
    return json.dumps(build_claude_hooks_payload(hook_prefix), indent=2) + "\n"


def build_codex_hooks_payload(hook_prefix: str = DEFAULT_HOOK_PREFIX) -> dict[str, Any]:
    """Build the `hooks` payload dictionary for `.codex/hooks.json`."""
    return build_tool_hooks_payload(CODEX_TOOL_MATCHER, hook_prefix)


def render_codex_hooks_json(hook_prefix: str = DEFAULT_HOOK_PREFIX) -> str:
    """Render `.codex/hooks.json` for Codex CLI lifecycle hooks."""
    return json.dumps(build_codex_hooks_payload(hook_prefix), indent=2) + "\n"


def build_cursor_hooks_payload(hook_prefix: str = DEFAULT_HOOK_PREFIX) -> dict[str, Any]:
    """Build the v1 `hooks` payload dictionary for `.cursor/hooks.json`."""
    return {
        "version": 1,
        "hooks": {
            "beforeShellExecution": [{"command": f"{hook_prefix} pre-tool --format cursor"}],
            "afterFileEdit": [{"command": f"{hook_prefix} post-tool --format cursor"}],
            "stop": [{"command": f"{hook_prefix} stop --format cursor"}],
        },
    }


def render_cursor_hooks_json(hook_prefix: str = DEFAULT_HOOK_PREFIX) -> str:
    """Render `.cursor/hooks.json` for Cursor lifecycle hooks."""
    return json.dumps(build_cursor_hooks_payload(hook_prefix), indent=2) + "\n"


def build_gemini_hooks_payload(hook_prefix: str = DEFAULT_HOOK_PREFIX) -> dict[str, Any]:
    """Build the `hooks` payload dictionary for `.gemini/settings.json`."""
    def entry(name: str, event: str, timeout_ms: int) -> dict[str, Any]:
        return {
            "name": name,
            "type": "command",
            "command": f"{hook_prefix} {event} --format gemini",
            "timeout": timeout_ms,
        }

    return {
        "hooks": {
            "BeforeTool": [
                {
                    "matcher": GEMINI_TOOL_MATCHER,
                    "hooks": [entry("agent-os-pre-tool", "pre-tool", 10000)],
                }
            ],
            "AfterTool": [
                {
                    "matcher": GEMINI_TOOL_MATCHER,
                    "hooks": [entry("agent-os-post-tool", "post-tool", 15000)],
                }
            ],
            "BeforeAgent": [
                {"hooks": [entry("agent-os-pre-invocation", "pre-invocation", 5000)]}
            ],
            "AfterAgent": [
                {"hooks": [entry("agent-os-stop", "stop", 5000)]}
            ],
        }
    }


def render_gemini_settings_json(hook_prefix: str = DEFAULT_HOOK_PREFIX) -> str:
    """Render `.gemini/settings.json` for Gemini CLI lifecycle hooks."""
    return json.dumps(build_gemini_hooks_payload(hook_prefix), indent=2) + "\n"


def render_gemini_extension_json(version: str = __version__) -> str:
    """Render `gemini-extension.json` for Gemini CLI extension discovery."""
    payload = {
        "name": "agent-os",
        "version": version,
        "description": (
            "Controlled AI engineering operating system with canonical .ai/ governance, "
            "progressive-disclosure workflow skills, and deterministic verification hooks."
        ),
        "contextFileName": "GEMINI.md",
    }
    return json.dumps(payload, indent=2) + "\n"


def render_claude_plugin_json(version: str = __version__) -> str:
    """Render `.claude-plugin/plugin.json` compatible with Claude Code and Antigravity import."""
    payload = {
        "name": "agent-os",
        "version": version,
        "description": (
            "Controlled AI engineering operating system with canonical .ai/ principles, "
            "role permissions, workflow skills, and deterministic verification gates."
        ),
        "author": {"name": "astranero", "url": "https://github.com/astranero"},
        "repository": "https://github.com/astranero/agent-os",
        "skills": "./.agents/skills",
    }
    return json.dumps(payload, indent=2) + "\n"


OPTIONAL_HARNESS_FILES: dict[str, tuple[tuple[str, Callable[[], str]], ...]] = {
    "gemini": ((".gemini/settings.json", render_gemini_settings_json),),
    "gemini-extension": (("gemini-extension.json", render_gemini_extension_json),),
    "claude-hooks": ((".claude/settings.json", render_claude_settings_json),),
    "codex-hooks": ((".codex/hooks.json", render_codex_hooks_json),),
    "cursor-hooks": ((".cursor/hooks.json", render_cursor_hooks_json),),
    "multi-hooks": (
        (".claude/settings.json", render_claude_settings_json),
        (".codex/hooks.json", render_codex_hooks_json),
        (".cursor/hooks.json", render_cursor_hooks_json),
        (".gemini/settings.json", render_gemini_settings_json),
    ),
    "claude-plugin": ((".claude-plugin/plugin.json", render_claude_plugin_json),),
}


def add_optional_harness_files(
    selected: set[str], files: dict[str, str], symlinks: dict[str, str]
) -> None:
    """Populate optional harness hook/manifest files and symlinks for `selected` targets."""
    if "gemini" in selected:
        symlinks["GEMINI.md"] = "AGENTS.md"
    for target_name, specs in OPTIONAL_HARNESS_FILES.items():
        if target_name in selected:
            for rel_path, renderer in specs:
                files[rel_path] = renderer()


THIN_QUALITY_GATES_TEMPLATE = """# Lightweight Agent OS quality gates (thin mode — zero vendored Python tools).
# Job names match `.ai/policies/main-branch-ruleset.json` in exact 4-job lockstep.

name: Quality gates

on:
  pull_request:
    types: [opened, edited, reopened, synchronize, ready_for_review]
  push:
    branches: [main]

permissions:
  contents: read
  issues: read
  pull-requests: read

concurrency:
  group: quality-gates-${{ github.ref }}
  cancel-in-progress: true

jobs:
  repository-checks:
    name: Tests, constitution, and template drift
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"

      - name: Install Agent OS CLI
        run: python -m pip install --no-cache-dir "agent-os @ git+https://github.com/astranero/agent-os.git@v__VERSION__"

      - name: Governance, provider drift, rules, and surface audit
        run: |
          python -m agent_os.validate_constitution
          python -m agent_os.generate_github_templates --check
          agent-os compile --check
          python -m agent_os.validate_repository_rules
          agent-os audit

      - name: Project unit tests
        run: python -m unittest discover -s tests -v

  pull-request-gate:
    name: Pull request and linked card
    if: github.event_name == 'pull_request' && github.event.pull_request.user.login != 'dependabot[bot]'
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"

      - name: Install Agent OS CLI
        run: python -m pip install --no-cache-dir "agent-os @ git+https://github.com/astranero/agent-os.git@v__VERSION__"

      - name: Check pull request and linked card
        env:
          GH_TOKEN: ${{ github.token }}
          PR_BODY: ${{ github.event.pull_request.body }}
          PR_DRAFT: ${{ github.event.pull_request.draft }}
          PR_ADDITIONS: ${{ github.event.pull_request.additions }}
          PR_DELETIONS: ${{ github.event.pull_request.deletions }}
        run: |
          printf '%s\\n' "$PR_BODY" > "$RUNNER_TEMP/pr-body.md"
          issue_number="$(agent-os pr linked-issue "$RUNNER_TEMP/pr-body.md")"
          gh issue view "$issue_number" --repo "$GITHUB_REPOSITORY" --json body --jq .body > "$RUNNER_TEMP/card.md"
          changed_lines=$(( ${PR_ADDITIONS:-0} + ${PR_DELETIONS:-0} ))
          agent-os pr check \\
            --pr-body "$RUNNER_TEMP/pr-body.md" \\
            --card "$RUNNER_TEMP/card.md" \\
            --draft "$PR_DRAFT" \\
            --changed-lines "$changed_lines"

  dependency-review:
    name: Dependency review
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: read
      pull-requests: read
    steps:
      - uses: actions/dependency-review-action@2031cfc080254a8a887f58cffee85186f0e49e48 # v4.9.0
        with:
          fail-on-severity: high

  codeql:
    name: CodeQL
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      security-events: write
    strategy:
      fail-fast: false
      matrix:
        language: [python]
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: github/codeql-action/init@74c1aea9df7c0f02e9b7bfe4a8935abf2e5e3aa6 # v3.39.5
        with:
          languages: ${{ matrix.language }}

      - uses: github/codeql-action/autobuild@74c1aea9df7c0f02e9b7bfe4a8935abf2e5e3aa6 # v3.39.5

      - uses: github/codeql-action/analyze@74c1aea9df7c0f02e9b7bfe4a8935abf2e5e3aa6 # v3.39.5
        with:
          category: "/language:${{ matrix.language }}"
"""


def render_thin_quality_gates_workflow(version: str = __version__) -> str:
    """Render lightweight 4-job GitHub Actions workflow using installed `agent-os` CLI."""
    return THIN_QUALITY_GATES_TEMPLATE.replace("__VERSION__", version)
