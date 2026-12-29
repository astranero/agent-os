"""Validate and render canonical `.ai/subagents/*.md` plugin agent manifests (Spike S1)."""

from __future__ import annotations

import re
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from agent_os import compile_renderers, plugin_bundle
from agent_os.paths import is_within_root

AGENT_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
FRONT_MATTER_RE = re.compile(r"\A---\n(.*?)\n---(?:\n|\Z)", re.DOTALL)
ALLOWED_TOOLS = frozenset({"read_file", "write_file", "edit_file", "run_command", "finish"})
DEPRECATED_TOOLS = frozenset({"grep_search", "find_by_name", "list_dir"})
WRITE_TOOLS = frozenset({"write_file", "edit_file"})
ALL_WRITE_TOOLS = WRITE_TOOLS | frozenset({"write_to_file", "replace_file_content", "multi_replace_file_content"})
READ_ONLY_AGENTS = frozenset({"contract-retriever", "service-verifier"})
VERIFIER_TOOLS = frozenset({"read_file", "finish"})
# Verified via `agy plugin validate --strict`: `ask`/`never` are skipped; `eager` is unsafe.
ALLOWED_COMMAND_EXECUTION_POLICIES = frozenset({"auto", "off"})
REQUIRED_FRONTMATTER_KEYS = frozenset({"name", "description", "tools", "mainAgent", "subagent", "inheritMcp"})
OPTIONAL_FRONTMATTER_KEYS = frozenset({"commandExecutionPolicy", "structuredOutput", "excludeDefaultComponents"})
ALLOWED_FRONTMATTER_KEYS = REQUIRED_FRONTMATTER_KEYS | OPTIONAL_FRONTMATTER_KEYS
CLAUDE_TOOL_MAP = {"read_file": "Read", "write_file": "Write", "edit_file": "Edit", "run_command": "Bash"}
_BOOL_REQS = (("mainAgent", True, "required for `agy -p --agent`"), ("subagent", True, "required for subagent"), ("inheritMcp", False, "prevents disabled-MCP hang"))


class AgentValidationError(ValueError):
    """Raised when a `.ai/subagents/*.md` manifest fails S1 frontmatter validation."""


@dataclass(frozen=True)
class PluginAgentSpec:
    """Validated subagent specification loaded from `.ai/subagents/<name>.md`."""

    name: str
    description: str
    tools: tuple[str, ...]
    source: str
    body: str
    command_execution_policy: str | None = None
    structured_output: bool | None = None


class _Yaml12SafeLoader(yaml.SafeLoader):
    """SafeLoader following YAML 1.2 booleans (only `true`/`false`; `off`/`on` stay strings)."""

    yaml_implicit_resolvers = {
        ch: [(tag, rx) for tag, rx in entries if tag != "tag:yaml.org,2002:bool"]
        for ch, entries in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }


_Yaml12SafeLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
    list("tTfF"),
)


def _safe_load_yaml12(raw: str) -> Any:
    loader = _Yaml12SafeLoader(raw)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def _parse_front_matter(text: str) -> tuple[dict[str, Any] | None, str, list[str]]:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    match = FRONT_MATTER_RE.match(normalized)
    if not match:
        return None, "", ["missing YAML frontmatter block (`--- ... ---`)"]
    try:
        parsed = _safe_load_yaml12(match.group(1))
    except yaml.YAMLError as error:
        return None, "", [f"invalid YAML frontmatter: {error}"]
    return (parsed, normalized[match.end() :].strip(), []) if isinstance(parsed, dict) else (None, "", ["YAML frontmatter must be a mapping"])


def _validate_identity(meta: dict[str, Any], stem: str) -> list[str]:
    errors: list[str] = []
    name, desc = meta.get("name"), meta.get("description")
    if not isinstance(name, str) or not name.strip():
        errors.append("missing non-empty string 'name'")
    elif not AGENT_NAME_RE.match(name):
        errors.append(f"name '{name}' must be lowercase kebab-case")
    elif name != stem:
        errors.append(f"name '{name}' must match filename stem '{stem}'")
    if not isinstance(desc, str) or not desc.strip():
        errors.append("missing non-empty string 'description'")
    return errors


def _validate_flags(meta: dict[str, Any], *, strict_s1: bool) -> list[str]:
    errors: list[str] = []
    if meta.get("excludeDefaultComponents") is True:
        errors.append("excludeDefaultComponents: true is forbidden (strips rules and skills)")
    elif "excludeDefaultComponents" in meta and meta["excludeDefaultComponents"] is not False:
        errors.append("excludeDefaultComponents must be boolean false or omitted")
    if not strict_s1:
        return errors
    unknown = sorted(set(meta) - ALLOWED_FRONTMATTER_KEYS)
    if unknown:
        errors.append(f"unknown frontmatter key(s): {', '.join(unknown)}")
    errors.extend(f"{k} must be boolean {str(exp).lower()} ({note})" for k, exp, note in _BOOL_REQS if meta.get(k) is not exp)
    if "structuredOutput" in meta and not isinstance(meta["structuredOutput"], bool):
        errors.append("structuredOutput must be a boolean")
    return errors


def _validate_role_tools(names: set[str], seen: set[str]) -> list[str]:
    if "service-verifier" in names:
        extra = sorted(seen - VERIFIER_TOOLS)
        return [f"read-only verifier 'service-verifier' allows only read_file and finish; forbidden: {', '.join(extra)}"] if extra else []
    matched_ro = sorted(names & READ_ONLY_AGENTS)
    if matched_ro:
        writes = sorted(seen & WRITE_TOOLS)
        return [f"read-only agent '{matched_ro[0]}' must not allow write tool(s): {', '.join(writes)}"] if writes else []
    return []


def _validate_tool_item(item: Any, seen: set[str], *, strict_s1: bool) -> list[str]:
    if not isinstance(item, str) or not item.strip():
        return ["tools entries must be non-empty strings"]
    errors = [f"duplicate tool '{item}' in tools list"] if item in seen else []
    seen.add(item)
    if item in DEPRECATED_TOOLS:
        errors.append(f"deprecated tool '{item}' is forbidden (no-op in agy)")
    elif strict_s1 and item not in ALLOWED_TOOLS:
        errors.append(f"tool '{item}' is outside allowed harness toolset")
    return errors


def _validate_tools(meta: dict[str, Any], names: set[str], *, strict_s1: bool) -> tuple[list[str], set[str]]:
    if not strict_s1 and "tools" not in meta:
        return [], set()
    raw = meta.get("tools")
    if not isinstance(raw, list) or not raw:
        return ["tools must be a non-empty list of allowed tool names"], set()
    errors: list[str] = []
    seen: set[str] = set()
    for item in raw:
        errors.extend(_validate_tool_item(item, seen, strict_s1=strict_s1))
    if strict_s1:
        if "finish" not in seen:
            errors.append("tools must include 'finish' (required for structured output)")
        errors.extend(_validate_role_tools(names, seen))
    return errors, seen


def _validate_command_policy(meta: dict[str, Any], tool_set: set[str]) -> list[str]:
    if "commandExecutionPolicy" not in meta:
        return []
    policy = meta["commandExecutionPolicy"]
    if not isinstance(policy, str) or policy not in ALLOWED_COMMAND_EXECUTION_POLICIES:
        return [f"commandExecutionPolicy '{policy}' is invalid (allowed: {', '.join(sorted(ALLOWED_COMMAND_EXECUTION_POLICIES))})"]
    writes = sorted(tool_set & ALL_WRITE_TOOLS)
    if policy == "auto" and writes:
        return [f"commandExecutionPolicy 'auto' must not be combined with write tool(s): {', '.join(writes)}"]
    return []


def validate_agent_text(text: str, stem: str, *, strict_s1: bool = True) -> list[str]:
    """Return schema and safety validation errors for one agent Markdown document."""
    meta, body, parse_errors = _parse_front_matter(text)
    if meta is None:
        return parse_errors
    raw_name = meta.get("name")
    names = {stem} | ({raw_name} if isinstance(raw_name, str) and raw_name.strip() else set())
    tool_errors, tool_set = _validate_tools(meta, names, strict_s1=strict_s1)
    errors = _validate_identity(meta, stem) + _validate_flags(meta, strict_s1=strict_s1) + tool_errors + _validate_command_policy(meta, tool_set)
    return errors if body else [*errors, "agent instruction body is empty"]


def validate_agent_file(path: Path, *, strict_s1: bool = True) -> list[str]:
    """Validate one agent Markdown file on disk and return human-readable error strings."""
    try:
        return validate_agent_text(path.read_text(encoding="utf-8"), path.stem, strict_s1=strict_s1)
    except (OSError, UnicodeDecodeError) as error:
        return [f"cannot read agent file: {error}"]


def _read_subagent_source(path: Path, resolved_dir: Path) -> str:
    """Safely read one `.ai/subagents/*.md` file, enforcing containment and UTF-8 decoding."""
    if not is_within_root(path, resolved_dir):
        raise AgentValidationError(f"subagents/{path.name}: symlink escapes .ai/subagents/")
    if not path.is_file():
        raise AgentValidationError(f"subagents/{path.name}: not a regular file")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise AgentValidationError(f"subagents/{path.name}: cannot read agent file: {error}") from error


def load_subagents(ai_root: Path) -> list[PluginAgentSpec]:
    """Load and validate all canonical `.ai/subagents/*.md` specs in sorted order."""
    resolved_ai = Path(ai_root).resolve()
    subagents_dir = Path(ai_root) / "subagents"
    if subagents_dir.is_symlink() and not is_within_root(subagents_dir, resolved_ai):
        raise AgentValidationError("subagents/: symlink escapes .ai/")
    if not subagents_dir.is_dir():
        return []
    resolved_dir, specs = subagents_dir.resolve(), []
    for path in sorted(subagents_dir.glob("*.md")):
        text = _read_subagent_source(path, resolved_dir)
        errors = validate_agent_text(text, path.stem, strict_s1=True)
        if errors:
            raise AgentValidationError(f"subagents/{path.name}: " + "; ".join(errors))
        meta, body, _ = _parse_front_matter(text)
        if meta is None:
            raise AgentValidationError(f"subagents/{path.name}: missing YAML frontmatter")
        specs.append(PluginAgentSpec(
            str(meta["name"]), " ".join(str(meta["description"]).split()), tuple(sorted(meta["tools"])),
            f".ai/subagents/{path.name}", body, meta.get("commandExecutionPolicy"), meta.get("structuredOutput"),
        ))
    return specs


def _yaml_header(name: str, description: str) -> list[str]:
    cleaned = " ".join(description.split())
    wrapped = textwrap.fill(
        cleaned, width=76, initial_indent="  ", subsequent_indent="  ", break_long_words=False, break_on_hyphens=False
    )
    return ["---", f"name: {name}", "description: >-", wrapped]


def render_plugin_agent_md(agent: PluginAgentSpec) -> str:
    """Render one validated subagent spec to Antigravity `plugins/agent-os/agents/<name>.md`."""
    lines = [*_yaml_header(agent.name, agent.description), "tools:", *(f"  - {t}" for t in sorted(agent.tools)), "mainAgent: true", "subagent: true", "inheritMcp: false"]
    if agent.command_execution_policy is not None:
        policy_val = '"off"' if agent.command_execution_policy == "off" else agent.command_execution_policy
        lines.append(f"commandExecutionPolicy: {policy_val}")
    if agent.structured_output is not None:
        lines.append(f"structuredOutput: {'true' if agent.structured_output else 'false'}")
    return "\n".join([*lines, "---", "", compile_renderers.generated_comment(agent.source), "", agent.body.strip(), ""])


def render_claude_agent_md(agent: PluginAgentSpec) -> str:
    """Render one validated subagent spec to Claude Code `.claude/agents/<name>.md` format."""
    lines = _yaml_header(agent.name, agent.description)
    claude_tools = sorted({CLAUDE_TOOL_MAP[t] for t in agent.tools if t in CLAUDE_TOOL_MAP})
    if claude_tools:
        lines.append(f"tools: {', '.join(claude_tools)}")
    return "\n".join([*lines, "---", "", compile_renderers.generated_comment(agent.source), "", agent.body.strip(), ""])


def render_agent_files(ai_root: Path, *, plugin_prefix: str = plugin_bundle.PLUGIN_PREFIX) -> dict[str, str]:
    """Compile `.ai/subagents/*.md` to `{plugin_prefix}/agents/<name>.md`."""
    return {f"{plugin_prefix}/agents/{a.name}.md": render_plugin_agent_md(a) for a in load_subagents(ai_root)}


def render_claude_agent_files(ai_root: Path) -> dict[str, str]:
    """Compile `.ai/subagents/*.md` to `.claude/agents/<name>.md`."""
    return {f".claude/agents/{a.name}.md": render_claude_agent_md(a) for a in load_subagents(ai_root)}
