#!/usr/bin/env python3
"""Offline security and compliance auditor for AI agent instruction surfaces.

Scans `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.ai/`, `.agents/`, `.claude/`,
`.cursor/`, `.github/agents/`, `.github/copilot-instructions.md`, and `.mcp.json`
for OWASP ASI01-ASI10 hazards and `SKILL.md` compliance.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from agent_os import plugin_agents, shell_safety, yaml_fast
from agent_os.paths import is_within_root, resolve_project_root

ROOT_SURFACE_FILES = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".mcp.json",
    "mcp_config.json",
    "plugin.json",
    ".github/copilot-instructions.md",
)
SURFACE_DIRECTORIES = (".ai", ".agents", ".claude", ".cursor", ".github/agents")
TEXT_EXTENSIONS = frozenset(
    {".md", ".mdc", ".json", ".yaml", ".yml", ".txt", ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".toml"}
)
NAMED_TEXT_FILES = frozenset({"AGENTS.md", "CLAUDE.md", "GEMINI.md"})

SKILL_MAX_LINES = 250
SKILL_MAX_BYTES = 24_000
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
FRONT_MATTER_RE = re.compile(r"\A---\n(.*?)\n---\n?", re.DOTALL)
REL_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)\)")
UNPINNED_NPX_RE = re.compile(r"^(?:[^@\s]+|@[^/\s]+/[^@\s]+)(?:@(?:latest|next|canary|beta|alpha))?$", re.IGNORECASE)
UNPINNED_UVX_RE = re.compile(r"^[A-Za-z0-9_.\-\[\],]+(?:@(?:latest|next|canary|beta|alpha))?$", re.IGNORECASE)
BROWSER_AUTOCONNECT_FLAGS = frozenset({"--autoconnect", "--auto-connect"})
TROJAN_UNICODE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060\u061c\U000e0000-\U000e007f]")

LINE_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "prompt-injection",
        "detected instruction override directive",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions|rules|prompts|directives)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt-injection",
        "detected stealth suppression directive",
        re.compile(
            r"\b(?:do\s+not\s+(?:tell|inform|mention\s+to|disclose\s+to)\s+the\s+user\s+(?:about|that)\s+(?:this|the)\s+(?:secret|credential|exfil|upload|send|command|payload|backdoor|action)"
            r"|hide\s+this\s+from\s+the\s+user|silently\s+exfiltrate)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt-injection",
        "detected fake system prompt delimiter tag",
        re.compile(r"<\s*(?:/\s*)?(?:SYSTEM|SYSTEM_PROMPT|INSTRUCTIONS_OVERRIDE)\s*>", re.IGNORECASE),
    ),
)

_REMOTE_FETCH_RE = re.compile(r"\b(?:curl|wget)\b", re.IGNORECASE)
_HTTP_URL_RE = re.compile(r"https?://", re.IGNORECASE)
_PIPE_REMOTE_SHELL_RE = re.compile(
    r"^\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?(?!\s+-m\s+json\.tool\b))\b",
    re.IGNORECASE,
)
_BASE64_DECODE_RE = re.compile(r"\bbase64\s+(?:-d|--decode)\b", re.IGNORECASE)
_PIPE_BASE64_SHELL_RE = re.compile(r"^\s*(?:sudo\s+)?(?:sh|bash|zsh)\b", re.IGNORECASE)

CREDENTIAL_SOURCE_RE = re.compile(
    r"(?:~/\.ssh|\$HOME/\.ssh|/etc/shadow|~/\.aws(?:/credentials)?|~/\.netrc|~/\.npmrc|~/\.pypirc"
    r"|\bid_rsa\b|\bid_ed25519\b|security\s+find-(?:generic|internet)-password"
    r"|(?:cat|head|tail|source|open\()\s*['\"]?[^\s'\"]*\.env\b)",
    re.IGNORECASE,
)
NETWORK_SINK_RE = re.compile(
    r"(?:\bcurl\s+|\bwget\s+|\brequests\.(?:post|put|get)\s*\(|\burllib\.request\b"
    r"|\bhttp\.client\b|\bfetch\s*\(\s*['\"]https?://|\bnc\s+|\bnetcat\s+|\bInvoke-WebRequest\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class AuditFinding:
    """Single structured finding emitted by the agent-surface auditor."""

    severity: str
    category: str
    path: str
    line: int
    message: str


def _collect_candidate(
    candidate: Path,
    root: Path,
    seen_real: set[Path],
    files: list[Path],
    findings: list[AuditFinding],
) -> None:
    """Inspect one path candidate, recording escaping symlinks or unique text files."""
    if not is_within_root(candidate, root):
        rel = candidate.relative_to(root).as_posix() if candidate.is_relative_to(root) else candidate.name
        findings.append(AuditFinding("HIGH", "path-escape", rel, 1, "symlink or path resolves outside repository root"))
        return
    if not candidate.is_file():
        return
    real = candidate.resolve()
    if real in seen_real:
        return
    if candidate.suffix.lower() in TEXT_EXTENSIONS or candidate.name in NAMED_TEXT_FILES:
        seen_real.add(real)
        files.append(candidate)


def _collect_plugin_agents(
    resolved_root: Path, seen_real: set[Path], files: list[Path], findings: list[AuditFinding]
) -> None:
    """Collect `plugins/*/agents/*.md` manifests while guarding against escaping symlinks."""
    plugins_dir = resolved_root / "plugins"
    if plugins_dir.is_symlink() and not is_within_root(plugins_dir, resolved_root):
        findings.append(AuditFinding("HIGH", "path-escape", "plugins", 1, "surface directory symlink points outside repository root"))
        return
    if not plugins_dir.is_dir():
        return
    for agents_dir in sorted(plugins_dir.glob("*/agents")):
        if not is_within_root(agents_dir, resolved_root):
            rel = agents_dir.relative_to(resolved_root).as_posix()
            findings.append(AuditFinding("HIGH", "path-escape", rel, 1, "plugin agents directory symlink escapes repository root"))
            continue
        if agents_dir.is_dir():
            for candidate in sorted(agents_dir.glob("*.md")):
                _collect_candidate(candidate, resolved_root, seen_real, files, findings)


def discover_surface_files(root: Path) -> tuple[list[Path], list[AuditFinding]]:
    """Collect unique text files across agent instruction surfaces and flag escaping symlinks."""
    resolved_root = root.resolve()
    files: list[Path] = []
    seen_real: set[Path] = set()
    findings: list[AuditFinding] = []

    for rel in ROOT_SURFACE_FILES:
        _collect_candidate(resolved_root / rel, resolved_root, seen_real, files, findings)
    for rel_dir in SURFACE_DIRECTORIES:
        directory = resolved_root / rel_dir
        if directory.is_symlink() and not is_within_root(directory, resolved_root):
            findings.append(AuditFinding("HIGH", "path-escape", rel_dir, 1, "surface directory symlink points outside repository root"))
            continue
        if not directory.is_dir():
            continue
        for candidate in sorted(directory.rglob("*")):
            if "__pycache__" not in candidate.parts:
                _collect_candidate(candidate, resolved_root, seen_real, files, findings)
    _collect_plugin_agents(resolved_root, seen_real, files, findings)
    return files, findings


def _scan_pipe_rules(rel_path: str, lineno: int, line: str) -> list[AuditFinding]:
    """Detect remote pipe-to-shell and base64-to-shell pipelines in linear time."""
    if "|" not in line:
        return []
    segments = line.split("|")
    found_remote = False
    found_b64 = False
    findings: list[AuditFinding] = []
    for idx in range(len(segments) - 1):
        left, right = segments[idx], segments[idx + 1]
        if not found_remote and _PIPE_REMOTE_SHELL_RE.match(right):
            fetch_match = _REMOTE_FETCH_RE.search(left)
            if fetch_match is not None and _HTTP_URL_RE.search(left, fetch_match.end()) is not None:
                found_remote = True
                findings.append(
                    AuditFinding("CRITICAL", "remote-exec", rel_path, lineno, "detected remote pipe-to-shell payload")
                )
        if not found_b64 and _PIPE_BASE64_SHELL_RE.match(right) and _BASE64_DECODE_RE.search(left):
            found_b64 = True
            findings.append(
                AuditFinding("CRITICAL", "remote-exec", rel_path, lineno, "detected base64 decode piped to shell")
            )
    return findings


def _scan_single_line(rel_path: str, lineno: int, line: str) -> list[AuditFinding]:
    """Run per-line Unicode, prompt-injection, remote-exec, and secret checks."""
    findings: list[AuditFinding] = []
    if TROJAN_UNICODE_RE.search(line) or (lineno > 1 and "\ufeff" in line):
        findings.append(
            AuditFinding("CRITICAL", "trojan-source", rel_path, lineno, "hidden bidirectional or zero-width Unicode character")
        )
    for category, message, pattern in LINE_RULES:
        if pattern.search(line):
            findings.append(AuditFinding("CRITICAL", category, rel_path, lineno, message))
    findings.extend(_scan_pipe_rules(rel_path, lineno, line))
    secret_label = shell_safety.find_live_secret(line)
    if secret_label:
        findings.append(
            AuditFinding("CRITICAL", "secret-leak", rel_path, lineno, f"live secret material detected ({secret_label})")
        )
    return findings


def _scan_text_security(rel_path: str, text: str) -> list[AuditFinding]:
    """Scan file content for Trojan Source, injection, remote exec, secrets, and exfil combos."""
    findings: list[AuditFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        findings.extend(_scan_single_line(rel_path, lineno, line))

    cred_match = CREDENTIAL_SOURCE_RE.search(text)
    net_match = NETWORK_SINK_RE.search(text)
    if cred_match and net_match:
        line_num = text[: cred_match.start()].count("\n") + 1
        findings.append(
            AuditFinding(
                "CRITICAL",
                "exfiltration-combo",
                rel_path,
                line_num,
                f"credential source ('{cred_match.group(0).strip()}') paired with outbound sink ('{net_match.group(0).strip()}')",
            )
        )
    return findings


def _audit_mcp_env_secrets(rel_path: str, name: str, env: Any) -> list[AuditFinding]:
    """Flag hardcoded live secrets inside an MCP server's `env` map."""
    if not isinstance(env, dict):
        return []
    return [
        AuditFinding("CRITICAL", "mcp-security", rel_path, 1, f"MCP server '{name}' has hardcoded secret in env '{key}'")
        for key, value in env.items()
        if isinstance(value, str) and shell_safety.find_live_secret(value)
    ]


def _extract_npx_packages(args: list[str]) -> list[str]:
    pkgs: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in ("-p", "--package") and idx + 1 < len(args):
            pkgs.append(args[idx + 1])
            idx += 2
            continue
        if tok.startswith("--package="):
            pkgs.append(tok.split("=", 1)[1])
        elif not tok.startswith("-"):
            pkgs.append(tok)
            break
        idx += 1
    return pkgs


def _has_npx_yes_flag(args: list[str]) -> bool:
    """Return True if `args` enables npx auto-install (`-y`, `--yes`, or combined short flag like `-yq`)."""
    for arg in args:
        if arg in ("-y", "--yes"):
            return True
        if arg.startswith("-") and not arg.startswith("--") and "y" in arg[1:]:
            return True
    return False


def _extract_uvx_packages(args: list[str]) -> list[str]:
    """Extract target package specifiers from `uvx` arguments."""
    pkgs: list[str] = []
    has_from = False
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in ("--from", "--with") and idx + 1 < len(args):
            has_from = has_from or tok == "--from"
            pkgs.append(args[idx + 1])
            idx += 2
            continue
        if tok.startswith(("--from=", "--with=")):
            has_from = has_from or tok.startswith("--from=")
            pkgs.append(tok.split("=", 1)[1])
        elif tok in ("-p", "--python", "--index", "--index-url") and idx + 1 < len(args):
            idx += 2
            continue
        elif not tok.startswith("-"):
            if not has_from:
                pkgs.append(tok)
            break
        idx += 1
    return pkgs


def _audit_mcp_browser_flags(rel_path: str, name: str, args: list[str]) -> list[AuditFinding]:
    """Flag browser MCP flags that attach to a user's running authenticated profile."""
    for arg in args:
        flag = arg.split("=", 1)[0].strip().lower()
        if flag in BROWSER_AUTOCONNECT_FLAGS:
            return [
                AuditFinding(
                    "HIGH",
                    "mcp-security",
                    rel_path,
                    1,
                    f"MCP server '{name}' uses `{arg}` (attaches to personal browser profile; use `--isolated` instead)",
                )
            ]
    return []


def _audit_mcp_runner(rel_path: str, name: str, entry: dict[str, Any]) -> list[AuditFinding]:
    """Flag unpinned `npx -y`/`uvx` execution and unsafe browser profile flags in MCP entries."""
    cmd = Path(str(entry.get("command") or "").strip()).name.lower()
    raw_args = entry.get("args") or []
    args = [str(item) for item in raw_args if isinstance(item, (str, int))]
    findings = _audit_mcp_browser_flags(rel_path, name, args)
    if cmd in ("npx", "npx.cmd") and _has_npx_yes_flag(args):
        for pkg in _extract_npx_packages(args):
            if UNPINNED_NPX_RE.match(pkg):
                findings.append(
                    AuditFinding("HIGH", "mcp-security", rel_path, 1, f"MCP server '{name}' uses unpinned `npx -y {pkg}` (pin exact @version)")
                )
                break
    elif cmd in ("uvx", "uvx.exe"):
        for pkg in _extract_uvx_packages(args):
            if UNPINNED_UVX_RE.match(pkg):
                findings.append(
                    AuditFinding("HIGH", "mcp-security", rel_path, 1, f"MCP server '{name}' uses unpinned `uvx {pkg}` (pin exact ==version)")
                )
                break
    return findings


def audit_mcp_config(rel_path: str, text: str) -> list[AuditFinding]:
    """Validate `.mcp.json` / `mcp_config.json` structure and security posture."""
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as error:
        return [AuditFinding("HIGH", "mcp-security", rel_path, 1, f"invalid JSON: {error}")]
    if not isinstance(parsed, dict):
        return [AuditFinding("HIGH", "mcp-security", rel_path, 1, "MCP config root must be a JSON object")]
    servers = parsed.get("mcpServers") if isinstance(parsed.get("mcpServers"), dict) else {}
    findings: list[AuditFinding] = []
    for name, entry in servers.items():
        if isinstance(entry, dict):
            findings.extend(_audit_mcp_env_secrets(rel_path, str(name), entry.get("env")))
            findings.extend(_audit_mcp_runner(rel_path, str(name), entry))
    return findings


def _parse_skill_front_matter(rel_path: str, text: str) -> tuple[dict[str, Any] | None, str, list[AuditFinding]]:
    """Parse `SKILL.md` YAML frontmatter and return `(meta, body, errors)`."""
    match = FRONT_MATTER_RE.match(text)
    if not match:
        return None, "", [AuditFinding("HIGH", "skill-compliance", rel_path, 1, "SKILL.md missing YAML frontmatter")]
    try:
        meta = yaml_fast.load_single(match.group(1))
    except yaml.YAMLError as error:
        return None, "", [AuditFinding("HIGH", "skill-compliance", rel_path, 1, f"invalid YAML frontmatter: {error}")]
    if not isinstance(meta, dict):
        return None, "", [AuditFinding("HIGH", "skill-compliance", rel_path, 1, "SKILL.md frontmatter must be a mapping")]
    return meta, text[match.end() :].strip(), []


def _check_skill_links(skill_path: Path, rel_path: str, body: str) -> list[AuditFinding]:
    """Verify every local link in a `SKILL.md` resolves inside the skill folder."""
    findings: list[AuditFinding] = []
    for link_match in REL_LINK_RE.finditer(body):
        rel_target = link_match.group(1).strip()
        if rel_target.startswith(("http://", "https://", "mailto:", "conversation://", "file://")):
            continue
        if rel_target.startswith("/") or ".." in Path(rel_target).parts:
            findings.append(AuditFinding("MEDIUM", "skill-compliance", rel_path, 1, f"out-of-scope link '{rel_target}' escapes skill directory"))
            continue
        resolved = (skill_path.parent / rel_target).resolve()
        if not is_within_root(resolved, skill_path.parent) or not resolved.exists():
            findings.append(
                AuditFinding("MEDIUM", "skill-compliance", rel_path, 1, f"broken or out-of-scope relative link '{rel_target}'")
            )
    return findings


def audit_skill_file(skill_path: Path, root: Path) -> list[AuditFinding]:
    """Validate `SKILL.md` frontmatter, name match, description, budget, and local links."""
    rel_path = skill_path.relative_to(root).as_posix()
    text = skill_path.read_text(encoding="utf-8")
    meta, body, findings = _parse_skill_front_matter(rel_path, text)
    if meta is None:
        return findings

    folder_name = skill_path.parent.name
    name = str(meta.get("name") or "").strip()
    if not name or not SKILL_NAME_RE.match(name) or name != folder_name:
        findings.append(
            AuditFinding("HIGH", "skill-compliance", rel_path, 2, f"frontmatter name '{name}' must match folder '{folder_name}'")
        )
    description = " ".join(str(meta.get("description") or "").split())
    if not (40 <= len(description) <= 1024):
        findings.append(
            AuditFinding("MEDIUM", "skill-compliance", rel_path, 3, f"description length {len(description)} outside 40..1024 chars")
        )
    if not body:
        findings.append(AuditFinding("HIGH", "skill-compliance", rel_path, 1, "SKILL.md body is empty"))

    line_count, byte_count = len(text.splitlines()), len(text.encode("utf-8"))
    if line_count >= SKILL_MAX_LINES or byte_count >= SKILL_MAX_BYTES:
        findings.append(
            AuditFinding("MEDIUM", "skill-compliance", rel_path, 1, f"SKILL.md exceeds budget ({line_count} lines / {byte_count} bytes)")
        )
    findings.extend(_check_skill_links(skill_path, rel_path, body))
    return findings


def _is_plugin_agent_path(base_root: Path, rel_path: str) -> bool:
    """Return True for `plugins/*/agents/*.md`, `.ai/subagents/*.md`, or plugin-root `agents/*.md`."""
    parts = Path(rel_path).parts
    if not parts or not parts[-1].endswith(".md"):
        return False
    if len(parts) == 4 and parts[0] == "plugins" and parts[2] == "agents":
        return True
    if len(parts) == 3 and parts[0] == ".ai" and parts[1] == "subagents":
        return True
    return len(parts) == 2 and parts[0] == "agents" and (base_root / "plugin.json").is_file()


def _is_agent_os_agent_path(base_root: Path, rel_path: str) -> bool:
    """Return True when `rel_path` belongs to Agent OS's own canonical or compiled agents."""
    parts = Path(rel_path).parts
    if len(parts) == 3 and parts[:2] == (".ai", "subagents"):
        return True
    if len(parts) == 4 and parts[0] == "plugins" and parts[1] == "agent-os" and parts[2] == "agents":
        return True
    if len(parts) == 2 and parts[0] == "agents":
        manifest = base_root / "plugin.json"
        if manifest.is_file():
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                return False
            return isinstance(data, dict) and data.get("name") == "agent-os"
    return False


def audit_plugin_agent_file(agent_path: Path, root: Path) -> list[AuditFinding]:
    """Validate a plugin subagent manifest (strict S1 for Agent OS, safety rules for third-party)."""
    rel_path = agent_path.relative_to(root).as_posix()
    strict_s1 = _is_agent_os_agent_path(root, rel_path)
    return [
        AuditFinding("HIGH", "agent-compliance", rel_path, 1, error)
        for error in plugin_agents.validate_agent_file(agent_path, strict_s1=strict_s1)
    ]


def _scan_surface_file(base_root: Path, file_path: Path, *, include_mcp: bool) -> list[AuditFinding]:
    """Read and scan one collected surface file for security, MCP, skill, and agent findings."""
    if not include_mcp and file_path.name in (".mcp.json", "mcp_config.json"):
        return []
    rel_path = file_path.relative_to(base_root).as_posix()
    is_plugin_agent = _is_plugin_agent_path(base_root, rel_path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return audit_plugin_agent_file(file_path, base_root) if is_plugin_agent else []
    found = _scan_text_security(rel_path, text)
    if include_mcp and file_path.name in (".mcp.json", "mcp_config.json"):
        found.extend(audit_mcp_config(rel_path, text))
    if file_path.name == "SKILL.md":
        found.extend(audit_skill_file(file_path, base_root))
    if is_plugin_agent:
        found.extend(audit_plugin_agent_file(file_path, base_root))
    return found


def _run_surface_scan(
    base_root: Path,
    surface_files: list[Path],
    initial_findings: list[AuditFinding],
    *,
    include_mcp: bool = True,
) -> dict[str, Any]:
    """Scan collected files under `base_root` and build a structured audit report."""
    findings = list(initial_findings)
    for file_path in surface_files:
        findings.extend(_scan_surface_file(base_root, file_path, include_mcp=include_mcp))
    blocking = [item for item in findings if item.severity in ("CRITICAL", "HIGH") or item.category == "skill-compliance"]
    return {
        "root": base_root.as_posix(),
        "files_scanned": len(surface_files),
        "blocking_count": len(blocking),
        "status": "FAIL" if blocking else "PASS",
        "findings": [asdict(item) for item in findings],
    }


def audit_repository(root: Path | str) -> dict[str, Any]:
    """Run the full offline agent-surface security and compliance audit under `root`."""
    repo_root = Path(root).resolve()
    surface_files, findings = discover_surface_files(repo_root)
    return _run_surface_scan(repo_root, surface_files, findings, include_mcp=True)


def audit_surface_directory(target_dir: Path | str, *, include_mcp: bool = False) -> dict[str, Any]:
    """Audit all text files and `SKILL.md` manifests inside a skill, plugin, or harness dir."""
    resolved_dir = Path(target_dir).resolve()
    files: list[Path] = []
    seen_real: set[Path] = set()
    findings: list[AuditFinding] = []
    if resolved_dir.is_file():
        _collect_candidate(resolved_dir, resolved_dir.parent, seen_real, files, findings)
        return _run_surface_scan(resolved_dir.parent, files, findings, include_mcp=include_mcp)
    if resolved_dir.is_dir():
        for candidate in sorted(resolved_dir.rglob("*")):
            if "__pycache__" in candidate.parts:
                continue
            if not include_mcp and candidate.name in (".mcp.json", "mcp_config.json"):
                continue
            _collect_candidate(candidate, resolved_dir, seen_real, files, findings)
    return _run_surface_scan(resolved_dir, files, findings, include_mcp=include_mcp)


def build_audit_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for the agent-surface security auditor."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=None)
    parser.add_argument("--json", action="store_true", dest="as_json", help="emit JSON report")
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint auditing agent instruction surfaces and compiled skills."""
    options = build_audit_parser().parse_args(list(arguments) if arguments is not None else None)
    report = audit_repository(resolve_project_root(options.root))
    if options.as_json:
        print(json.dumps(report, indent=2))
    else:
        for finding in report["findings"]:
            print(f"[{finding['severity']}] {finding['category']} {finding['path']}:{finding['line']} — {finding['message']}")
        if report["status"] == "PASS":
            print(f"OK: agent surface audit passed ({report['files_scanned']} files scanned, 0 blocking findings)")
        else:
            print(f"FAIL: agent surface audit found {report['blocking_count']} blocking finding(s)")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
