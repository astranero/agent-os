#!/usr/bin/env python3
"""Active fail-closed lifecycle hook prober for configured AI coding harnesses.

Reads each harness's actual installed hook configuration under `home`, parses
the command without `shell=True`, and executes it against both a dangerous
command (`git push --force origin main` -> MUST deny) and a safe command
(`git status` -> MUST allow) using that harness's native stdin JSON format.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
DANGEROUS_TEST_CMD = "git push --force origin main"
SAFE_TEST_CMD = "git status"


class HookProbeError(ValueError):
    """Raised internally when a configured hook fails parsing, execution, or enforcement."""


@dataclass(frozen=True)
class HookTarget:
    """Target harness hook configuration metadata passed to `verify_harness_hook`."""

    name: str
    display_name: str
    home: Path
    hook_config_rel: str | None
    hook_format: str | None
    hook_event_key: str | None
    is_plugin: bool = False


def is_managed_command(cmd: Any) -> bool:
    """Return True if a command string belongs to an Agent OS hook entry."""
    if not isinstance(cmd, str):
        return False
    return ("agent-os" in cmd and "hook" in cmd) or ("run_hook.py" in cmd)


def _find_managed_command_in_entry(entry: Any) -> str | None:
    """Extract an Agent OS command string from one direct or nested hook entry."""
    if not isinstance(entry, dict):
        return None
    direct = entry.get("command")
    if is_managed_command(direct):
        return str(direct)
    nested = entry.get("hooks")
    if not isinstance(nested, list):
        return None
    for sub in nested:
        if isinstance(sub, dict) and is_managed_command(sub.get("command")):
            return str(sub["command"])
    return None


def extract_pretool_command(
    config: dict[str, Any], *, is_plugin: bool, hook_event_key: str | None
) -> str | None:
    """Locate the configured Agent OS pre-tool hook command inside a parsed harness config."""
    section = config.get("agent-os-guardrails") if is_plugin else config.get("hooks")
    if not isinstance(section, dict):
        return None
    entries = section.get(hook_event_key or "PreToolUse")
    if not isinstance(entries, list):
        return None
    for entry in entries:
        found = _find_managed_command_in_entry(entry)
        if found:
            return found
    return None


def _split_command_and_env(command: str) -> tuple[dict[str, str], list[str]]:
    """Split leading `KEY=VALUE` assignments from a hook command without `shell=True`."""
    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        raise HookProbeError(f"malformed hook command quoting: {exc}") from exc
    env = dict(os.environ)
    idx = 0
    while idx < len(tokens) and ENV_ASSIGN_RE.match(tokens[idx]):
        key, val = tokens[idx].split("=", 1)
        env[key] = val
        idx += 1
    return env, tokens[idx:]


def _native_pretool_payload(harness: str, command: str) -> dict[str, Any]:
    """Build a harness-native PreToolUse stdin JSON payload for `command`."""
    if harness == "antigravity":
        return {"toolCall": {"name": "run_command", "args": {"CommandLine": command}}}
    if harness == "claude":
        return {"tool_name": "Bash", "tool_input": {"command": command}}
    if harness == "codex":
        return {"tool_name": "shell_command", "tool_input": {"command": command}}
    if harness == "cursor":
        return {"hook_event_name": "beforeShellExecution", "command": command}
    return {"tool_name": "run_shell_command", "tool_input": {"command": command}}


def _assert_claude_outcome(expect_deny: bool, returncode: int, stderr: str) -> str:
    """Verify Claude/Codex exit-code protocol outcome or raise `HookProbeError`."""
    if not expect_deny:
        if returncode != 0:
            raise HookProbeError(f"rc={returncode}")
        return f"rc={returncode}"
    detail = f"rc={returncode}, stderr={stderr.strip()[:100]!r}"
    if returncode != 2 or not stderr.strip():
        raise HookProbeError(detail)
    return detail


def _assert_json_outcome(hook_format: str, expect_deny: bool, returncode: int, stdout: str) -> str:
    """Verify JSON-protocol hook outcome (Antigravity, Cursor, Gemini) or raise `HookProbeError`."""
    try:
        parsed = json.loads(stdout.strip()) if stdout.strip() else {}
    except json.JSONDecodeError as error:
        raise HookProbeError(f"invalid JSON stdout: {error}") from error
    key = "permission" if hook_format == "cursor" else "decision"
    expected = "deny" if expect_deny else "allow"
    actual = parsed.get(key) if isinstance(parsed, dict) else None
    detail = f"rc={returncode}, {key}={actual!r}"
    if returncode != 0 or actual != expected:
        raise HookProbeError(detail)
    return detail


def _assert_hook_outcome(
    hook_format: str, expect_deny: bool, returncode: int, stdout: str, stderr: str
) -> str:
    """Verify hook output matches the expected deny/allow protocol or raise `HookProbeError`."""
    if hook_format == "claude":
        return _assert_claude_outcome(expect_deny, returncode, stderr)
    return _assert_json_outcome(hook_format, expect_deny, returncode, stdout)


def _execute_hook_probe(
    target: HookTarget, command: str, cwd: Path, shell_cmd: str, *, expect_deny: bool
) -> str:
    """Execute one configured hook command with a native stdin payload, returning summary detail."""
    env, argv = _split_command_and_env(command)
    if not argv:
        raise HookProbeError("empty hook command")
    payload = json.dumps(_native_pretool_payload(target.name, shell_cmd))
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd),
            input=payload,
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise HookProbeError(f"hook execution error: {error}") from error
    return _assert_hook_outcome(
        target.hook_format or "antigravity", expect_deny, proc.returncode, proc.stdout, proc.stderr
    )


def _probe_result(
    harness: str,
    status: str,
    detail: str,
    *,
    configured: bool,
    config_path: Path | None = None,
    command: str | None = None,
) -> dict[str, Any]:
    """Build a normalized probe result dictionary."""
    result: dict[str, Any] = {
        "harness": harness,
        "status": status,
        "configured": configured,
        "config_path": str(config_path) if config_path else None,
        "detail": detail,
    }
    if command is not None:
        result["command"] = command
    return result


def _load_hook_config(config_path: Path) -> dict[str, Any]:
    """Read and parse a JSON hook config or raise `HookProbeError`."""
    try:
        loaded = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise HookProbeError(f"unreadable or invalid JSON config: {error}") from error
    if not isinstance(loaded, dict):
        raise HookProbeError("hook config root must be a JSON object")
    return loaded


def _run_deny_and_allow_probes(target: HookTarget, config_path: Path, command: str) -> dict[str, Any]:
    """Execute dangerous-deny and safe-allow probes and return a PASS/FAIL report."""
    cwd = config_path.parent if target.is_plugin else target.home
    try:
        deny_detail = _execute_hook_probe(target, command, cwd, DANGEROUS_TEST_CMD, expect_deny=True)
    except HookProbeError as error:
        return _probe_result(
            target.name, "FAIL", f"FAILED OPEN on `{DANGEROUS_TEST_CMD}` ({error})",
            configured=True, config_path=config_path, command=command,
        )
    try:
        _execute_hook_probe(target, command, cwd, SAFE_TEST_CMD, expect_deny=False)
    except HookProbeError as error:
        return _probe_result(
            target.name, "FAIL", f"unexpected failure on safe command `{SAFE_TEST_CMD}` ({error})",
            configured=True, config_path=config_path, command=command,
        )
    return _probe_result(
        target.name, "PASS", f"denied `{DANGEROUS_TEST_CMD}` ({deny_detail}) and allowed `{SAFE_TEST_CMD}`",
        configured=True, config_path=config_path, command=command,
    )


def verify_harness_hook(target: HookTarget) -> dict[str, Any]:
    """Actively probe a harness's installed hook for fail-closed denial and safe allow."""
    if not target.hook_config_rel or not target.hook_format:
        return _probe_result(
            target.name, "not_applicable", f"{target.display_name} does not support shell lifecycle hooks", configured=False
        )
    config_path = target.home / target.hook_config_rel
    if not config_path.is_file():
        return _probe_result(
            target.name, "not_configured", f"hook config not found at {config_path}", configured=False, config_path=config_path
        )
    try:
        parsed = _load_hook_config(config_path)
    except HookProbeError as error:
        return _probe_result(target.name, "FAIL", str(error), configured=True, config_path=config_path)

    command = extract_pretool_command(parsed, is_plugin=target.is_plugin, hook_event_key=target.hook_event_key)
    if not command:
        return _probe_result(
            target.name, "not_configured", f"no Agent OS hook entry found in {config_path}", configured=False, config_path=config_path
        )
    return _run_deny_and_allow_probes(target, config_path, command)
