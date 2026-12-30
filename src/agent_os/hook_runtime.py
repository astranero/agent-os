#!/usr/bin/env python3
"""Portable, zero-dependency lifecycle hook runtime for Agent OS.

Supports Antigravity (`--format antigravity`), Claude Code / Codex CLI
(`--format claude`), Cursor (`--format cursor`), and Gemini CLI
(`--format gemini`) across:

* `pre-tool`: shell safety gate, live-secret blocking, and role-boundary guard
* `post-tool`: dirty-file tracking (cleared only on passing verification) and
  fast single-file hazard scanning
* `pre-invocation`: one-shot high-severity security/hazard alert injection
* `stop`: one-shot repo-aware Generator != Verifier gate before stop
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agent_os import hook_policy, telemetry
from agent_os.hook_policy import (
    ALWAYS_PROTECTED_FILES,
    ALWAYS_PROTECTED_PREFIXES,
    DEPENDENCY_FILES,
    PROD_CODE_PREFIXES,
    REPO_GUARD_ENGINE_ARG_RE,
    REPO_GUARD_POST_HOOK_RE,
    REPO_HOOK_CONFIG_RELS,
    detect_active_role,
    detect_repo_guard_engine_hook,
    evaluate_role_write,
)
from agent_os.paths import resolve_project_root

if TYPE_CHECKING:
    from agent_os.hook_hazards import (
        JS_BLANKET_IGNORE_RE,
        JS_TEST_SKIP_RE,
        JS_TOKEN_RE,
        PY_BLANKET_IGNORE_RE,
        TROJAN_UNICODE_RE,
        scan_file_hazards,
    )

_LAZY_HAZARD_EXPORTS = frozenset({
    "JS_BLANKET_IGNORE_RE", "JS_TEST_SKIP_RE", "JS_TOKEN_RE",
    "PY_BLANKET_IGNORE_RE", "TROJAN_UNICODE_RE", "scan_file_hazards",
})


def __getattr__(name: str) -> Any:
    if name in _LAZY_HAZARD_EXPORTS:
        from agent_os import hook_hazards
        return getattr(hook_hazards, name)
    if name == "hook_hazards":
        from agent_os import hook_hazards
        return hook_hazards
    if name == "shell_safety":
        from agent_os import shell_safety
        return shell_safety
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

SUPPORTED_FORMATS = ("antigravity", "claude", "cursor", "gemini")

SHELL_TOOLS = frozenset(
    {
        "run_command",
        "bash",
        "shell",
        "execute_command",
        "shell_command",
        "exec_command",
        "run_shell_command",
        "run_terminal_cmd",
        "beforeshellexecution",
    }
)
WRITE_TOOLS = frozenset(
    {
        "write_file",
        "write_to_file",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
        "write",
        "edit",
        "multiedit",
        "notebookedit",
        "apply_patch",
        "replace",
        "afterfileedit",
    }
)
_MCP_WRITE_TOOL_RE = re.compile(r"^mcp__[^_]+__(?:write|edit|create|delete|update|patch|put|post|exec|run)", re.IGNORECASE)


def _is_write_tool(tool_name: str) -> bool:
    return tool_name in WRITE_TOOLS or bool(_MCP_WRITE_TOOL_RE.match(tool_name))
COMMAND_ARG_KEYS = ("CommandLine", "commandLine", "command", "cmd")
PATH_ARG_KEYS = ("Path", "TargetFile", "file_path", "path", "target_file", "filePath", "AbsolutePath")
PATCH_ARG_KEYS = ("patch", "input", "diff", "content")
APPLY_PATCH_FILE_RE = re.compile(r"^\*\*\*\s+(?:(?:Update|Add|Delete)\s+File|Move\s+to):\s*(.+?)\s*$", re.MULTILINE)
CODE_EXTENSIONS = frozenset(
    {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".rb", ".sh", ".yml", ".yaml", ".json", ".sql"}
)
VERIFY_COMMAND_RE = re.compile(
    r"(?:\bagent[-_]os\s+verify\b"
    r"|\bverify_harness\.py\b"
    r"|\brepo-guard\s+check\b"
    r"|\bpytest\b"
    r"|\bpython3?\s+-m\s+unittest\b"
    r"|\b(?:npm|pnpm|yarn)\s+(?:run\s+)?test\b"
    r"|\b(?:vitest|jest)\b"
    r"|\b(?:cargo|go|swift|make)\s+test\b"
    r"|(?:^|[\s;&|(])(?:\./|bash\s+|sh\s+)?verify\.sh\b)",
    re.IGNORECASE,
)

# Backwards-compatible aliases for callers importing policy/state helpers from `hook_runtime`.
_parse_role_permissions_stdlib = hook_policy.parse_role_permissions_stdlib
_relative_repo_path = hook_policy.relative_repo_path
_session_state_path = hook_policy.session_state_path
_load_state = hook_policy.load_state
_save_state = hook_policy.save_state

__all__ = [
    "ALWAYS_PROTECTED_FILES",
    "ALWAYS_PROTECTED_PREFIXES",
    "DEPENDENCY_FILES",
    "JS_BLANKET_IGNORE_RE",
    "JS_TEST_SKIP_RE",
    "JS_TOKEN_RE",
    "PROD_CODE_PREFIXES",
    "PY_BLANKET_IGNORE_RE",
    "REPO_GUARD_ENGINE_ARG_RE",
    "REPO_GUARD_POST_HOOK_RE",
    "REPO_HOOK_CONFIG_RELS",
    "SUPPORTED_FORMATS",
    "TROJAN_UNICODE_RE",
    "build_hook_parser",
    "detect_active_role",
    "detect_repo_guard_engine_hook",
    "evaluate_pre_tool",
    "evaluate_role_write",
    "extract_tool_info",
    "handle_post_tool",
    "handle_pre_invocation",
    "handle_stop",
    "main",
    "read_stdin_payload",
    "resolve_repo_root",
    "run_hook",
    "scan_file_hazards",
]


def read_stdin_payload() -> dict[str, Any]:
    """Read hook JSON payload from stdin, returning `{}` when empty or malformed."""
    raw = "" if sys.stdin.isatty() else sys.stdin.read().strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def extract_tool_info(payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Extract normalized `(tool_name, args_dict)` across Antigravity, Claude, Codex, Cursor, Gemini."""
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        name = str(tool_call.get("name") or "").strip().lower()
        args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
        return name, args

    explicit_name = str(payload.get("tool_name") or "").strip().lower()
    if explicit_name:
        args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        return explicit_name, args

    hook_event = str(payload.get("hook_event_name") or "").strip().lower()
    if hook_event == "beforeshellexecution" or isinstance(payload.get("command"), str):
        return "beforeshellexecution", payload
    if hook_event == "afterfileedit" or isinstance(payload.get("file_path"), str):
        return "afterfileedit", payload
    return "", {}


def _first_string_arg(args: dict[str, Any], keys: tuple[str, ...]) -> str:
    """Return the first non-empty string value for any key in `keys`."""
    for key in keys:
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _extract_target_paths(tool_name: str, args: dict[str, Any]) -> list[str]:
    """Extract one or more edited file paths from write/edit/apply_patch arguments."""
    direct = _first_string_arg(args, PATH_ARG_KEYS)
    if direct:
        return [direct]
    if tool_name == "apply_patch":
        patch_text = _first_string_arg(args, PATCH_ARG_KEYS)
        if patch_text:
            return [match.group(1).strip() for match in APPLY_PATCH_FILE_RE.finditer(patch_text)]
    return []


def resolve_repo_root(payload: dict[str, Any], explicit_root: Path | None) -> Path:
    """Resolve the workspace repository root from explicit CLI flag, payload, or `Path.cwd()`."""
    if explicit_root is not None:
        return explicit_root.resolve()
    for list_key in ("workspacePaths", "workspace_roots"):
        roots = payload.get(list_key)
        if isinstance(roots, list) and roots and isinstance(roots[0], str) and roots[0].strip():
            return Path(roots[0]).resolve()
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        return resolve_project_root(cwd=Path(cwd))
    return resolve_project_root()


def _evaluate_ifc_if_active(
    payload: dict[str, Any], tool_name: str, args: dict[str, Any], repo_root: Path,
) -> str | None:
    """Run APPA prospective Rule-of-Two IFC check via Airlock broker (preferred) or local SQLite."""
    session_id = os.environ.get("AGENT_OS_AIRLOCK_SESSION", "").strip()
    ifc_enabled = os.environ.get("AGENT_OS_IFC", "").strip().lower() in ("1", "true", "yes")
    if not session_id and not ifc_enabled:
        return None
    sid = session_id or str(payload.get("conversationId") or payload.get("conversation_id") or payload.get("session_id") or "default")
    ifc_url = os.environ.get("AGENT_OS_AIRLOCK_IFC_URL", "").strip()
    broker_tok = os.environ.get("AGENT_OS_AIRLOCK_BROKER_TOKEN", "").strip()
    if ifc_url and broker_tok:
        from agent_os import credential_broker
        try:
            allowed, reason = credential_broker.query_broker_ifc(
                ifc_url, broker_tok, {"session_id": sid, "workspace": str(repo_root), "tool_name": tool_name, "args": args},
            )
        except credential_broker.BrokerPolicyError as exc:
            return str(exc)
        return None if allowed else reason
    from agent_os import ifc_store
    decision = ifc_store.evaluate_prospective(sid, repo_root, tool_name, args)
    return None if decision.allowed else decision.reason


def _check_shell_pre_tool(args: dict[str, Any], repo_root: Path) -> str | None:
    from agent_os import shell_safety, shell_safety_rules

    cmd = _first_string_arg(args, COMMAND_ARG_KEYS)
    if reason := shell_safety.evaluate_command(cmd):
        return reason
    role = detect_active_role(repo_root)
    if role in hook_policy.READ_ONLY_ROLES:
        return shell_safety_rules.check_read_only_shell_command(role, cmd)
    return None


def _check_write_pre_tool(tool_name: str, args: dict[str, Any], repo_root: Path) -> str | None:
    role = detect_active_role(repo_root)
    if not role:
        return None
    targets = _extract_target_paths(tool_name, args)
    if not targets and role in hook_policy.READ_ONLY_ROLES:
        return f"Blocked write tool '{tool_name}' for read-only role '{role}'."
    for target_path in targets:
        if reason := evaluate_role_write(role, target_path, repo_root):
            return reason
    return None


def evaluate_pre_tool(payload: dict[str, Any], repo_root: Path) -> str | None:
    """Evaluate PreToolUse payload and return a denial reason, or None to allow."""
    tool_name, args = extract_tool_info(payload)
    if tool_name in SHELL_TOOLS:
        if reason := _check_shell_pre_tool(args, repo_root):
            return reason
    if _is_write_tool(tool_name):
        if reason := _check_write_pre_tool(tool_name, args, repo_root):
            return reason
    return _evaluate_ifc_if_active(payload, tool_name, args, repo_root) if tool_name else None


def _resp_has_error(resp: Any) -> bool:
    """Return True if a tool response dict signals an error or non-zero exit code."""
    if not isinstance(resp, dict):
        return False
    if resp.get("is_error") or resp.get("isError") or resp.get("error"):
        return True
    return any(isinstance(resp.get(k), int) and not isinstance(resp.get(k), bool) and resp.get(k) != 0 for k in ("exit_code", "exitCode", "returncode"))


def _has_tool_error(payload: dict[str, Any]) -> bool:
    """Return True if the PostToolUse payload indicates the tool call errored."""
    err = payload.get("error")
    if (isinstance(err, str) and err.strip()) or (isinstance(err, dict) and bool(err)):
        return True
    return any(_resp_has_error(payload.get(k)) for k in ("tool_response", "toolResponse", "result"))


def _record_written_file(
    state: dict[str, Any], target: str, repo_root: Path, *, dedupe_repo_guard: bool = False
) -> list[str]:
    """Record a written file as dirty (if code) and append any detected hazards."""
    candidate = Path(target)
    resolved = candidate.resolve() if candidate.is_absolute() else (repo_root / candidate).resolve()
    if resolved.suffix.lower() in CODE_EXTENSIONS:
        rel = hook_policy.relative_repo_path(str(resolved), repo_root) or str(resolved)
        if rel not in state["dirty_files"]:
            state["dirty_files"].append(rel)
        state["needs_verify"] = True
        state["stop_prompted"] = False

    from agent_os import hook_hazards
    hazards = hook_hazards.scan_file_hazards(resolved, skip_secret_and_unicode=dedupe_repo_guard)
    new_alerts = [f"{resolved.name}: {hazard}" for hazard in hazards]
    for alert in new_alerts:
        if alert not in state["pending_alerts"]:
            state["pending_alerts"].append(alert)
    state["pending_alerts"] = state["pending_alerts"][-10:]
    return new_alerts


def handle_post_tool(
    payload: dict[str, Any], repo_root: Path, *, home: Path | None = None
) -> list[str]:
    """Update dirty-file state and scan newly written files; return new hazard alerts."""
    state_path = hook_policy.session_state_path(payload, repo_root)
    state = hook_policy.load_state(state_path)
    tool_name, args = extract_tool_info(payload)
    new_alerts: list[str] = []

    if not _has_tool_error(payload):
        if _is_write_tool(tool_name):
            dedupe = detect_repo_guard_engine_hook(repo_root, home=home)
            for target in _extract_target_paths(tool_name, args):
                new_alerts.extend(_record_written_file(state, target, repo_root, dedupe_repo_guard=dedupe))
        elif tool_name in SHELL_TOOLS:
            from agent_os import shell_safety
            if shell_safety.is_verification_command(_first_string_arg(args, COMMAND_ARG_KEYS)):
                state["dirty_files"] = []
                state["needs_verify"] = False
                state["stop_prompted"] = False

    hook_policy.save_state(state_path, state)
    return new_alerts


def handle_pre_invocation(payload: dict[str, Any], repo_root: Path) -> str | None:
    """Consume pending high-severity hazard alerts for one-shot model injection."""
    state_path = hook_policy.session_state_path(payload, repo_root)
    state = hook_policy.load_state(state_path)
    alerts = state.get("pending_alerts") or []
    if not alerts:
        return None
    state["pending_alerts"] = []
    hook_policy.save_state(state_path, state)
    bullet_list = "\n".join(f"- {item}" for item in alerts)
    return f"Agent OS Security/Hazard Alert from recent file edit:\n{bullet_list}\nResolve before proceeding."


def _verify_recommendation(repo_root: Path) -> str:
    """Return a repo-aware verification command hint for the `stop` hook."""
    if (repo_root / ".ai").is_dir():
        return "`agent-os verify`"
    return "the project's test suite (e.g. `pytest`, `npm test`, `cargo test`, `go test`) or `repo-guard check`"


def handle_stop(payload: dict[str, Any], repo_root: Path) -> str | None:
    """Return a one-shot continuation reason if dirty code has not been verified."""
    loop_count = payload.get("loop_count")
    if (
        payload.get("continuationActive")
        or payload.get("stop_hook_active")
        or payload.get("fullyIdle") is False
        or (isinstance(loop_count, int) and loop_count > 0)
    ):
        return None
    term_reason = str(payload.get("terminationReason") or "").strip()
    if term_reason and term_reason != "NO_TOOL_CALL":
        return None
    state_path = hook_policy.session_state_path(payload, repo_root)
    state = hook_policy.load_state(state_path)
    if state.get("stop_prompted") or not state.get("needs_verify") or not state.get("dirty_files"):
        return None
    state["stop_prompted"] = True
    hook_policy.save_state(state_path, state)
    listed = ", ".join(state["dirty_files"][:5])
    hint = _verify_recommendation(repo_root)
    return (
        f"Generator != Verifier gate: code files were modified after the last passing verification "
        f"({listed}). Run {hint} before finishing."
    )


def _format_pre_tool_decision(fmt: str, reason: str | None) -> tuple[int, dict[str, Any] | None, str]:
    """Format `pre-tool` allow/deny response for Antigravity, Claude, Cursor, or Gemini."""
    if fmt == "claude":
        return (2, None, reason) if reason else (0, {}, "")
    if fmt == "cursor":
        if reason:
            return 0, {"permission": "deny", "userMessage": reason, "agentMessage": reason}, ""
        return 0, {"permission": "allow"}, ""
    if reason:
        return 0, {"decision": "deny", "reason": reason}, ""
    return 0, {"decision": "allow"}, ""


def _format_stop_decision(fmt: str, reason: str | None) -> tuple[int, dict[str, Any] | None, str]:
    """Format `stop` allow/continue response for Antigravity, Claude, Cursor, or Gemini."""
    if fmt == "claude":
        return (2, None, reason) if reason else (0, {}, "")
    if fmt == "cursor":
        return (0, {"followup_message": reason}, "") if reason else (0, {}, "")
    if fmt == "gemini":
        return (0, {"decision": "deny", "reason": reason}, "") if reason else (0, {"decision": "allow"}, "")
    return (0, {"decision": "continue", "reason": reason}, "") if reason else (0, {"decision": "allow"}, "")


def _format_pre_invocation(fmt: str, message: str | None) -> tuple[int, dict[str, Any] | None, str]:
    """Format `pre-invocation` output across supported harness protocols."""
    if not message:
        return 0, {}, ""
    if fmt == "antigravity":
        return 0, {"injectSteps": [{"systemMessage": {"systemMessage": message}}], "terminationBehavior": ""}, ""
    return 0, {"systemMessage": message}, ""


def _emit_tool_span(
    event: str,
    payload: dict[str, Any],
    repo_root: Path,
    timing: tuple[int, int],
    extra: dict[str, Any],
) -> None:
    """Emit one fail-open `execute_tool` span for pre-tool/post-tool hook execution."""
    if not telemetry.enabled():
        return
    try:
        tool_name, _ = extract_tool_info(payload)
        tool = tool_name or "unknown"
        cur = telemetry.current_span()
        parent = (cur.trace_id, cur.span_id) if cur else telemetry.parse_traceparent(os.environ.get("TRACEPARENT"))
        sp = telemetry.Span("execute_tool", f"execute_tool:{tool}", parent).set_timing(timing[0], timing[1])
        sp.update({
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": tool,
            "agent_os.hook_event": event,
            "agent_os.role": detect_active_role(repo_root),
            "agent_os.tool_decision": extra["decision"],
        })
        if "hazard_count" in extra:
            sp.set("agent_os.hazard_count", extra["hazard_count"])
        if extra.get("fail_category"):
            sp.fail(extra["fail_category"], error_type=extra.get("error_type"), message=extra.get("message", ""))
        telemetry.write_otlp_spans([sp.to_otlp()])
    except Exception as exc:
        telemetry.warn_once(f"hook span emission failed: {exc}")


def run_hook(event: str, fmt: str, payload: dict[str, Any], repo_root: Path) -> tuple[int, dict[str, Any] | None, str]:
    """Execute one lifecycle event and return `(exit_code, stdout_json, stderr_text)`."""
    if event == "pre-tool":
        start_ns, start_mono = time.time_ns(), time.monotonic_ns()
        try:
            decision = evaluate_pre_tool(payload, repo_root)
        except Exception as exc:
            decision = f"Blocked (fail-closed PreToolUse error): {exc}"
        extra = (
            {"decision": "blocked", "fail_category": "tool_blocked", "error_type": "ToolBlocked", "message": decision}
            if decision
            else {"decision": "allowed"}
        )
        end_ns = start_ns + max(0, time.monotonic_ns() - start_mono)
        _emit_tool_span("pre-tool", payload, repo_root, (start_ns, end_ns), extra)
        return _format_pre_tool_decision(fmt, decision)
    if event == "post-tool":
        start_ns, start_mono = time.time_ns(), time.monotonic_ns()
        alerts = handle_post_tool(payload, repo_root)
        errored = _has_tool_error(payload)
        extra = {
            "decision": "error" if errored else "allowed",
            "hazard_count": len(alerts),
            **({"fail_category": "infra", "error_type": "ToolError", "message": "tool execution returned error"} if errored else {}),
        }
        end_ns = start_ns + max(0, time.monotonic_ns() - start_mono)
        _emit_tool_span("post-tool", payload, repo_root, (start_ns, end_ns), extra)
        out = {"systemMessage": "Agent OS hazard alert: " + "; ".join(alerts)} if (fmt in ("claude", "gemini") and alerts) else {}
        return 0, out, ""
    if event == "pre-invocation":
        return _format_pre_invocation(fmt, handle_pre_invocation(payload, repo_root))
    if event == "stop":
        return _format_stop_decision(fmt, handle_stop(payload, repo_root))
    return 1, None, f"unknown hook event: {event}"


def build_hook_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for the lifecycle hook runtime."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("event", choices=("pre-tool", "post-tool", "pre-invocation", "stop"))
    parser.add_argument("--format", dest="fmt", choices=SUPPORTED_FORMATS, default="antigravity")
    parser.add_argument("--root", type=Path, default=None)
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint reading hook JSON from stdin and emitting protocol-compliant output."""
    options = build_hook_parser().parse_args(list(arguments) if arguments is not None else None)
    payload = read_stdin_payload()
    repo_root = resolve_repo_root(payload, options.root)
    exit_code, stdout_obj, stderr_text = run_hook(options.event, options.fmt, payload, repo_root)
    if stdout_obj is not None:
        sys.stdout.write(json.dumps(stdout_obj) + "\n")
    if stderr_text:
        sys.stderr.write(stderr_text + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
