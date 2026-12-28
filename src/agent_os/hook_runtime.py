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
import hashlib
import json
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_os import hook_hazards, hook_ir, shell_safety
from agent_os.hook_hazards import (
    JS_BLANKET_IGNORE_RE,
    JS_TEST_SKIP_RE,
    JS_TOKEN_RE,
    PY_BLANKET_IGNORE_RE,
    TROJAN_UNICODE_RE,
    scan_file_hazards,
)
from agent_os.paths import resolve_project_root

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
        "apply_patch",
        "replace",
        "afterfileedit",
    }
)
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
REPO_GUARD_POST_HOOK_RE = re.compile(r"\b(?:repo-guard|ai-repo)\s+hook\s+post-tool\b")
REPO_GUARD_ENGINE_ARG_RE = re.compile(r"--mode(?:=|\s+)engine\b")
REPO_HOOK_CONFIG_RELS = (
    Path(".claude") / "settings.json",
    Path(".cursor") / "hooks.json",
    Path(".codex") / "hooks.json",
)

ALWAYS_PROTECTED_PREFIXES = (".github/workflows/",)
ALWAYS_PROTECTED_FILES = frozenset({
    ".ai/policies/main-branch-ruleset.json", ".ai/policies/role-permissions.yaml",
    ".agent-os/active-run.json", ".agents/hook-policy.json", ".agents/hooks.json",
    ".claude/settings.json", ".cursor/hooks.json", ".codex/hooks.json", ".github/CODEOWNERS",
})
PROD_CODE_PREFIXES = ("src/", "tools/", "app/", "lib/", "pkg/")
DEPENDENCY_FILES = frozenset({"requirements.txt", "pyproject.toml", "package.json", "Cargo.toml", "go.mod"})

__all__ = [
    "JS_BLANKET_IGNORE_RE",
    "JS_TEST_SKIP_RE",
    "JS_TOKEN_RE",
    "PY_BLANKET_IGNORE_RE",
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


def _parse_role_line(
    roles: dict[str, dict[str, set[str]]],
    state: list[Any],
    indent: int,
    text: str,
) -> None:
    """Update zero-dep YAML role parser state for one stripped non-empty line."""
    in_roles, current_role, current_section = state
    if indent == 0:
        state[:] = [text == "roles:", "", ""]
    elif not in_roles:
        return
    elif indent == 2 and text.endswith(":"):
        role = text[:-1].strip()
        roles[role] = {"can": set(), "cannot": set()}
        state[:] = [True, role, ""]
    elif indent == 4 and current_role and text in ("can:", "cannot:"):
        state[2] = text[:-1]
    elif indent == 6 and current_role and current_section and text.startswith("- "):
        roles[current_role][current_section].add(text[2:].strip())


def _parse_role_permissions_stdlib(policy_path: Path) -> dict[str, dict[str, set[str]]]:
    """Parse `.ai/policies/role-permissions.yaml` role capabilities without third-party YAML."""
    if not policy_path.is_file():
        return {}
    roles: dict[str, dict[str, set[str]]] = {}
    state: list[Any] = [False, "", ""]
    for raw_line in policy_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.split("#", 1)[0].rstrip()
        if stripped:
            indent = len(stripped) - len(stripped.lstrip(" "))
            _parse_role_line(roles, state, indent, stripped.strip())
    return roles


def detect_active_role(repo_root: Path) -> str | None:
    """Detect active Agent OS role from `AGENT_OS_ROLE` or `.agent-os/active-run.json`."""
    env_role = os.environ.get("AGENT_OS_ROLE", "").strip()
    if env_role:
        return env_role
    active_file = repo_root / ".agent-os" / "active-run.json"
    if not active_file.is_file():
        return None
    try:
        data = json.loads(active_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    role = data.get("role") if isinstance(data, dict) else None
    return str(role).strip() if isinstance(role, str) and role.strip() else None


def _relative_repo_path(target_path: str, repo_root: Path) -> str | None:
    """Normalize `target_path` relative to `repo_root`, returning None if outside repo."""
    candidate = Path(target_path)
    resolved = candidate.resolve() if candidate.is_absolute() else (repo_root / candidate).resolve()
    try:
        return resolved.relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return None


def _load_role_policy(role: str, repo_root: Path) -> tuple[dict[str, set[str]] | None, str | None]:
    ir_res = hook_ir.load_hook_ir(repo_root)
    if ir_res.error is not None:
        return None, ir_res.error
    roles = ir_res.roles if ir_res.roles is not None else _parse_role_permissions_stdlib(repo_root / ".ai" / "policies" / "role-permissions.yaml")
    policy = roles.get(role)
    return (policy, None) if policy is not None else (None, f"Blocked write for unknown role '{role}' (not defined in role-permissions.yaml).")


def _check_role_path_caps(role: str, can: set[str], rel: str | None, target_path: str) -> str | None:
    if rel is None:
        return None if "implement_feature_code" in can else f"Blocked outside-repo write for restricted role '{role}': '{target_path}'."
    if "implement_feature_code" not in can and rel.startswith(PROD_CODE_PREFIXES):
        return f"Blocked role-boundary write: role '{role}' lacks 'implement_feature_code' for '{rel}'."
    if "add_runtime_dependency" not in can and Path(rel).name in DEPENDENCY_FILES:
        return f"Blocked role-boundary write: role '{role}' lacks 'add_runtime_dependency' for '{rel}'."
    return None


def evaluate_role_write(role: str, target_path: str, repo_root: Path) -> str | None:
    """Enforce role-boundary and protected-path write restrictions for an active role."""
    rel = _relative_repo_path(target_path, repo_root)
    if rel is not None and (rel in ALWAYS_PROTECTED_FILES or rel.startswith(ALWAYS_PROTECTED_PREFIXES)):
        return f"Blocked protected-path write for role '{role}': '{rel}' requires human approval."
    policy, err = _load_role_policy(role, repo_root)
    if err is not None or policy is None:
        return err
    if role == "reviewer":
        return f"Blocked file write for role '{role}': reviewers are read-only and cannot modify '{rel or target_path}'."
    return _check_role_path_caps(role, policy["can"], rel, target_path)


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
        allowed, reason = credential_broker.query_broker_ifc(
            ifc_url, broker_tok, {"session_id": sid, "workspace": str(repo_root), "tool_name": tool_name, "args": args},
        )
        return None if allowed else reason
    from agent_os import ifc_store
    decision = ifc_store.evaluate_prospective(sid, repo_root, tool_name, args)
    return None if decision.allowed else decision.reason


def evaluate_pre_tool(payload: dict[str, Any], repo_root: Path) -> str | None:
    """Evaluate PreToolUse payload and return a denial reason, or None to allow."""
    tool_name, args = extract_tool_info(payload)
    if tool_name in SHELL_TOOLS:
        reason = shell_safety.evaluate_command(_first_string_arg(args, COMMAND_ARG_KEYS))
        if reason:
            return reason
    if tool_name in WRITE_TOOLS:
        role = detect_active_role(repo_root)
        if role:
            for target_path in _extract_target_paths(tool_name, args):
                reason = evaluate_role_write(role, target_path, repo_root)
                if reason:
                    return reason
    return _evaluate_ifc_if_active(payload, tool_name, args, repo_root) if tool_name else None


def _session_state_path(payload: dict[str, Any], repo_root: Path) -> Path:
    """Return per-session state file under artifact scratch or `/tmp/agent-os-hooks/`."""
    artifact_dir = payload.get("artifactDirectoryPath")
    if isinstance(artifact_dir, str) and artifact_dir.strip():
        return Path(artifact_dir) / "scratch" / "agent-os-hook-state.json"
    session_key = str(
        payload.get("conversationId")
        or payload.get("conversation_id")
        or payload.get("session_id")
        or repo_root.as_posix()
    )
    digest = hashlib.sha256(session_key.encode("utf-8")).hexdigest()[:16]
    import tempfile
    return Path(tempfile.gettempdir()) / "agent-os-hooks" / f"session-{digest}.json"


def _load_state(path: Path) -> dict[str, Any]:
    """Load persisted hook session state or return a fresh default structure."""
    default: dict[str, Any] = {
        "dirty_files": [],
        "needs_verify": False,
        "stop_prompted": False,
        "pending_alerts": [],
    }
    if not path.is_file():
        return default
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default
    if isinstance(loaded, dict):
        default.update(loaded)
    return default


def _save_state(path: Path, state: dict[str, Any]) -> None:
    """Persist hook session state to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def _antigravity_rg_engine_active(home: Path, env_engine: bool) -> bool:
    """Return True if Antigravity's repo-guard plugin hooks.json runs in engine mode."""
    hooks_path = home / ".gemini" / "config" / "plugins" / "repo-guard" / "hooks.json"
    if not hooks_path.is_file():
        return False
    try:
        raw = hooks_path.read_text(encoding="utf-8")
        parsed = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(parsed, dict) or "antigravity_hook.py" not in raw or "post-tool" not in raw:
        return False
    if "REPO_GUARD_HOOK_MODE=engine" in raw or env_engine:
        return True
    has_stop = any(isinstance(grp, dict) and bool(grp.get("Stop")) for grp in parsed.values())
    return not has_stop


def _repo_rg_engine_active(repo_root: Path, env_engine: bool) -> bool:
    """Return True if repo-level Claude/Cursor/Codex hooks invoke repo-guard in engine mode."""
    for rel in REPO_HOOK_CONFIG_RELS:
        cfg_path = repo_root / rel
        if not cfg_path.is_file():
            continue
        try:
            text = cfg_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if REPO_GUARD_POST_HOOK_RE.search(text) and (env_engine or REPO_GUARD_ENGINE_ARG_RE.search(text)):
            return True
    return False


def detect_repo_guard_engine_hook(repo_root: Path, *, home: Path | None = None) -> bool:
    """Fast zero-subprocess detection of a co-installed repo-guard PostToolUse hook in engine mode."""
    override = os.environ.get("AGENT_OS_DEDUPE_REPO_GUARD", "").strip().lower()
    if override in ("1", "true", "yes"):
        return True
    if override in ("0", "false", "no"):
        return False
    eff_home = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
    env_engine = os.environ.get("REPO_GUARD_HOOK_MODE", "").strip().lower() == "engine"
    return _antigravity_rg_engine_active(eff_home, env_engine) or _repo_rg_engine_active(repo_root, env_engine)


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
        rel = _relative_repo_path(str(resolved), repo_root) or str(resolved)
        if rel not in state["dirty_files"]:
            state["dirty_files"].append(rel)
        state["needs_verify"] = True
        state["stop_prompted"] = False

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
    state_path = _session_state_path(payload, repo_root)
    state = _load_state(state_path)
    tool_name, args = extract_tool_info(payload)
    new_alerts: list[str] = []

    if not _has_tool_error(payload):
        if tool_name in WRITE_TOOLS:
            dedupe = detect_repo_guard_engine_hook(repo_root, home=home)
            for target in _extract_target_paths(tool_name, args):
                new_alerts.extend(_record_written_file(state, target, repo_root, dedupe_repo_guard=dedupe))
        elif tool_name in SHELL_TOOLS and shell_safety.is_verification_command(_first_string_arg(args, COMMAND_ARG_KEYS)):
            state["dirty_files"] = []
            state["needs_verify"] = False
            state["stop_prompted"] = False

    _save_state(state_path, state)
    return new_alerts


def handle_pre_invocation(payload: dict[str, Any], repo_root: Path) -> str | None:
    """Consume pending high-severity hazard alerts for one-shot model injection."""
    state_path = _session_state_path(payload, repo_root)
    state = _load_state(state_path)
    alerts = state.get("pending_alerts") or []
    if not alerts:
        return None
    state["pending_alerts"] = []
    _save_state(state_path, state)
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
    state_path = _session_state_path(payload, repo_root)
    state = _load_state(state_path)
    if state.get("stop_prompted") or not state.get("needs_verify") or not state.get("dirty_files"):
        return None
    state["stop_prompted"] = True
    _save_state(state_path, state)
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


def run_hook(event: str, fmt: str, payload: dict[str, Any], repo_root: Path) -> tuple[int, dict[str, Any] | None, str]:
    """Execute one lifecycle event and return `(exit_code, stdout_json, stderr_text)`."""
    if event == "pre-tool":
        try:
            decision = evaluate_pre_tool(payload, repo_root)
        except Exception as exc:
            decision = f"Blocked (fail-closed PreToolUse error): {exc}"
        return _format_pre_tool_decision(fmt, decision)
    if event == "post-tool":
        alerts = handle_post_tool(payload, repo_root)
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
