#!/usr/bin/env python3
"""Zero-dependency role policy, session state, and companion hook detection for `hook_runtime`.

Strictly stdlib-only (ZERO `PyYAML` imports) so PreToolUse/PostToolUse hot paths
stay fast and self-contained.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from agent_os import hook_ir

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


def parse_role_permissions_stdlib(policy_path: Path) -> dict[str, dict[str, set[str]]]:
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


def relative_repo_path(target_path: str, repo_root: Path) -> str | None:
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
    roles = ir_res.roles if ir_res.roles is not None else parse_role_permissions_stdlib(repo_root / ".ai" / "policies" / "role-permissions.yaml")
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
    rel = relative_repo_path(target_path, repo_root)
    if rel is not None and (rel in ALWAYS_PROTECTED_FILES or rel.startswith(ALWAYS_PROTECTED_PREFIXES)):
        return f"Blocked protected-path write for role '{role}': '{rel}' requires human approval."
    policy, err = _load_role_policy(role, repo_root)
    if err is not None or policy is None:
        return err
    if role == "reviewer":
        return f"Blocked file write for role '{role}': reviewers are read-only and cannot modify '{rel or target_path}'."
    return _check_role_path_caps(role, policy["can"], rel, target_path)


def session_state_path(payload: dict[str, Any], repo_root: Path) -> Path:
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
    return Path(tempfile.gettempdir()) / "agent-os-hooks" / f"session-{digest}.json"


def load_state(path: Path) -> dict[str, Any]:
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


def save_state(path: Path, state: dict[str, Any]) -> None:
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
