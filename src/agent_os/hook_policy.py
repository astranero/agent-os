#!/usr/bin/env python3
"""Zero-dependency role policy, session state, and companion hook detection for `hook_runtime`.

Strictly stdlib-only (ZERO `PyYAML` imports) so PreToolUse/PostToolUse hot paths
stay fast and self-contained.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_os import hook_ir, path_leases, paths

REPO_GUARD_POST_HOOK_RE = re.compile(r"\b(?:repo-guard|ai-repo)\s+hook\s+post-tool\b")
REPO_GUARD_ENGINE_ARG_RE = re.compile(r"--mode(?:=|\s+)engine\b")
REPO_HOOK_CONFIG_RELS = (
    Path(".claude") / "settings.json",
    Path(".cursor") / "hooks.json",
    Path(".codex") / "hooks.json",
)

ALWAYS_PROTECTED_PREFIXES = (".github/workflows/", ".git/hooks/")
ALWAYS_PROTECTED_FILES = frozenset({
    ".ai/policies/main-branch-ruleset.json", ".ai/policies/role-permissions.yaml",
    ".agent-os/active-run.json", ".agent-os/run.json", ".agents/hook-policy.json", ".agents/hooks.json",
    ".claude/settings.json", ".cursor/hooks.json", ".codex/hooks.json", ".github/CODEOWNERS",
    ".git/config",
})
_GIT_CONTROL_SUFFIX_RE = re.compile(r"/(?:\.git/config|\.git/hooks(?:/|$)|\.git/(?:worktrees|modules)/[^/]+/config$)")
PROD_CODE_PREFIXES = ("src/", "tools/", "app/", "lib/", "pkg/", "services/")
READ_ONLY_ROLES = frozenset({"reviewer", "service-verifier", "contract-retriever"})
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
    try:
        lines = policy_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return {}
    roles: dict[str, dict[str, set[str]]] = {}
    state: list[Any] = [False, "", ""]
    for raw_line in lines:
        stripped = raw_line.split("#", 1)[0].rstrip()
        if stripped:
            indent = len(stripped) - len(stripped.lstrip(" "))
            _parse_role_line(roles, state, indent, stripped.strip())
    return roles


def _read_pointer_dict(path: Path) -> dict[str, Any] | None:
    """Read a JSON run pointer dict from `path`, or return None when absent/invalid."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _read_role_file(path: Path) -> str | None:
    """Read a non-empty `role` string from a JSON run pointer file, or return None."""
    data = _read_pointer_dict(path)
    role = data.get("role") if data is not None else None
    return str(role).strip() if isinstance(role, str) and role.strip() else None


def _pointer_candidates(repo_root: Path, worktree_root: Path | None = None) -> list[Path]:
    candidates: list[Path] = []
    if worktree_root is not None:
        candidates.append(worktree_root / ".agent-os" / "run.json")
    candidates.append(repo_root / ".agent-os" / "run.json")
    candidates.append(repo_root / ".agent-os" / "active-run.json")
    main_root = _resolve_git_main_root(worktree_root or repo_root)
    if main_root is not None and main_root != repo_root.resolve():
        candidates.append(main_root / ".agent-os" / "active-run.json")
    return candidates


def read_active_run_pointer(repo_root: Path, worktree_root: Path | None = None) -> dict[str, Any] | None:
    """Read the highest-precedence active run pointer dict (`run.json` -> `active-run.json`)."""
    for pointer in _pointer_candidates(repo_root, worktree_root):
        data = _read_pointer_dict(pointer)
        if data is not None:
            return data
    return None


def _resolve_worktree_commondir(gitdir: Path) -> Path | None:
    """Resolve the primary repo root from a linked worktree's `commondir` file."""
    commondir_file = gitdir / "commondir"
    if not commondir_file.is_file():
        return None
    try:
        common_raw = commondir_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    if not common_raw:
        return None
    common = Path(common_raw)
    common = common.resolve() if common.is_absolute() else (gitdir / common).resolve()
    if common.name == ".git" and common.parent.is_dir():
        return common.parent
    return common if gitdir.parent.name == "worktrees" and common.is_dir() else None


def resolve_git_main_root(path: Path) -> Path | None:
    """Resolve the primary repository root for a linked git worktree without subprocesses."""
    dot_git = path / ".git"
    if not dot_git.is_file():
        return None
    try:
        first_line = dot_git.read_text(encoding="utf-8").splitlines()[0].strip()
    except (OSError, UnicodeDecodeError, IndexError):
        return None
    if not first_line.lower().startswith("gitdir:"):
        return None
    raw_dir = first_line.split(":", 1)[1].strip()
    if not raw_dir:
        return None
    gitdir = Path(raw_dir)
    gitdir = gitdir.resolve() if gitdir.is_absolute() else (path / gitdir).resolve()
    main = _resolve_worktree_commondir(gitdir)
    if main is not None:
        return main
    parent = gitdir.parent
    if parent.name == "worktrees" and parent.parent.name == ".git" and parent.parent.parent.is_dir():
        return parent.parent.parent
    return None


_resolve_git_main_root = resolve_git_main_root


def detect_active_role(repo_root: Path, worktree_root: Path | None = None) -> str | None:
    """Detect active role with precedence: `AGENT_OS_ROLE` -> `<wt>/.agent-os/run.json` -> `.agent-os/active-run.json`."""
    env_role = os.environ.get("AGENT_OS_ROLE", "").strip()
    if env_role:
        return env_role
    for pointer in _pointer_candidates(repo_root, worktree_root):
        role = _read_role_file(pointer)
        if role:
            return role
    return None


def relative_repo_path(target_path: str, repo_root: Path) -> str | None:
    """Normalize `target_path` relative to `repo_root`, returning None if outside repo."""
    candidate = Path(target_path)
    resolved = candidate.resolve() if candidate.is_absolute() else (repo_root / candidate).resolve()
    try:
        return resolved.relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return None


def _load_bundled_role_permissions() -> dict[str, dict[str, set[str]]]:
    """Load packaged `role-permissions.yaml` via stdlib parser (zero PyYAML)."""
    try:
        from agent_os import resources
        bundled = resources.bundled_data_root() / "ai" / "policies" / "role-permissions.yaml"
    except (ImportError, FileNotFoundError):
        return {}
    return parse_role_permissions_stdlib(bundled)


def _should_use_bundled_policy(repo_root: Path, local_policy: Path) -> bool:
    """Allow bundled fallback for catalog repos or explicit `AGENT_OS_ROLE` in non-`.ai/` repos."""
    if local_policy.is_file():
        return False
    if (repo_root / "catalog-info.yaml").is_file():
        return True
    return not (repo_root / ".ai").is_dir() and bool(os.environ.get("AGENT_OS_ROLE", "").strip())


def _load_role_policy(role: str, repo_root: Path) -> tuple[dict[str, set[str]] | None, str | None]:
    ir_res = hook_ir.load_hook_ir(repo_root)
    if ir_res.error is not None:
        return None, ir_res.error
    local_policy = repo_root / ".ai" / "policies" / "role-permissions.yaml"
    if ir_res.roles is not None:
        roles = ir_res.roles
    elif local_policy.is_file():
        roles = parse_role_permissions_stdlib(local_policy)
    elif _should_use_bundled_policy(repo_root, local_policy):
        roles = _load_bundled_role_permissions()
    else:
        roles = {}
    policy = roles.get(role)
    return (policy, None) if policy is not None else (None, f"Blocked write for unknown role '{role}' (not defined in role-permissions.yaml).")


def _is_protected_rel(rel: str) -> bool:
    """Return True if a repo-relative path matches an always-protected governance or git-control path."""
    if rel in ALWAYS_PROTECTED_FILES or rel.startswith(ALWAYS_PROTECTED_PREFIXES):
        return True
    return rel == ".git/hooks" or (rel.startswith(".git/modules/") and rel.endswith("/config"))


def _is_symlink_escape(target_path: str, repo_root: Path, rel: str | None) -> bool:
    """Return True if a lexically in-repo path resolves outside `repo_root` via symlink."""
    if rel is not None:
        return False
    candidate = Path(target_path)
    raw = candidate if candidate.is_absolute() else (repo_root / candidate)
    lexical = Path(os.path.normpath(str(raw)))
    roots = {Path(os.path.normpath(str(repo_root))), Path(os.path.normpath(str(repo_root.resolve())))}
    return any(lexical.is_relative_to(root) for root in roots)


def _matches_protected_suffix(target_path: str, repo_root: Path) -> str | None:
    """Return matched governance or git-control path suffix in any worktree."""
    candidate = Path(target_path)
    resolved = (candidate.resolve() if candidate.is_absolute() else (repo_root / candidate).resolve()).as_posix()
    for protected in ALWAYS_PROTECTED_FILES:
        if resolved.endswith(f"/{protected}"):
            return protected
    if m := _GIT_CONTROL_SUFFIX_RE.search(resolved):
        return m.group(0).lstrip("/")
    return None


def _check_protected_target(role: str, target_path: str, repo_root: Path, rel: str | None) -> str | None:
    """Block protected governance paths, symlink escapes, and cross-worktree control writes."""
    if not str(target_path).strip():
        return f"Blocked empty target write for role '{role}'."
    if rel is not None and _is_protected_rel(rel):
        return f"Blocked protected-path write for role '{role}': '{rel}' requires human approval."
    if _is_symlink_escape(target_path, repo_root, rel):
        return f"Blocked symlink-escape write for role '{role}': '{target_path}' resolves outside repo."
    if rel is None:
        main_root = _resolve_git_main_root(repo_root)
        main_rel = relative_repo_path(target_path, main_root) if main_root is not None else None
        if main_rel is not None and _is_protected_rel(main_rel):
            return f"Blocked protected-path write for role '{role}': '{main_rel}' requires human approval."
        suffix = _matches_protected_suffix(target_path, repo_root)
        if suffix is not None:
            return f"Blocked protected-path write for role '{role}': '{suffix}' requires human approval."
    return None


def lease_allows_file(rel_path: str, lease_pattern: str) -> bool:
    """Return True iff concrete repo-relative `rel_path` is permitted by `lease_pattern`."""
    clean_rel = posixpath.normpath(rel_path.strip().replace("\\", "/").lstrip("/"))
    clean_pat = posixpath.normpath(lease_pattern.strip().replace("\\", "/").lstrip("/"))
    if not clean_rel or clean_rel == "." or not clean_pat or clean_pat == ".":
        return False
    if clean_pat in ("*", "**"):
        return True
    if any(ch in clean_pat for ch in "*?["):
        return path_leases.glob_matches(clean_rel, clean_pat)
    return clean_rel == clean_pat or clean_rel.startswith(clean_pat + "/")


def check_file_lease(rel_path: str, touches: Sequence[str], service: str | None = None) -> str | None:
    """Return a denial reason if `rel_path` violates declared `touches` or `services/<svc>/` scope."""
    leases = [str(p).strip() for p in touches if isinstance(p, str) and p.strip()]
    if leases:
        if any(lease_allows_file(rel_path, pat) for pat in leases):
            return None
        return f"'{rel_path}' is outside active card file leases ({', '.join(leases[:5])})."
    svc = str(service).strip() if isinstance(service, str) and service.strip() else ""
    if svc and not rel_path.startswith(f"services/{svc}/"):
        return f"'{rel_path}' is outside active service boundary 'services/{svc}/'."
    return None


def _check_active_pointer_leases(role: str, rel: str, repo_root: Path) -> str | None:
    pointer = read_active_run_pointer(repo_root)
    if pointer is None:
        return None
    raw_touches = pointer.get("touches")
    touches = [str(t).strip() for t in raw_touches if isinstance(t, str) and t.strip()] if isinstance(raw_touches, list) else []
    service = str(pointer.get("service") or "").strip() or None
    if not touches and not service:
        return None
    violation = check_file_lease(rel, touches, service)
    return f"Blocked file-lease violation for role '{role}': {violation}" if violation else None


def _check_role_path_caps(role: str, can: set[str], rel: str | None, target_path: str, repo_root: Path) -> str | None:
    if rel is None:
        return f"Blocked outside-repo write for role '{role}': '{target_path}' is outside workspace root."
    if "implement_feature_code" not in can and rel.startswith(PROD_CODE_PREFIXES):
        return f"Blocked role-boundary write: role '{role}' lacks 'implement_feature_code' for '{rel}'."
    if "add_runtime_dependency" not in can and Path(rel).name in DEPENDENCY_FILES:
        return f"Blocked role-boundary write: role '{role}' lacks 'add_runtime_dependency' for '{rel}'."
    return _check_active_pointer_leases(role, rel, repo_root)


def evaluate_role_write(role: str, target_path: str, repo_root: Path) -> str | None:
    """Enforce role-boundary and protected-path write restrictions for an active role."""
    rel = relative_repo_path(target_path, repo_root) if str(target_path).strip() else None
    protected_err = _check_protected_target(role, target_path, repo_root, rel)
    if protected_err is not None:
        return protected_err
    policy, err = _load_role_policy(role, repo_root)
    if err is not None or policy is None:
        return err
    if role in READ_ONLY_ROLES:
        return f"Blocked file write for role '{role}': role is read-only and cannot modify '{rel or target_path}'."
    return _check_role_path_caps(role, policy["can"], rel, target_path, repo_root)


def session_state_path(payload: dict[str, Any], repo_root: Path) -> Path:
    """Return per-session state file under artifact scratch or a private `/tmp/agent-os-hooks-<uid>/`."""
    artifact_dir = payload.get("artifactDirectoryPath")
    if isinstance(artifact_dir, str) and artifact_dir.strip():
        return Path(artifact_dir) / "scratch" / "agent-os-hook-state.json"
    session_key = str(
        payload.get("conversationId")
        or payload.get("conversation_id")
        or payload.get("session_id")
        or repo_root.as_posix()
    )
    import hashlib
    digest = hashlib.sha256(session_key.encode("utf-8")).hexdigest()[:16]
    uid = getattr(os, "getuid", lambda: "user")()
    state_dir = paths.ensure_private_dir(Path(tempfile.gettempdir()) / f"agent-os-hooks-{uid}")
    return state_dir / f"session-{digest}.json"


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
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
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
