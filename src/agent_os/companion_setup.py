#!/usr/bin/env python3
"""Optional one-command companion provisioning for the `repo-guard` analysis engine.

Keeps `agent-os` 100% standalone (PyYAML-only, zero PyPI-breaking git URLs in
`pyproject.toml`) while letting users provision, configure, and upgrade
`repo-guard` via `agent-os setup --with-repo-guard` or `machine-profile.yaml`:

1. Validates `source` (HTTPS/git URL, local checkout directory, or PEP-508 spec)
   and rejects shell metacharacters, option injection, or embedded credentials.
2. Installs `repo-guard` if absent (or `--upgrade-repo-guard`) via `uv tool
   install`, `pipx install`, or `python3 -m pip install --user` (`shell=False`).
3. Registers MCP servers for selected harnesses (`antigravity`, `claude`,
   `cursor`, `codex`).
4. Installs the `repo-guard` Antigravity plugin in non-overlapping `engine` mode.
5. Enables periodic security updates (`daily`/`weekly`) and best-effort feed sync.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_os import shell_safety

DEFAULT_REPO_GUARD_SOURCE = "git+https://github.com/astranero/repo-guard.git"
VALID_HOOK_MODES = frozenset({"auto", "engine", "standalone"})
VALID_SCHEDULES = frozenset({"daily", "weekly", "none"})
MCP_CAPABLE_HARNESSES: tuple[str, ...] = ("antigravity", "claude", "cursor", "codex")
USER_SCOPED_MCP_HARNESSES: frozenset[str] = frozenset({"antigravity"})
LAUNCHD_LABEL = "com.repo-guard.update"

_PROFILE_ALLOWED_KEYS = frozenset(
    {"enabled", "source", "workspace", "mcp_targets", "install_plugin", "hook_mode", "schedule", "upgrade"}
)
_SHELL_META_RE = re.compile(r"[;|&$`()\n\r\x00{}]")
_REDIR_META_RE = re.compile(r"[<>]")
_URL_EMBEDDED_CRED_RE = re.compile(r"^(?:git\+)?https?://[^/\s]*@")
_SAFE_HTTPS_SOURCE_RE = re.compile(
    r"^(?:git\+)?https://[A-Za-z0-9._-]+(?::\d+)?/[A-Za-z0-9._~/%+-]+(?:@[A-Za-z0-9._/+-]+)?$"
)
_PEP508_SPEC_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9_,.-]+\])?"
    r"(?:[><=!~]+[A-Za-z0-9._*+-]+(?:,[><=!~]+[A-Za-z0-9._*+-]+)*)?$"
)


class CompanionSetupError(ValueError):
    """Raised when companion `repo-guard` configuration or installation fails safely."""


@dataclass(frozen=True)
class RepoGuardSetupOptions:
    """Configuration options for provisioning companion `repo-guard`."""

    source: str = DEFAULT_REPO_GUARD_SOURCE
    workspace: Path | str | None = None
    mcp_targets: Sequence[str] | None = None
    install_plugin: bool | None = None
    hook_mode: str = "engine"
    schedule: str = "daily"
    upgrade: bool = False
    dry_run: bool = False
    project_root: Path | str | None = None


def _is_local_path_candidate(text: str) -> bool:
    """Return True if `text` looks like an explicit filesystem path or exists locally."""
    if text.startswith(("/", "./", "../", "~/")) or text in (".", "..", "~"):
        return True
    try:
        return Path(text).expanduser().exists()
    except OSError:
        return False


def _check_source_safety(source: str) -> str:
    """Verify basic non-empty, non-flag, shell-safe, secret-free invariants on `source`."""
    if not isinstance(source, str) or not source.strip():
        raise CompanionSetupError("repo-guard source must be a non-empty string")
    cleaned = source.strip()
    if cleaned.startswith("-"):
        raise CompanionSetupError(f"repo-guard source '{cleaned}' must not start with '-'")
    if _SHELL_META_RE.search(cleaned):
        raise CompanionSetupError(f"repo-guard source contains forbidden shell metacharacters: '{cleaned}'")
    if shell_safety.find_live_secret(cleaned):
        raise CompanionSetupError("repo-guard source contains live secret material")
    if _URL_EMBEDDED_CRED_RE.match(cleaned):
        raise CompanionSetupError("repo-guard source URL must not contain embedded credentials")
    return cleaned


def _validate_local_checkout(cleaned: str, *, require_existing: bool) -> str:
    """Expand and optionally verify a local `repo-guard` checkout directory."""
    if _REDIR_META_RE.search(cleaned):
        raise CompanionSetupError(f"local repo-guard source contains forbidden characters: '{cleaned}'")
    expanded = Path(cleaned).expanduser()
    has_manifest = expanded.is_dir() and ((expanded / "pyproject.toml").is_file() or (expanded / "setup.py").is_file())
    if require_existing and not has_manifest:
        raise CompanionSetupError(
            f"local repo-guard source '{expanded}' must be an existing directory with pyproject.toml"
        )
    return str(expanded)


def validate_repo_guard_source(source: str, *, require_existing_local: bool = False) -> str:
    """Validate a `repo-guard` install source (HTTPS URL, local path, or PEP-508 spec)."""
    cleaned = _check_source_safety(source)
    if cleaned.startswith(("https://", "git+https://")):
        if not _SAFE_HTTPS_SOURCE_RE.match(cleaned):
            raise CompanionSetupError(f"invalid repo-guard HTTPS/git source URL: '{cleaned}'")
        return cleaned
    if "://" in cleaned:
        raise CompanionSetupError(f"unsupported URL scheme in repo-guard source: '{cleaned}'")
    if _is_local_path_candidate(cleaned):
        return _validate_local_checkout(cleaned, require_existing=require_existing_local)
    if _PEP508_SPEC_RE.match(cleaned):
        return cleaned
    raise CompanionSetupError(f"invalid repo-guard package/path/URL source: '{cleaned}'")


def _validate_workspace_value(raw_ws: Any) -> str | None:
    """Validate an optional workspace directory string."""
    if raw_ws is None:
        return None
    if not isinstance(raw_ws, str) or not raw_ws.strip():
        raise CompanionSetupError("repo_guard.workspace must be a non-empty path string")
    cleaned = raw_ws.strip()
    if _SHELL_META_RE.search(cleaned) or _REDIR_META_RE.search(cleaned) or shell_safety.find_live_secret(cleaned):
        raise CompanionSetupError("repo_guard.workspace contains forbidden characters or secret material")
    return cleaned


def _validate_mcp_targets(
    raw_targets: Any, default_harnesses: Sequence[str], *, has_project_root: bool = True
) -> list[str]:
    """Validate `mcp_targets` against supported MCP-capable harnesses."""
    if raw_targets is None:
        allowed = MCP_CAPABLE_HARNESSES if has_project_root else tuple(USER_SCOPED_MCP_HARNESSES)
        return [h for h in default_harnesses if h in allowed]
    if not isinstance(raw_targets, list):
        raise CompanionSetupError("repo_guard.mcp_targets must be a list")
    validated: list[str] = []
    for item in raw_targets:
        name = str(item).strip().lower()
        if name not in MCP_CAPABLE_HARNESSES:
            valid = ", ".join(MCP_CAPABLE_HARNESSES)
            raise CompanionSetupError(f"unsupported repo_guard.mcp_targets entry '{name}' (valid: {valid})")
        if name not in validated:
            validated.append(name)
    return validated


def _require_bool(mapping: dict[str, Any], key: str, default: bool) -> bool:
    """Read an optional boolean field from a YAML mapping with strict type checking."""
    val = mapping.get(key, default)
    if not isinstance(val, bool):
        raise CompanionSetupError(f"repo_guard.{key} must be a boolean")
    return val


def validate_repo_guard_profile_config(
    raw: Any, default_harnesses: Sequence[str], *, require_existing_local: bool = False
) -> dict[str, Any] | None:
    """Validate an optional `repo_guard:` block in `machine-profile.yaml`."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise CompanionSetupError("'repo_guard' must be a YAML mapping")
    unknown = sorted(set(raw.keys()) - _PROFILE_ALLOWED_KEYS)
    if unknown:
        raise CompanionSetupError(f"unknown repo_guard key(s): {', '.join(unknown)}")

    enabled = _require_bool(raw, "enabled", True)
    source = validate_repo_guard_source(
        str(raw.get("source") or DEFAULT_REPO_GUARD_SOURCE),
        require_existing_local=(require_existing_local and enabled),
    )
    workspace = _validate_workspace_value(raw.get("workspace"))
    mcp_targets = _validate_mcp_targets(raw.get("mcp_targets"), default_harnesses)
    install_plugin = _require_bool(raw, "install_plugin", "antigravity" in default_harnesses)
    hook_mode = str(raw.get("hook_mode") or "engine").strip().lower()
    if hook_mode not in VALID_HOOK_MODES:
        raise CompanionSetupError(f"invalid repo_guard.hook_mode '{hook_mode}' (expected auto|engine|standalone)")
    schedule = str(raw.get("schedule") or "daily").strip().lower()
    if schedule not in VALID_SCHEDULES:
        raise CompanionSetupError(f"invalid repo_guard.schedule '{schedule}' (expected daily|weekly|none)")
    upgrade = _require_bool(raw, "upgrade", False)

    return {
        "enabled": enabled,
        "source": source,
        "workspace": workspace,
        "mcp_targets": mcp_targets,
        "install_plugin": install_plugin,
        "hook_mode": hook_mode,
        "schedule": schedule,
        "upgrade": upgrade,
    }


def _select_install_command(source: str, *, upgrade: bool) -> list[str]:
    """Choose the safest list-form installer command (`uv`, `pipx`, or `pip --user`)."""
    uv_bin = shutil.which("uv")
    if uv_bin:
        cmd = [uv_bin, "tool", "install"]
        if upgrade:
            cmd.append("--force")
        if Path(source).is_dir():
            cmd.append("--editable")
        cmd.append(source)
        return cmd
    pipx_bin = shutil.which("pipx")
    if pipx_bin:
        return [pipx_bin, "install", *(["--force"] if upgrade else []), source]
    return [sys.executable, "-m", "pip", "install", "--user", *(["--upgrade"] if upgrade else []), source]


def _run_list_command(cmd: list[str], *, home: Path, timeout_s: int = 120) -> tuple[int, str, str]:
    """Run one list-form subprocess with sandboxed `HOME` and bytecode disabled."""
    env = dict(os.environ, HOME=str(home), PYTHONDONTWRITEBYTECODE="1")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout_s, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", str(exc)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _last_line(stdout: str, stderr: str, fallback: str) -> str:
    """Return the most informative single line from subprocess stdout/stderr."""
    text = stderr or stdout
    return text.splitlines()[-1].strip() if text else fallback


def _run_install_step(
    source: str, *, upgrade: bool, dry_run: bool, home: Path
) -> tuple[str | None, dict[str, Any]]:
    """Install or upgrade `repo-guard` if absent or requested; return `(binary_path, step_dict)`."""
    existing = shutil.which("repo-guard")
    if existing and not upgrade:
        return existing, {"step": "install", "status": "unchanged", "binary": existing}

    cmd = _select_install_command(source, upgrade=upgrade)
    if dry_run:
        return existing or "repo-guard", {"step": "install", "status": "planned", "command": cmd}

    code, stdout, stderr = _run_list_command(cmd, home=home, timeout_s=300)
    if code != 0:
        raise CompanionSetupError(
            f"failed to install repo-guard from '{source}': {_last_line(stdout, stderr, f'exit {code}')}"
        )
    resolved = shutil.which("repo-guard") or str(home / ".local" / "bin" / "repo-guard")
    if not (shutil.which("repo-guard") or Path(resolved).is_file()):
        raise CompanionSetupError("repo-guard install succeeded but `repo-guard` binary was not found on PATH")
    return resolved, {"step": "install", "status": "upgraded" if existing else "installed", "binary": resolved, "command": cmd}


def _run_step(
    step_name: str, cmd: list[str], *, home: Path, dry_run: bool, best_effort: bool = False, timeout_s: int = 60
) -> dict[str, Any]:
    """Execute or plan one `repo-guard` post-install configuration step."""
    if dry_run:
        return {"step": step_name, "status": "planned", "command": cmd}
    code, stdout, stderr = _run_list_command(cmd, home=home, timeout_s=timeout_s)
    detail = _last_line(stdout, stderr, "ok" if code == 0 else f"exit {code}")
    if code == 0:
        return {"step": step_name, "status": "ok", "detail": detail, "command": cmd}
    if best_effort:
        return {"step": step_name, "status": "warn", "detail": detail, "command": cmd}
    raise CompanionSetupError(f"repo-guard step '{step_name}' failed: {detail}")


def _resolve_setup_plan(
    harnesses: Sequence[str], opts: RepoGuardSetupOptions
) -> dict[str, Any]:
    """Validate and resolve normalized setup parameters before running any commands."""
    source = validate_repo_guard_source(opts.source, require_existing_local=(not opts.dry_run))
    hook_mode = opts.hook_mode.strip().lower()
    if hook_mode not in VALID_HOOK_MODES:
        raise CompanionSetupError(f"invalid hook_mode '{opts.hook_mode}' (expected auto|engine|standalone)")
    schedule = opts.schedule.strip().lower()
    if schedule not in VALID_SCHEDULES:
        raise CompanionSetupError(f"invalid schedule '{opts.schedule}' (expected daily|weekly|none)")

    raw_targets = list(opts.mcp_targets) if opts.mcp_targets is not None else None
    resolved_root = str(Path(opts.project_root).expanduser().resolve()) if opts.project_root else None
    mcp_targets = _validate_mcp_targets(raw_targets, harnesses, has_project_root=bool(resolved_root))
    install_plugin = ("antigravity" in harnesses) if opts.install_plugin is None else bool(opts.install_plugin)
    ws_text = _validate_workspace_value(str(opts.workspace)) if opts.workspace is not None else None
    resolved_ws = str(Path(ws_text).expanduser().resolve()) if ws_text else None
    return {
        "source": source,
        "hook_mode": hook_mode,
        "schedule": schedule,
        "mcp_targets": mcp_targets,
        "install_plugin": install_plugin,
        "workspace": resolved_ws,
        "project_root": resolved_root,
    }


def _build_post_install_steps(exe: str, plan: dict[str, Any], home: Path) -> list[tuple[str, list[str], bool, int]]:
    """Build `(step_name, command, best_effort, timeout_s)` tuples for post-install config."""
    specs: list[tuple[str, list[str], bool, int]] = []
    for target in plan["mcp_targets"]:
        if target not in USER_SCOPED_MCP_HARNESSES and not plan["project_root"]:
            continue
        mcp_cmd = [exe, "install-mcp", "--target", target]
        if plan["workspace"]:
            mcp_cmd.extend(["--workspace", plan["workspace"]])
        if target not in USER_SCOPED_MCP_HARNESSES and plan["project_root"]:
            mcp_cmd.append(plan["project_root"])
        specs.append((f"mcp:{target}", mcp_cmd, False, 60))
    if plan["install_plugin"]:
        plugin_cmd = [exe, "install-plugin", "--target", "antigravity", "--mode", plan["hook_mode"], "--home", str(home)]
        specs.append(("plugin:antigravity", plugin_cmd, False, 60))
    if plan["schedule"] != "none":
        specs.append(("update:schedule", [exe, "update", "--schedule", plan["schedule"]], True, 60))
    specs.append(("update:feeds", [exe, "update", "--feeds-only"], True, 30))
    return specs


def setup_repo_guard(
    harnesses: Sequence[str],
    *,
    home: Path | str | None = None,
    options: RepoGuardSetupOptions | None = None,
) -> dict[str, Any]:
    """Provision and configure companion `repo-guard` alongside Agent OS."""
    opts = options or RepoGuardSetupOptions()
    resolved_home = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
    plan = _resolve_setup_plan(harnesses, opts)

    rg_bin, install_rec = _run_install_step(
        plan["source"], upgrade=opts.upgrade, dry_run=opts.dry_run, home=resolved_home
    )
    steps: list[dict[str, Any]] = [install_rec]
    for step_name, cmd, best_effort, timeout_s in _build_post_install_steps(rg_bin or "repo-guard", plan, resolved_home):
        steps.append(
            _run_step(step_name, cmd, home=resolved_home, dry_run=opts.dry_run, best_effort=best_effort, timeout_s=timeout_s)
        )

    return {
        "status": "OK",
        "dry_run": opts.dry_run,
        "source": plan["source"],
        "hook_mode": plan["hook_mode"],
        "schedule": plan["schedule"],
        "mcp_targets": plan["mcp_targets"],
        "install_plugin": plan["install_plugin"],
        "steps": steps,
    }


def apply_profile_repo_guard(
    rg_cfg: dict[str, Any] | None,
    harnesses: Sequence[str],
    home: Path,
    *,
    dry_run: bool,
) -> dict[str, Any] | None:
    """Apply a validated profile `repo_guard:` config block when enabled."""
    if not rg_cfg or not rg_cfg.get("enabled"):
        return None
    opts = RepoGuardSetupOptions(
        source=rg_cfg["source"],
        workspace=rg_cfg["workspace"],
        mcp_targets=rg_cfg["mcp_targets"],
        install_plugin=rg_cfg["install_plugin"],
        hook_mode=rg_cfg["hook_mode"],
        schedule=rg_cfg["schedule"],
        upgrade=rg_cfg["upgrade"],
        dry_run=dry_run,
    )
    return setup_repo_guard(harnesses, home=home, options=opts)


def _detect_plugin_hook_mode(hooks_path: Path) -> str:
    """Detect configured `repo-guard` Antigravity plugin hook mode without running subprocesses."""
    if not hooks_path.is_file():
        return "engine"
    try:
        raw = hooks_path.read_text(encoding="utf-8")
        parsed = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return "auto"
    if "REPO_GUARD_HOOK_MODE=engine" in raw:
        return "engine"
    if "REPO_GUARD_HOOK_MODE=standalone" in raw:
        return "standalone"
    if isinstance(parsed, dict) and not any(isinstance(v, dict) and bool(v.get("Stop")) for v in parsed.values()):
        return "engine"
    return "auto"


def _detect_launchd_schedule(home: Path) -> str:
    """Inspect macOS LaunchAgent plist for `daily`, `weekly`, or `none` (zero secrets)."""
    plist_path = home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"
    if not plist_path.is_file():
        return "none"
    try:
        data = plistlib.loads(plist_path.read_bytes())
    except (OSError, plistlib.InvalidFileException, ValueError):
        return "none"
    interval = data.get("StartCalendarInterval") if isinstance(data, dict) else None
    if isinstance(interval, dict):
        return "weekly" if "Weekday" in interval else "daily"
    return "daily"


def inspect_repo_guard_export_state(home: Path) -> dict[str, Any]:
    """Return non-secret `repo_guard:` profile metadata for `agent-os profile export`."""
    plugin_dir = home / ".gemini" / "config" / "plugins" / "repo-guard"
    has_plugin = (plugin_dir / "plugin.json").is_file()
    has_binary = bool(shutil.which("repo-guard"))
    return {
        "enabled": has_binary or has_plugin,
        "source": DEFAULT_REPO_GUARD_SOURCE,
        "install_plugin": has_plugin,
        "hook_mode": _detect_plugin_hook_mode(plugin_dir / "hooks.json"),
        "schedule": _detect_launchd_schedule(home),
    }


def format_companion_report(rg_report: dict[str, Any]) -> str:
    """Render concise human-readable lines summarizing `setup_repo_guard` results."""
    prefix = "[DRY-RUN] " if rg_report.get("dry_run") else ""
    parts = [f"{step['step']}={step['status']}" for step in rg_report.get("steps") or ()]
    return (
        f"  - {prefix}repo-guard companion (mode={rg_report.get('hook_mode')}, "
        f"schedule={rg_report.get('schedule')}): {', '.join(parts) or 'no steps'}"
    )
