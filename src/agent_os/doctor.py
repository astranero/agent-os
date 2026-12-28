#!/usr/bin/env python3
"""Health check and active fail-closed verification CLI (`agent-os doctor`).

Verifies:
* `agent-os` binary availability and bundled `src/agent_os/data` self-containment
* Active fail-closed hook simulation (`git push --force origin main` denied,
  `git status` allowed) across every configured harness
* Duplicate/overlapping global skills (`~/.gemini/config/skills/` vs
  `plugins/agent-os/skills/`) and legacy hook scripts with non-destructive
  cleanup guidance
* Companion tool availability (`repo-guard`, `agy`) and Antigravity strict
  plugin validation when `agy` is installed
* Offline OWASP ASI01-ASI10 `audit_agent_surface` across installed user surfaces
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agent_os import (
    __version__,
    audit_agent_surface,
    companion_setup,
    compile_providers,
    harness_adapters,
    resources,
)
from agent_os import validate_constitution as constitution
from agent_os.paths import resolve_project_root

FRESHNESS_STALE_SECONDS = 7 * 24 * 3600
HARDCODED_USER_PATH_RE = re.compile(r"(?:/Users/[^/\s\"']+|/home/[^/\s\"']+)/")


@dataclass(frozen=True)
class DoctorCheck:
    """Single diagnostic check result emitted by `agent-os doctor`."""

    name: str
    status: str
    detail: str
    guidance: str | None = None


def _check_package_self_containment() -> DoctorCheck:
    """Verify bundled package data is complete and note `agent-os` binary availability."""
    binary = shutil.which("agent-os")
    try:
        with resources.bundled_ai_root() as ai_root:
            errors = constitution.validate_control_tree(ai_root)
            workflows = compile_providers.load_workflows(ai_root)
    except (OSError, FileNotFoundError, compile_providers.CompilationError) as error:
        return DoctorCheck("package-self-containment", "FAIL", f"bundled data check failed: {error}")
    if errors:
        return DoctorCheck(
            "package-self-containment",
            "FAIL",
            f"bundled .ai/ failed constitution check ({len(errors)} error(s)): {errors[0]}",
        )
    bin_note = f"binary={binary}" if binary else "binary=not on PATH (running via python module)"
    return DoctorCheck(
        "package-self-containment",
        "PASS",
        f"agent-os v{__version__}, bundled workflows={len(workflows)}, {bin_note}",
    )


def _check_harness_hooks(home: Path) -> list[DoctorCheck]:
    """Actively probe hooks for every supported harness under `home`."""
    checks: list[DoctorCheck] = []
    for adapter in harness_adapters.list_adapters():
        name = adapter.spec.name
        probe = adapter.verify_hook(home)
        probe_status = probe["status"]
        if probe_status == "PASS":
            checks.append(DoctorCheck(f"hook:{name}", "PASS", probe["detail"]))
        elif probe_status == "FAIL":
            checks.append(
                DoctorCheck(
                    f"hook:{name}",
                    "FAIL",
                    probe["detail"],
                    guidance=f"Re-install hooks via `agent-os setup --harness {name}` and inspect {probe.get('config_path')}",
                )
            )
        elif probe_status == "not_configured" and adapter.detect(home):
            checks.append(
                DoctorCheck(
                    f"hook:{name}",
                    "WARN",
                    f"{adapter.spec.display_name} detected but Agent OS hook is not configured",
                    guidance=f"Run `agent-os setup --harness {name}`",
                )
            )
        else:
            checks.append(DoctorCheck(f"hook:{name}", "SKIP", probe["detail"]))
    return checks


def _check_duplicate_global_skills(home: Path) -> DoctorCheck:
    """Detect skills present in both `~/.gemini/config/skills/` and `plugins/agent-os/skills/`."""
    global_skills_dir = home / ".gemini" / "config" / "skills"
    plugin_skills_dir = home / ".gemini" / "config" / "plugins" / "agent-os" / "skills"
    if not global_skills_dir.is_dir() or not plugin_skills_dir.is_dir():
        return DoctorCheck("duplicate-skills", "PASS", "no overlapping global/plugin skill directories")

    global_names = {p.parent.name for p in global_skills_dir.glob("*/SKILL.md")}
    plugin_names = {p.parent.name for p in plugin_skills_dir.glob("*/SKILL.md")}
    duplicates = sorted(global_names & plugin_names)
    if not duplicates:
        return DoctorCheck("duplicate-skills", "PASS", "zero overlapping global and plugin skills")

    backup_dir = shlex.quote(str(home / ".gemini" / "config" / "skills.bak"))
    moves = " && ".join(
        f"mv {shlex.quote(str(global_skills_dir / name))} {backup_dir}/" for name in duplicates
    )
    return DoctorCheck(
        "duplicate-skills",
        "WARN",
        f"{len(duplicates)} duplicate skill(s) in global skills and plugin: {', '.join(duplicates)}",
        guidance=f"Non-destructive backup cleanup: mkdir -p {backup_dir} && {moves}",
    )


def _check_legacy_hooks(home: Path) -> DoctorCheck:
    """Detect legacy global hooks that may conflict with the Agent OS Antigravity plugin."""
    config_root = home / ".gemini" / "config"
    legacy_paths: list[Path] = []
    safety_gate = config_root / "hooks" / "safety-gate.py"
    if safety_gate.exists():
        legacy_paths.append(safety_gate)
    global_hooks = config_root / "hooks.json"
    plugin_hooks = config_root / "plugins" / "agent-os" / "hooks.json"
    if global_hooks.is_file() and plugin_hooks.is_file():
        legacy_paths.append(global_hooks)
    if not legacy_paths:
        return DoctorCheck("legacy-hooks", "PASS", "no conflicting legacy global hooks detected")

    commands = " && ".join(
        f"mv {shlex.quote(str(item))} {shlex.quote(str(item) + '.bak')}" for item in legacy_paths
    )
    listed = ", ".join(str(item) for item in legacy_paths)
    return DoctorCheck(
        "legacy-hooks",
        "WARN",
        f"legacy global hook file(s) coexist with plugin hooks: {listed}",
        guidance=f"Review for duplicate execution or back up non-destructively: {commands}",
    )


def _check_antigravity_plugin_valid(agy_bin: str, plugin_dir: Path) -> DoctorCheck:
    """Run `agy plugin validate --strict` on the installed Antigravity plugin bundle."""
    try:
        proc = subprocess.run(
            [agy_bin, "plugin", "validate", "--strict", str(plugin_dir)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return DoctorCheck("antigravity-plugin-validate", "FAIL", f"agy validate failed: {error}")
    combined = (proc.stdout or proc.stderr).strip()
    detail = combined.splitlines()[-1] if combined else "ok"
    return DoctorCheck("antigravity-plugin-validate", "PASS" if proc.returncode == 0 else "FAIL", detail)


def _check_repo_guard_hook_overlap(home: Path) -> DoctorCheck:
    """Detect overlapping Stop gates or hardcoded user paths in repo-guard's Antigravity plugin."""
    plugins_dir = home / ".gemini" / "config" / "plugins"
    rg_hooks = plugins_dir / "repo-guard" / "hooks.json"
    if not rg_hooks.is_file():
        return DoctorCheck("repo-guard:hook-overlap", "SKIP", "repo-guard Antigravity plugin hooks.json not installed")
    try:
        raw = rg_hooks.read_text(encoding="utf-8")
        parsed = json.loads(raw)
    except (OSError, json.JSONDecodeError) as error:
        return DoctorCheck("repo-guard:hook-overlap", "WARN", f"cannot parse repo-guard hooks.json: {error}")

    issues: list[str] = []
    if HARDCODED_USER_PATH_RE.search(raw):
        issues.append("hardcoded user path in hooks.json")
    aos_hooks = plugins_dir / "agent-os" / "hooks.json"
    if aos_hooks.is_file() and isinstance(parsed, dict):
        has_active_stop = any(
            isinstance(grp, dict) and bool(grp.get("Stop")) and "REPO_GUARD_HOOK_MODE=engine" not in json.dumps(grp.get("Stop"))
            for grp in parsed.values()
        )
        if has_active_stop:
            issues.append("both agent-os and repo-guard Stop gates are active")
    if issues:
        return DoctorCheck(
            "repo-guard:hook-overlap",
            "WARN",
            "; ".join(issues),
            guidance="Run `repo-guard install-plugin --target antigravity --mode engine` or `agent-os setup --harness antigravity --with-repo-guard`",
        )
    return DoctorCheck("repo-guard:hook-overlap", "PASS", "repo-guard plugin runs in non-overlapping engine mode with portable hooks")


def _check_repo_guard_mcp(home: Path) -> DoctorCheck:
    """Check whether `repo-guard` is registered in Antigravity `mcp_config.json` (keys only)."""
    cfg_dir = home / ".gemini" / "config"
    mcp_path = cfg_dir / "mcp_config.json"
    if mcp_path.is_file():
        try:
            parsed = json.loads(mcp_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            return DoctorCheck("repo-guard:mcp", "WARN", f"cannot parse Antigravity mcp_config.json: {error}")
        servers = parsed.get("mcpServers") if isinstance(parsed, dict) and isinstance(parsed.get("mcpServers"), dict) else {}
        if "repo-guard" in servers:
            return DoctorCheck("repo-guard:mcp", "PASS", "repo-guard registered in Antigravity mcp_config.json")
    if shutil.which("repo-guard") and cfg_dir.is_dir():
        return DoctorCheck(
            "repo-guard:mcp",
            "WARN",
            "repo-guard is installed but not registered in Antigravity mcp_config.json",
            guidance="Run `repo-guard install-mcp --target antigravity` or `agent-os setup --harness antigravity --with-repo-guard`",
        )
    return DoctorCheck("repo-guard:mcp", "SKIP", "Antigravity config or repo-guard binary not present")


def _stale_age_days(raw_ts: Any, now: float) -> int | None:
    """Return age in whole days if ISO timestamp `raw_ts` exceeds freshness SLA, else None."""
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return None
    try:
        dt = datetime.datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    ts = (dt if dt.tzinfo is not None else dt.replace(tzinfo=datetime.timezone.utc)).timestamp()
    return int((now - ts) // 86400) if (now - ts) > FRESHNESS_STALE_SECONDS else None


def _stale_feed_issue(data: dict[str, Any], now: float, schedule: str) -> DoctorCheck | None:
    """Return a `WARN` check if `update-state.json` records an error or stale feed, else None."""
    last_status = str(data.get("last_status") or "")
    if last_status in ("error", "failed", "partial", "never_run") or not data.get("last_run_at"):
        return DoctorCheck(
            "repo-guard:freshness",
            "WARN",
            f"repo-guard security update status is '{last_status or 'never_run'}' (schedule={schedule})",
            guidance="Run `repo-guard update` to refresh threat-intel feeds",
        )
    run_age = _stale_age_days(data.get("last_run_at"), now)
    if run_age is not None:
        return DoctorCheck(
            "repo-guard:freshness",
            "WARN",
            f"security feeds were last updated {run_age}d ago (schedule={schedule})",
            guidance="Run `repo-guard update` to refresh threat-intel feeds",
        )
    feeds = data.get("feeds") if isinstance(data.get("feeds"), dict) else {}
    for name, info in feeds.items():
        feed_age = _stale_age_days(info.get("updated_at"), now) if isinstance(info, dict) else None
        if feed_age is not None:
            return DoctorCheck(
                "repo-guard:freshness",
                "WARN",
                f"security feed '{name}' is {feed_age}d old (schedule={schedule})",
                guidance="Run `repo-guard update --feeds-only`",
            )
    return None


def _check_repo_guard_freshness(home: Path) -> DoctorCheck:
    """Zero-network check of `~/.cache/repo-guard/update-state.json` and update schedule."""
    override = os.environ.get("REPO_GUARD_CACHE_DIR", "").strip()
    cache_dir = Path(override).expanduser().resolve() if override else (home / ".cache" / "repo-guard")
    state_file = cache_dir / "update-state.json"
    schedule = companion_setup.inspect_repo_guard_export_state(home)["schedule"]
    has_rg = bool(shutil.which("repo-guard")) or (home / ".gemini" / "config" / "plugins" / "repo-guard").is_dir()

    if not state_file.is_file():
        if not has_rg:
            return DoctorCheck("repo-guard:freshness", "SKIP", "repo-guard not installed")
        return DoctorCheck(
            "repo-guard:freshness",
            "WARN",
            f"no update-state.json found under {cache_dir} (schedule={schedule})",
            guidance="Run `repo-guard update --feeds-only && repo-guard update --schedule daily`",
        )
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return DoctorCheck("repo-guard:freshness", "WARN", f"cannot parse update-state.json: {error}")
    if not isinstance(data, dict):
        return DoctorCheck("repo-guard:freshness", "WARN", "update-state.json is malformed")

    issue = _stale_feed_issue(data, time.time(), schedule)
    if issue is not None:
        return issue
    last_run = str(data.get("last_run_at") or "unknown")
    return DoctorCheck("repo-guard:freshness", "PASS", f"security feeds fresh (last_run={last_run}, schedule={schedule})")


def _check_companion_tools(home: Path) -> list[DoctorCheck]:
    """Check `repo-guard` and `agy` availability, plugin validation, hook overlap, MCP, and freshness."""
    rg_bin = shutil.which("repo-guard")
    agy_bin = shutil.which("agy")
    checks = [
        DoctorCheck(
            "tool:repo-guard",
            "PASS" if rg_bin else "WARN",
            f"installed at {rg_bin}" if rg_bin else "repo-guard not found on PATH",
            guidance=None if rg_bin else "Run `agent-os setup --with-repo-guard` to provision repo-guard",
        ),
        DoctorCheck(
            "tool:agy",
            "PASS" if agy_bin else "WARN",
            f"installed at {agy_bin}" if agy_bin else "agy CLI not found on PATH",
            guidance=None if agy_bin else "Install Antigravity CLI (`agy`) to validate plugin bundles",
        ),
        _check_repo_guard_hook_overlap(home),
        _check_repo_guard_mcp(home),
        _check_repo_guard_freshness(home),
    ]
    plugin_dir = home / ".gemini" / "config" / "plugins" / "agent-os"
    if agy_bin and (plugin_dir / "plugin.json").is_file():
        checks.append(_check_antigravity_plugin_valid(agy_bin, plugin_dir))
    return checks


def _installed_user_surfaces(home: Path) -> list[Path]:
    """Collect existing user-level Agent OS instruction and skill surfaces under `home`."""
    candidates = [
        home / ".gemini" / "config" / "plugins" / "agent-os",
        home / ".claude" / "skills",
        home / ".claude" / "agents",
        home / ".claude" / "CLAUDE.md",
        home / ".codex" / "skills",
        home / ".codex" / "AGENTS.md",
        home / ".cursor" / "skills",
        home / ".gemini" / "GEMINI.md",
        home / ".copilot" / "skills",
    ]
    return [path for path in candidates if path.exists()]


def _core_skill_names() -> set[str]:
    """Return canonical Agent OS workflow skill names from bundled `.ai/`."""
    try:
        with resources.bundled_ai_root() as ai_root:
            return {wf["name"] for wf in compile_providers.load_workflows(ai_root)}
    except (OSError, FileNotFoundError, compile_providers.CompilationError):
        return set()


def _is_third_party_skill_budget_warning(
    home: Path, surface: Path, finding: dict[str, Any], core_skills: set[str]
) -> bool:
    """Return True if a finding is a third-party `SKILL.md` line/byte budget overrun."""
    if finding.get("category") != "skill-compliance" or finding.get("severity") != "MEDIUM":
        return False
    if "exceeds budget" not in str(finding.get("message") or ""):
        return False
    agent_os_plugin = (home / ".gemini" / "config" / "plugins" / "agent-os").resolve()
    if surface.resolve() == agent_os_plugin:
        return False
    parts = Path(str(finding.get("path") or "")).parts
    skill_name = parts[0] if len(parts) >= 2 else ""
    return bool(skill_name) and skill_name not in core_skills


def _check_user_surface_audit(home: Path) -> DoctorCheck:
    """Run offline OWASP ASI01-ASI10 and `SKILL.md` audit over installed user surfaces."""
    surfaces = _installed_user_surfaces(home)
    if not surfaces:
        return DoctorCheck("user-surface-audit", "SKIP", f"no installed harness surfaces under {home}")
    core_skills = _core_skill_names()
    total_files = 0
    blocking_details: list[str] = []
    warning_details: list[str] = []
    for surface in surfaces:
        report = audit_agent_surface.audit_surface_directory(surface, include_mcp=False)
        total_files += int(report["files_scanned"])
        for finding in report["findings"]:
            detail = f"{surface.name}/{finding['path']}:{finding['line']} [{finding['category']}] {finding['message']}"
            if _is_third_party_skill_budget_warning(home, surface, finding, core_skills):
                warning_details.append(detail)
            elif finding["severity"] in ("CRITICAL", "HIGH") or finding["category"] == "skill-compliance":
                blocking_details.append(detail)
    if blocking_details:
        return DoctorCheck(
            "user-surface-audit",
            "FAIL",
            f"{len(blocking_details)} blocking finding(s) across {total_files} file(s): {blocking_details[0]}",
            guidance="Inspect and remediate blocking findings or re-run `agent-os setup`",
        )
    if warning_details:
        return DoctorCheck(
            "user-surface-audit",
            "WARN",
            f"0 security blockers; {len(warning_details)} third-party skill budget warning(s) across {total_files} file(s): {warning_details[0]}",
            guidance="Third-party SKILL.md files over 250 lines / 24 KB are reported as WARN; trim if desired",
        )
    return DoctorCheck(
        "user-surface-audit",
        "PASS",
        f"audited {total_files} file(s) across {len(surfaces)} installed surface(s) (0 blocking findings)",
    )


def _check_workspace(root: Path | None) -> DoctorCheck:
    """Check current workspace `.ai/` governance & provider drift when present."""
    candidate = resolve_project_root(root)
    ai_dir = candidate / ".ai"
    if not ai_dir.is_dir():
        return DoctorCheck("workspace-governance", "SKIP", f"no .ai/ workspace found at {candidate}")
    errors = constitution.validate_control_tree(ai_dir)
    if errors:
        return DoctorCheck("workspace-governance", "FAIL", f"{len(errors)} constitution error(s): {errors[0]}")
    targets = compile_providers.default_targets(candidate)
    drift = compile_providers.find_drift(candidate, targets)
    if drift:
        return DoctorCheck(
            "workspace-governance",
            "FAIL",
            f"{len(drift)} drifted compiled artifact(s) under {candidate} (first: {drift[0][0]})",
            guidance="Run `agent-os compile` to synchronize compiled provider artifacts",
        )
    return DoctorCheck("workspace-governance", "PASS", f"valid .ai/ control tree and 0 compiled drift at {candidate}")


def run_doctor(
    *,
    home: Path | str | None = None,
    root: Path | str | None = None,
) -> dict[str, Any]:
    """Run all Agent OS diagnostic and active hook probes and return a structured report."""
    resolved_home = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
    checks: list[DoctorCheck] = [
        _check_package_self_containment(),
        *_check_harness_hooks(resolved_home),
        _check_duplicate_global_skills(resolved_home),
        _check_legacy_hooks(resolved_home),
        *_check_companion_tools(resolved_home),
        _check_user_surface_audit(resolved_home),
        _check_workspace(Path(root) if root is not None else None),
    ]
    failed = [c for c in checks if c.status == "FAIL"]
    warnings = [c for c in checks if c.status == "WARN"]
    return {
        "overall_status": "FAIL" if failed else "PASS",
        "home": str(resolved_home),
        "version": __version__,
        "failed_count": len(failed),
        "warning_count": len(warnings),
        "checks": [asdict(c) for c in checks],
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    """Render concise human-readable diagnostic output with guidance lines."""
    lines = [f"Agent OS Doctor v{report['version']} — {report['overall_status']} (home={report['home']})"]
    for item in report["checks"]:
        lines.append(f"  [{item['status']:<4}] {item['name']}: {item['detail']}")
        if item.get("guidance"):
            lines.append(f"         -> {item['guidance']}")
    return "\n".join(lines)


def build_doctor_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for `agent-os doctor`."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--home", type=Path, default=None, help="override user home directory")
    parser.add_argument("--root", type=Path, default=None, help="optional workspace repository root")
    parser.add_argument("--json", action="store_true", dest="as_json", help="emit JSON diagnostic report")
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os doctor`."""
    options = build_doctor_parser().parse_args(list(arguments) if arguments is not None else None)
    report = run_doctor(home=options.home, root=options.root)
    if options.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_doctor_report(report))
    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
