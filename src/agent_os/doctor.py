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
import json
import shlex
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agent_os import (
    __version__,
    audit_agent_surface,
    compile_providers,
    harness_adapters,
    resources,
)
from agent_os import validate_constitution as constitution
from agent_os.paths import resolve_project_root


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


def _check_companion_tools(home: Path) -> list[DoctorCheck]:
    """Check `repo-guard` and `agy` CLI availability and validate installed Antigravity plugin."""
    rg_bin = shutil.which("repo-guard")
    agy_bin = shutil.which("agy")
    checks = [
        DoctorCheck(
            "tool:repo-guard",
            "PASS" if rg_bin else "WARN",
            f"installed at {rg_bin}" if rg_bin else "repo-guard not found on PATH",
            guidance=None if rg_bin else "Install repo-guard for static quality/security gates",
        ),
        DoctorCheck(
            "tool:agy",
            "PASS" if agy_bin else "WARN",
            f"installed at {agy_bin}" if agy_bin else "agy CLI not found on PATH",
            guidance=None if agy_bin else "Install Antigravity CLI (`agy`) to validate plugin bundles",
        ),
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


def _check_user_surface_audit(home: Path) -> DoctorCheck:
    """Run offline OWASP ASI01-ASI10 and `SKILL.md` audit over installed user surfaces."""
    surfaces = _installed_user_surfaces(home)
    if not surfaces:
        return DoctorCheck("user-surface-audit", "SKIP", f"no installed harness surfaces under {home}")
    total_files = 0
    blocking_details: list[str] = []
    for surface in surfaces:
        report = audit_agent_surface.audit_surface_directory(surface, include_mcp=False)
        total_files += int(report["files_scanned"])
        if report["status"] != "PASS":
            for finding in report["findings"]:
                if finding["severity"] in ("CRITICAL", "HIGH") or finding["category"] == "skill-compliance":
                    blocking_details.append(
                        f"{surface.name}/{finding['path']}:{finding['line']} [{finding['category']}] {finding['message']}"
                    )
    if blocking_details:
        return DoctorCheck(
            "user-surface-audit",
            "FAIL",
            f"{len(blocking_details)} blocking finding(s) across {total_files} file(s): {blocking_details[0]}",
            guidance="Inspect and remediate blocking findings or re-run `agent-os setup`",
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
