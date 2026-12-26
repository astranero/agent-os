#!/usr/bin/env python3
"""Universal Agent OS setup CLI (`agent-os setup`).

Installs or updates user-level (`--scope user`) or repository-level
(`--scope repo`) rules, skills, role agents, and fail-closed lifecycle hooks
across Antigravity, Claude Code, Codex CLI, Cursor, Gemini CLI, and Copilot.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_os import compile_providers, harness_adapters, profile
from agent_os.paths import resolve_project_root

REPO_DETECT_DIRS: dict[str, str] = {
    "antigravity": ".agents",
    "claude": ".claude",
    "codex": ".codex",
    "cursor": ".cursor",
    "gemini": ".gemini",
    "copilot": ".github",
}


def resolve_harness_selection(
    raw: str,
    *,
    scope: str,
    home: Path,
    root: Path,
) -> list[str]:
    """Resolve `--harness <auto|all|name,...>` into an ordered list of adapter names."""
    normalized = raw.strip().lower()
    if normalized == "all":
        return list(harness_adapters.HARNESS_ORDER)
    if normalized == "auto":
        if scope == "user":
            return harness_adapters.detect_harnesses(home)
        detected = [
            name
            for name in harness_adapters.HARNESS_ORDER
            if (root / REPO_DETECT_DIRS[name]).exists()
        ]
        return detected or list(harness_adapters.HARNESS_ORDER)

    selected: list[str] = []
    for part in raw.split(","):
        token = part.strip().lower()
        if not token:
            continue
        adapter = harness_adapters.get_adapter(token)
        if adapter.spec.name not in selected:
            selected.append(adapter.spec.name)
    if not selected:
        raise harness_adapters.AdapterError("at least one harness must be selected")
    return selected


def run_setup(
    *,
    harness: str = "auto",
    scope: str = "user",
    home: Path | str | None = None,
    root: Path | str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Execute Agent OS setup across selected harnesses and return a structured report."""
    resolved_home = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
    resolved_root = resolve_project_root(root)
    selected = resolve_harness_selection(harness, scope=scope, home=resolved_home, root=resolved_root)

    bundle = harness_adapters.build_user_bundle() if (scope == "user" and selected) else None
    results: list[dict[str, Any]] = []
    for name in selected:
        adapter = harness_adapters.get_adapter(name)
        if scope == "user":
            results.append(adapter.install_user(resolved_home, dry_run=dry_run, bundle=bundle))
        else:
            results.append(adapter.install_repo(resolved_root, dry_run=dry_run))

    return {
        "status": "OK",
        "scope": scope,
        "dry_run": dry_run,
        "home": str(resolved_home),
        "root": str(resolved_root),
        "selected": selected,
        "results": results,
    }


def _summarize_actions(actions: list[dict[str, Any]]) -> str:
    """Summarize action counts and backups for one harness result."""
    counts: dict[str, int] = {}
    backups = 0
    for item in actions:
        act = str(item.get("action") or "other")
        counts[act] = counts.get(act, 0) + 1
        if item.get("backup"):
            backups += 1
    parts = [f"{act}={count}" for act, count in sorted(counts.items())]
    if backups:
        parts.append(f"backups={backups}")
    return ", ".join(parts) if parts else "no changes"


def format_setup_report(report: dict[str, Any]) -> str:
    """Render human-readable summary lines for a setup execution report."""
    prefix = "[DRY-RUN] " if report["dry_run"] else ""
    target = report["home"] if report["scope"] == "user" else report["root"]
    if not report["selected"]:
        return (
            f"{prefix}No existing harness directories detected under {target}.\n"
            "Pass --harness all or specify harnesses explicitly (e.g. --harness antigravity,claude)."
        )
    lines = [f"{prefix}Agent OS setup ({report['scope']} scope -> {target})"]
    for item in report["results"]:
        lines.append(f"  - {item['display_name']} ({item['harness']}): {_summarize_actions(item['actions'])}")
    lines.append("Next step: run `agent-os doctor` to verify fail-closed hooks across every harness.")
    return "\n".join(lines)


def build_setup_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for `agent-os setup`."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--harness",
        default="auto",
        help=f"auto, all, or comma-separated list ({','.join(harness_adapters.HARNESS_ORDER)})",
    )
    parser.add_argument("--scope", choices=("user", "repo"), default="user")
    parser.add_argument("--home", type=Path, default=None, help="override user home directory (safe for sandboxes)")
    parser.add_argument("--root", type=Path, default=None, help="override repository root for --scope repo")
    parser.add_argument("--profile", type=Path, default=None, help="optional machine-profile.yaml to apply in user scope")
    parser.add_argument("--dry-run", action="store_true", help="preview changes without writing files")
    parser.add_argument("--json", action="store_true", dest="as_json", help="emit machine-readable JSON report")
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os setup`."""
    options = build_setup_parser().parse_args(list(arguments) if arguments is not None else None)
    try:
        if options.profile is not None:
            if options.scope != "user":
                raise harness_adapters.AdapterError("--profile is only supported with --scope user")
            override = (
                resolve_harness_selection(
                    options.harness,
                    scope="user",
                    home=Path(options.home).expanduser().resolve() if options.home else Path.home().resolve(),
                    root=resolve_project_root(options.root),
                )
                if options.harness.strip().lower() != "auto"
                else None
            )
            prof_report = profile.apply_profile(
                options.profile, home=options.home, dry_run=options.dry_run, harnesses_override=override
            )
            print(json.dumps(prof_report, indent=2) if options.as_json else profile.format_apply_report(prof_report))
            return 0
        report = run_setup(
            harness=options.harness,
            scope=options.scope,
            home=options.home,
            root=options.root,
            dry_run=options.dry_run,
        )
    except (OSError, harness_adapters.AdapterError, compile_providers.CompilationError, profile.ProfileError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    if options.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_setup_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
