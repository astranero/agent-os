#!/usr/bin/env python3
"""Initialize a new Agent OS project or adopt Agent OS in an existing repository.

Creates or merges canonical `.ai/` governance, parameterized `.github/CODEOWNERS`,
compiled provider artifacts (`AGENTS.md`, `CLAUDE.md`, `.agents/skills/`,
`.agents/hooks.json`, `.github/agents/`, `.cursor/rules/`), verification tools,
and a clean governance test suite with zero hardcoded framework-owner leaks.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from agent_os import __version__, ci_workflows, compile_providers, generate_github_templates, harness_templates, resources
from agent_os import validate_repository_rules as repo_rules

PACKAGE_DIR = Path(__file__).resolve().parent
EXCLUDED_NAMES = frozenset({"HANDOFF.md", "KANBAN.md", "__pycache__", ".DS_Store"})
GITHUB_REMOTE_RE = re.compile(r"github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$")

SHIM_HELPER_SOURCE = '''"""Shared path bootstrap for `tools/*.py` compatibility shims."""

from __future__ import annotations

import sys
from pathlib import Path


def ensure_package_path() -> None:
    """Ensure vendored or sibling `src/` `agent_os` package is on `sys.path`."""
    tools_dir = Path(__file__).resolve().parent
    for candidate in (tools_dir / "_vendor", tools_dir.parent / "src"):
        if candidate.is_dir() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))
'''

TOOL_SHIM_SPECS: tuple[tuple[str, str, bool], ...] = (
    ("agent_os_cli", "cli", True),
    ("audit_agent_surface", "audit_agent_surface", True),
    ("bootstrap_project", "bootstrap_project", True),
    ("check_pull_request", "check_pull_request", True),
    ("compile_providers", "compile_providers", True),
    ("coordinator", "coordinator", True),
    ("generate_github_templates", "generate_github_templates", True),
    ("generate_review_packet", "generate_review_packet", True),
    ("github_evidence", "github_evidence", False),
    ("hook_runtime", "hook_runtime", True),
    ("pattern_buffer", "pattern_buffer", True),
    ("plugin_bundle", "plugin_bundle", False),
    ("shell_safety", "shell_safety", False),
    ("validate_card", "validate_card", True),
    ("validate_constitution", "validate_constitution", True),
    ("validate_repository_rules", "validate_repository_rules", True),
    ("validate_traceability_report", "validate_traceability_report", True),
    ("verify_harness", "verify_harness", True),
    ("watchdog", "watchdog", True),
)

DEFAULT_GITIGNORE_LINES = (
    "__pycache__/",
    "*.py[cod]",
    ".venv/",
    "venv/",
    "node_modules/",
    "dist/",
    "build/",
    ".pytest_cache/",
    ".agent-os/",
    ".DS_Store",
    "*.egg-info/",
)


class BootstrapError(ValueError):
    """Raised when a project cannot be initialized or adopted safely."""


BOOTSTRAP_TARGETS = ("agents-md", "skills", "hooks", "github", "cursor")


@dataclass(frozen=True)
class BootstrapOptions:
    """Configuration options for `bootstrap_project`."""

    owner: str | None = None
    adopt: bool = False
    force: bool = False
    vendor_tools: bool = False
    targets: tuple[str, ...] = BOOTSTRAP_TARGETS


def _detect_git_remote_repo(target: Path) -> str | None:
    """Extract `owner/repo` from `git remote get-url origin` inside `target` if available."""
    if not (target / ".git").exists():
        return None
    proc = subprocess.run(
        ["git", "remote", "get-url", "origin"],
        cwd=str(target),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    match = GITHUB_REMOTE_RE.search(proc.stdout.strip())
    return f"{match.group(1)}/{match.group(2)}" if match else None


def resolve_owner(owner: str | None, repository: str | None, target: Path) -> str:
    """Resolve and validate a real non-placeholder `@owner` GitHub handle."""
    candidate = owner.strip() if owner else ""
    if not candidate and repository and "/" in repository:
        candidate = "@" + repository.split("/", 1)[0].strip()
    if not candidate:
        remote_repo = _detect_git_remote_repo(target)
        if remote_repo:
            candidate = "@" + remote_repo.split("/", 1)[0]
    if not candidate:
        raise BootstrapError("an explicit --owner @handle is required")
    if not candidate.startswith("@"):
        candidate = f"@{candidate}"
    if not repo_rules.is_real_owner(candidate):
        raise BootstrapError(f"owner '{candidate}' is invalid or a placeholder handle")
    return candidate


def render_codeowners(owner: str) -> str:
    """Generate `.github/CODEOWNERS` protecting all Agent OS control paths for `owner`."""
    return (
        "# Changes to the control tree need the project owner's review.\n"
        "# The last matching line wins, so never add a line without an owner.\n"
        "# Checked by tools/validate_repository_rules.py.\n"
        f"/.ai/ {owner}\n"
        f"/.agents/ {owner}\n"
        f"/tools/ {owner}\n"
        f"/.github/ {owner}\n"
    )


def project_readme(
    project_name: str, repository: str, owner: str, *, vendor_tools: bool = False
) -> str:
    """Render a clean starter `README.md` with thin or vendored verification commands."""
    if vendor_tools:
        commands = (
            "PYTHONDONTWRITEBYTECODE=1 python3 tools/verify_harness.py\n"
            "PYTHONDONTWRITEBYTECODE=1 python3 tools/compile_providers.py --check\n"
            "PYTHONDONTWRITEBYTECODE=1 python3 tools/audit_agent_surface.py\n"
            "PYTHONDONTWRITEBYTECODE=1 python3 tools/validate_repository_rules.py"
        )
    else:
        commands = (
            "agent-os verify\n"
            "agent-os compile --check\n"
            "agent-os audit\n"
            "python3 -m agent_os.validate_repository_rules"
        )
    return f"""# {project_name}

This project uses **Agent OS** (v{__version__}) for role-based, test-driven, verified AI engineering.

- **Repository:** `{repository}`
- **Control-tree owner:** `{owner}`

## Development flow

Work starts from a small Ready implementation card, executes inside an isolated
branch or worktree under `role-permissions.yaml` boundaries, and completes with
a deterministic Verification Receipt before pull-request review.

## Commands

```bash
{commands}
```
"""


def render_governance_test(owner: str, *, vendor_tools: bool = False) -> str:
    """Render a governance test module using vendored `tools/` or installed `agent_os`."""
    if vendor_tools:
        sys_import = "import sys\n"
        imports_block = (
            'sys.path.insert(0, str(PROJECT_ROOT / "tools"))\n\n'
            "import audit_agent_surface  # noqa: E402\n"
            "import generate_github_templates  # noqa: E402\n"
            "import validate_constitution  # noqa: E402\n"
            "import validate_repository_rules  # noqa: E402"
        )
    else:
        sys_import = ""
        imports_block = (
            "from agent_os import (  # noqa: E402\n"
            "    audit_agent_surface,\n"
            "    generate_github_templates,\n"
            "    validate_constitution,\n"
            "    validate_repository_rules,\n"
            ")"
        )
    return f'''"""Governance, provider-compilation, and security checks for this repository."""

from __future__ import annotations

{sys_import}import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
{imports_block}


class RepositoryGovernanceTests(unittest.TestCase):
    def test_constitution_templates_rules_and_surface_audit_pass(self) -> None:
        self.assertEqual(validate_constitution.validate_control_tree(PROJECT_ROOT / ".ai"), [])
        self.assertEqual(generate_github_templates.find_stale_files(PROJECT_ROOT), [])
        self.assertEqual(validate_repository_rules.validate_repository(PROJECT_ROOT), [])
        codeowners = (PROJECT_ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
        self.assertIn("{owner}", codeowners)
        audit = audit_agent_surface.audit_repository(PROJECT_ROOT)
        self.assertEqual(audit["status"], "PASS", audit["findings"])


if __name__ == "__main__":
    unittest.main()
'''


def _render_tool_shim(module_name: str, has_main: bool) -> str:
    """Render one thin `tools/<script>.py` compatibility shim."""
    lines = [
        "#!/usr/bin/env python3",
        f'"""Compatibility shim delegating to `agent_os.{module_name}`."""',
        "",
        "from __future__ import annotations",
        "",
        "import sys",
        "from pathlib import Path",
        "",
        "if str(Path(__file__).resolve().parent) not in sys.path:",
        "    sys.path.insert(0, str(Path(__file__).resolve().parent))",
        "",
        "from shim import ensure_package_path  # noqa: E402",
        "",
        "ensure_package_path()",
        f"from agent_os import {module_name} as _MODULE  # noqa: E402",
    ]
    if has_main:
        lines.extend(('if __name__ == "__main__":', "    raise SystemExit(_MODULE.main(sys.argv[1:]))"))
    lines.append("sys.modules[__name__] = _MODULE")
    return "\n".join(lines) + "\n"


def _should_skip_source_entry(relative_path: Path) -> bool:
    """Return True if a source path is vault-only, cache, or an Agent OS example card."""
    if any(part in EXCLUDED_NAMES for part in relative_path.parts):
        return True
    posix = relative_path.as_posix()
    if posix.startswith(".ai/templates/examples/agent-os-") and posix.endswith(".md"):
        return True
    return posix == ".github/CODEOWNERS"


def _copy_directory_safe(source_root: Path, rel_dir: str, target_root: Path, overwrite: bool) -> None:
    """Copy a framework directory into `target_root`, skipping excluded and protected user files."""
    src_dir = source_root / rel_dir
    for src_file in sorted(src_dir.rglob("*")):
        if not src_file.is_file() or src_file.is_symlink():
            continue
        rel = src_file.relative_to(source_root)
        if _should_skip_source_entry(rel):
            continue
        dest = target_root / rel
        if dest.exists() and not overwrite:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dest)


def _vendor_runtime_package(dst: Path, overwrite: bool) -> None:
    """Copy `agent_os/*.py` runtime modules into `dst/tools/_vendor/agent_os/`."""
    vendor_pkg = dst / "tools" / "_vendor" / "agent_os"
    for src_file in sorted(PACKAGE_DIR.glob("*.py")):
        dest = vendor_pkg / src_file.name
        if dest.exists() and not overwrite:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dest)


def _materialize_tool_shims(dst: Path, overwrite: bool) -> None:
    """Write `tools/shim.py`, compatibility shims, and vendored `agent_os` modules."""
    _write_if_allowed(dst / "tools" / "shim.py", SHIM_HELPER_SOURCE, overwrite=overwrite)
    for script_stem, module_name, has_main in TOOL_SHIM_SPECS:
        _write_if_allowed(
            dst / "tools" / f"{script_stem}.py",
            _render_tool_shim(module_name, has_main),
            overwrite=overwrite,
        )
    _vendor_runtime_package(dst, overwrite=overwrite)


def _merge_gitignore(target: Path, overwrite: bool) -> None:
    """Create or merge clean Agent OS ignore patterns into `target/.gitignore`."""
    gitignore = target / ".gitignore"
    if gitignore.is_symlink():
        if not overwrite:
            return
        gitignore.unlink()
    if not gitignore.exists() or overwrite:
        gitignore.write_text("\n".join(DEFAULT_GITIGNORE_LINES) + "\n", encoding="utf-8")
        return
    existing_lines = gitignore.read_text(encoding="utf-8").splitlines()
    existing_set = {line.strip() for line in existing_lines}
    additions = [line for line in DEFAULT_GITIGNORE_LINES if line not in existing_set]
    if additions:
        prefix = "\n".join(existing_lines).rstrip("\n")
        merged = f"{prefix}\n\n# Agent OS\n" + "\n".join(additions) + "\n"
        gitignore.write_text(merged, encoding="utf-8")


def _validate_source_root(source_root: Path, target: Path, *, vendor_tools: bool) -> None:
    """Verify explicit checkout `source_root` is complete and does not contain `target`."""
    if target == source_root or source_root in target.parents:
        raise BootstrapError("target must not be the source project or inside it")
    required: tuple[str, ...] = (
        (".ai", ".github", "tools", "requirements.txt", "requirements-dev.txt")
        if vendor_tools
        else (".ai", ".github")
    )
    missing = [item for item in required if not (source_root / item).exists()]
    if missing:
        raise BootstrapError(f"source is missing framework paths: {', '.join(missing)}")


def _validate_bootstrap_paths(
    source_root: Path | None, target: Path, adopt: bool, *, vendor_tools: bool
) -> None:
    """Validate source framework completeness and target safety before writing files."""
    if target.exists() and not target.is_dir():
        raise BootstrapError("target exists and is not a directory")
    if not adopt and target.exists() and any(target.iterdir()):
        raise BootstrapError("target must be empty; use 'agent-os adopt .' for existing repositories")
    if source_root is not None:
        _validate_source_root(source_root, target, vendor_tools=vendor_tools)


def _write_if_allowed(path: Path, content: str, overwrite: bool) -> None:
    """Write UTF-8 text to `path` unless it exists and `overwrite` is False (never following symlinks)."""
    if path.is_symlink():
        if not overwrite:
            return
        path.unlink()
    elif path.exists() and not overwrite:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _materialize_thin_bundled_assets(dst: Path, overwrite: bool) -> None:
    """Copy `.ai/` from bundled package data without vendored Python tools."""
    for rel_path, raw_bytes in sorted(resources.bundled_data_files().items()):
        if not rel_path.startswith(".ai/"):
            continue
        dest = dst / rel_path
        if dest.is_symlink():
            if not overwrite:
                continue
            dest.unlink()
        elif dest.exists() and not overwrite:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw_bytes)


def _copy_framework_files(src: Path | None, dst: Path, overwrite: bool, *, vendor_tools: bool) -> None:
    """Copy starter governance (and optional vendored tools/requirements) into `dst`."""
    if not vendor_tools:
        if src is None:
            _materialize_thin_bundled_assets(dst, overwrite=overwrite)
        else:
            _copy_directory_safe(src, ".ai", dst, overwrite=overwrite)
        stack = ci_workflows.detect_repo_ci_stack(dst)
        _write_if_allowed(
            dst / ".github" / "dependabot.yml",
            ci_workflows.render_dependabot_yml(stack, include_pip=True),
            overwrite=overwrite,
        )
        _write_if_allowed(
            dst / ".github" / "workflows" / "quality-gates.yml",
            harness_templates.render_thin_quality_gates_workflow(__version__, root=dst),
            overwrite=overwrite,
        )
        return

    if src is None:
        resources.materialize_starter_assets(dst, overwrite=overwrite)
        _materialize_tool_shims(dst, overwrite=overwrite)
        return
    for rel_dir in (".ai", "tools", ".github"):
        _copy_directory_safe(src, rel_dir, dst, overwrite=overwrite)
    _vendor_runtime_package(dst, overwrite=overwrite)
    for rel_file in ("requirements.txt", "requirements-dev.txt"):
        _write_if_allowed(dst / rel_file, (src / rel_file).read_text(encoding="utf-8"), overwrite=overwrite)


def _prepare_adopted_agents_md(dst: Path, opts: BootstrapOptions) -> None:
    """Preserve custom `AGENTS.md` prose on `--adopt` by injecting the marker-delimited block."""
    agents_path = dst / "AGENTS.md"
    if not agents_path.is_file() or agents_path.is_symlink():
        return
    if opts.force:
        agents_path.unlink()
        return
    if not opts.adopt:
        return
    existing = agents_path.read_text(encoding="utf-8")
    if existing.startswith("<!-- Generated from .ai/ by ") and not harness_templates.has_agents_markers(existing):
        return
    ai_root = dst / ".ai"
    _, roles = compile_providers.load_roles(ai_root)
    workflows = compile_providers.load_workflows(ai_root)
    managed = compile_providers.render_agents_managed_block(ai_root, roles, workflows)
    try:
        merged = harness_templates.inject_agents_managed_block(existing, managed)
    except harness_templates.MarkerError as error:
        raise BootstrapError(f"existing AGENTS.md has malformed Agent OS markers: {error}") from error
    agents_path.write_text(merged, encoding="utf-8")


def _prevalidate_adopted_agents_md(dst: Path, opts: BootstrapOptions) -> None:
    """Validate existing `AGENTS.md` markers BEFORE mutating any files during `--adopt`."""
    if not opts.adopt or opts.force:
        return
    agents_path = dst / "AGENTS.md"
    if not agents_path.is_file() or agents_path.is_symlink():
        return
    existing = agents_path.read_text(encoding="utf-8")
    if existing.startswith("<!-- Generated from .ai/ by ") and not harness_templates.has_agents_markers(existing):
        return
    try:
        harness_templates.inject_agents_managed_block(
            existing,
            f"{harness_templates.AGENTS_START_MARKER}\n{harness_templates.AGENTS_END_MARKER}",
        )
    except harness_templates.MarkerError as error:
        raise BootstrapError(f"existing AGENTS.md has malformed Agent OS markers: {error}") from error


def bootstrap_project(
    source_root: Path | str | None,
    target: Path | str,
    project_name: str | None = None,
    repository: str | None = None,
    options: BootstrapOptions | None = None,
) -> dict[str, object]:
    """Initialize a fresh Agent OS project or non-destructively adopt an existing repo."""
    opts = options or BootstrapOptions()
    src = Path(source_root).resolve() if source_root is not None else None
    dst = Path(target).resolve()
    _validate_bootstrap_paths(src, dst, adopt=opts.adopt, vendor_tools=opts.vendor_tools)
    _prevalidate_adopted_agents_md(dst, opts)

    resolved_owner = resolve_owner(opts.owner, repository, dst)
    resolved_name = project_name or dst.name
    resolved_repo = repository or _detect_git_remote_repo(dst) or f"{resolved_owner.lstrip('@')}/{dst.name}"
    overwrite = (not opts.adopt) or opts.force

    dst.mkdir(parents=True, exist_ok=True)
    _copy_framework_files(src, dst, overwrite=overwrite, vendor_tools=opts.vendor_tools)
    _merge_gitignore(dst, overwrite=overwrite)
    _write_if_allowed(dst / ".github" / "CODEOWNERS", render_codeowners(resolved_owner), overwrite=overwrite)
    _write_if_allowed(
        dst / "README.md",
        project_readme(resolved_name, resolved_repo, resolved_owner, vendor_tools=opts.vendor_tools),
        overwrite=overwrite,
    )
    _write_if_allowed(
        dst / "tests" / "test_agent_os_governance.py",
        render_governance_test(resolved_owner, vendor_tools=opts.vendor_tools),
        overwrite=overwrite,
    )
    generate_github_templates.write_all(dst)

    _prepare_adopted_agents_md(dst, opts)
    compiled = compile_providers.write_all(dst, targets=opts.targets) if opts.targets else []
    return {
        "target": str(dst),
        "mode": "adopt" if opts.adopt else "init",
        "vendor_tools": opts.vendor_tools,
        "owner": resolved_owner,
        "repository": resolved_repo,
        "compiled_artifacts": compiled,
    }


def build_bootstrap_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for project initialization and repo adoption."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source-root", type=Path, default=None, help="optional checkout source root (defaults to bundled package assets)")
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--owner", default=None, help="GitHub @handle for CODEOWNERS")
    parser.add_argument("--name", default=None, help="project display name (defaults to folder name)")
    parser.add_argument("--repository", default=None, help="GitHub owner/repo identifier")
    parser.add_argument("--adopt", action="store_true", help="non-destructively adopt an existing repo")
    parser.add_argument("--force", action="store_true", help="overwrite existing files during adopt")
    parser.add_argument(
        "--vendor-tools",
        action="store_true",
        help="vendor Python tools/*.py and requirements*.txt into the target repo (default: thin mode)",
    )
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for initializing or adopting an Agent OS repository."""
    parsed = build_bootstrap_parser().parse_args(list(arguments) if arguments is not None else None)
    opts = BootstrapOptions(
        owner=parsed.owner,
        adopt=parsed.adopt,
        force=parsed.force,
        vendor_tools=parsed.vendor_tools,
    )
    try:
        result = bootstrap_project(parsed.source_root, parsed.target, parsed.name, parsed.repository, opts)
    except (OSError, BootstrapError, compile_providers.CompilationError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    mode = "adopted" if parsed.adopt else "initialized"
    flavor = "vendored" if parsed.vendor_tools else "thin"
    print(
        f"OK: {mode} ({flavor}) {result['repository']} at {result['target']} "
        f"(owner={result['owner']}, compiled={len(result['compiled_artifacts'])} artifacts)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
