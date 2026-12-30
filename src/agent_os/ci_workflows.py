#!/usr/bin/env python3
"""Polyglot, private-repo-safe GitHub Actions and Dependabot workflow generator.

Detects target repository stacks (`python`, `node` npm/pnpm/yarn/bun, `go`,
`rust`, `services/*/` subprojects, and `catalog-info.yaml`) and renders
working-by-default GitHub Actions workflows pinned to Node-24-ready SHAs.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from agent_os import __version__, ci_stack, ci_templates as tpl
from agent_os.ci_stack import RepoCiStack, ServiceCiTarget, detect_repo_ci_stack
from agent_os.paths import is_within_root, resolve_project_root

ACTION_CHECKOUT = tpl.ACTION_CHECKOUT
ACTION_SETUP_PYTHON = tpl.ACTION_SETUP_PYTHON
ACTION_SETUP_NODE = tpl.ACTION_SETUP_NODE
ACTION_DEPENDENCY_REVIEW = tpl.ACTION_DEPENDENCY_REVIEW
ACTION_CODEQL_INIT = tpl.ACTION_CODEQL_INIT
ACTION_CODEQL_AUTOBUILD = tpl.ACTION_CODEQL_AUTOBUILD
ACTION_CODEQL_ANALYZE = tpl.ACTION_CODEQL_ANALYZE
ACTION_GITLEAKS = tpl.ACTION_GITLEAKS
GHAS_GUARD = tpl.GHAS_GUARD
GHAS_SKIP_GUARD = tpl.GHAS_SKIP_GUARD
AGENT_OS_REPO_URL = tpl.AGENT_OS_REPO_URL
render_main_branch_ruleset = tpl.render_main_branch_ruleset

_resolve_codeql_languages = ci_stack.resolve_codeql_languages


def _agent_os_install_step(version: str, *, ref: str | None = None) -> str:
    """Render pinned pip install step for `agent-os` (no mutable `@main` fallback)."""
    pin = ref or f"v{version}"
    return (
        "      - name: Install Agent OS CLI\n"
        f'        run: python -m pip install --no-cache-dir "agent-os @ {AGENT_OS_REPO_URL}@{pin}"\n'
    )


def _setup_python_step(stack: RepoCiStack) -> str:
    """Render pinned `actions/setup-python` step with optional pip cache."""
    lines = [f"      - uses: {ACTION_SETUP_PYTHON}", "        with:", '          python-version: "3.12"']
    if stack.has_requirements:
        lines.append("          cache: pip")
        if stack.has_requirements_dev:
            lines.extend(["          cache-dependency-path: |", "            requirements.txt", "            requirements-dev.txt"])
    return "\n".join(lines) + "\n"


def _step_yaml(name: str, run: str, *, workdir: str | None = None, cond: str | None = None) -> str:
    safe_name = json.dumps(name) if name.startswith(("[", "{", "'", '"', "*", "&", "!", "@", "`")) else name
    lines = [f"      - name: {safe_name}"]
    if cond:
        lines.append(f"        if: {cond}")
    if workdir:
        lines.append(f"        working-directory: {workdir}")
    if "\n" in run:
        lines.append("        run: |")
        lines.extend(f"          {ln}" for ln in run.splitlines())
    else:
        lines.append(f"        run: {run}")
    return "\n".join(lines) + "\n"


def _python_install_cmd(
    has_reqs: bool, has_reqs_dev: bool, pyproject_installable: bool, dev_extra: str | None
) -> str | None:
    if has_reqs and has_reqs_dev:
        return "python -m pip install --no-cache-dir -r requirements.txt -r requirements-dev.txt"
    if has_reqs:
        return "python -m pip install --no-cache-dir -r requirements.txt"
    if pyproject_installable:
        return f'python -m pip install --no-cache-dir -e ".[{dev_extra}]"' if dev_extra else "python -m pip install --no-cache-dir -e ."
    return None


def _python_steps_for(
    target: RepoCiStack | ServiceCiTarget, *, label_prefix: str = "", workdir: str | None = None, always_unittest: bool = False
) -> list[str]:
    steps: list[str] = []
    install = _python_install_cmd(
        target.has_requirements, target.has_requirements_dev, target.pyproject_installable, target.python_dev_extra
    )
    if install:
        steps.append(_step_yaml(f"{label_prefix}Install Python dependencies", install, workdir=workdir))
    if target.has_pytest:
        run_cmd = (
            "python -m pytest"
            if (target.has_requirements_dev or target.python_dev_extra)
            else 'python -c "import pytest" || (echo "ERROR: pytest not installed; pin it in pyproject.toml or requirements-dev.txt" >&2; exit 1)\npython -m pytest'
        )
        steps.append(_step_yaml(f"{label_prefix}Python tests (pytest)", run_cmd, workdir=workdir))
    elif target.has_python_tests or always_unittest:
        run_cmd = (
            "if [ -d tests ]; then\n"
            "  python -m unittest discover -s tests -v\n"
            "else\n"
            '  echo "No Python tests/ directory present; skipping unittest."\n'
            "fi"
        )
        steps.append(_step_yaml(f"{label_prefix}Python unit tests", run_cmd, workdir=workdir))
    return steps


def _node_install_and_run_cmds(pkg_mgr: str | None, has_lock: bool) -> tuple[str, str, str]:
    mgr = pkg_mgr or "npm"
    if mgr == "pnpm":
        return ("corepack enable && pnpm install --frozen-lockfile", "pnpm run", "pnpm test")
    if mgr == "yarn":
        return ("corepack enable && yarn install --immutable", "yarn run", "yarn test")
    if mgr == "bun":
        return (f"npm install -g bun@{tpl.PINNED_BUN_VERSION} && bun install --frozen-lockfile", "bun run", "bun test")
    return ("npm ci" if has_lock else "npm install", "npm run", "npm test")


def _node_steps_for(
    target: RepoCiStack | ServiceCiTarget, *, include_setup: bool, label_prefix: str = "", workdir: str | None = None
) -> list[str]:
    if not target.has_node:
        return []
    steps: list[str] = []
    if include_setup:
        setup = [f"      - uses: {ACTION_SETUP_NODE}", "        with:", '          node-version: "22"']
        if target.has_node_lockfile and (target.node_pkg_manager or "npm") == "npm" and workdir is None:
            setup.append("          cache: npm")
        steps.append("\n".join(setup) + "\n")
    install_cmd, run_prefix, test_cmd = _node_install_and_run_cmds(target.node_pkg_manager, target.has_node_lockfile)
    steps.append(_step_yaml(f"{label_prefix}Install Node dependencies", install_cmd, workdir=workdir))
    if target.node_typecheck_script:
        steps.append(_step_yaml(f"{label_prefix}Node typecheck", f"{run_prefix} {target.node_typecheck_script}", workdir=workdir))
    if target.node_has_test:
        steps.append(_step_yaml(f"{label_prefix}Node tests", test_cmd, workdir=workdir))
    if not target.node_typecheck_script and not target.node_has_test:
        steps.append(_step_yaml(f"{label_prefix}Node checks", 'echo "No Node test or typecheck script configured in package.json."', workdir=workdir))
    return steps


def _go_and_rust_steps_for(
    target: RepoCiStack | ServiceCiTarget, *, label_prefix: str = "", workdir: str | None = None
) -> list[str]:
    steps: list[str] = []
    if target.has_go:
        steps.append(_step_yaml(f"{label_prefix}Go tests", "go version\ngo test ./...", workdir=workdir))
    if target.has_rust:
        steps.append(_step_yaml(f"{label_prefix}Rust tests", "cargo --version\ncargo test", workdir=workdir))
    return steps


def _service_steps(stack: RepoCiStack, *, node_already_set_up: bool) -> list[str]:
    steps: list[str] = []
    node_ready = node_already_set_up
    for svc in stack.services:
        prefix = f"[{svc.name}] "
        steps.extend(_python_steps_for(svc, label_prefix=prefix, workdir=svc.rel_dir))
        if svc.has_node:
            steps.extend(_node_steps_for(svc, include_setup=not node_ready, label_prefix=prefix, workdir=svc.rel_dir))
            node_ready = True
        steps.extend(_go_and_rust_steps_for(svc, label_prefix=prefix, workdir=svc.rel_dir))
    return steps


def _dep_audit_cmd_for_node(pkg_mgr: str | None) -> str:
    mgr = pkg_mgr or "npm"
    if mgr == "pnpm":
        return "corepack enable && pnpm audit --audit-level=high"
    if mgr == "yarn":
        return "corepack enable && yarn npm audit --severity high"
    return "npm audit --audit-level=high"


def _private_node_audit_cmds(stack: RepoCiStack) -> list[str]:
    cmds: list[str] = []
    if stack.has_node:
        cmds.append(f'(cd "$RUNNER_TEMP/repo" && {_dep_audit_cmd_for_node(stack.node_pkg_manager)})')
    for svc in stack.services:
        if svc.has_node:
            cmds.append(f'(cd "$RUNNER_TEMP/repo/{svc.rel_dir}" && {_dep_audit_cmd_for_node(svc.node_pkg_manager)})')
    return cmds


def _py_audit_cmds_for(target: RepoCiStack | ServiceCiTarget, dir_expr: str) -> list[str]:
    req_flags: list[str] = []
    if target.has_requirements:
        req_flags.extend(("-r", f'"{dir_expr}/requirements.txt"'))
    if target.has_requirements_dev:
        req_flags.extend(("-r", f'"{dir_expr}/requirements-dev.txt"'))
    if req_flags:
        return [f"pip-audit {' '.join(req_flags)}"]
    if target.has_pyproject:
        return [f'pip-audit "{dir_expr}"']
    return []


def _private_python_audit_cmds(stack: RepoCiStack) -> list[str]:
    cmds = _py_audit_cmds_for(stack, "$RUNNER_TEMP/repo")
    for svc in stack.services:
        cmds.extend(_py_audit_cmds_for(svc, f"$RUNNER_TEMP/repo/{svc.rel_dir}"))
    return cmds


def _private_dep_fallback_steps(stack: RepoCiStack) -> list[str]:
    py_cmds = _private_python_audit_cmds(stack)
    node_cmds = _private_node_audit_cmds(stack)
    cmds = [
        'echo "::notice::Running OSS dependency audit fallback on private repo (set repository variable ENABLE_GHAS=true if GitHub Advanced Security is enabled)."',
        'gh repo clone "${GITHUB_REPOSITORY}" "$RUNNER_TEMP/repo" -- --depth=1',
        'git -C "$RUNNER_TEMP/repo" fetch --depth 1 origin "${GITHUB_SHA}"',
        'git -C "$RUNNER_TEMP/repo" checkout --detach "${GITHUB_SHA}"',
    ]
    if py_cmds:
        cmds.append(f"python3 -m pip install --no-cache-dir {tpl.PINNED_PIP_AUDIT}")
        cmds.extend(py_cmds)
    cmds.extend(node_cmds)
    if not py_cmds and not node_cmds:
        cmds.append('echo "::notice::No Python or Node lockfiles detected for OSS dependency audit; enable GHAS or add stack-specific audit."')
    body = "\n".join(f"          {line}" for line in cmds)
    return [
        "      - name: OSS dependency audit fallback on private repos without GHAS\n"
        f"        if: {GHAS_SKIP_GUARD}\n"
        "        env:\n"
        "          GH_TOKEN: ${{ github.token }}\n"
        "        run: |\n"
        f"{body}\n"
    ]


def _render_dep_review_job(stack: RepoCiStack) -> str:
    return (
        "  dependency-review:\n"
        "    name: Dependency review\n"
        "    if: github.event_name == 'pull_request'\n"
        "    runs-on: ubuntu-latest\n"
        "    timeout-minutes: 10\n"
        "    permissions:\n"
        "      contents: read\n"
        "      pull-requests: read\n"
        "    steps:\n"
        "      - name: Dependency review (public repos or GHAS-enabled private repos)\n"
        f"        if: {GHAS_GUARD}\n"
        f"        uses: {ACTION_DEPENDENCY_REVIEW}\n"
        "        with:\n"
        "          fail-on-severity: high\n\n"
        + "\n".join(_private_dep_fallback_steps(stack))
    )


def _render_security_jobs(stack: RepoCiStack) -> str:
    return _render_dep_review_job(stack) + "\n" + tpl.render_codeql_matrix_job(stack.codeql_languages)


def render_thin_quality_gates_workflow(
    version: str = __version__, stack: RepoCiStack | None = None
) -> str:
    """Render polyglot 4-job Agent OS `quality-gates.yml` in lockstep with ruleset."""
    cfg = stack or RepoCiStack()
    repo_steps = [
        tpl.CHECKOUT_STEP,
        _setup_python_step(cfg),
        _agent_os_install_step(version),
        tpl.GOVERNANCE_STEPS,
        *_python_steps_for(cfg, always_unittest=True),
        *_node_steps_for(cfg, include_setup=True),
        *_go_and_rust_steps_for(cfg),
        *_service_steps(cfg, node_already_set_up=cfg.has_node),
    ]
    pr_job = tpl.PR_GATE_JOB_TEMPLATE.replace("__INSTALL_AGENT_OS__", _agent_os_install_step(version))
    return tpl.THIN_HEADER_YAML + "\n".join(repo_steps) + "\n" + pr_job + "\n" + _render_security_jobs(cfg)


def render_standalone_ci_workflow(stack: RepoCiStack, version: str = __version__) -> str:
    """Render working-by-default `.github/workflows/ci.yml` for repos without `.ai/`."""
    needs_py = stack.has_python or stack.has_catalog or any(s.has_python for s in stack.services)
    steps = [tpl.CHECKOUT_STEP]
    if needs_py:
        steps.append(_setup_python_step(stack))
    if stack.has_python:
        steps.extend(_python_steps_for(stack, always_unittest=False))
    steps.extend(_node_steps_for(stack, include_setup=True))
    steps.extend(_go_and_rust_steps_for(stack))
    steps.extend(_service_steps(stack, node_already_set_up=stack.has_node))
    if stack.has_catalog:
        steps.append(_agent_os_install_step(version))
        steps.append("      - name: Service catalog context-fit\n        run: agent-os catalog validate --fit\n")
    if len(steps) == 1:
        steps.append(
            "      - name: Verify repository checks\n        run: |\n"
            "          if [ -d tests ]; then\n            python3 -m unittest discover -s tests -v\n"
            '          else\n            echo "No stack test runner detected; repository checkout succeeded."\n          fi\n'
        )
    return tpl.STANDALONE_HEADER_YAML + "\n".join(steps) + "\n" + _render_security_jobs(stack)


def render_dependabot_yml(stack: RepoCiStack | None = None, *, include_pip: bool = True) -> str:
    """Render `.github/dependabot.yml` grouping `github/codeql-action*` and detected ecosystems."""
    cfg = stack or RepoCiStack()
    lines = [
        "# Weekly version updates for GitHub Actions and project dependencies.",
        "# CodeQL actions are grouped so init/autobuild/analyze stay on one version.",
        "version: 2",
        "updates:",
        "  - package-ecosystem: github-actions",
        '    directory: "/"',
        "    schedule:",
        "      interval: weekly",
        "    groups:",
        "      codeql-action:",
        "        patterns:",
        '          - "github/codeql-action*"',
    ]
    ecosystems = [
        eco
        for flag, eco in (
            (include_pip or cfg.has_python, "pip"),
            (cfg.has_node, "npm"),
            (cfg.has_go, "gomod"),
            (cfg.has_rust, "cargo"),
        )
        if flag
    ]
    for ecosystem in ecosystems:
        lines.extend([f"  - package-ecosystem: {ecosystem}", '    directory: "/"', "    schedule:", "      interval: weekly"])
    for svc in cfg.services:
        for flag, eco in ((svc.has_python, "pip"), (svc.has_node, "npm"), (svc.has_go, "gomod"), (svc.has_rust, "cargo")):
            if flag:
                lines.extend([f"  - package-ecosystem: {eco}", f'    directory: "/{svc.rel_dir}"', "    schedule:", "      interval: weekly"])
    return "\n".join(lines) + "\n"


def _write_workflow_file(root: Path, rel_path: str, content: str, *, force: bool) -> bool:
    """Safely write `root / rel_path` without following symlinks; return True if written."""
    target = root / rel_path
    if not is_within_root(target.parent, root):
        raise ValueError(f"refused symlink-escaped path: {rel_path}")
    if target.is_symlink():
        if not force:
            return False
        target.unlink()
    elif target.exists() and not force:
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    if not is_within_root(target.parent, root):
        raise ValueError(f"refused symlink-escaped parent directory: {rel_path}")
    target.write_text(content, encoding="utf-8")
    return True


def init_ci_workflows(
    root: Path | str,
    *,
    mode: str | None = None,
    force: bool = False,
    version: str = __version__,
    ruleset_profile: str | None = None,
) -> dict[str, Any]:
    """Generate stack-aware GitHub Actions and Dependabot files under `root`."""
    repo_root = Path(root).resolve()
    stack = detect_repo_ci_stack(repo_root)
    effective_mode = mode or ("thin" if stack.has_ai else "standalone")
    if effective_mode not in ("thin", "standalone"):
        raise ValueError(f"unsupported CI mode '{effective_mode}' (expected 'thin' or 'standalone')")

    if effective_mode == "thin":
        workflow_rel = ".github/workflows/quality-gates.yml"
        workflow_text = render_thin_quality_gates_workflow(version=version, stack=stack)
        dependabot_text = render_dependabot_yml(stack, include_pip=True)
    else:
        workflow_rel = ".github/workflows/ci.yml"
        workflow_text = render_standalone_ci_workflow(stack, version=version)
        dependabot_text = render_dependabot_yml(stack, include_pip=False)

    targets: list[tuple[str, str]] = [(workflow_rel, workflow_text), (".github/dependabot.yml", dependabot_text)]
    if ruleset_profile is not None:
        targets.append((".ai/policies/main-branch-ruleset.json", render_main_branch_ruleset(ruleset_profile)))

    written: list[str] = []
    skipped: list[str] = []
    for rel_path, text in targets:
        (written if _write_workflow_file(repo_root, rel_path, text, force=force) else skipped).append(rel_path)

    return {
        "root": str(repo_root),
        "mode": effective_mode,
        "workflow": workflow_rel,
        "stack": asdict(stack),
        "written": written,
        "skipped": skipped,
    }


def build_ci_parser() -> argparse.ArgumentParser:
    """Build the CLI parser for `agent-os ci init`."""
    parser = argparse.ArgumentParser(
        prog="agent-os ci",
        description="Generate polyglot, private-repo-safe GitHub Actions and Dependabot workflows.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)
    p_init = sub.add_parser("init", help="Create or update stack-aware GitHub Actions workflows")
    p_init.add_argument("--root", type=Path, default=None, help="target repository root directory")
    p_init.add_argument("--force", action="store_true", help="overwrite existing workflow files")
    p_init.add_argument(
        "--mode",
        choices=("thin", "standalone"),
        default=None,
        help="workflow flavor (default: thin when .ai/ exists, else standalone)",
    )
    p_init.add_argument(
        "--ruleset-profile",
        choices=("solo", "small-team"),
        default=None,
        help="optional ruleset profile to write to .ai/policies/main-branch-ruleset.json",
    )
    p_init.add_argument("--json", action="store_true", dest="as_json", help="emit JSON summary")
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os ci init`."""
    opts = build_ci_parser().parse_args(list(arguments) if arguments is not None else None)
    root = resolve_project_root(opts.root)
    try:
        result = init_ci_workflows(
            root, mode=opts.mode, force=bool(opts.force), ruleset_profile=opts.ruleset_profile
        )
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    if opts.as_json:
        print(json.dumps(result, indent=2))
    else:
        written = ", ".join(result["written"]) or "none"
        skipped = ", ".join(result["skipped"]) or "none"
        print(f"OK: initialized {result['mode']} CI under {result['root']} (written={written}; skipped={skipped})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
