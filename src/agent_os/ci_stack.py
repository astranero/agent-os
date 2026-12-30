"""Repository and `services/*/` technology stack detection for CI workflow generation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from agent_os.paths import is_within_root

_PYTEST_RE = re.compile(r"\bpytest\b", re.IGNORECASE)
_PYPROJECT_BUILD_RE = re.compile(r"^\s*\[(?:project|build-system)\]\s*$", re.MULTILINE)
_PYPROJECT_OPT_DEPS_RE = re.compile(r"^\s*\[project\.optional-dependencies\]\s*$", re.MULTILINE)
_PYPROJECT_DEP_GROUPS_RE = re.compile(r"^\s*\[dependency-groups\]\s*$", re.MULTILINE)
_EXTRA_KEY_RE = re.compile(r"^\s*(dev|test)\s*=", re.MULTILINE)
_GOVERNANCE_TEST_NAME = "test_agent_os_governance.py"


@dataclass(frozen=True)
class ServiceCiTarget:
    """Detected technology stack inside one `services/<name>/` subdirectory."""

    name: str
    rel_dir: str
    has_python: bool = False
    has_pytest: bool = False
    has_pyproject: bool = False
    pyproject_installable: bool = False
    python_dev_extra: str | None = None
    has_requirements: bool = False
    has_requirements_dev: bool = False
    has_python_tests: bool = False
    has_node: bool = False
    node_pkg_manager: str | None = None
    has_node_lockfile: bool = False
    node_has_test: bool = False
    node_typecheck_script: str | None = None
    has_go: bool = False
    has_rust: bool = False


@dataclass(frozen=True)
class RepoCiStack:
    """Detected repository technology stacks used to tailor generated CI workflows."""

    has_python: bool = False
    has_pytest: bool = False
    has_pyproject: bool = False
    pyproject_installable: bool = False
    python_dev_extra: str | None = None
    has_requirements: bool = False
    has_requirements_dev: bool = False
    has_python_tests: bool = False
    has_node: bool = False
    node_pkg_manager: str | None = None
    has_node_lockfile: bool = False
    node_has_test: bool = False
    node_typecheck_script: str | None = None
    has_go: bool = False
    has_rust: bool = False
    has_catalog: bool = False
    has_ai: bool = False
    codeql_languages: tuple[str, ...] = ("python",)
    services: tuple[ServiceCiTarget, ...] = ()


def safe_read_text(path: Path) -> str:
    """Read UTF-8 text from `path`, returning an empty string if unreadable."""
    if not path.is_file() or path.is_symlink():
        return ""
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def _has_project_python_tests(root: Path) -> bool:
    tests_dir = root / "tests"
    if tests_dir.is_dir() and not tests_dir.is_symlink():
        if any(p.name != _GOVERNANCE_TEST_NAME for p in tests_dir.rglob("*.py")):
            return True
    return any(p.is_file() for p in root.glob("test_*.py"))


def _detect_pytest(root: Path, pyproject_text: str) -> bool:
    if any((root / m).is_file() for m in ("pytest.ini", "conftest.py", "tests/conftest.py")):
        return True
    if "[tool.pytest" in pyproject_text or _PYTEST_RE.search(pyproject_text):
        return True
    return any(_PYTEST_RE.search(safe_read_text(root / r)) for r in ("requirements.txt", "requirements-dev.txt"))


def _detect_python_dev_extra(pyproject_text: str) -> str | None:
    """Return `'dev'` or `'test'` if `pyproject.toml` declares optional dev/test extras."""
    if not pyproject_text:
        return None
    for header_re in (_PYPROJECT_OPT_DEPS_RE, _PYPROJECT_DEP_GROUPS_RE):
        m = header_re.search(pyproject_text)
        if not m:
            continue
        tail = pyproject_text[m.end() :]
        next_section = re.search(r"^\s*\[", tail, re.MULTILINE)
        section = tail[: next_section.start()] if next_section else tail
        key_match = _EXTRA_KEY_RE.search(section)
        if key_match:
            return key_match.group(1)
    return None


def _detect_node_lockfile(root: Path) -> tuple[str, bool]:
    """Return `(pkg_manager, has_lockfile)` supporting pnpm, yarn, bun, and npm."""
    if (root / "pnpm-lock.yaml").is_file():
        return "pnpm", True
    if (root / "yarn.lock").is_file():
        return "yarn", True
    if (root / "bun.lock").is_file() or (root / "bun.lockb").is_file():
        return "bun", True
    if (root / "package-lock.json").is_file() or (root / "npm-shrinkwrap.json").is_file():
        return "npm", True
    return "npm", False


def _detect_node_scripts(root: Path) -> tuple[bool, str | None, bool, bool, str | None]:
    """Inspect `package.json` and lockfiles; return `(has_node, mgr, has_lock, has_test, typecheck)`."""
    pkg_path = root / "package.json"
    if not pkg_path.is_file():
        return False, None, False, False, None
    pkg_mgr, has_lock = _detect_node_lockfile(root)
    raw = safe_read_text(pkg_path)
    try:
        data = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return True, pkg_mgr, has_lock, False, None
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return True, pkg_mgr, has_lock, False, None
    test_cmd = str(scripts.get("test") or "").strip()
    has_test = bool(test_cmd) and "no test specified" not in test_cmd.lower()
    typecheck = next(
        (c for c in ("typecheck", "type-check") if isinstance(scripts.get(c), str) and scripts[c].strip()),
        None,
    )
    return True, pkg_mgr, has_lock, has_test, typecheck


def _detect_dir_stack(target: Path, name: str, rel_dir: str) -> ServiceCiTarget:
    pyproject_text = safe_read_text(target / "pyproject.toml")
    has_pyproject = (target / "pyproject.toml").is_file()
    has_reqs = (target / "requirements.txt").is_file()
    has_reqs_dev = (target / "requirements-dev.txt").is_file()
    has_py_tests = _has_project_python_tests(target)
    has_python = has_pyproject or has_reqs or (target / "setup.py").is_file() or has_py_tests
    has_node, node_mgr, has_lock, node_has_test, node_typecheck = _detect_node_scripts(target)
    return ServiceCiTarget(
        name=name,
        rel_dir=rel_dir,
        has_python=has_python,
        has_pytest=_detect_pytest(target, pyproject_text) if has_python else False,
        has_pyproject=has_pyproject,
        pyproject_installable=bool(has_pyproject and _PYPROJECT_BUILD_RE.search(pyproject_text)),
        python_dev_extra=_detect_python_dev_extra(pyproject_text) if has_pyproject else None,
        has_requirements=has_reqs,
        has_requirements_dev=has_reqs_dev,
        has_python_tests=has_py_tests,
        has_node=has_node,
        node_pkg_manager=node_mgr,
        has_node_lockfile=has_lock,
        node_has_test=node_has_test,
        node_typecheck_script=node_typecheck,
        has_go=(target / "go.mod").is_file(),
        has_rust=(target / "Cargo.toml").is_file(),
    )


def _detect_services(repo: Path) -> tuple[ServiceCiTarget, ...]:
    services_root = repo / "services"
    if not services_root.is_dir() or services_root.is_symlink():
        return ()
    found: list[ServiceCiTarget] = []
    for child in sorted(services_root.iterdir()):
        if not child.is_dir() or child.is_symlink() or not is_within_root(child, repo):
            continue
        tgt = _detect_dir_stack(child, child.name, f"services/{child.name}")
        if any((tgt.has_python, tgt.has_node, tgt.has_go, tgt.has_rust)):
            found.append(tgt)
    return tuple(found)


def resolve_codeql_languages(
    has_python: bool, has_node: bool, has_go: bool, *, has_rust: bool = False
) -> tuple[str, ...]:
    """Map detected stacks to CodeQL languages; Rust-only repos return `()` instead of `('python',)`."""
    langs = [
        lang
        for flag, lang in ((has_python, "python"), (has_node, "javascript-typescript"), (has_go, "go"))
        if flag
    ]
    if langs:
        return tuple(langs)
    return () if has_rust else ("python",)


def detect_repo_ci_stack(root: Path | str | None) -> RepoCiStack:
    """Detect Python, Node/TS, Go, Rust, `services/*/`, catalog, and `.ai/` capabilities under `root`."""
    if root is None or not Path(root).is_dir():
        return RepoCiStack()
    repo = Path(root)
    root_s = _detect_dir_stack(repo, "", ".")
    services = _detect_services(repo)
    any_py = root_s.has_python or any(s.has_python for s in services)
    any_node = root_s.has_node or any(s.has_node for s in services)
    any_go = root_s.has_go or any(s.has_go for s in services)
    any_rust = root_s.has_rust or any(s.has_rust for s in services)
    return RepoCiStack(
        has_python=root_s.has_python,
        has_pytest=root_s.has_pytest,
        has_pyproject=root_s.has_pyproject,
        pyproject_installable=root_s.pyproject_installable,
        python_dev_extra=root_s.python_dev_extra,
        has_requirements=root_s.has_requirements,
        has_requirements_dev=root_s.has_requirements_dev,
        has_python_tests=root_s.has_python_tests,
        has_node=root_s.has_node,
        node_pkg_manager=root_s.node_pkg_manager,
        has_node_lockfile=root_s.has_node_lockfile,
        node_has_test=root_s.node_has_test,
        node_typecheck_script=root_s.node_typecheck_script,
        has_go=root_s.has_go,
        has_rust=root_s.has_rust,
        has_catalog=(repo / "catalog-info.yaml").is_file(),
        has_ai=(repo / ".ai").is_dir(),
        codeql_languages=resolve_codeql_languages(any_py, any_node, any_go, has_rust=any_rust),
        services=services,
    )
