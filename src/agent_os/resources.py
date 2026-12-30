"""Bundled starter asset loader and package-data drift verifier for Agent OS.

Canonical governance sources live in `.ai/`, `.github/dependabot.yml`,
`.github/workflows/quality-gates.yml`, and pinned `requirements*.txt`.
Because setuptools/wheel globs treat dot-prefixed paths inconsistently across
platforms, packaged copies live under `src/agent_os/data/` without leading
dots (`ai/`, `github/`, `requirements*.txt`) and are mapped back to project
paths at materialization time.
"""

from __future__ import annotations

import difflib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

DATA_PACKAGE_PREFIX = "src/agent_os/data"
PACKAGE_DATA_ROOT = Path(__file__).resolve().parent / "data"
EXCLUDED_DATA_NAMES = frozenset({"HANDOFF.md", "KANBAN.md", "__pycache__", ".DS_Store"})
# Project-specific decision records under `.ai/` that must never ship as starter data.
EXCLUDED_AI_PREFIXES: tuple[tuple[str, ...], ...] = (("architecture", "adr"),)

SINGLE_FILE_MAPPINGS: tuple[tuple[str, str], ...] = (
    (".github/dependabot.yml", "github/dependabot.yml"),
    (".github/workflows/quality-gates.yml", "github/workflows/quality-gates.yml"),
    ("requirements.txt", "requirements.txt"),
    ("requirements-dev.txt", "requirements-dev.txt"),
)


def _should_skip_ai_entry(rel_ai_path: Path) -> bool:
    """Return True for vault-only, cache, project ADR, or internal Agent OS example cards."""
    parts = rel_ai_path.parts
    if any(part in EXCLUDED_DATA_NAMES for part in parts):
        return True
    if any(parts[: len(prefix)] == prefix for prefix in EXCLUDED_AI_PREFIXES):
        return True
    posix = rel_ai_path.as_posix()
    return posix.startswith("templates/examples/agent-os-") and posix.endswith(".md")


def _to_logical_project_path(data_rel: str) -> str:
    """Map a `data/`-relative path (`ai/...`, `github/...`) back to repo-relative form."""
    if data_rel.startswith(("ai/", "github/")):
        return "." + data_rel
    return data_rel


def expected_package_data(repo_root: Path | str) -> dict[str, str]:
    """Compute `{repo-relative path under src/agent_os/data: utf-8 content}`."""
    root = Path(repo_root)
    expected: dict[str, str] = {}
    ai_dir = root / ".ai"
    if ai_dir.is_dir():
        for src_file in sorted(ai_dir.rglob("*")):
            if not src_file.is_file() or src_file.is_symlink():
                continue
            rel_ai = src_file.relative_to(ai_dir)
            if not _should_skip_ai_entry(rel_ai):
                expected[f"{DATA_PACKAGE_PREFIX}/ai/{rel_ai.as_posix()}"] = src_file.read_text(encoding="utf-8")

    for source_rel, data_rel in SINGLE_FILE_MAPPINGS:
        src_path = root / source_rel
        if src_path.is_file():
            expected[f"{DATA_PACKAGE_PREFIX}/{data_rel}"] = src_path.read_text(encoding="utf-8")
    return expected


def _diff_package_file(root: Path, rel_path: str, expected_text: str) -> tuple[str, str] | None:
    """Compare one packaged starter asset against expected content."""
    target = root / rel_path
    if not target.is_file() or target.is_symlink():
        return (rel_path, "missing packaged starter asset")
    actual = target.read_text(encoding="utf-8")
    if actual == expected_text:
        return None
    diff = list(
        difflib.unified_diff(
            actual.splitlines(),
            expected_text.splitlines(),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            lineterm="",
        )
    )
    return (rel_path, "\n".join(diff[:20]))


def _find_orphaned_package_data(root: Path, expected: dict[str, str]) -> list[tuple[str, str]]:
    """Return drift entries for files under `src/agent_os/data/` not in `expected`."""
    data_root = root / DATA_PACKAGE_PREFIX
    if not data_root.is_dir():
        return []
    orphans: list[tuple[str, str]] = []
    for existing in sorted(data_root.rglob("*")):
        if not existing.is_file() or "__pycache__" in existing.parts:
            continue
        rel_path = existing.relative_to(root).as_posix()
        if rel_path not in expected:
            orphans.append((rel_path, "orphaned packaged starter asset"))
    return orphans


def find_package_data_drift(repo_root: Path | str) -> list[tuple[str, str]]:
    """Return `(relative_path, detail)` for missing, modified, or orphaned package data."""
    root = Path(repo_root)
    expected = expected_package_data(root)
    drift: list[tuple[str, str]] = []
    for rel_path, content in sorted(expected.items()):
        entry = _diff_package_file(root, rel_path, content)
        if entry is not None:
            drift.append(entry)
    drift.extend(_find_orphaned_package_data(root, expected))
    return drift


def sync_package_data(repo_root: Path | str) -> list[str]:
    """Synchronize `src/agent_os/data/` from canonical `.ai/` and `.github/` sources."""
    root = Path(repo_root)
    expected = expected_package_data(root)
    written: list[str] = []
    for rel_path, content in sorted(expected.items()):
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        written.append(rel_path)

    data_root = root / DATA_PACKAGE_PREFIX
    if data_root.is_dir():
        for existing in sorted(data_root.rglob("*"), reverse=True):
            if existing.is_file() and "__pycache__" not in existing.parts:
                if existing.relative_to(root).as_posix() not in expected:
                    existing.unlink()
            elif existing.is_dir() and existing != data_root and not any(existing.iterdir()):
                existing.rmdir()
    return written


def bundled_data_root() -> Path:
    """Return the packaged `agent_os/data` directory path, raising if absent."""
    if not PACKAGE_DATA_ROOT.is_dir():
        raise FileNotFoundError(f"agent_os packaged data directory is missing: {PACKAGE_DATA_ROOT}")
    return PACKAGE_DATA_ROOT


def bundled_data_files() -> dict[str, bytes]:
    """Load all packaged starter assets keyed by logical project-relative path."""
    data_root = bundled_data_root()
    assets: dict[str, bytes] = {}
    for entry in sorted(data_root.rglob("*")):
        if not entry.is_file() or any(part in EXCLUDED_DATA_NAMES for part in entry.parts):
            continue
        rel = entry.relative_to(data_root).as_posix()
        assets[_to_logical_project_path(rel)] = entry.read_bytes()
    return assets


def read_bundled_text(logical_rel_path: str) -> str:
    """Read one packaged starter asset as UTF-8 text by logical path (e.g. `.ai/...`)."""
    normalized = logical_rel_path.lstrip("/")
    if normalized.startswith(".ai/"):
        data_rel = "ai/" + normalized[4:]
    elif normalized.startswith(".github/"):
        data_rel = "github/" + normalized[8:]
    else:
        data_rel = normalized
    return (bundled_data_root() / data_rel).read_text(encoding="utf-8")


@contextmanager
def bundled_ai_root() -> Iterator[Path]:
    """Yield a filesystem `Path` to the packaged `.ai/` directory (`data/ai`)."""
    ai_path = bundled_data_root() / "ai"
    if not ai_path.is_dir():
        raise FileNotFoundError(f"agent_os packaged ai/ directory is missing: {ai_path}")
    yield ai_path


def materialize_starter_assets(target_root: Path | str, *, overwrite: bool = False) -> list[str]:
    """Copy packaged starter assets (`.ai/`, `.github/`, `requirements*.txt`) into `target_root`."""
    dst = Path(target_root)
    written: list[str] = []
    for rel_path, raw_bytes in sorted(bundled_data_files().items()):
        dest = dst / rel_path
        if dest.exists() and not overwrite:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw_bytes)
        written.append(rel_path)
    return written
