"""Workspace and project root resolution helpers for Agent OS."""

from __future__ import annotations

from pathlib import Path


def resolve_project_root(
    explicit: Path | str | None = None,
    *,
    cwd: Path | None = None,
) -> Path:
    """Resolve the target project root without ever defaulting to `site-packages/`.

    Resolution order:
    1. `explicit` if supplied.
    2. Nearest ancestor of `cwd` (or `Path.cwd()`) containing `.ai/` or `.git`.
    3. `cwd` (or `Path.cwd()`) itself.
    """
    if explicit is not None:
        return Path(explicit).resolve()
    start = Path(cwd).resolve() if cwd is not None else Path.cwd().resolve()
    for candidate in (start, *start.parents):
        if (candidate / ".ai").is_dir() or (candidate / ".git").exists():
            return candidate
    return start


def is_within_root(path: Path, root: Path) -> bool:
    """Return True if resolved `path` stays strictly inside resolved `root`."""
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False
