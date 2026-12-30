"""Workspace and project root resolution helpers for Agent OS."""

from __future__ import annotations

import os
import stat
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


def ensure_private_dir(path: Path) -> Path:
    """Create or verify a user-private (`0o700`) non-symlink directory (CWE-377 guard)."""
    if path.is_symlink():
        raise PermissionError(f"refusing symlinked private directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"expected non-symlink directory: {path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise PermissionError(f"private directory not owned by current user: {path}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.chmod(path, 0o700)
        if stat.S_IMODE(path.lstat().st_mode) & 0o077:
            raise PermissionError(f"private directory permissions too open: {path}")
    return path
