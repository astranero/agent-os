"""Shared path bootstrap for `tools/*.py` compatibility shims."""

from __future__ import annotations

import sys
from pathlib import Path


def ensure_package_path() -> None:
    """Ensure vendored or sibling `src/` `agent_os` package is on `sys.path`."""
    tools_dir = Path(__file__).resolve().parent
    for candidate in (tools_dir / "_vendor", tools_dir.parent / "src"):
        if candidate.is_dir() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))
