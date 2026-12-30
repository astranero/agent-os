#!/usr/bin/env python3
"""Compatibility shim delegating to `agent_os.generate_github_templates`."""

from __future__ import annotations

import sys
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from shim import ensure_package_path  # noqa: E402

ensure_package_path()
from agent_os import generate_github_templates as _MODULE  # noqa: E402
if __name__ == "__main__":
    raise SystemExit(_MODULE.main(sys.argv[1:]))
sys.modules[__name__] = _MODULE
