#!/usr/bin/env python3
"""Compatibility shim delegating to `agent_os.github_evidence`."""

from __future__ import annotations

import sys
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from shim import ensure_package_path  # noqa: E402

ensure_package_path()
from agent_os import github_evidence as _MODULE  # noqa: E402
sys.modules[__name__] = _MODULE
