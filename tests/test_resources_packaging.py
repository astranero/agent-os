"""Behavioral tests for which `.ai/` entries ship as packaged starter data."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import resources  # noqa: E402

DATA_AI = f"{resources.DATA_PACKAGE_PREFIX}/ai"


def _write(root: Path, rel: str, text: str = "x\n") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class AdrPackagingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_project_adrs_are_not_shipped_as_starter_data(self) -> None:
        _write(self.root, ".ai/architecture/adr/001-contract-first-service-catalog.md")
        _write(self.root, ".ai/architecture/adr/nested/002-other.md")
        expected = resources.expected_package_data(self.root)
        self.assertFalse(any("/architecture/adr/" in key for key in expected), expected)

    def test_principles_and_templates_named_like_adrs_still_ship(self) -> None:
        _write(self.root, ".ai/principles/architecture.md")
        _write(self.root, ".ai/templates/adr.md")
        _write(self.root, ".ai/architecture/adr-guide.md")
        _write(self.root, ".ai/architecture/overview.md")
        expected = resources.expected_package_data(self.root)
        for rel in (
            "principles/architecture.md",
            "templates/adr.md",
            "architecture/adr-guide.md",
            "architecture/overview.md",
        ):
            self.assertIn(f"{DATA_AI}/{rel}", expected)

    def test_repository_adr_directory_is_absent_from_bundled_data(self) -> None:
        self.assertTrue((PROJECT_ROOT / ".ai" / "architecture" / "adr").is_dir())
        bundled = resources.bundled_data_files()
        self.assertFalse(any(key.startswith(".ai/architecture/adr/") for key in bundled))


if __name__ == "__main__":
    unittest.main()
