"""Behavioral tests for `tools/verify_harness.py`."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import validate_traceability_report as traceability  # noqa: E402
import verify_harness as harness  # noqa: E402


def _init_git_repo(repo_dir: Path) -> None:
    """Initialize a local git repository with an initial commit."""
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), capture_output=True, check=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.name", "Test Dev"], cwd=str(repo_dir), check=True)
    (repo_dir / "README.md").write_text("# Demo\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=str(repo_dir), capture_output=True, check=True)


class VerifyHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        self.root.mkdir()
        _init_git_repo(self.root)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_junit_output_is_compatible_with_traceability_validator(self) -> None:
        tests_dir = self.root / "tests"
        tests_dir.mkdir()
        (tests_dir / "test_sample.py").write_text(
            "import unittest\n\n"
            "class SampleTests(unittest.TestCase):\n"
            "    def test_creates_account(self):\n"
            "        self.assertEqual(2 + 2, 4)\n",
            encoding="utf-8",
        )
        junit_path = self.root / "junit.xml"
        report = harness.build_verification_report(
            self.root, junit_path=junit_path, no_repo_guard=True
        )
        self.assertEqual(report["overall_status"], "PASS")
        self.assertEqual(report["tests"]["passed"], 1)
        self.assertTrue(junit_path.is_file())

        cases = traceability.read_test_cases(junit_path.read_text(encoding="utf-8"))
        self.assertIn("test_creates_account", cases)
        self.assertEqual(cases["test_creates_account"][0][1], "passed")

    def test_diff_audit_flags_debuggers_silent_except_and_weak_tests(self) -> None:
        src_dir = self.root / "src"
        tests_dir = self.root / "tests"
        src_dir.mkdir()
        tests_dir.mkdir()
        (src_dir / "bad.py").write_text(
            "def f():\n    breakpoint()\n    try:\n        return 1\n    except Exception:\n        pass\n",
            encoding="utf-8",
        )
        (tests_dir / "test_bad.py").write_text(
            "import unittest\n\n"
            "class BadTests(unittest.TestCase):\n"
            "    @unittest.skip('broken')\n"
            "    def test_skipped(self):\n"
            "        self.assertEqual(1, 1)\n\n"
            "    def test_no_assert(self):\n"
            "        value = 123\n"
            "        _ = value\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=str(self.root), check=True)
        diff_audit = harness.audit_git_diff(self.root, diff_base="HEAD")
        joined = "\n".join(diff_audit["hazards"])
        self.assertIn("breakpoint()", joined)
        self.assertIn("silent broad", joined)
        self.assertIn("unittest.skip", joined)
        self.assertIn("tautological", joined)
        self.assertIn("has no assertions", joined)

    def test_diff_audit_excludes_lockfiles_and_generated_files_from_loc_ceiling(self) -> None:
        (self.root / "uv.lock").write_text("\n".join(f"line {i}" for i in range(500)) + "\n", encoding="utf-8")
        (self.root / "AGENTS.md").write_text("\n".join(f"line {i}" for i in range(100)) + "\n", encoding="utf-8")
        (self.root / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(self.root), check=True)

        diff_audit = harness.audit_git_diff(self.root, diff_base="HEAD")
        self.assertEqual(diff_audit["files_changed"], 3)
        self.assertEqual(diff_audit["code_files_changed"], 1)
        self.assertEqual(diff_audit["net_loc"], 2)
        self.assertFalse(diff_audit["hard_limit_exceeded"])

    def test_receipt_markdown_and_json_include_unverified_surface(self) -> None:
        receipt_file = self.root / "receipt.md"
        exit_code = harness.main(
            ["--root", str(self.root), "--receipt", str(receipt_file), "--no-repo-guard", "--json"]
        )
        self.assertEqual(exit_code, 0)
        markdown = receipt_file.read_text(encoding="utf-8")
        self.assertIn("### Verification Receipt — `PASS`", markdown)
        self.assertIn("### Unverified surface", markdown)
        self.assertIn("Live GitHub Actions", markdown)

        report = harness.build_verification_report(self.root, no_repo_guard=True)
        serialized = json.dumps(report)
        self.assertIn("unverified_surface", serialized)

    def test_verify_parser_disallows_abbreviated_flags(self) -> None:
        import io
        from contextlib import redirect_stderr

        parser = harness.build_verify_parser()
        self.assertFalse(parser.allow_abbrev)
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                parser.parse_args(["--no-repo"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
