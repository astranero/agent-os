"""H1: Gemini CLI detection must not misfire on Antigravity-only homes (`~/.gemini` exists).

Every test uses a temporary home and a temporary PATH; the real `~/.gemini` is never touched.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import harness_adapters, harness_templates, setup_cli  # noqa: E402

START = harness_templates.AGENTS_START_MARKER
END = harness_templates.AGENTS_END_MARKER


def _antigravity_only_home(root: Path) -> Path:
    """Mirror a real Antigravity install, including leftover Gemini-CLI-looking files."""
    home = root / "home"
    for rel in (".gemini/config/plugins", ".gemini/antigravity", ".gemini/tmp", ".gemini/history"):
        (home / rel).mkdir(parents=True, exist_ok=True)
    (home / ".gemini" / "google_accounts.json").write_text("{}\n", encoding="utf-8")
    (home / ".gemini" / "installation_id").write_text("abc\n", encoding="utf-8")
    return home


def _fake_binary(bin_dir: Path, name: str) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    exe = bin_dir / name
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _stale_settings(home: Path) -> dict:
    prefix = f"PYTHONDONTWRITEBYTECODE=1 python3 {home / harness_adapters.USER_HOOK_REL}"
    payload = harness_templates.build_gemini_hooks_payload(prefix)
    payload["hooks"]["BeforeTool"].append({"matcher": "x", "hooks": [{"type": "command", "command": "mine.sh"}]})
    payload["theme"] = "dark"
    return payload


class GeminiDetectionTests(unittest.TestCase):
    def test_antigravity_only_home_does_not_detect_gemini_cli(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = _antigravity_only_home(Path(directory))
            empty_bin = Path(directory) / "bin"
            empty_bin.mkdir()
            with mock.patch.dict(os.environ, {"PATH": str(empty_bin)}):
                self.assertEqual(harness_adapters.detect_harnesses(home), ["antigravity"])
                self.assertFalse(harness_adapters.get_adapter("gemini").detect(home))

    def test_gemini_binary_on_path_detects_gemini_cli(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "home"
            home.mkdir()
            bin_dir = Path(directory) / "bin"
            _fake_binary(bin_dir, "gemini")
            with mock.patch.dict(os.environ, {"PATH": str(bin_dir)}):
                self.assertTrue(harness_adapters.get_adapter("gemini").detect(home))
                self.assertIn("gemini", harness_adapters.detect_harnesses(home))


class StaleGeminiCleanupTests(unittest.TestCase):
    def _seed(self, home: Path) -> tuple[Path, Path]:
        rules = home / ".gemini" / "GEMINI.md"
        rules.write_text(f"# My notes\n\n{START}\n# Agent OS rules\n{END}\n", encoding="utf-8")
        settings = home / ".gemini" / "settings.json"
        settings.write_text(json.dumps(_stale_settings(home), indent=2) + "\n", encoding="utf-8")
        return rules, settings

    def test_cleanup_removes_managed_block_and_hooks_but_keeps_user_content(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = _antigravity_only_home(Path(directory))
            rules, settings = self._seed(home)
            with mock.patch.dict(os.environ, {"PATH": str(Path(directory) / "nobin")}):
                actions = harness_adapters.cleanup_stale_gemini(home)
            self.assertEqual(sorted(a["action"] for a in actions), ["update", "update"])
            self.assertEqual(rules.read_text(encoding="utf-8"), "# My notes\n")
            self.assertTrue(rules.with_name("GEMINI.md.bak").is_file())
            data = json.loads(settings.read_text(encoding="utf-8"))
            self.assertEqual(data["theme"], "dark")
            self.assertEqual(list(data["hooks"]), ["BeforeTool"])
            self.assertEqual(data["hooks"]["BeforeTool"][0]["hooks"][0]["command"], "mine.sh")
            self.assertNotIn("run_hook.py", settings.read_text(encoding="utf-8"))
            # Idempotent second pass
            with mock.patch.dict(os.environ, {"PATH": str(Path(directory) / "nobin")}):
                again = harness_adapters.cleanup_stale_gemini(home)
            self.assertEqual([a["action"] for a in again], [])

    def test_cleanup_deletes_files_that_only_held_agent_os_content(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = _antigravity_only_home(Path(directory))
            rules = home / ".gemini" / "GEMINI.md"
            rules.write_text(f"{START}\nrules\n{END}\n", encoding="utf-8")
            settings = home / ".gemini" / "settings.json"
            prefix = f"python3 {home / harness_adapters.USER_HOOK_REL}"
            settings.write_text(harness_templates.render_gemini_settings_json(prefix), encoding="utf-8")
            with mock.patch.dict(os.environ, {"PATH": str(Path(directory) / "nobin")}):
                actions = harness_adapters.cleanup_stale_gemini(home)
            self.assertEqual(sorted(a["action"] for a in actions), ["remove", "remove"])
            self.assertFalse(rules.exists())
            self.assertFalse(settings.exists())
            self.assertTrue(rules.with_name("GEMINI.md.bak").is_file())
            self.assertTrue(settings.with_name("settings.json.bak").is_file())

    def test_cleanup_is_noop_when_gemini_cli_installed_or_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = _antigravity_only_home(Path(directory))
            rules, settings = self._seed(home)
            before = (rules.read_text(encoding="utf-8"), settings.read_text(encoding="utf-8"))
            bin_dir = Path(directory) / "bin"
            _fake_binary(bin_dir, "gemini")
            with mock.patch.dict(os.environ, {"PATH": str(bin_dir)}):
                self.assertEqual(harness_adapters.cleanup_stale_gemini(home), [])
            with mock.patch.dict(os.environ, {"PATH": str(Path(directory) / "nobin")}):
                planned = harness_adapters.cleanup_stale_gemini(home, dry_run=True)
            self.assertEqual(len(planned), 2)
            self.assertEqual((rules.read_text(encoding="utf-8"), settings.read_text(encoding="utf-8")), before)

    def test_cleanup_skips_malformed_files_without_raising(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = _antigravity_only_home(Path(directory))
            (home / ".gemini" / "GEMINI.md").write_text(f"{START}\n{START}\n", encoding="utf-8")
            (home / ".gemini" / "settings.json").write_text("{not json", encoding="utf-8")
            with mock.patch.dict(os.environ, {"PATH": str(Path(directory) / "nobin")}):
                actions = harness_adapters.cleanup_stale_gemini(home)
            self.assertEqual([a["action"] for a in actions], ["skip", "skip"])
            self.assertEqual((home / ".gemini" / "settings.json").read_text(encoding="utf-8"), "{not json")

    def test_auto_setup_on_antigravity_only_home_cleans_and_never_creates_gemini_md(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = _antigravity_only_home(Path(directory))
            rules, _ = self._seed(home)
            with mock.patch.dict(os.environ, {"PATH": str(Path(directory) / "nobin")}):
                report = setup_cli.run_setup(harness="auto", scope="user", home=home)
            self.assertEqual(report["selected"], ["antigravity"])
            self.assertEqual(rules.read_text(encoding="utf-8"), "# My notes\n")
            self.assertEqual(len(report["migrations"]), 2)

            fresh = _antigravity_only_home(Path(directory) / "fresh")
            with mock.patch.dict(os.environ, {"PATH": str(Path(directory) / "nobin")}):
                fresh_report = setup_cli.run_setup(harness="auto", scope="user", home=fresh)
            self.assertFalse((fresh / ".gemini" / "GEMINI.md").exists())
            self.assertEqual(fresh_report["migrations"], [])


if __name__ == "__main__":
    unittest.main()
