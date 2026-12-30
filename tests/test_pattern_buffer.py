"""Behavioral tests for `agent_os.pattern_buffer` (`agent-os patterns`)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CLI_SCRIPT = PROJECT_ROOT / "tools" / "agent_os_cli.py"


class PatternBufferCLITests(unittest.TestCase):
    """End-to-end tests for buffering, clustering, resolving, and transcript mining."""

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run(
            [sys.executable, str(CLI_SCRIPT), "patterns", *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_add_dedup_clusters_resolve_and_preamble(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            buf = Path(tmp) / ".agents" / "pattern-buffer.md"
            buf.parent.mkdir(parents=True)
            buf.write_text("# Team Buffer\n\nPreserve this intro.\n", encoding="utf-8")

            r1 = self._run(
                "--file", str(buf), "add",
                "--pattern", "Raw SQL string interpolation",
                "--severity", "medium",
                "--example", "api/users.py:12; query builder",
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn("[added]", r1.stdout)
            self.assertIn("Preserve this intro.", buf.read_text(encoding="utf-8"))

            c1 = self._run("clusters", "--file", str(buf))
            self.assertEqual(c1.returncode, 0)
            self.assertIn("No open clusters ready", c1.stdout)

            r2 = self._run(
                "add", "--file", str(buf),
                "--pattern", "Raw SQL string interpolation",
                "--severity", "high",
                "--example", "api/orders.py:88",
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertIn("[updated]", r2.stdout)
            self.assertIn("count=2", r2.stdout)
            self.assertIn("severity=high", r2.stdout)

            c2 = self._run("clusters", "--file", str(buf))
            self.assertIn("Ready for Constraint Ladder promotion", c2.stdout)
            self.assertIn("api/users.py:12, query builder", c2.stdout)

            res = self._run(
                "resolve", "Raw SQL string interpolation",
                "--file", str(buf),
                "--constraint", "Tier 2 (repo-guard): custom rule no-raw-sql",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("[resolved]", res.stdout)

            l_open = self._run("list", "--status", "open", "--file", str(buf))
            self.assertIn("No open entries", l_open.stdout)

            l_res = self._run("list", "--status", "resolved", "--file", str(buf))
            self.assertIn("custom rule no-raw-sql", l_res.stdout)

            missing = self._run("resolve", "missing-id", "--file", str(buf), "--constraint", "none")
            self.assertEqual(missing.returncode, 1)

    def test_mine_transcripts_strips_metadata_and_extracts_user_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp) / "conv-abcdef12" / ".system_generated" / "logs"
            logs.mkdir(parents=True)
            wrapped_ordinary = (
                "<USER_REQUEST>\nUpdate button colors.\n</USER_REQUEST>\n"
                "<USER_SETTINGS_CHANGE>Use a human readable name instead of the exact string."
                "</USER_SETTINGS_CHANGE>"
            )
            wrapped_correction = (
                "<USER_REQUEST>\nNo, don't skip the unit tests when refactoring!\n</USER_REQUEST>\n"
                "<ADDITIONAL_METADATA>" + ("x" * 500) + "</ADDITIONAL_METADATA>"
            )
            (logs / "transcript.jsonl").write_text(
                "\n".join([
                    json.dumps({"type": "USER_INPUT", "content": wrapped_ordinary}),
                    json.dumps({"type": "USER_INPUT", "content": wrapped_correction}),
                    "{bad json",
                    json.dumps({"type": "PLANNER_RESPONSE", "content": "don't mind me"}),
                ]) + "\n",
                encoding="utf-8",
            )
            proc = self._run("mine-transcripts", "--brain-dir", tmp, "--limit", "5")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Found 1 correction candidate", proc.stdout)
            self.assertIn("don't skip the unit tests", proc.stdout)
            self.assertNotIn("Update button colors", proc.stdout)
            self.assertNotIn("<USER_REQUEST>", proc.stdout)


if __name__ == "__main__":
    unittest.main()
