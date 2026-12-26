"""Behavioral tests for the unified `agent-os` CLI (`tools/agent_os_cli.py` and `python3 -m agent_os`)."""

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


class AgentOsCliTests(unittest.TestCase):
    def _run_module(self, args: list[str], stdin_data: str = "") -> subprocess.CompletedProcess[str]:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(PROJECT_ROOT / "src"))
        return subprocess.run(
            [sys.executable, "-m", "agent_os", *args],
            input=stdin_data,
            capture_output=True,
            text=True,
            env=env,
            cwd=str(PROJECT_ROOT),
            check=False,
        )

    def test_help_version_and_unknown_command_handling(self) -> None:
        help_proc = self._run_module(["--help"])
        self.assertEqual(help_proc.returncode, 0)
        for cmd in (
            "init", "adopt", "setup", "doctor", "profile", "compile",
            "verify", "audit", "card", "pr", "packet", "hook",
            "claim", "worktree", "watchdog", "status",
        ):
            self.assertIn(cmd, help_proc.stdout)

        ver_proc = self._run_module(["--version"])
        self.assertEqual(ver_proc.returncode, 0)
        self.assertIn("0.4.0", ver_proc.stdout)

        bad_proc = self._run_module(["nonexistent-subcommand"])
        self.assertEqual(bad_proc.returncode, 2)
        self.assertIn("unknown command", bad_proc.stderr)

    def test_cli_delegates_compile_audit_card_and_hook_cleanly(self) -> None:
        compile_proc = self._run_module(["compile", "--check"])
        self.assertEqual(compile_proc.returncode, 0, compile_proc.stdout + compile_proc.stderr)

        audit_proc = self._run_module(["audit", "--json"])
        self.assertEqual(audit_proc.returncode, 0, audit_proc.stdout + audit_proc.stderr)
        self.assertEqual(json.loads(audit_proc.stdout)["status"], "PASS")

        card_proc = self._run_module(
            ["card", "validate", ".ai/templates/examples/pilot-create-account.md"]
        )
        self.assertEqual(card_proc.returncode, 0, card_proc.stdout + card_proc.stderr)

        hook_payload = json.dumps(
            {"toolCall": {"name": "run_command", "args": {"CommandLine": "git push --force origin main"}}}
        )
        hook_proc = self._run_module(["hook", "pre-tool", "--format", "antigravity"], stdin_data=hook_payload)
        self.assertEqual(hook_proc.returncode, 0)
        self.assertEqual(json.loads(hook_proc.stdout)["decision"], "deny")

    def test_cli_init_adopt_and_direct_script_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fresh = Path(directory) / "cli-fresh"
            proc = subprocess.run(
                [sys.executable, str(CLI_SCRIPT), "init", str(fresh), "--owner", "@demo"],
                capture_output=True,
                text=True,
                env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue((fresh / "AGENTS.md").is_file())
            self.assertIn("@demo", (fresh / ".github" / "CODEOWNERS").read_text(encoding="utf-8"))

            existing = Path(directory) / "cli-existing"
            existing.mkdir()
            (existing / "main.py").write_text("print('ok')\n", encoding="utf-8")
            adopt_proc = self._run_module(["adopt", str(existing), "--owner", "@demo"])
            self.assertEqual(adopt_proc.returncode, 0, adopt_proc.stdout + adopt_proc.stderr)
            self.assertTrue((existing / ".agents" / "hooks.json").is_file())
            self.assertFalse((existing / "tools").exists())
            self.assertEqual((existing / "main.py").read_text(encoding="utf-8"), "print('ok')\n")

            vendored = Path(directory) / "cli-vendored"
            vend_proc = self._run_module(["init", str(vendored), "--owner", "@demo", "--vendor-tools"])
            self.assertEqual(vend_proc.returncode, 0, vend_proc.stdout + vend_proc.stderr)
            self.assertTrue((vendored / "tools" / "verify_harness.py").is_file())

    def test_cli_delegates_setup_doctor_and_profile_in_isolated_home(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fake_home = Path(directory) / "home"
            fake_home.mkdir()
            setup_proc = self._run_module(
                ["setup", "--harness", "claude,cursor", "--home", str(fake_home), "--json"]
            )
            self.assertEqual(setup_proc.returncode, 0, setup_proc.stdout + setup_proc.stderr)
            setup_data = json.loads(setup_proc.stdout)
            self.assertEqual(setup_data["selected"], ["claude", "cursor"])

            doc_proc = self._run_module(["doctor", "--home", str(fake_home), "--json"])
            self.assertEqual(doc_proc.returncode, 0, doc_proc.stdout + doc_proc.stderr)
            self.assertEqual(json.loads(doc_proc.stdout)["overall_status"], "PASS")

            out_yaml = Path(directory) / "exported.yaml"
            exp_proc = self._run_module(["profile", "export", "--home", str(fake_home), "--output", str(out_yaml)])
            self.assertEqual(exp_proc.returncode, 0, exp_proc.stdout + exp_proc.stderr)
            self.assertTrue(out_yaml.is_file())


if __name__ == "__main__":
    unittest.main()
