"""Behavioral tests for `plugins/agent-os/hooks/run_hook.py` GUI/non-login PATH discovery."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RUN_HOOK_PATH = PROJECT_ROOT / "plugins" / "agent-os" / "hooks" / "run_hook.py"


def _load_run_hook_module(script_path: Path):
    spec = importlib.util.spec_from_file_location("agent_os_run_hook_isolated", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RunHookPathDiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.home = self.base / "home"
        self.home.mkdir()
        self.isolated = self.base / "isolated" / "run_hook.py"
        self.isolated.parent.mkdir(parents=True)
        self.isolated.write_text(RUN_HOOK_PATH.read_text(encoding="utf-8"), encoding="utf-8")

    def _make_executable(self, path: Path, content: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def test_probes_local_bin_and_uv_tools_python_when_which_fails(self) -> None:
        mod = _load_run_hook_module(self.isolated)

        # 1) ~/.local/bin/agent-os discovered even when shutil.which returns None
        fake_bin = self._make_executable(
            self.home / ".local" / "bin" / "agent-os",
            "#!/bin/sh\necho '{\"decision\":\"allow\",\"source\":\"local-bin\"}'\n",
        )
        with mock.patch("shutil.which", return_value=None), mock.patch.object(Path, "home", return_value=self.home):
            self.assertEqual(mod._find_agent_os_bin(), str(fake_bin))

        # 2) ~/.local/share/uv/tools/agent-os/bin/python discovered directly when no binary on PATH
        fake_bin.unlink()
        uv_py = self._make_executable(
            self.home / ".local" / "share" / "uv" / "tools" / "agent-os" / "bin" / "python",
            "#!/bin/sh\nexit 0\n",
        )
        with mock.patch("shutil.which", return_value=None), mock.patch.object(Path, "home", return_value=self.home):
            self.assertEqual(mod._resolve_venv_python(), str(uv_py))

    def test_isolated_subprocess_invokes_local_bin_cli_when_path_lacks_local_bin(self) -> None:
        marker_file = self.base / "invoked.txt"
        self._make_executable(
            self.home / ".local" / "bin" / "agent-os",
            f"#!/bin/sh\nprintf '%s' \"$*\" > {str(marker_file)!r}\n"
            "printf '%s\\n' '{\"decision\":\"allow\"}'\n",
        )
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.home),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        proc = subprocess.run(
            [sys.executable, str(self.isolated), "pre-tool", "--format", "antigravity"],
            cwd=str(self.isolated.parent),
            input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}}),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["decision"], "allow")
        self.assertTrue(marker_file.is_file(), "run_hook.py did not invoke ~/.local/bin/agent-os fallback")
        self.assertIn("hook pre-tool", marker_file.read_text(encoding="utf-8"))

        # Without ~/.local/bin/agent-os or uv tools python, stdlib fallback still denies destructive commands
        (self.home / ".local" / "bin" / "agent-os").unlink()
        deny_proc = subprocess.run(
            [sys.executable, str(self.isolated), "pre-tool", "--format", "antigravity"],
            cwd=str(self.isolated.parent),
            input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git push --force origin main"}}}),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(deny_proc.returncode, 0, deny_proc.stderr)
        self.assertEqual(json.loads(deny_proc.stdout)["decision"], "deny")


if __name__ == "__main__":
    unittest.main()
