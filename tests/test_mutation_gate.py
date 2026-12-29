"""Behavioral tests for V2 diff-scoped mutation testing gate (`mutmut` / `stryker`)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_os import mutation_gate, telemetry  # noqa: E402


class MutationGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._env = mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_DIR": str(self.root / "telemetry"), "AGENT_OS_TELEMETRY": "1"})
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(self._env.stop)

    def _git_repo(self, rel: str, old_src: str, new_src: str) -> Path:
        repo = self.root / f"repo_{Path(rel).stem}"
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / "tests").mkdir(exist_ok=True)
        for cmd in (["git", "init", "-q"], ["git", "config", "user.email", "t@e"], ["git", "config", "user.name", "t"]):
            subprocess.run(cmd, cwd=repo, check=True)
        (repo / rel).write_text(old_src, encoding="utf-8")
        (repo / "tests" / "test_ignore.py").write_text("x = 1\n", encoding="utf-8")
        for cmd in (["git", "add", "."], ["git", "commit", "-q", "-m", "base"]):
            subprocess.run(cmd, cwd=repo, check=True)
        (repo / rel).write_text(new_src, encoding="utf-8")
        (repo / "tests" / "test_ignore.py").write_text("x = 2\n", encoding="utf-8")
        return repo

    def test_threshold_and_changed_lines(self) -> None:
        repo = self._git_repo("src/calc.py", "def f(x):\n    return x\n", "def f(x):\n    if x < 0:\n        return 0\n    return x\n")
        self.assertEqual(mutation_gate.load_mutation_threshold(repo), 0.70)
        (pol := repo / ".ai" / "policies" / "context-budget.yaml").parent.mkdir(parents=True)
        pol.write_text("mutation:\n  min_score: 85\n", encoding="utf-8")
        self.assertEqual((round(mutation_gate.load_mutation_threshold(repo), 2), mutation_gate.extract_changed_production_lines(repo, "HEAD")), (0.85, {"src/calc.py": {2, 3}}))

    def test_mutmut_pass_fail_text_missing_and_spans(self) -> None:
        repo = self._git_repo("src/calc.py", "def f(x):\n    return x\n", "def f(x):\n    if x < 0:\n        return 0\n    return x\n")
        with mock.patch("shutil.which", return_value=None):
            no_mut = mutation_gate.run_mutation_gate(repo, base_ref="HEAD", card_id="C-0")
        self.assertEqual((no_mut.status, no_mut.unverified_surface), ("unverified", "Mutation testing (mutmut not installed)"))
        pass_out = json.dumps({"mutants": [{"id": "1", "file": "src/calc.py", "line": 2, "status": "killed", "description": "x < 0 -> x <= 0"}, {"id": "2", "file": "src/calc.py", "line": 3, "status": "killed", "description": "0 -> 1"}, {"id": "3", "file": "src/calc.py", "line": 2, "status": "killed", "description": "True"}, {"id": "4", "file": "src/calc.py", "line": 3, "status": "survived", "description": "return None"}, {"id": "99", "file": "src/calc.py", "line": 1, "status": "survived", "description": "unchanged"}]})
        real_run = subprocess.run
        mk = lambda out, rc=0: (lambda c, **kw: subprocess.CompletedProcess(c, rc, out, "") if "mutmut" in c[0] else real_run(c, **kw))
        with mock.patch("shutil.which", return_value="/usr/local/bin/mutmut"), mock.patch("subprocess.run", side_effect=mk(pass_out)):
            ok = mutation_gate.run_mutation_gate(repo, base_ref="HEAD", card_id="C-1")
        self.assertEqual((ok.status, ok.tool, ok.killed, ok.survived, ok.unverified_surface, round(ok.score or 0.0, 2)), ("passed", "mutmut", 3, 1, None, 0.75))
        self.assertEqual((telemetry.read_spans()[-1]["attributes"]["agent_os.stage"], telemetry.read_spans()[-1]["status"]), ("gate.mutation", "ok"))
        fail_txt = "src/calc.py:2: killed (x < 0 -> x <= 0)\nsrc/calc.py:3: survived (0 -> 1)\nsrc/calc.py:2: survived (True)\n"
        with mock.patch("shutil.which", return_value="/usr/local/bin/mutmut"), mock.patch("subprocess.run", side_effect=mk(fail_txt, 2)):
            bad = mutation_gate.run_mutation_gate(repo, base_ref="HEAD", card_id="C-2")
        self.assertEqual((bad.status, bad.killed, bad.survived, len(bad.surviving_mutants), "src/calc.py:3" in bad.failure_digest), ("failed", 1, 2, 2, True))
        sp = telemetry.read_spans()[-1]
        self.assertEqual((sp["status"], sp["attributes"]["agent_os.failure_category"], telemetry.validate_span(sp)), ("error", "mutation_survived", []))

    def test_stryker_missing_fail_and_timeout(self) -> None:
        ts = self._git_repo("src/pay.ts", "export const ok = (n: number) => n;\n", "export const ok = (n: number) => {\n  if (n <= 0) return 0;\n  return n;\n};\n")
        with mock.patch("shutil.which", return_value=None):
            miss = mutation_gate.run_mutation_gate(ts, base_ref="HEAD", card_id="TS-1")
        self.assertEqual((miss.status, miss.tool, miss.score, telemetry.validate_span(telemetry.read_spans()[-1])), ("unverified", "stryker", None, []))
        self.assertIn("stryker not installed", miss.unverified_surface or "")
        s_out = json.dumps({"files": {"src/pay.ts": {"mutants": [{"id": "m1", "mutatorName": "Eq", "replacement": "<", "location": {"start": {"line": 2}}, "status": "Killed"}, {"id": "m2", "mutatorName": "Block", "replacement": "{}", "location": {"start": {"line": 2}}, "status": "Survived"}]}}})
        real_run = subprocess.run
        with mock.patch("shutil.which", return_value="/usr/local/bin/stryker"), mock.patch("subprocess.run", side_effect=lambda c, **kw: subprocess.CompletedProcess(c, 0, s_out, "") if "stryker" in c[0] else real_run(c, **kw)):
            ts_bad = mutation_gate.run_mutation_gate(ts, base_ref="HEAD", card_id="TS-2")
        self.assertEqual((ts_bad.status, ts_bad.tool, ts_bad.killed, ts_bad.survived), ("failed", "stryker", 1, 1))
        self.assertTrue("Block" in ts_bad.failure_digest and "Eq" not in ts_bad.failure_digest)
        def fake_to(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
            if "stryker" in cmd[0]:
                raise subprocess.TimeoutExpired(cmd, 5)
            return real_run(cmd, **kw)
        with mock.patch("shutil.which", return_value="/usr/local/bin/stryker"), mock.patch("subprocess.run", side_effect=fake_to):
            res_to = mutation_gate.run_mutation_gate(ts, base_ref="HEAD", timeout_s=5, card_id="TS-3")
        self.assertEqual((res_to.status, "timed out" in (res_to.unverified_surface or ""), telemetry.read_spans()[-1]["attributes"]["agent_os.failure_category"]), ("unverified", True, "timeout"))


if __name__ == "__main__":
    unittest.main()
