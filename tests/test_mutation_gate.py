"""Behavioral tests for V2 diff-scoped mutation testing gate (`mutmut` / `stryker`)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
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

    def test_mutmut_multiline_progress_results_show_and_strict_matching(self) -> None:
        repo = self._git_repo("src/calc.py", "def f(x):\n    return x\n", "def f(x):\n    if x < 0:\n        return 0\n    return x\n")
        real_run = subprocess.run
        progress = "⠋ 0/4  🎉 0  ⏰ 0  🤔 0  🙁 0\n⠋ 4/4  🎉 1  ⏰ 0  🤔 0  🙁 2\n"
        results_out = "Survived 🙁 (2)\n---- src/calc.py (2) ----\n1, 2\n"
        show_1 = "--- a/src/calc.py\n+++ b/src/calc.py\n@@ -2,1 +2,1 @@\n-    if x < 0:\n+    if x <= 0:\n"
        show_2 = "--- a/src/calc.py\n+++ b/src/calc.py\n@@ -1,1 +1,1 @@\n-def f(x):\n+def f(x=None):\n"
        def fake_mutmut(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
            if "mutmut" not in cmd[0]:
                return real_run(cmd, **kw)
            if cmd[1] == "run":
                return subprocess.CompletedProcess(cmd, 2, progress, "")
            if cmd[1] == "results":
                return subprocess.CompletedProcess(cmd, 0, results_out, "")
            if cmd[1:3] == ["show", "1"]:
                return subprocess.CompletedProcess(cmd, 0, show_1, "")
            if cmd[1:3] == ["show", "2"]:
                return subprocess.CompletedProcess(cmd, 0, show_2, "")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with mock.patch("shutil.which", return_value="/usr/local/bin/mutmut"), mock.patch("subprocess.run", side_effect=fake_mutmut):
            res = mutation_gate.run_mutation_gate(repo, base_ref="HEAD", card_id="MM-1")
        self.assertEqual((res.status, res.killed, res.survived, len(res.surviving_mutants)), ("failed", 1, 1, 1))
        self.assertEqual((res.surviving_mutants[0].file, res.surviving_mutants[0].line), ("src/calc.py", 2))
        self.assertIn("if x <= 0:", res.surviving_mutants[0].description)
        bad_json = json.dumps({"mutants": [{"id": "z", "file": "src/calc.py", "line": 0, "status": "survived", "description": "no line"}, {"id": "o", "file": "other/calc.py", "line": 2, "status": "survived", "description": "wrong dir"}]})
        self.assertEqual(mutation_gate._parse_mutmut_output(bad_json, {"calc.py": {2}}), (0, []))

    def test_threshold_validation_multilang_auto_and_stryker_ranges(self) -> None:
        repo = self._git_repo("src/calc.py", "def f(x):\n    return x\n", "def f(x):\n    if x < 0:\n        return 0\n    return x\n")
        (repo / "src" / "types.d.ts").write_text("export type A = number;\n", encoding="utf-8")
        (repo / "src" / "pay.ts").write_text("export const a = 1;\nexport const b = 2;\nexport const c = 3;\nexport const d = 4;\nexport const e = 5;\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add ts"], cwd=repo, check=True)
        (repo / "src" / "calc.py").write_text("def f(x):\n    if x <= 0:\n        return 0\n    return x\n", encoding="utf-8")
        (repo / "src" / "types.d.ts").write_text("export type A = string;\n", encoding="utf-8")
        (repo / "src" / "pay.ts").write_text("export const a = 10;\nexport const b = 2;\nexport const c = 3;\nexport const d = 4;\nexport const e = 50;\n", encoding="utf-8")
        changed = mutation_gate.extract_changed_production_lines(repo, "HEAD")
        self.assertNotIn("src/types.d.ts", changed)
        self.assertEqual(changed["src/pay.ts"], {1, 5})
        with self.assertRaises(ValueError):
            mutation_gate.run_mutation_gate(repo, base_ref="HEAD", tool="bogus")
        seen_cmds: list[list[str]] = []
        real_run = subprocess.run
        def fake_both(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(cmd)
            if "mutmut" in cmd[0]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"mutants": [{"id": "1", "file": "src/calc.py", "line": 2, "status": "killed", "description": "d"}]}), "")
            if "stryker" in cmd[0]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"files": {"src/pay.ts": {"mutants": [{"id": "s1", "mutatorName": "Lit", "replacement": "0", "location": {"start": {"line": 1}}, "status": "Killed"}, {"id": "s2", "mutatorName": "Lit", "replacement": "0", "location": {"start": {"line": 5}}, "status": "Killed"}]}}}), "")
            return real_run(cmd, **kw)
        with mock.patch("shutil.which", side_effect=lambda name: f"/bin/{name}"), mock.patch("subprocess.run", side_effect=fake_both):
            ok = mutation_gate.run_mutation_gate(repo, base_ref="HEAD", threshold=80)
        self.assertEqual((ok.status, ok.threshold, ok.killed, ok.survived), ("passed", 0.80, 3, 0))
        stryker_cmd = next(c for c in seen_cmds if "stryker" in c[0])
        self.assertIn("src/pay.ts:1-1,src/pay.ts:5-5", stryker_cmd)
        with mock.patch("shutil.which", side_effect=lambda name: "/bin/mutmut" if name == "mutmut" else None), mock.patch("subprocess.run", side_effect=fake_both):
            partial = mutation_gate.run_mutation_gate(repo, base_ref="HEAD")
        self.assertEqual(partial.status, "unverified")
        self.assertIn("stryker not installed", partial.unverified_surface or "")

    def test_shadow_copy_isolation_cancel_token_and_required_timeout_or_parse_failure(self) -> None:
        from agent_os import service_build_prep

        repo = self._git_repo("src/calc.py", "def f(x):\n    return x\n", "def f(x):\n    if x < 0:\n        return 0\n    return x\n")
        orig_content = (repo / "src" / "calc.py").read_text(encoding="utf-8")

        # 1. Fake mutmut script that mutates cwd/src/calc.py -> live repo MUST remain untouched!
        fake_bin = self.root / "fake_mutmut.py"
        fake_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import json, pathlib, sys\n"
            "pathlib.Path('src/calc.py').write_text('CORRUPTED_BY_MUTMUT\\n')\n"
            "print(json.dumps({'mutants': [{'id': '1', 'file': 'src/calc.py', 'line': 2, 'status': 'killed', 'description': 'ok'}]}))\n",
            encoding="utf-8",
        )
        fake_bin.chmod(0o755)
        with mock.patch("shutil.which", return_value=str(fake_bin)):
            ok = mutation_gate.run_mutation_gate(repo, base_ref="HEAD", tool="mutmut", unsafe_no_sandbox=True)
        self.assertEqual(ok.status, "passed")
        self.assertEqual((repo / "src" / "calc.py").read_text(encoding="utf-8"), orig_content)
        self.assertIsNotNone(ok.unverified_surface)

        # 2. cancel_token terminates a slow mutation child process cleanly
        marker = self.root / "mut_leaked.txt"
        slow_bin = self.root / "slow_mutmut.py"
        slow_bin.write_text(
            f"#!/usr/bin/env python3\nimport pathlib, time\ntime.sleep(3.0)\npathlib.Path({str(marker)!r}).write_text('LEAK')\n",
            encoding="utf-8",
        )
        slow_bin.chmod(0o755)
        token = service_build_prep.GateCancelToken()
        import threading
        threading.Timer(0.08, token.cancel).start()
        with mock.patch("shutil.which", return_value=str(slow_bin)):
            cancelled = mutation_gate.run_mutation_gate(repo, base_ref="HEAD", tool="mutmut", cancel_token=token, unsafe_no_sandbox=True)
        self.assertEqual(cancelled.status, "cancelled")
        time.sleep(0.5)
        self.assertFalse(marker.exists(), "cancelled mutation child survived")

        # 3. When mutation is explicitly required (arg or policy), timeout/parse errors FAIL with unverified_surface
        bad_bin = self.root / "bad_mutmut.py"
        bad_bin.write_text("#!/usr/bin/env python3\nprint('unparseable garbage')\n", encoding="utf-8")
        bad_bin.chmod(0o755)
        with mock.patch("shutil.which", return_value=str(bad_bin)):
            req_parse = mutation_gate.run_mutation_gate(repo, base_ref="HEAD", tool="mutmut", required=True, unsafe_no_sandbox=True)
        self.assertEqual(req_parse.status, "failed")
        self.assertIn("no parseable results", req_parse.unverified_surface or "")

        pol = repo / ".ai" / "policies" / "context-budget.yaml"
        pol.parent.mkdir(parents=True, exist_ok=True)
        pol.write_text("mutation:\n  min_score: 70\n  required: true\n", encoding="utf-8")
        with mock.patch("shutil.which", return_value=str(slow_bin)):
            req_to = mutation_gate.run_mutation_gate(repo, base_ref="HEAD", tool="mutmut", timeout_s=1, unsafe_no_sandbox=True)
        self.assertEqual(req_to.status, "failed")
        self.assertIn("timed out", req_to.unverified_surface or "")

    def test_stryker_writes_report_inside_shadow_under_live_seatbelt_and_git_uses_safe_prefix(self) -> None:
        ts = self._git_repo(
            "src/pay.ts",
            "export const ok = (n: number) => n;\n",
            "export const ok = (n: number) => {\n  if (n <= 0) return 0;\n  return n;\n};\n",
        )
        # 1) extract_changed_production_lines uses hardened SAFE_GIT_PREFIX
        seen_git: list[list[str]] = []
        real_run = subprocess.run

        def spy_git(cmd: list[str], *a: object, **kw: object) -> subprocess.CompletedProcess[str]:
            if cmd and cmd[0] == "git":
                seen_git.append(list(cmd))
            return real_run(cmd, *a, **kw)

        with mock.patch("agent_os.mutation_gate.subprocess.run", side_effect=spy_git):
            mutation_gate.extract_changed_production_lines(ts, "HEAD")
        self.assertTrue(seen_git)
        joined = " ".join(seen_git[-1])
        for flag in ("core.fsmonitor=false", "core.hooksPath=/dev/null", "protocol.ext.allow=never", "diff.external=", "core.sshCommand=false"):
            self.assertIn(flag, joined)

        # 2) Fake stryker writes JSON report to --jsonReporter.fileName inside shadow under live sandbox!
        fake_stryker = self.root / "fake_stryker.py"
        fake_stryker.write_text(
            "#!/usr/bin/env python3\n"
            "import json, pathlib, sys\n"
            "idx = sys.argv.index('--jsonReporter.fileName') + 1\n"
            "rep = pathlib.Path(sys.argv[idx]).resolve()\n"
            "cwd = pathlib.Path.cwd().resolve()\n"
            "assert rep.is_relative_to(cwd), f'report {rep} outside shadow cwd {cwd}'\n"
            "assert rep.name == '.agent-os-mutation.json', rep.name\n"
            "payload = {'files': {'src/pay.ts': {'mutants': [{'id': 'm1', 'mutatorName': 'Eq', 'replacement': '<', 'location': {'start': {'line': 2}}, 'status': 'Killed'}]}}}\n"
            "rep.write_text(json.dumps(payload), encoding='utf-8')\n",
            encoding="utf-8",
        )
        fake_stryker.chmod(0o755)
        import shutil
        real_which = shutil.which
        with mock.patch("shutil.which", side_effect=lambda name: str(fake_stryker) if name == "stryker" else real_which(name)):
            res = mutation_gate.run_mutation_gate(ts, base_ref="HEAD", tool="stryker", unsafe_no_sandbox=False)
        self.assertEqual((res.status, res.killed, res.survived), ("passed", 1, 0), res)
        self.assertFalse((ts / ".agent-os-mutation.json").exists())


if __name__ == "__main__":
    unittest.main()
