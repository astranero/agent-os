"""Behavioral & anti-leakage tests for V1 hidden holdout acceptance tests."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_os import holdout, telemetry  # noqa: E402


class HoldoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir, self.store = self.root / "state", self.root / "telemetry"
        self._env = mock.patch.dict(os.environ, {"AGENT_OS_STATE_DIR": str(self.state_dir), "AGENT_OS_TELEMETRY_DIR": str(self.store), "AGENT_OS_TELEMETRY": "1"})
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(self._env.stop)

    def _wt(self, calc_body: str) -> Path:
        wt = self.root / "worktree"
        (wt / "src").mkdir(parents=True)
        (wt / "src" / "calc.py").write_text(calc_body, encoding="utf-8")
        return wt

    def test_holdout_dir_and_register_guards(self) -> None:
        self.assertEqual(holdout.holdout_dir(None, "billing-svc", "BILL-12"), self.state_dir.resolve() / "holdout" / "billing-svc" / "BILL-12")
        self.assertEqual(holdout.holdout_dir(self.root / "custom", "p_1", "c.2"), (self.root / "custom").resolve() / "holdout" / "p_1" / "c.2")
        for slug, card in (("../esc", "C1"), ("p", "../esc"), ("a/b", "C1"), ("p", "a\\b"), (".", "C1"), ("p", ""), ("p\x00x", "C1")):
            with self.assertRaises(holdout.HoldoutError):
                holdout.holdout_dir(self.state_dir, slug, card)
        wt = self._wt("def total(x): return x\n")
        for bad in ({}, {"../evil.py": "x=1\n"}):
            with self.assertRaises(holdout.HoldoutError):
                holdout.register_holdout_tests("demo", "C1", bad)
        with self.assertRaises(holdout.HoldoutError):
            holdout.register_holdout_tests("demo", "C1", {"test_a.py": "pass\n"}, state_root=wt, worktree_root=wt)
        (src := self.root / "ext_test.py").write_text("import unittest\n", encoding="utf-8")
        self.assertTrue((holdout.register_holdout_tests("demo", "C1", [src], worktree_root=wt) / "ext_test.py").is_file())

    def test_run_holdout_pass_is_non_mutating_and_emits_ok_span(self) -> None:
        wt = self._wt("def total(x):\n    if x < 0: raise ValueError('neg')\n    return x\n")
        before = sorted(p.relative_to(wt).as_posix() for p in wt.rglob("*"))
        hdir = holdout.register_holdout_tests("billing", "BILL-1", {"test_hidden_neg.py": "import unittest\nfrom calc import total\nclass H(unittest.TestCase):\n    def test_rejects_neg(self):\n        '''Rejects negative totals.'''\n        with self.assertRaises(ValueError): total(-5)\n"}, worktree_root=wt)
        res = holdout.run_holdout_tests(wt, hdir, card_id="BILL-1", service="billing", attempt=1)
        self.assertEqual((res.passed, res.status, res.tests_run, res.failure_digest), (True, "passed", 1, ""))
        self.assertEqual(sorted(p.relative_to(wt).as_posix() for p in wt.rglob("*")), before)
        sp = telemetry.read_spans()
        self.assertEqual((len(sp), sp[0]["attributes"]["agent_os.stage"], sp[0]["status"], telemetry.validate_span(sp[0])), (1, "gate.holdout", "ok", []))

    def test_run_holdout_fail_blocks_leakage_and_emits_holdout_fail_span(self) -> None:
        wt = self._wt("def total(x): return x\n")
        secret = "SECRET_ORACLE_SENTINEL_98765"
        src = f"import unittest\nfrom calc import total\n# {secret}\nclass H(unittest.TestCase):\n    def test_caps_discount(self):\n        '''Discounts stay non-negative.'''\n        sentinel_var = '{secret}'\n        self.assertGreaterEqual(total(-5), 0, 'negative totals forbidden')\n"
        hdir = holdout.register_holdout_tests("billing", "BILL-2", {"test_secret_holdout_xyz.py": src}, worktree_root=wt)
        res = holdout.run_holdout_tests(wt, hdir, card_id="BILL-2", service="billing")
        self.assertEqual((res.passed, res.status, res.failures), (False, "failed", 1))
        self.assertTrue("test_caps_discount" in res.failure_digest and "negative totals forbidden" in res.failure_digest)
        for forbidden in (secret, str(hdir), hdir.name, "test_secret_holdout_xyz", "Traceback", "sentinel_var"):
            self.assertNotIn(forbidden, res.failure_digest)
        sp = telemetry.read_spans()[-1]
        self.assertEqual((sp["status"], sp["attributes"]["agent_os.failure_category"], telemetry.validate_span(sp)), ("error", "holdout_fail", []))
        self.assertTrue(secret not in sp["status_message"] and "test_secret_holdout_xyz" not in sp["status_message"])

    def test_timeout_zero_skipped_and_promote_guards(self) -> None:
        wt = self._wt("def total(x): return x\n")
        slow = holdout.register_holdout_tests("billing", "BILL-3", {"test_slow.py": "import time, unittest\nclass T(unittest.TestCase):\n    def test_w(self): time.sleep(5)\n"})
        r_to = holdout.run_holdout_tests(wt, slow, timeout_s=1, card_id="BILL-3")
        self.assertEqual((r_to.passed, r_to.status, telemetry.read_spans()[-1]["attributes"]["agent_os.failure_category"]), (False, "timeout", "timeout"))
        zero = holdout.register_holdout_tests("billing", "BILL-4", {"helper.py": "X = 1\n"})
        sk = holdout.register_holdout_tests("billing", "BILL-5", {"test_sk.py": "import unittest\nclass T(unittest.TestCase):\n    def test_s(self): self.skipTest('nope')\n"})
        r_zero, r_sk = holdout.run_holdout_tests(wt, zero), holdout.run_holdout_tests(wt, sk)
        self.assertEqual((r_zero.passed, r_zero.tests_run, r_sk.passed, r_sk.failures), (False, 0, False, 1))
        for bad_dest in ("../escape", "/tmp/escape"):
            with self.assertRaises(holdout.HoldoutError):
                holdout.promote_holdout_tests(slow, wt, bad_dest)
        self.assertTrue(holdout.promote_holdout_tests(slow, wt, "tests/regression")[0].is_file())


if __name__ == "__main__":
    unittest.main()
