"""Behavioral tests for C1: cost-lever registry, gate digests, and cache-prefix stability."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import telemetry  # noqa: E402


class CostPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.telemetry_dir = Path(self._tmp.name) / "telemetry"
        self._env = mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_DIR": str(self.telemetry_dir), "AGENT_OS_TELEMETRY": "1"})
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_validate_levers_enforces_strict_mode_and_emits_refusal_span(self) -> None:
        from agent_os import cost_policy as cp

        policy = cp.load_cost_policy(PROJECT_ROOT / ".ai" / "policies" / "cost-levers.yaml")
        defaults = cp.default_active_levers(policy)
        self.assertIn("fresh_card_context", defaults)
        self.assertIn("static_first_prompt_layout", defaults)
        self.assertNotIn("bonus_attempt_0_cheap_model", defaults)

        validated = cp.validate_levers(defaults, policy=policy, card_id="BILL-1", attempt=1)
        self.assertEqual(validated, defaults)

        # Strict mode refuses Tier 2 levers and emits error span with refusal reason
        with self.assertRaisesRegex(cp.CostPolicyError, "Tier 2|strict"):
            cp.validate_levers([*defaults, "bonus_attempt_0_cheap_model"], policy=policy, card_id="BILL-1", attempt=1)

        # Experiment mode allows Tier 2, but STILL refuses rejected/unknown levers
        exp = cp.validate_levers([*defaults, "bonus_attempt_0_cheap_model"], policy=policy, mode="experiment")
        self.assertIn("bonus_attempt_0_cheap_model", exp)
        with self.assertRaises(cp.CostPolicyError):
            cp.validate_levers(["compressed_rule_wording"], policy=policy, mode="experiment")
        with self.assertRaises(cp.CostPolicyError):
            cp.validate_levers(["nonexistent_lever"], policy=policy)

        spans = [s for s in telemetry.read_spans() if s["attributes"]["agent_os.stage"] == "cost_policy.validate"]
        self.assertEqual(len(spans), 5)
        self.assertEqual(spans[0]["status"], "ok")
        self.assertEqual((spans[1]["status"], spans[1]["attributes"]["agent_os.failure_category"]), ("error", "boundary"))
        self.assertIn("bonus_attempt_0_cheap_model", str(spans[1]["attributes"].get("agent_os.refusal_reason", "")))
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [], sp)

    def test_build_gate_digest_extracts_signals_bounds_size_and_always_includes_log_path(self) -> None:
        from agent_os import cost_policy as cp

        noise = "\n".join(f"2026-12-29 INFO processing step {i}" for i in range(5000))
        raw = (
            f"{noise}\n"
            '  File "services/billing/tax.py", line 42, in calc_tax\n'
            '  File "tests/test_tax.py", line 18, in test_rounding\n'
            "FAILED tests/test_tax.py::test_rounding\n"
            "E       AssertionError: expected 12.35 got 12.34\n"
            "services/billing/tax.py:42: CWE-798 RG-001 [HIGH] hardcoded token\n"
        )
        log_path = "/tmp/state/gates/gate-tests-attempt1.log"
        digest = cp.build_gate_digest("gate.tests", log_path, raw, max_chars=2400)
        self.assertLessEqual(len(digest.summary_text), 2400)
        self.assertEqual(digest.full_log_path, log_path)
        self.assertIn(log_path, digest.summary_text)
        self.assertIn("tests/test_tax.py::test_rounding", digest.failing_tests)
        self.assertTrue(any("12.35" in m for m in digest.assertion_messages))
        self.assertTrue(any("services/billing/tax.py" in f for f in digest.top_stack_frames))
        self.assertTrue({"CWE-798", "RG-001"}.issubset(set(digest.violated_rules)))

        # JSON repo-guard findings, empty output, and tight max_chars still preserve full_log_path
        rg_json = json.dumps({"findings": [{"rule_id": "betterleaks/secret", "severity": "high", "file": "a.py", "line": 3, "message": "leak"}]})
        rg_digest = cp.build_gate_digest("gate.repo_guard", "/logs/rg.json", rg_json, max_chars=300)
        self.assertIn("betterleaks/secret", rg_digest.violated_rules)
        self.assertIn("/logs/rg.json", rg_digest.summary_text)
        empty_digest = cp.build_gate_digest("gate.empty", "/logs/empty.log", "", max_chars=80)
        self.assertIn("/logs/empty.log", empty_digest.summary_text)
        with self.assertRaises(ValueError):
            cp.build_gate_digest("gate.tests", "   ", "fail")

    def test_assemble_prompt_static_first_ordering_and_prefix_stability(self) -> None:
        from agent_os import cost_policy as cp

        static_a = {
            "tools": ["write_file", "read_file", "finish"],
            "global_rules": "Rule 17 & Rule 18.",
            "contract_and_readme": "openapi: 3.1.0\n# Billing README",
            "service_files": {"services/billing/b.py": "B = 2", "services/billing/a.py": "A = 1"},
        }
        static_b = {
            "service_files": {"services/billing/a.py": "A = 1", "services/billing/b.py": "B = 2"},
            "contract_and_readme": "openapi: 3.1.0\n# Billing README",
            "global_rules": "Rule 17 & Rule 18.",
            "tools": ["finish", "read_file", "write_file"],
        }
        p1 = cp.assemble_prompt(static_a, {"card": "Card BILL-1", "progress": "Step 0"}, card_id="BILL-1", attempt=1)
        p2 = cp.assemble_prompt(
            static_b,
            {"card": "Card BILL-1", "progress": "Step 1 failed", "failure_digest": cp.build_gate_digest("gate.tests", "/logs/1.log", "FAILED test_x")},
            expected_prefix_hash=p1.prefix_hash, card_id="BILL-1", attempt=2,
        )
        # Verify exact static-first section ordering above [CACHE BREAKPOINT]
        bp_idx = p1.prompt.index(cp.CACHE_BREAKPOINT)
        prefix = p1.prompt[:bp_idx]
        self.assertLess(prefix.index("finish"), prefix.index("Rule 17"))
        self.assertLess(prefix.index("Rule 17"), prefix.index("openapi: 3.1.0"))
        self.assertLess(prefix.index("openapi: 3.1.0"), prefix.index("services/billing/a.py"))
        self.assertLess(prefix.index("services/billing/a.py"), prefix.index("services/billing/b.py"))
        self.assertIn("Card BILL-1", p1.prompt[bp_idx:])

        # Prefix hash is byte-identical across retries and reordered dict/tool inputs
        self.assertEqual(cp.assert_prefix_stable(p1, p2), p1.prefix_hash)
        self.assertEqual(cp.assert_prefix_stable(p1.prefix_hash, p2.prefix_hash), p1.prefix_hash)

        # Mutating static context above breakpoint triggers PrefixInstabilityError
        drifted = cp.assemble_prompt({**static_a, "global_rules": "Timestamp: 12:01"}, {"card": "Card BILL-1"})
        with self.assertRaises(cp.PrefixInstabilityError):
            cp.assert_prefix_stable(p1, drifted, context="attempt 1 vs 2")

        pa_spans = [s for s in telemetry.read_spans() if s["attributes"]["agent_os.stage"] == "prompt_assembly"]
        self.assertEqual(len(pa_spans), 3)
        self.assertTrue(pa_spans[1]["attributes"]["agent_os.cache_stable"])
        for sp in pa_spans:
            self.assertEqual(telemetry.validate_span(sp), [], sp)

    def test_ansi_minified_digests_and_complex_tool_prefix_stability(self) -> None:
        from agent_os import cost_policy as cp

        # ANSI-colored pytest output is parsed cleanly
        ansi = "\x1b[31mFAILED\x1b[0m tests/test_a.py::test_x\n\x1b[1;31mE       AssertionError: bad\x1b[0m\n"
        ansi_dg = cp.build_gate_digest("gate.tests", "/logs/ansi.log", ansi)
        self.assertIn("tests/test_a.py::test_x", ansi_dg.failing_tests)
        self.assertTrue(any("AssertionError: bad" in m for m in ansi_dg.assertion_messages))

        # Huge single-line minified error does not starve stack frames, violated rules, or full_log_path
        huge = "E       AssertionError: " + ("X" * 5000) + '\n  File "a.py", line 1, in f\nSEC-001 CWE-798\n'
        huge_dg = cp.build_gate_digest("gate.tests", "/logs/huge.log", huge, max_chars=400)
        self.assertIn("a.py", huge_dg.summary_text)
        self.assertIn("SEC-001", huge_dg.summary_text)
        self.assertIn("/logs/huge.log", huge_dg.summary_text)
        with self.assertRaises(ValueError):
            cp.build_gate_digest("gate.tests", "/logs/x.log", "fail", max_chars=0)

        issues_json = json.dumps({"issues": [{"rule": "ARCH-002", "file": "b.py", "line": 9, "message": "boundary"}]})
        issues_dg = cp.build_gate_digest("gate.arch", "/logs/arch.json", issues_json)
        self.assertIn("ARCH-002", issues_dg.violated_rules)
        self.assertIn("/logs/arch.json", issues_dg.summary_text)

        # list[dict] tools with different key order, set tools, and contract=None stay stable and clean
        t1 = cp.assemble_prompt(
            {"tools": [{"name": "write", "x": 1}, {"name": "read", "y": 2}], "contract": None, "readme": "# Svc"},
            {"card": "C1"},
        )
        t2 = cp.assemble_prompt(
            {"tools": [{"y": 2, "name": "read"}, {"x": 1, "name": "write"}], "readme": "# Svc"},
            {"card": "C1"},
        )
        self.assertEqual(cp.assert_prefix_stable(t1, t2), t1.prefix_hash)
        self.assertNotIn("None", t1.static_prefix)

        s1 = cp.assemble_prompt({"tools": {"b_tool", "a_tool"}, "service_files": [("b.py", "2"), ("a.py", "1")]}, {"card": "C1"})
        s2 = cp.assemble_prompt({"tools": ["a_tool", "b_tool"], "service_files": {"a.py": "1", "b.py": "2"}}, {"card": "C1"})
        self.assertEqual(cp.assert_prefix_stable(s1, s2), s1.prefix_hash)


if __name__ == "__main__":
    unittest.main()
