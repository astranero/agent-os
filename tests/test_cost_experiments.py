"""Behavioral tests for C2: Tier-2 paired lever harness, 10% holdback, and kill switch."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import cost_policy, run_ledger, telemetry  # noqa: E402


def _make_pairs(
    both_pass: int, off_only: int, on_only: int, both_fail: int,
    *, off_strikes: float = 1.0, on_strikes: float = 1.0, off_tokens: int = 80000, on_tokens: int = 50000,
) -> list[tuple[str, bool, bool, float, float, int, int]]:
    rows: list[tuple[str, bool, bool, float, float, int, int]] = []
    idx = 0
    for count, off_p, on_p in (
        (both_pass, True, True), (off_only, True, False), (on_only, False, True), (both_fail, False, False)
    ):
        for _ in range(count):
            idx += 1
            rows.append((f"CARD-{idx:03d}", off_p, on_p, off_strikes, on_strikes, off_tokens, on_tokens))
    return rows


class CostExperimentsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.telemetry_dir = self.root / "telemetry"
        self._env = mock.patch.dict(
            os.environ,
            {
                "AGENT_OS_STATE_DIR": str(self.state_dir),
                "AGENT_OS_TELEMETRY_DIR": str(self.telemetry_dir),
                "AGENT_OS_TELEMETRY": "1",
            },
        )
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()
        self.policy = cost_policy.load_cost_policy(PROJECT_ROOT / ".ai" / "policies" / "cost-levers.yaml")

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_strict_mode_refuses_promotion_and_activation_with_span(self) -> None:
        from agent_os import cost_experiments as ce

        good_pairs = _make_pairs(160, 0, 0, 40)
        with self.assertRaises(cost_policy.CostPolicyError):
            ce.promote_lever("bonus_attempt_0_cheap_model", good_pairs, policy=self.policy)
        with self.assertRaises(cost_policy.CostPolicyError):
            ce.activate_lever("bonus_attempt_0_cheap_model", "ACC-01", policy=self.policy)

        # Rejected / non-Tier-2 / unknown levers are refused even in experiment mode
        for bad in ("compressed_rule_wording", "fresh_card_context", "unknown_lever"):
            with self.assertRaises(ce.ExperimentPolicyError):
                ce.promote_lever(bad, good_pairs, policy=self.policy, mode="experiment")

        self.assertIsNone(ce.load_promotion("bonus_attempt_0_cheap_model"))
        spans = [
            s for s in telemetry.read_spans()
            if str(s["attributes"]["agent_os.stage"]).startswith("cost_experiments.")
        ]
        self.assertGreaterEqual(len(spans), 5)
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [], sp)
            self.assertEqual((sp["status"], sp["attributes"]["agent_os.failure_category"]), ("error", "boundary"))

    def test_paired_evaluation_rejects_5pp_drop_small_n_and_strike_rise(self) -> None:
        from agent_os import cost_experiments as ce

        # 5pp drop (85% -> 80%) on n=200 must fail upper_drop_pp <= 2.0 and match exact McNemar p=1/512
        drop_pairs = _make_pairs(160, 10, 0, 30)
        ev_drop = ce.evaluate_paired_lever("lower_reasoning_effort", drop_pairs, margin_pp=2.0, min_pairs=30)
        self.assertFalse(ev_drop.eligible)
        self.assertFalse(ev_drop.non_inferior)
        self.assertGreater(ev_drop.upper_drop_pp, 2.0)
        self.assertAlmostEqual(ev_drop.drop_pp, 5.0, places=4)
        self.assertAlmostEqual(ev_drop.mcnemar_p, 2.0 * (0.5 ** 10), places=9)

        # Too few pairs (n=20 < min_pairs=30) rejected
        ev_small = ce.evaluate_paired_lever("lower_reasoning_effort", _make_pairs(20, 0, 0, 0), min_pairs=30)
        self.assertFalse(ev_small.eligible)
        self.assertFalse(ev_small.sufficient_n)

        # Strike regression (+0.20 > +0.05) rejected even when pass rate is identical
        strike_pairs = _make_pairs(160, 0, 0, 40, off_strikes=1.0, on_strikes=1.2)
        ev_strike = ce.evaluate_paired_lever("lower_reasoning_effort", strike_pairs)
        self.assertFalse(ev_strike.eligible)
        self.assertTrue(ev_strike.non_inferior)
        self.assertFalse(ev_strike.strikes_ok)

        # Empty pairs rejected cleanly without ZeroDivisionError
        ev_empty = ce.evaluate_paired_lever("lower_reasoning_effort", [], min_pairs=30)
        self.assertEqual((ev_empty.eligible, ev_empty.n, ev_empty.mcnemar_p), (False, 0, 1.0))

        rec = ce.promote_lever("lower_reasoning_effort", drop_pairs, policy=self.policy, mode="experiment")
        self.assertEqual((rec.promoted, rec.active, rec.status), (False, False, "rejected"))

    def test_promotion_holdback_and_kill_switch_lifecycle(self) -> None:
        from agent_os import cost_experiments as ce

        # Deterministic 10% holdback rate sanity check
        held = [ce.should_holdback("early_loop_kill", f"C-{i}", "seed-1", rate=0.10) for i in range(2000)]
        held_again = [ce.should_holdback("early_loop_kill", f"C-{i}", "seed-1", rate=0.10) for i in range(2000)]
        self.assertEqual(held, held_again)
        self.assertTrue(0.08 <= (sum(held) / len(held)) <= 0.12)
        self.assertFalse(ce.should_holdback("early_loop_kill", "C-1", "seed-1", rate=0.0))
        self.assertTrue(ce.should_holdback("early_loop_kill", "C-1", "seed-1", rate=1.0))

        # Sufficient n=200 paired non-inferiority passes and writes promotion under run_ledger.state_dir()/experiments/
        pairs = _make_pairs(158, 2, 2, 38, off_strikes=1.0, on_strikes=1.02)
        rec = ce.promote_lever("early_loop_kill", pairs, policy=self.policy, mode="experiment", seed="seed-1")
        self.assertEqual((rec.promoted, rec.active, rec.status), (True, True, "promoted"))
        expected_file = run_ledger.state_dir() / "experiments" / "early_loop_kill.json"
        self.assertTrue(expected_file.is_file())
        self.assertEqual([p.lever_name for p in ce.list_promotions()], ["early_loop_kill"])

        # Activation respects deterministic holdback
        held_card = next(
            f"C-{i}" for i in range(200) if ce.should_holdback("early_loop_kill", f"C-{i}", "seed-1", 0.10)
        )
        live_card = next(
            f"C-{i}" for i in range(200) if not ce.should_holdback("early_loop_kill", f"C-{i}", "seed-1", 0.10)
        )
        self.assertFalse(
            ce.activate_lever("early_loop_kill", held_card, policy=self.policy, mode="experiment", seed="seed-1")
        )
        self.assertTrue(
            ce.activate_lever("early_loop_kill", live_card, policy=self.policy, mode="experiment", seed="seed-1")
        )

        # Insufficient holdback sample (< min_control) does not prematurely kill lever
        tiny_live = [
            *[ce.LiveOutcome(f"H-{i}", True, True) for i in range(3)],
            *[ce.LiveOutcome(f"L-{i}", False, False) for i in range(20)],
        ]
        self.assertFalse(ce.check_kill_switch("early_loop_kill", tiny_live).triggered)

        # Kill switch stays quiet when treatment matches control
        ok_live = [
            *[ce.LiveOutcome(f"H-{i}", True, i < 16) for i in range(20)],
            *[ce.LiveOutcome(f"L-{i}", False, i < 144) for i in range(180)],
        ]
        ks_ok = ce.check_kill_switch("early_loop_kill", ok_live)
        self.assertFalse(ks_ok.triggered)
        loaded_ok = ce.load_promotion("early_loop_kill")
        self.assertTrue(loaded_ok is not None and loaded_ok.active)

        # Kill switch fires when 10% holdback control arm statistically outperforms lever arm (90% vs 50%)
        bad_live = [
            *[ce.LiveOutcome(f"H-{i}", True, i < 18) for i in range(20)],
            *[ce.LiveOutcome(f"L-{i}", False, i < 90) for i in range(180)],
        ]
        ks_fire = ce.check_kill_switch("early_loop_kill", bad_live)
        self.assertTrue(ks_fire.triggered)
        self.assertLess(ks_fire.p_value, 0.05)
        updated = ce.load_promotion("early_loop_kill")
        self.assertTrue(updated is not None and not updated.active and updated.status == "killed")
        self.assertFalse(
            ce.activate_lever("early_loop_kill", live_card, policy=self.policy, mode="experiment", seed="seed-1")
        )

        ks_spans = [
            s for s in telemetry.read_spans()
            if s["attributes"]["agent_os.stage"] == "cost_experiments.kill_switch"
        ]
        self.assertEqual(len(ks_spans), 3)
        self.assertEqual(ks_spans[1]["status"], "ok")
        self.assertEqual(
            (ks_spans[2]["status"], ks_spans[2]["attributes"]["agent_os.failure_category"]), ("error", "boundary")
        )
        for sp in telemetry.read_spans():
            self.assertEqual(telemetry.validate_span(sp), [], sp)


if __name__ == "__main__":
    unittest.main()
