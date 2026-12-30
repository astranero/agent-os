"""Behavioral tests for Q1: agy usage parsing, model routing, quota checks, and concurrency slots."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import telemetry  # noqa: E402

REAL_AGY_OUTPUT = (
    "\r\u280b Fetching usage...\r\u2819 Fetching usage...\r\x1b[1mQuota:\x1b[0m\n"
    "Gemini Models          Weekly Limit Remaining     \x1b[32m47%\x1b[0m       2026-12-30 20:45 EET\n"
    "Gemini Models          Five Hour Limit Remaining  90%       2026-12-30 00:54 EET\n"
    "Claude and GPT models  Weekly Limit Remaining     0%        2027-01-05 07:14 EET\n"
    "Claude and GPT models  Five Hour Limit Remaining  disabled  \n"
)

TAB_ISO_OUTPUT = (
    "Quota:\n"
    "Gemini Models\tWeekly Limit Remaining\t80%\t2026-12-31T12:00:00Z\n"
    "Gemini Models\tFive Hour Limit Remaining\t12%\t2026-12-30T05:00:00Z\n"
    "Claude and GPT models\tWeekly Limit Remaining\t65%\t2027-01-02T00:00:00+02:00\n"
    "Claude and GPT models\tFive Hour Limit Remaining\t55%\t2026-12-30T04:00:00Z\n"
)


class QuotaSchedulerTests(unittest.TestCase):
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

    def test_parse_agy_usage_handles_ansi_spinners_tabs_spaces_disabled_and_timestamps(self) -> None:
        from agent_os import quota_scheduler as qs

        snap = qs.parse_agy_usage(REAL_AGY_OUTPUT)
        self.assertEqual(snap.remaining_pct("gemini", "weekly"), 47.0)
        self.assertEqual(snap.remaining_pct("gemini", "five_hour"), 90.0)
        self.assertEqual(snap.bucket("gemini", "five_hour").reset_at, "2026-12-29T22:54:00Z")
        self.assertEqual(snap.remaining_pct("claude", "weekly"), 0.0)
        self.assertTrue(snap.bucket("claude", "five_hour").disabled)
        self.assertIsNone(snap.remaining_pct("claude", "five_hour"))
        self.assertEqual(snap.bucket("claude", "weekly").reset_at, "2027-01-05T05:14:00Z")

        tab_snap = qs.parse_agy_usage(TAB_ISO_OUTPUT)
        self.assertEqual(tab_snap.remaining_pct("gemini", "five_hour"), 12.0)
        self.assertEqual(tab_snap.bucket("gemini", "five_hour").reset_at, "2026-12-30T05:00:00Z")
        self.assertEqual(tab_snap.bucket("claude", "weekly").reset_at, "2027-01-01T22:00:00Z")
        self.assertEqual(qs.parse_agy_usage("").buckets, {})

    def test_model_routing_defaults_cross_family_and_zero_weekly_fallback(self) -> None:
        from agent_os import quota_scheduler as qs

        policy = qs.load_routing_policy(PROJECT_ROOT / ".ai" / "policies" / "model-routing.yaml")
        self.assertEqual((qs.route_model("contract-retriever", policy=policy).model, qs.route_model("contract-retriever", policy=policy).family), ("gemini-helium-medium", "gemini"))
        self.assertEqual((qs.route_model("architect", policy=policy).model, qs.route_model("architect", policy=policy).family), ("gemini-4-neon-high", "gemini"))
        c1 = qs.route_model("service-coder", attempt=1, policy=policy)
        c3 = qs.route_model("service-coder", attempt=3, policy=policy)
        self.assertEqual((c1.model, c1.family), ("gemini-4-neon-medium", "gemini"))
        self.assertEqual((c3.family, c3.degraded), ("claude", False))

        v_from_gem = qs.route_model("service-verifier", coder_family="gemini", policy=policy)
        v_from_cla = qs.route_model("service-verifier", coder_family="claude", policy=policy)
        self.assertEqual(v_from_gem.family, "claude")
        self.assertEqual(v_from_cla.family, "gemini")

        # Claude at 0% weekly / disabled flags cross_family_unavailable clearly
        real_snap = qs.parse_agy_usage(REAL_AGY_OUTPUT)
        c3_deg = qs.route_model("service-coder", attempt=3, snapshot=real_snap, policy=policy)
        self.assertEqual((c3_deg.family, c3_deg.degraded, c3_deg.cross_family_unavailable), ("gemini", True, True))
        v_blocked = qs.route_model("service-verifier", coder_family="gemini", snapshot=real_snap, policy=policy)
        self.assertTrue(v_blocked.blocked and v_blocked.cross_family_unavailable)
        v_opt_in = qs.route_model("service-verifier", coder_family="gemini", snapshot=real_snap, policy=policy, allow_same_family_fallback=True)
        self.assertEqual((v_opt_in.family, v_opt_in.degraded, v_opt_in.blocked), ("gemini", True, False))

    def test_quota_slots_shrinks_smoothly_and_check_quota_emits_spans(self) -> None:
        from agent_os import quota_scheduler as qs

        self.assertEqual(qs.quota_slots(80, 70, max_parallel=4), 4)
        self.assertEqual(qs.quota_slots(40, 70, max_parallel=4), 2)
        self.assertEqual(qs.quota_slots(20, 70, max_parallel=4), 1)
        self.assertEqual(qs.quota_slots(10, 70, max_parallel=4), 0)
        self.assertEqual(qs.quota_slots(90, None, max_parallel=4), 0)
        self.assertEqual(qs.quota_slots(90, None, max_parallel=4, allow_single_family=True), 4)
        self.assertEqual(qs.quota_slots(float("nan"), 80, max_parallel=4), 0)

        policy = qs.load_routing_policy(PROJECT_ROOT / ".ai" / "policies" / "model-routing.yaml")
        ok = qs.check_quota("gemini", snapshot=qs.parse_agy_usage(REAL_AGY_OUTPUT), policy=policy, options=qs.QuotaCheckOptions(card_id="BILL-1"))
        self.assertEqual((ok.action, ok.reason), ("allow", "ok"))
        low = qs.check_quota("gemini", snapshot=qs.parse_agy_usage(TAB_ISO_OUTPUT), policy=policy, options=qs.QuotaCheckOptions(card_id="BILL-2"))
        self.assertEqual((low.action, low.reason, low.reset_at), ("pause", "quota_pause", "2026-12-30T05:00:00Z"))
        zero_wk = qs.check_quota("claude", snapshot=qs.parse_agy_usage(REAL_AGY_OUTPUT), policy=policy, options=qs.QuotaCheckOptions(card_id="BILL-3"))
        self.assertEqual((zero_wk.action, zero_wk.reason, zero_wk.reset_at), ("pause", "quota_pause", "2027-01-05T05:14:00Z"))
        with mock.patch("agent_os.quota_scheduler.fetch_agy_usage", side_effect=qs.QuotaProbeError("agy missing")):
            probed = qs.check_quota("gemini", policy=policy, options=qs.QuotaCheckOptions(card_id="BILL-4"))
        self.assertEqual((probed.action, probed.reason, probed.slots), ("pause", "probe_failed", 0))

        spans = [s for s in telemetry.read_spans() if s["attributes"]["agent_os.stage"] == "quota.check"]
        self.assertEqual(len(spans), 4)
        self.assertEqual(spans[0]["status"], "ok")
        self.assertEqual((spans[1]["status"], spans[1]["attributes"]["agent_os.failure_category"]), ("error", "quota_pause"))
        self.assertEqual((spans[2]["status"], spans[2]["attributes"]["agent_os.failure_category"]), ("error", "quota_pause"))
        self.assertEqual((spans[3]["status"], spans[3]["attributes"]["agent_os.failure_category"]), ("error", "infra"))
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [], sp)

    def test_adversarial_parsing_pause_zero_slots_and_both_families_exhausted(self) -> None:
        from agent_os import quota_scheduler as qs

        # Out-of-range and garbage percentages fail safe (disabled=True, remaining_pct=None)
        bad = qs.parse_agy_usage(
            "Gemini Models  Five Hour Limit Remaining  999%  2026-12-30 00:54 EET\n"
            "Claude Models  Five Hour Limit Remaining  foo-5%  2026-12-30 00:54 EET\n"
        )
        self.assertTrue(bad.bucket("gemini", "five_hour").disabled)
        self.assertIsNone(bad.remaining_pct("gemini", "five_hour"))
        self.assertTrue(bad.bucket("claude", "five_hour").disabled)
        self.assertIsNone(bad.remaining_pct("claude", "five_hour"))

        # Single-space short windows, OSC-ST ANSI codes, and world/UTC+N timestamps
        compact = qs.parse_agy_usage(
            "\x1b]0;agy\x1b\\Gemini Models 5h 90% 2026-12-30 00:54 UTC+2 (in 2h)\n"
            "Claude 7d 40% 2027-01-05 09:00 JST\n"
        )
        self.assertEqual(compact.remaining_pct("gemini", "five_hour"), 90.0)
        self.assertEqual(compact.bucket("gemini", "five_hour").reset_at, "2026-12-29T22:54:00Z")
        self.assertEqual(compact.remaining_pct("claude", "weekly"), 40.0)
        self.assertEqual(compact.bucket("claude", "weekly").reset_at, "2027-01-05T00:00:00Z")
        self.assertEqual(qs.parse_reset_timestamp("2026-12-30 05:30 IST"), "2026-12-30T00:00:00Z")

        # Weekly 0% with 5h=80% MUST pause with slots=0 (never slots=4!)
        wk0 = qs.parse_agy_usage(
            "Gemini Models  Weekly Limit Remaining  0%  2027-01-05 07:14 EET\n"
            "Gemini Models  Five Hour Limit Remaining  80%  2026-12-30 00:54 EET\n"
            "Claude Models  Weekly Limit Remaining  80%  2027-01-05 07:14 EET\n"
            "Claude Models  Five Hour Limit Remaining  80%  2026-12-30 00:54 EET\n"
        )
        dec = qs.check_quota("gemini", snapshot=wk0)
        self.assertEqual((dec.action, dec.reason, dec.slots), ("pause", "quota_pause", 0))
        self.assertEqual(qs.quota_slots(50, 50, pause_threshold=float("nan")), 0)
        with self.assertRaises(ValueError):
            qs.check_quota("gemini", threshold_pct=float("nan"), snapshot=wk0)

        # Both families exhausted marks every route blocked=True
        both0 = qs.parse_agy_usage(
            "Gemini Models  Weekly Limit Remaining  0%  2027-01-05 07:14 EET\n"
            "Claude Models  Weekly Limit Remaining  0%  2027-01-05 07:14 EET\n"
        )
        policy = qs.load_routing_policy(PROJECT_ROOT / ".ai" / "policies" / "model-routing.yaml")
        self.assertTrue(qs.route_model("architect", snapshot=both0, policy=policy).blocked)
        self.assertTrue(qs.route_model("service-coder", attempt=1, snapshot=both0, policy=policy).blocked)
        self.assertTrue(qs.route_model("service-coder", attempt=3, snapshot=both0, policy=policy).blocked)
        self.assertTrue(
            qs.route_model("service-verifier", coder_family="gemini", snapshot=both0, policy=policy, allow_same_family_fallback=True).blocked
        )

    def test_usd_budget_quota_provider_works_without_agy_and_pauses_when_exhausted(self) -> None:
        from agent_os import quota_scheduler as qs

        provider = qs.UsdBudgetQuotaProvider(max_budget_usd=4.0)
        with mock.patch("agent_os.quota_scheduler.fetch_agy_usage", side_effect=AssertionError("agy usage must not be called")):
            dec1 = qs.check_quota("claude", provider=provider)
            self.assertEqual((dec1.action, dec1.reason), ("allow", "ok"))
            self.assertEqual(dec1.remaining_5h_pct, 100.0)

            provider.record_spend(3.6)  # 10% remaining (< 15% pause threshold)
            dec2 = qs.check_quota("claude", provider=provider)
            self.assertEqual((dec2.action, dec2.reason, dec2.slots), ("pause", "quota_pause", 0))

        self.assertIsInstance(qs.resolve_quota_provider("claude", max_budget_usd=5.0), qs.UsdBudgetQuotaProvider)
        self.assertIsInstance(qs.resolve_quota_provider("agy"), qs.AgyQuotaProvider)


if __name__ == "__main__":
    unittest.main()
