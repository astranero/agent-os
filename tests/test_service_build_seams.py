"""Regression tests for build integrate CLI seams and attempt complexity telemetry persistence."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from agent_os import run_ledger, service_build_cli, service_integrate, telemetry_analytics


class BuildSeamsTest(unittest.TestCase):
    def _receipt(self, status: str) -> service_integrate.IntegrationReceipt:
        st = service_integrate.StageResult("boot", "unverified" if status == "UNVERIFIED" else "passed")
        return service_integrate.IntegrationReceipt(
            root=".", topology="modular-monolith", otel_lgtm=False, status=status,
            passed=(status == "PASS"), boot=st, stages=(), teardown=st,
            unverified_surfaces=("runtime_boot",) if status == "UNVERIFIED" else (),
            duration_ms=10, trace_id="a" * 32,
        )

    def test_integrate_cli_forwards_options_and_fails_on_unverified_by_default(self) -> None:
        captured: list[service_integrate.IntegrationOptions] = []

        def fake_run(root: Path, *, otel_lgtm: bool, timeout_s: int, options: service_integrate.IntegrationOptions):
            captured.append(options)
            return self._receipt("UNVERIFIED")

        with tempfile.TemporaryDirectory() as td, mock.patch.object(service_integrate, "run_integration", side_effect=fake_run):
            rc_strict = service_build_cli.main([
                "integrate", "--root", td, "--inprocess-cmd", "python3 app.py",
                "--service-url", "orders=http://127.0.0.1:8001",
                "--auth-header-env", "API_AUTH", "--state-reset-cmd", "python3 reset.py",
            ])
            rc_allow = service_build_cli.main([
                "integrate", "--root", td, "--allow-unverified",
            ])
        opts = captured[0]
        assert isinstance(opts, service_integrate.IntegrationOptions)
        self.assertEqual(opts.inprocess_cmd, ["python3", "app.py"])
        self.assertEqual(opts.service_urls, {"orders": "http://127.0.0.1:8001"})
        self.assertEqual(opts.auth_header_env, "API_AUTH")
        self.assertEqual(opts.state_reset_cmd, ["python3", "reset.py"])
        self.assertEqual(rc_strict, 1)
        self.assertEqual(rc_allow, 0)

    def test_attempt_telemetry_persists_complexity_for_calibration_stratification(self) -> None:
        entry = run_ledger.build_attempt_entry(
            1, "2026-12-30T00:00:00Z", "attempt-1", "pass", "",
            metrics=run_ledger.AttemptTelemetry(
                initial_context_tokens=12_000, peak_context_tokens=20_000,
                net_loc=85, files_touched=2, quota_pct_used=1.5,
            ),
        )
        self.assertEqual(entry["net_loc"], 85)
        self.assertEqual(entry["files_touched"], 2)
        self.assertEqual(entry["quota_pct_used"], 1.5)
        with tempfile.TemporaryDirectory() as td:
            runs_dir = Path(td) / "runs"
            runs_dir.mkdir()
            (runs_dir / "card-1.json").write_text(json.dumps({
                "card_id": "card-1", "status": "completed", "attempts": [entry],
            }), encoding="utf-8")
            rep = telemetry_analytics.build_calibration_report(
                since="30d", telemetry_dir=Path(td) / "empty_spans", runs_dir=runs_dir,
            )
        buckets = rep.get("buckets") or []
        self.assertEqual(len(buckets), 1)
        self.assertEqual(buckets[0]["complexity"], "low")
        self.assertEqual(rep["overall"]["quota_per_finished_card"], 1.5)


if __name__ == "__main__":
    unittest.main()
