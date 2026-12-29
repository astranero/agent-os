"""Behavioral tests for C3: local-disk off-peak job queue and quota-window gating."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import offpeak_queue as oq  # noqa: E402
from agent_os import quota_scheduler as qs  # noqa: E402
from agent_os import run_ledger, telemetry  # noqa: E402


def _snap(
    rem_5h: float | None,
    reset_5h: str | None,
    *,
    family: str = "gemini",
    rem_weekly: float | None = 80.0,
    disabled: bool = False,
) -> qs.QuotaSnapshot:
    return qs.QuotaSnapshot(
        buckets={
            (family, "five_hour"): qs.QuotaBucket(family, "five_hour", rem_5h, disabled=disabled, reset_at=reset_5h),
            (family, "weekly"): qs.QuotaBucket(family, "weekly", rem_weekly, disabled=False, reset_at="2027-01-05T05:00:00Z"),
        }
    )


class OffpeakQueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.state_dir = self.tmp / "state"
        self.tel_dir = self.tmp / "telemetry"
        self._env = mock.patch.dict(
            os.environ,
            {
                "AGENT_OS_STATE_DIR": str(self.state_dir),
                "AGENT_OS_TELEMETRY_DIR": str(self.tel_dir),
                "AGENT_OS_TELEMETRY": "1",
            },
        )
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_enqueue_validates_job_types_commands_and_persists_atomically_under_state_dir(self) -> None:
        self.assertEqual(oq.queue_dir(), (run_ledger.state_dir() / "queue").resolve())

        with self.assertRaisesRegex(oq.QueueError, "job_type"):
            oq.enqueue_job("bogus_type", ["echo", "hi"])
        with self.assertRaisesRegex(oq.QueueError, "list"):
            oq.enqueue_job("custom", "echo shell-string-not-allowed")  # type: ignore[arg-type]
        with self.assertRaisesRegex(oq.QueueError, "command"):
            oq.enqueue_job("custom", [])
        with self.assertRaisesRegex(oq.QueueError, "empty"):
            oq.enqueue_job("custom", ["python3", ""])

        t0 = datetime(2026, 12, 29, 20, 0, 0, tzinfo=timezone.utc)
        opts_t0 = oq.EnqueueOptions(now=t0)
        j1 = oq.enqueue_job("bench", priority=2, options=opts_t0)
        j2 = oq.enqueue_job("mutation_full", priority=1, options=opts_t0)
        j3 = oq.enqueue_job("docs_refresh", priority=3, options=opts_t0)
        j4 = oq.enqueue_job("custom", [sys.executable, "-c", "print('ok')"], priority=0, job_id="custom-1", options=opts_t0)

        listed = oq.list_queue()
        self.assertEqual([j.job_id for j in listed], [j4.job_id, j2.job_id, j1.job_id, j3.job_id])
        self.assertEqual(j1.command, ("agent-os", "bench", "run"))
        self.assertEqual(list(oq.queue_dir().glob("*.tmp")), [])

        with self.assertRaisesRegex(oq.QueueError, "already exists"):
            oq.enqueue_job("custom", ["echo", "dup"], job_id="custom-1")

    def test_run_due_jobs_defers_unless_spare_near_reset_and_emits_quota_wait_spans(self) -> None:
        t_enqueue = datetime(2026, 12, 29, 20, 0, 0, tzinfo=timezone.utc)
        t_run = t_enqueue + timedelta(minutes=15)
        oq.enqueue_job("custom", [sys.executable, "-c", "print('hello-offpeak')"], job_id="job-1", options=oq.EnqueueOptions(now=t_enqueue))
        run_opts = oq.QueueRunOptions(now=t_run)

        # 1. Plenty of quota (60%) BUT reset is 180 min away (> 60m) -> DEFER!
        far_reset = (t_run + timedelta(minutes=180)).isoformat().replace("+00:00", "Z")
        rep_far = oq.run_due_jobs(quota_checker=lambda fam: _snap(60.0, far_reset, family=fam), options=run_opts)
        self.assertFalse(rep_far.eligible)
        self.assertEqual((len(rep_far.executed), len(rep_far.deferred)), (0, 1))
        self.assertEqual(rep_far.quota_wait_ms, 15 * 60 * 1000)

        # 2. Reset is 30 min away BUT remaining quota is 25% (< 40%) -> DEFER!
        near_reset = (t_run + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
        rep_low = oq.run_due_jobs(quota_checker=lambda fam: _snap(25.0, near_reset, family=fam), options=run_opts)
        self.assertFalse(rep_low.eligible)
        self.assertEqual((len(rep_low.executed), len(rep_low.deferred)), (0, 1))

        # 3. Weekly exhausted (0%) even if 5h shows 70% near reset -> DEFER!
        rep_wk = oq.run_due_jobs(quota_checker=lambda fam: _snap(70.0, near_reset, family=fam, rem_weekly=0.0), options=run_opts)
        self.assertFalse(rep_wk.eligible)
        self.assertEqual(len(rep_wk.executed), 0)

        # 4. Spare quota (55% >= 40%) AND near reset (30m <= 60m) -> RUN!
        rep_ok = oq.run_due_jobs(quota_checker=lambda fam: _snap(55.0, near_reset, family=fam), options=run_opts)
        self.assertTrue(rep_ok.eligible)
        self.assertEqual(len(rep_ok.executed), 1)
        self.assertEqual(rep_ok.executed[0].status, "completed")
        self.assertEqual(rep_ok.executed[0].returncode, 0)
        self.assertEqual(rep_ok.executed[0].quota_wait_ms, 15 * 60 * 1000)
        self.assertEqual(oq.list_queue(status="pending"), [])
        self.assertEqual(len(oq.list_queue(status="completed")), 1)

        spans = [s for s in telemetry.read_spans() if s["attributes"]["agent_os.stage"] == "queue.run"]
        self.assertEqual(len(spans), 4)
        self.assertEqual([s["status"] for s in spans], ["error", "error", "error", "ok"])
        self.assertEqual(spans[0]["attributes"]["agent_os.failure_category"], "quota_pause")
        self.assertEqual(spans[3]["attributes"]["agent_os.quota_wait_ms"], 15 * 60 * 1000)
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [], sp)

    def test_force_bypasses_quota_gate_handles_failures_and_concurrent_enqueues(self) -> None:
        t0 = datetime(2026, 12, 29, 20, 0, 0, tzinfo=timezone.utc)
        oq.enqueue_job("custom", [sys.executable, "-c", "import sys; sys.exit(3)"], job_id="fail-job", options=oq.EnqueueOptions(now=t0))
        oq.enqueue_job("custom", [sys.executable, "-c", "print('ok')"], job_id="ok-job", options=oq.EnqueueOptions(now=t0))

        rep = oq.run_due_jobs(
            quota_checker=lambda fam: _snap(5.0, (t0 + timedelta(hours=4)).isoformat().replace("+00:00", "Z"), family=fam),
            force=True,
            options=oq.QueueRunOptions(now=t0 + timedelta(seconds=10)),
        )
        self.assertTrue(rep.forced)
        by_id = {j.job_id: j for j in rep.executed}
        self.assertEqual((by_id["fail-job"].status, by_id["fail-job"].returncode), ("failed", 3))
        self.assertEqual((by_id["ok-job"].status, by_id["ok-job"].returncode), ("completed", 0))

        # Concurrent enqueues under flock never corrupt queue.json
        barrier = threading.Barrier(6)
        errors: list[Exception] = []

        def adder(idx: int) -> None:
            barrier.wait()
            try:
                oq.enqueue_job("custom", [sys.executable, "-c", "pass"], job_id=f"conc-{idx}")
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=adder, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(oq.list_queue(status="pending")), 6)

    def test_queue_cli_add_list_and_run_force_json(self) -> None:
        out_add = subprocess.run(
            [sys.executable, "-m", "agent_os.offpeak_queue", "add", "custom", "--id", "cli-j1", "--json", "--", sys.executable, "-c", "print('cli')"],
            capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=str(PROJECT_ROOT / "src"), PYTHONDONTWRITEBYTECODE="1"), check=False,
        )
        self.assertEqual(out_add.returncode, 0, out_add.stdout + out_add.stderr)
        self.assertEqual(json.loads(out_add.stdout)["job_id"], "cli-j1")

        out_list = subprocess.run(
            [sys.executable, "-m", "agent_os.offpeak_queue", "list", "--status", "pending", "--json"],
            capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=str(PROJECT_ROOT / "src"), PYTHONDONTWRITEBYTECODE="1"), check=False,
        )
        self.assertEqual(out_list.returncode, 0, out_list.stdout + out_list.stderr)
        self.assertEqual(len(json.loads(out_list.stdout)), 1)

        out_run = subprocess.run(
            [sys.executable, "-m", "agent_os.offpeak_queue", "run", "--force", "--json"],
            capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=str(PROJECT_ROOT / "src"), PYTHONDONTWRITEBYTECODE="1"), check=False,
        )
        self.assertEqual(out_run.returncode, 0, out_run.stdout + out_run.stderr)
        self.assertEqual(len(json.loads(out_run.stdout)["executed"]), 1)

    def test_empty_queue_quota_decision_max_jobs_and_timeout_handling(self) -> None:
        empty = oq.run_due_jobs()
        self.assertEqual((empty.eligible, empty.reason, empty.executed), (True, "queue_empty", ()))

        t0 = datetime(2026, 12, 29, 20, 0, 0, tzinfo=timezone.utc)
        near_reset = (t0 + timedelta(minutes=20)).isoformat().replace("+00:00", "Z")
        oq.enqueue_job("custom", [sys.executable, "-c", "pass"], job_id="slow-1", priority=0, options=oq.EnqueueOptions(now=t0))
        oq.enqueue_job("custom", [sys.executable, "-c", "pass"], job_id="next-2", priority=1, options=oq.EnqueueOptions(now=t0))

        dec = qs.QuotaDecision("allow", "gemini", 65.0, 80.0, 15.0, near_reset, "ok", 4)

        def timeout_runner(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(cmd=["sleep"], timeout=1.0)

        rep = oq.run_due_jobs(
            quota_checker=lambda: dec,
            options=oq.QueueRunOptions(max_jobs=1, timeout_s=1.0, runner=timeout_runner, now=t0 + timedelta(seconds=5)),
        )
        self.assertEqual((len(rep.executed), len(rep.deferred)), (1, 1))
        self.assertEqual(rep.executed[0].status, "failed")
        self.assertEqual(rep.deferred[0].job_id, "next-2")
        timeout_spans = [
            s for s in telemetry.read_spans()
            if s["attributes"]["agent_os.stage"] == "queue.run"
            and s["attributes"].get("agent_os.failure_category") == "timeout"
        ]
        self.assertEqual(len(timeout_spans), 1)
        self.assertEqual(telemetry.validate_span(timeout_spans[0]), [])


if __name__ == "__main__":
    unittest.main()
