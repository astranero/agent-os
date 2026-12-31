"""Behavioral tests for A11c: parallel dependency-graph scheduler and serial merge queue."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import parallel_scheduler as ps  # noqa: E402
from agent_os import quota_scheduler as qs  # noqa: E402
from agent_os import telemetry  # noqa: E402


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True, check=True)


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Test Dev")
    (repo / "base.txt").write_text("line1\nline2\n", encoding="utf-8")
    (repo / "compiled.txt").write_text("gen=0\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")


def _make_worktree_commit(
    repo: Path, wt_root: Path, branch: str, files: dict[str, str], msg: str
) -> Path:
    wt = wt_root / branch.replace("/", "-")
    _git(repo, "worktree", "add", "-b", branch, str(wt), "main")
    for rel, content in files.items():
        target = wt / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(wt, "add", ".")
    _git(wt, "commit", "-m", msg)
    return wt


class ParallelSchedulerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._env = mock.patch.dict(
            os.environ,
            {
                "AGENT_OS_STATE_DIR": str(self.tmp / "state"),
                "AGENT_OS_TELEMETRY_DIR": str(self.tmp / "telemetry"),
                "AGENT_OS_TELEMETRY": "1",
            },
        )
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_parse_card_metadata_and_path_overlap_rules(self) -> None:
        card_md = (
            "# BILL-12 — Add invoice summary endpoint\n\n"
            "## Contract\n\n"
            "Implements `services/billing/contracts/openapi.yaml`.\n\n"
            "## Dependencies\n\n"
            "<!--\n"
            "depends_on: [IGNORED-COMMENT]\n"
            "-->\n"
            "service: billing\n"
            "depends_on: [ACC-01, BILL-10]\n"
            "touches: [services/billing/src/invoices.py, services/billing/contracts/openapi.yaml]\n"
            "api: billing-http\n"
            "consumes_apis: [api:default/accounts-http]\n"
        )
        spec = ps.parse_card_metadata(card_md)
        self.assertEqual(spec.card_id, "BILL-12")
        self.assertEqual(spec.service, "billing")
        self.assertEqual(spec.depends_on, ("ACC-01", "BILL-10"))
        self.assertEqual(spec.touches, ("services/billing/src/invoices.py", "services/billing/contracts/openapi.yaml"))
        self.assertTrue(spec.modifies_contract)
        self.assertEqual(spec.api, "billing-http")
        self.assertEqual(spec.consumes_apis, ("accounts-http",))

        # Overlap checks: exact, directory, globs, disjoint services/extensions
        self.assertTrue(ps.paths_overlap("services/billing/a.py", "services/billing/a.py"))
        self.assertTrue(ps.paths_overlap("services/billing/src", "services/billing/src/invoices.py"))
        self.assertTrue(ps.paths_overlap("services/billing/**/*.py", "services/billing/src/invoices.py"))
        self.assertTrue(ps.paths_overlap("services/billing/*.py", "services/billing/a.*"))
        self.assertFalse(ps.paths_overlap("services/accounts/**", "services/billing/**"))
        self.assertFalse(ps.paths_overlap("services/billing/a.py", "services/billing/b.py"))
        self.assertFalse(ps.paths_overlap("services/billing/*.py", "services/billing/*.md"))

    def test_consumer_builds_parallel_with_provider_unless_contract_modified(self) -> None:
        prov_stable = ps.CardSpec(
            card_id="ACC-1", service="accounts", touches=("services/accounts/handler.py",),
            modifies_contract=False, api="accounts-http", provides_apis=("accounts-http",),
        )
        consumer = ps.CardSpec(
            card_id="BILL-1", service="billing", touches=("services/billing/client.py",),
            consumes_apis=("accounts-http",),
        )
        plan_parallel = ps.plan_schedule([prov_stable, consumer], max_parallel=4)
        self.assertEqual(plan_parallel.waves, (("ACC-1", "BILL-1"),))
        self.assertEqual(plan_parallel.implicit_contract_edges, ())

        prov_breaking = ps.CardSpec(
            card_id="ACC-2", service="accounts", touches=("services/accounts/contracts/openapi.yaml",),
            modifies_contract=True, api="accounts-http",
        )
        plan_serial = ps.plan_schedule([prov_breaking, consumer], max_parallel=4)
        self.assertEqual(plan_serial.waves, (("ACC-2",), ("BILL-1",)))
        self.assertEqual(plan_serial.implicit_contract_edges, (("ACC-2", "BILL-1", "accounts-http"),))

        # Cycle detection raises CycleError
        c1 = ps.CardSpec(card_id="A", depends_on=("B",))
        c2 = ps.CardSpec(card_id="B", depends_on=("A",))
        with self.assertRaises(ps.CycleError):
            ps.plan_schedule([c1, c2])

        # Unknown dependency raises SchedulerError
        with self.assertRaises(ps.SchedulerError):
            ps.plan_schedule([ps.CardSpec(card_id="X", depends_on=("MISSING",))])

    def test_parallel_leases_lock_wait_and_sequential_determinism(self) -> None:
        cards = [
            ps.CardSpec(card_id="C1", service="svc1", touches=("services/svc1/a.py",), estimated_ms=30),
            ps.CardSpec(card_id="C2", service="svc2", touches=("services/svc2/b.py",), estimated_ms=30),
            ps.CardSpec(card_id="C3", service="svc3", touches=("services/svc3/shared.py",), estimated_ms=40),
            ps.CardSpec(card_id="C4", service="svc3", touches=("services/svc3/shared.py",), estimated_ms=20),
        ]
        active_lock = threading.Lock()
        active_now: set[str] = set()
        shared_overlapped = False

        def worker(card: ps.CardSpec) -> str:
            nonlocal shared_overlapped
            with active_lock:
                if card.card_id in ("C3", "C4") and (active_now & {"C3", "C4"}):
                    shared_overlapped = True
                active_now.add(card.card_id)
            time.sleep(0.04)
            with active_lock:
                active_now.discard(card.card_id)
            return f"done:{card.card_id}"

        with telemetry.span("build.run") as root_sp:
            par_res = ps.run_schedule(cards, worker, max_parallel=4)
        self.assertEqual(par_res.status, "completed")
        self.assertEqual(set(par_res.completed), {"C1", "C2", "C3", "C4"})
        self.assertFalse(shared_overlapped, "cards sharing a file lease overlapped")
        self.assertEqual(par_res.max_concurrency_observed, 3)
        self.assertGreater(par_res.results["C4"].lock_wait_ms, 0)
        self.assertGreater(par_res.total_lock_wait_ms, 0)

        # Verify spans exist, share parent trace_id, carry wait attrs, and pass schema validation
        spans = telemetry.read_spans()
        stages = [s["attributes"]["agent_os.stage"] for s in spans]
        self.assertIn("scheduler.plan", stages)
        self.assertEqual(stages.count("scheduler.dispatch"), 4)
        c4_span = next(
            s for s in spans
            if s["attributes"]["agent_os.stage"] == "scheduler.dispatch"
            and s["attributes"]["agent_os.card_id"] == "C4"
        )
        self.assertEqual(c4_span["trace_id"], root_sp.trace_id)
        self.assertGreater(c4_span["attributes"]["agent_os.lock_wait_ms"], 0)
        plan_span = next(s for s in spans if s["attributes"]["agent_os.stage"] == "scheduler.plan")
        self.assertTrue(plan_span["attributes"]["agent_os.critical_path"])
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [], sp)

        # --parallel 1 produces identical outputs strictly sequentially
        seq_res = ps.run_schedule(cards, lambda c: f"done:{c.card_id}", max_parallel=1)
        self.assertEqual(seq_res.status, "completed")
        self.assertEqual(seq_res.max_concurrency_observed, 1)
        self.assertEqual(
            {k: v.output for k, v in seq_res.results.items()},
            {k: v.output for k, v in par_res.results.items()},
        )

    def test_quota_shrinks_concurrency_and_pauses_cleanly_with_critical_path(self) -> None:
        # Chain A -> B -> C plus independent D, E, F
        cards = [
            ps.CardSpec(card_id="A", estimated_ms=10),
            ps.CardSpec(card_id="B", depends_on=("A",), estimated_ms=50),
            ps.CardSpec(card_id="C", depends_on=("B",), estimated_ms=20),
            ps.CardSpec(card_id="D", estimated_ms=15),
            ps.CardSpec(card_id="E", estimated_ms=15),
            ps.CardSpec(card_id="F", estimated_ms=15),
        ]
        plan = ps.plan_schedule(cards, max_parallel=4)
        self.assertEqual(plan.critical_path.card_ids, ("A", "B", "C"))
        self.assertEqual(plan.critical_path.total_weight_ms, 80.0)

        # Quota drops deterministically across ticks: 60% (4) -> 40% (2) -> 20% (1) -> 10% (0 / pause).
        # Release D on tick 2 and E/F on tick 3 so FIRST_COMPLETED never batches A,D,E,F into one tick.
        quota_ticks = iter([(60.0, 60.0), (40.0, 40.0), (20.0, 20.0), (10.0, 10.0)])
        last_tick = [(10.0, 10.0)]
        release_d, release_ef = threading.Event(), threading.Event()
        tick_calls = [0]

        def quota_probe() -> tuple[float | None, float | None]:
            tick_calls[0] += 1
            try:
                last_tick[0] = next(quota_ticks)
            except StopIteration:
                pass
            if tick_calls[0] >= 2:
                release_d.set()
            if tick_calls[0] >= 3:
                release_ef.set()
            return last_tick[0]

        def gated_worker(card: ps.CardSpec) -> str:
            if card.card_id == "D":
                self.assertTrue(release_d.wait(timeout=5.0), "timed out waiting for tick 2 quota drop")
            elif card.card_id in ("E", "F"):
                self.assertTrue(release_ef.wait(timeout=5.0), "timed out waiting for tick 3 quota drop")
            return card.card_id

        res = ps.run_schedule(cards, gated_worker, max_parallel=4, quota_fn=quota_probe)
        self.assertEqual(res.status, "quota_pause")
        self.assertEqual(res.paused, ("B", "C"))
        self.assertEqual(res.concurrency_history, (4, 2, 1, 0))
        self.assertIn(4, res.concurrency_history)
        self.assertLessEqual(res.concurrency_history[-1], 1)

        # Verify QuotaDecision pause immediately pauses and records quota_pause span
        pause_dec = qs.QuotaDecision("pause", "gemini", 10.0, 80.0, 15.0, "2026-12-30T05:00:00Z", "quota_pause", 0)
        paused_only = ps.run_schedule(
            [ps.CardSpec(card_id="Q1")], lambda c: c.card_id, max_parallel=4, quota_fn=lambda: pause_dec
        )
        self.assertEqual(paused_only.status, "quota_pause")
        self.assertEqual(paused_only.paused, ("Q1",))
        spans = telemetry.read_spans()
        pause_spans = [
            s for s in spans
            if s["attributes"]["agent_os.stage"] == "scheduler.dispatch"
            and s["attributes"].get("agent_os.failure_category") == "quota_pause"
        ]
        self.assertGreaterEqual(len(pause_spans), 1)
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [], sp)

    def test_serial_merge_queue_rebases_regenerates_and_handles_conflict_and_gate_failure(self) -> None:
        repo = self.tmp / "repo"
        wt_root = self.tmp / "worktrees"
        _init_git_repo(repo)
        wt_a = _make_worktree_commit(repo, wt_root, "card/A", {"a.txt": "alpha\n"}, "card A")
        wt_b = _make_worktree_commit(repo, wt_root, "card/B", {"b.txt": "beta\n"}, "card B")
        wt_conflict = _make_worktree_commit(repo, wt_root, "card/C", {"a.txt": "conflict!\n"}, "card C conflict")
        wt_bad_gate = _make_worktree_commit(repo, wt_root, "card/D", {"d.txt": "delta\n"}, "card D bad gate")

        regen_count = [0]

        def regenerate(r: Path) -> list[str]:
            regen_count[0] += 1
            (r / "compiled.txt").write_text(f"gen={regen_count[0]}\n", encoding="utf-8")
            return ["compiled.txt"]

        verified_in: list[Path] = []

        def reverify(wt: Path) -> tuple[bool, str]:
            verified_in.append(wt)
            if (wt / "d.txt").is_file():
                return False, "post-rebase integration test failed"
            return True, "ok"

        mq = ps.MergeQueue(repo, base_branch="main", reverify_fn=reverify, regenerate_fn=regenerate)
        res_a = mq.merge(wt_a, card_id="A")
        self.assertTrue(res_a.merged)
        self.assertEqual(res_a.reason, "merged")
        self.assertTrue(res_a.regenerated)
        self.assertEqual((repo / "a.txt").read_text(encoding="utf-8"), "alpha\n")
        self.assertEqual((repo / "compiled.txt").read_text(encoding="utf-8"), "gen=1\n")

        # Card B rebases cleanly onto main (including A + regenerated compiled.txt), reverifies, and fast-forwards
        res_b = mq.merge(wt_b, card_id="B")
        self.assertTrue(res_b.merged)
        self.assertEqual((repo / "b.txt").read_text(encoding="utf-8"), "beta\n")
        self.assertEqual((repo / "compiled.txt").read_text(encoding="utf-8"), "gen=2\n")
        sha_before_failures = _git(repo, "rev-parse", "main").stdout.strip()

        # Card C conflicts with A on a.txt -> rebase aborted cleanly, main untouched!
        res_c = mq.merge(wt_conflict, card_id="C")
        self.assertFalse(res_c.merged)
        self.assertEqual(res_c.reason, "merge_conflict")
        self.assertEqual(_git(repo, "rev-parse", "main").stdout.strip(), sha_before_failures)
        self.assertEqual(_git(wt_conflict, "status", "--porcelain").stdout.strip(), "")

        # Card D rebases cleanly but post-rebase gate fails -> reset cleanly, main untouched!
        res_d = mq.merge(wt_bad_gate, card_id="D")
        self.assertFalse(res_d.merged)
        self.assertEqual(res_d.reason, "gate_failed")
        self.assertIn("post-rebase integration test failed", res_d.detail)
        self.assertEqual(_git(repo, "rev-parse", "main").stdout.strip(), sha_before_failures)
        self.assertFalse((repo / "d.txt").exists())

        merge_spans = [s for s in telemetry.read_spans() if s["attributes"]["agent_os.stage"] == "scheduler.merge"]
        self.assertEqual(len(merge_spans), 4)
        self.assertEqual([s["status"] for s in merge_spans], ["ok", "ok", "error", "error"])
        self.assertEqual(merge_spans[3]["attributes"]["agent_os.failure_category"], "test_fail")
        for sp in merge_spans:
            self.assertEqual(telemetry.validate_span(sp), [], sp)

    def test_run_schedule_with_merge_queue_blocks_downstream_on_conflict_and_rolls_back_regen(self) -> None:
        repo = self.tmp / "sched-repo"
        wt_root = self.tmp / "sched-wt"
        _init_git_repo(repo)
        wt_1 = _make_worktree_commit(repo, wt_root, "card/M1", {"shared.txt": "v1\n"}, "M1")
        wt_2 = _make_worktree_commit(repo, wt_root, "card/M2", {"shared.txt": "v2\n"}, "M2")
        wt_3 = _make_worktree_commit(repo, wt_root, "card/M3", {"clean.txt": "v3\n"}, "M3")

        # Empty schedule & catalog_index enrichment + load_card_spec
        empty_res = ps.run_schedule([], lambda c: c.card_id, max_parallel=2)
        self.assertEqual((empty_res.status, empty_res.completed), ("completed", ()))
        card_file = self.tmp / "BILL-99.md"
        card_file.write_text("# BILL-99 — Test\n\n## Dependencies\nservice: billing\ntouches: [services/billing/x.py]\n", encoding="utf-8")
        enriched = ps.load_card_spec(card_file, catalog_index={"provides": {"billing": ["billing-http"]}, "consumes": {"billing": ["accounts-http"]}})
        self.assertEqual((enriched.card_id, enriched.provides_apis, enriched.consumes_apis), ("BILL-99", ("billing-http",), ("accounts-http",)))

        # M1 merges; M2 conflicts at merge -> M2 fails and dependent M2_CHILD is blocked (never runs)
        mq = ps.MergeQueue(repo, base_branch="main")
        wt_map = {"M1": wt_1, "M2": wt_2}
        cards = [
            ps.CardSpec(card_id="M1"),
            ps.CardSpec(card_id="M2", depends_on=("M1",)),
            ps.CardSpec(card_id="M2_CHILD", depends_on=("M2",)),
        ]
        res = ps.run_schedule(cards, lambda c: wt_map[c.card_id], max_parallel=2, merge_queue=mq)
        self.assertEqual(res.status, "partial")
        self.assertEqual(res.completed, ("M1",))
        self.assertEqual(res.failed, ("M2",))
        self.assertEqual(res.blocked, ("M2_CHILD",))
        self.assertEqual(res.results["M2"].status, "merge_conflict")

        # Failed regenerate_fn rolls back main AND cleans newly created untracked file
        sha_before = _git(repo, "rev-parse", "main").stdout.strip()

        def broken_regen(r: Path) -> None:
            (r / "stray_gen.txt").write_text("bad\n", encoding="utf-8")
            raise RuntimeError("compiler crashed")

        mq_bad = ps.MergeQueue(repo, base_branch="main", regenerate_fn=broken_regen)
        bad_res = mq_bad.merge(wt_3, card_id="M3")
        self.assertFalse(bad_res.merged)
        self.assertEqual(bad_res.reason, "gate_failed")
        self.assertEqual(_git(repo, "rev-parse", "main").stdout.strip(), sha_before)
        self.assertFalse((repo / "stray_gen.txt").exists())

        # Direct merge_completed_worktree call + concurrent thread serialization via MergeQueue
        wt_4 = _make_worktree_commit(repo, wt_root, "card/M4", {"p4.txt": "v4\n"}, "M4")
        wt_5 = _make_worktree_commit(repo, wt_root, "card/M5", {"p5.txt": "v5\n"}, "M5")
        direct_res = ps.merge_completed_worktree(
            repo, wt_3, card_id="M3", options=ps.MergeOptions(base_branch="main", service="billing")
        )
        self.assertTrue(direct_res.merged)
        barrier = threading.Barrier(2)
        conc_results: list[ps.MergeResult] = []
        conc_lock = threading.Lock()

        def merge_worker(wt: Path, cid: str) -> None:
            barrier.wait()
            r = mq.merge(wt, card_id=cid)
            with conc_lock:
                conc_results.append(r)

        t1 = threading.Thread(target=merge_worker, args=(wt_4, "M4"))
        t2 = threading.Thread(target=merge_worker, args=(wt_5, "M5"))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(len(conc_results), 2)
        self.assertTrue(all(r.merged for r in conc_results))
        self.assertTrue((repo / "p4.txt").is_file() and (repo / "p5.txt").is_file())

    def test_glob_char_classes_dir_leases_multi_api_and_resume_completed_ids(self) -> None:
        # Character classes, directory leases vs wildcards, path normalization, disjoint wildcard files
        for a, b, exp in (
            ("services/billing/[ab].py", "services/billing/a.py", True),
            ("services/billing/[!a].py", "services/billing/a.py", False),
            ("services/billing/[!a].py", "services/billing/b.py", True),
            ("services/billing", "services/*/src/a.py", True),
            ("services/billing/src", "**/*.py", True),
            ("services/billing/src", "services/billing/*.py", False),
            ("/services/billing/a.py", "services/billing/a.py", True),
            ("services//billing/sub/../a.py", "services/billing/a.py", True),
            ("services/*/a.py", "services/*/b.py", False),
        ):
            self.assertIs(ps.paths_overlap(a, b), exp, f"paths_overlap({a!r}, {b!r})")

        # Multi-API provider modifying only `accounts-http` does NOT block `accounts-events` consumer
        prov = ps.CardSpec(
            card_id="ACC-1", service="accounts", modifies_contract=True,
            api="accounts-http", provides_apis=("accounts-http", "accounts-events"),
        )
        cons_http = ps.CardSpec(card_id="BILL-1", service="billing", consumes_apis=("accounts-http",))
        cons_events = ps.CardSpec(card_id="NOTIF-1", service="notify", consumes_apis=("accounts-events",))
        plan = ps.plan_schedule([prov, cons_http, cons_events], max_parallel=4)
        self.assertEqual(plan.implicit_contract_edges, (("ACC-1", "BILL-1", "accounts-http"),))
        self.assertEqual(plan.waves, (("ACC-1", "NOTIF-1"), ("BILL-1",)))

        # Passing full card list with `completed_ids` skips completed cards instead of double-executing
        ran: list[str] = []
        res = ps.run_schedule(
            [ps.CardSpec(card_id="A"), ps.CardSpec(card_id="B", depends_on=("A",))],
            lambda c: ran.append(c.card_id) or c.card_id,
            completed_ids=("A",),
        )
        self.assertEqual(ran, ["B"])
        self.assertEqual(res.completed, ("B",))

        # Bullet/bold markdown, null estimated_ms, invalid YAML / non-finite estimated_ms
        spec = ps.parse_card_metadata(
            "---\nestimated_ms: null\n---\n# CARD-9 — Test\n\n## Dependencies\n"
            "- **depends_on:** [A, B]\n- touches: [services/x/a.py]\n"
        )
        self.assertEqual((spec.card_id, spec.depends_on, spec.touches, spec.estimated_ms), ("CARD-9", ("A", "B"), ("services/x/a.py",), 0.0))
        with self.assertRaises(ps.SchedulerError):
            ps.parse_card_metadata("---\nbad: [unclosed\n---\n# C\n")
        with self.assertRaises(ps.SchedulerError):
            ps.parse_card_metadata("---\nestimated_ms: .inf\n---\n# C\n")

        # QuotaSnapshot + QuotaProbeError handling
        snap = qs.QuotaSnapshot(buckets={
            ("gemini", "five_hour"): qs.QuotaBucket("gemini", "five_hour", 80.0),
            ("claude", "five_hour"): qs.QuotaBucket("claude", "five_hour", 80.0),
        })
        self.assertEqual(ps.run_schedule([ps.CardSpec(card_id="S1")], lambda c: c.card_id, quota_fn=lambda: snap).status, "completed")
        def probe_err() -> qs.QuotaSnapshot:
            raise qs.QuotaProbeError("agy down")
        paused = ps.run_schedule([ps.CardSpec(card_id="S2")], lambda c: c.card_id, quota_fn=probe_err)
        self.assertEqual((paused.status, paused.paused), ("quota_pause", ("S2",)))

    def test_merge_queue_edge_cases_dirty_base_and_non_base_regen(self) -> None:
        repo = self.tmp / "edge-repo"
        wt_root = self.tmp / "edge-wt"
        _init_git_repo(repo)
        wt1 = _make_worktree_commit(repo, wt_root, "card/E1", {"e1.txt": "1\n"}, "E1")
        wt2 = _make_worktree_commit(repo, wt_root, "card/E2", {"e2.txt": "2\n"}, "E2")

        # 1. Uncontended merge reports lock_wait_ms == 0 and sets all wait span attrs
        r1 = ps.merge_completed_worktree(repo, wt1, card_id="E1")
        self.assertTrue(r1.merged)
        self.assertEqual(r1.lock_wait_ms, 0)
        m_span = [s for s in telemetry.read_spans() if s["attributes"]["agent_os.stage"] == "scheduler.merge"][-1]
        self.assertEqual((m_span["attributes"]["agent_os.queue_wait_ms"], m_span["attributes"]["agent_os.quota_wait_ms"]), (0, 0))

        # 2. Failed regenerate creating nested dirs cleans up completely; dirty base repo is never wiped
        def bad_dir_regen(r: Path) -> None:
            (r / "gen_dir" / "nested").mkdir(parents=True)
            (r / "gen_dir" / "nested" / "x.txt").write_text("bad\n", encoding="utf-8")
            raise RuntimeError("boom")
        r_bad = ps.MergeQueue(repo, base_branch="main", regenerate_fn=bad_dir_regen).merge(wt2, card_id="E2")
        self.assertFalse(r_bad.merged)
        self.assertFalse((repo / "gen_dir").exists())

        (repo / "base.txt").write_text("UNCOMMITTED USER EDIT\n", encoding="utf-8")
        r_dirty = ps.MergeQueue(repo, base_branch="main", regenerate_fn=bad_dir_regen).merge(wt2, card_id="E2")
        self.assertFalse(r_dirty.merged)
        self.assertEqual((repo / "base.txt").read_text(encoding="utf-8"), "UNCOMMITTED USER EDIT\n")
        _git(repo, "checkout", "--", "base.txt")

        # 3. Non-base checkout + regenerate_fn updates `main` without corrupting checked-out `other` branch
        _git(repo, "checkout", "-b", "other")
        (repo / "other.txt").write_text("other\n", encoding="utf-8")
        _git(repo, "add", "other.txt")
        _git(repo, "commit", "-m", "other")
        other_sha = _git(repo, "rev-parse", "other").stdout.strip()
        def ok_regen(r: Path) -> list[str]:
            (r / "regen_out.txt").write_text("ok\n", encoding="utf-8")
            return ["regen_out.txt"]
        r_nonbase = ps.MergeQueue(repo, base_branch="main", regenerate_fn=ok_regen).merge(wt2, card_id="E2")
        self.assertTrue(r_nonbase.merged and r_nonbase.regenerated)
        self.assertEqual(_git(repo, "rev-parse", "other").stdout.strip(), other_sha)
        main_files = _git(repo, "ls-tree", "--name-only", "main").stdout.splitlines()
        self.assertIn("e2.txt", main_files)
        self.assertIn("regen_out.txt", main_files)

        # 4. Explicit base_branch kwarg is honored with MergeOptions; missing worktree returns MergeResult
        r_missing_br = ps.merge_completed_worktree(repo, wt2, card_id="E2", base_branch="no-such-br", options=ps.MergeOptions(service="s"))
        self.assertFalse(r_missing_br.merged)
        r_missing_wt = ps.merge_completed_worktree(repo, self.tmp / "nonexistent-wt", card_id="MISSING")
        self.assertFalse(r_missing_wt.merged)

    def test_merge_queue_multiprocess_flock_serialization(self) -> None:
        repo = self.tmp / "mp-repo"
        wt_root = self.tmp / "mp-wt"
        _init_git_repo(repo)
        wt_p1 = _make_worktree_commit(repo, wt_root, "card/MP1", {"mp1.txt": "1\n"}, "MP1")
        wt_p2 = _make_worktree_commit(repo, wt_root, "card/MP2", {"mp2.txt": "2\n"}, "MP2")
        wt_p3 = _make_worktree_commit(repo, wt_root, "card/MP3", {"mp3.txt": "3\n"}, "MP3")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(PROJECT_ROOT / "src"))
        procs = [
            subprocess.Popen(
                [sys.executable, "-c",
                 f"from pathlib import Path; from agent_os import merge_queue as mq; "
                 f"r = mq.MergeQueue(Path({str(repo)!r}), base_branch='main').merge(Path({str(w)!r}), card_id={cid!r}); "
                 f"assert r.merged, r"],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for cid, w in (("MP1", wt_p1), ("MP2", wt_p2), ("MP3", wt_p3))
        ]
        for proc in procs:
            out, err = proc.communicate(timeout=20)
            self.assertEqual(proc.returncode, 0, out + err)
        final_main_files = _git(repo, "ls-tree", "--name-only", "main").stdout.splitlines()
        self.assertTrue({"mp1.txt", "mp2.txt", "mp3.txt"}.issubset(final_main_files))

    def test_worker_quota_pause_exception_preserves_failure_category_and_pauses_dependents(self) -> None:
        class _QuotaPauseErr(RuntimeError):
            failure_category = "quota_pause"

        def worker(card: ps.CardSpec) -> str:
            if card.card_id == "P1":
                raise _QuotaPauseErr("paused mid-card")
            return card.card_id

        res = ps.run_schedule(
            [ps.CardSpec(card_id="P1"), ps.CardSpec(card_id="P2", depends_on=("P1",))],
            worker, max_parallel=2,
        )
        self.assertEqual(res.status, "quota_pause")
        self.assertEqual(res.paused, ("P1", "P2"))
        self.assertEqual(res.failed, ())
        spans = telemetry.read_spans(self.tmp / "telemetry")
        p1_spans = [s for s in spans if s["attributes"].get("agent_os.card_id") == "P1" and s["attributes"].get("agent_os.stage") == "scheduler.dispatch"]
        self.assertEqual(len(p1_spans), 1)
        self.assertEqual(p1_spans[0]["attributes"]["agent_os.failure_category"], "quota_pause")


if __name__ == "__main__":
    unittest.main()
