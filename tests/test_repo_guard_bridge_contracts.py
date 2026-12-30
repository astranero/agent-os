"""Behavioral tests for A6 repo-guard contract-drift & test-tampering bridge."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_os import repo_guard_bridge, telemetry  # noqa: E402

OLD_CONTRACTS_HELP = "usage: repo-guard contracts [-h] [--old-openapi OLD] [--json] [path]\n"
NEW_CONTRACTS_HELP = "usage: repo-guard contracts [-h] [--catalog] [--base BASE] [--json] [path]\n"
NEW_TAMPER_HELP = "usage: repo-guard test-tampering [-h] [--base BASE] [--head HEAD] [--json] [path]\n"
CHECK_PASS = json.dumps({"passed": True, "scores": {"quality": 100.0}, "findings": [], "value_stream": {"flow_score": 95.0}})
CONTRACT_FAIL = json.dumps({"passed": False, "catalog": {"has_catalog": True, "degraded": False, "passed": False, "summary": {"apis": 2, "apis_checked": 2, "breaking_apis": 1, "high_findings": 1, "medium_findings": 0}, "findings": [{"severity": "high", "category": "contracts", "rule_id": "repo-guard/contracts/breaking-change", "file": "services/billing/openapi.yaml", "line": 1, "message": "Removed required field total"}]}})
BOUNDARY_FAIL = json.dumps({"passed": False, "catalog": {"has_catalog": True, "degraded": False, "passed": False, "summary": {"apis": 1, "apis_checked": 1, "breaking_apis": 0, "high_findings": 1, "medium_findings": 0}, "findings": [{"severity": "high", "category": "boundary", "rule_id": "repo-guard/service-boundary/cross-import", "file": "services/billing/app.py", "line": 4, "message": "Cross-service import"}]}})
TAMPER_FAIL = json.dumps({"base": "main", "head": "WORKTREE", "passed": False, "files_checked": 1, "summary": {"deleted_tests": 1, "deleted_test_files": 0, "newly_skipped": 1, "assertions_removed": 0}, "findings": [{"severity": "high", "category": "testing", "rule_id": "repo-guard/testing/test-deleted", "file": "tests/test_pay.py", "line": 12, "message": "Test `test_pay` was deleted since main."}]})


class RepoGuardContractsBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._env = mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_DIR": str(self.root / "telemetry"), "AGENT_OS_TELEMETRY": "1"})
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(self._env.stop)

    def _repo(self, *, with_catalog: bool = True) -> Path:
        repo = self.root / ("cat_repo" if with_catalog else "plain_repo")
        repo.mkdir(parents=True, exist_ok=True)
        if with_catalog:
            (repo / "catalog-info.yaml").write_text("apiVersion: backstage.io/v1alpha1\nkind: System\n", encoding="utf-8")
        return repo

    def test_feature_detection_and_older_repo_guard_marks_unverified_surface(self) -> None:
        repo = self._repo(with_catalog=True)
        def fake_old(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            if cmd[1:3] == ["contracts", "--help"]:
                return subprocess.CompletedProcess(cmd, 0, OLD_CONTRACTS_HELP, "")
            if cmd[1:3] == ["test-tampering", "--help"]:
                return subprocess.CompletedProcess(cmd, 2, "Unknown command: test-tampering\n", "")
            return subprocess.CompletedProcess(cmd, 0, CHECK_PASS, "")
        with mock.patch("shutil.which", return_value="/usr/local/bin/repo-guard"), mock.patch("subprocess.run", side_effect=fake_old):
            self.assertEqual(repo_guard_bridge.detect_repo_guard_features(cwd=repo), {"contracts_catalog": False, "test_tampering": False})
            res = repo_guard_bridge.run_repo_guard_check(repo, diff_base="main", include_value_stream=False)
        self.assertEqual((res["status"], res["contract_drift"]["status"], res["test_tampering"]["status"], len(res["unverified_surface"])), ("PASS", "unverified", "unverified", 2))
        md = repo_guard_bridge.render_repo_guard_markdown(res)
        self.assertTrue("UNVERIFIED" in md and "contracts --catalog" in md and "test-tampering" in md)
        spans = telemetry.read_spans()
        self.assertTrue({"gate.contract_drift", "gate.test_tampering"}.issubset({s["attributes"]["agent_os.stage"] for s in spans}))
        self.assertTrue(all(telemetry.validate_span(sp) == [] for sp in spans))

    def test_wave1_contract_drift_and_test_tampering_fail_spans_and_receipt(self) -> None:
        repo = self._repo(with_catalog=True)
        seen: list[list[str]] = []
        def fake_new(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            seen.append(cmd)
            if cmd[1:3] == ["contracts", "--help"]:
                return subprocess.CompletedProcess(cmd, 0, NEW_CONTRACTS_HELP, "")
            if cmd[1:3] == ["test-tampering", "--help"]:
                return subprocess.CompletedProcess(cmd, 0, NEW_TAMPER_HELP, "")
            if cmd[1] == "contracts":
                return subprocess.CompletedProcess(cmd, 1, CONTRACT_FAIL, "")
            if cmd[1] == "test-tampering":
                return subprocess.CompletedProcess(cmd, 1, TAMPER_FAIL, "")
            return subprocess.CompletedProcess(cmd, 0, CHECK_PASS, "")
        with mock.patch("shutil.which", return_value="/usr/local/bin/repo-guard"), mock.patch("subprocess.run", side_effect=fake_new):
            res = repo_guard_bridge.run_repo_guard_check(repo, diff_base="main", include_value_stream=False)
        self.assertEqual((res["status"], res["contract_drift"]["status"], res["test_tampering"]["status"]), ("FAIL", "FAIL", "FAIL"))
        self.assertTrue(any("--catalog" in c and "--base" in c and "main" in c and "--json" in c for c in seen))
        self.assertTrue(any(c[1] == "test-tampering" and "--base" in c and "main" in c and "--json" in c for c in seen))
        md = repo_guard_bridge.render_repo_guard_markdown(res)
        self.assertTrue("Removed required field total" in md and "Test `test_pay` was deleted" in md)
        by_stage = {s["attributes"]["agent_os.stage"]: s for s in telemetry.read_spans()}
        self.assertEqual((by_stage["gate.contract_drift"]["attributes"]["agent_os.failure_category"], by_stage["gate.test_tampering"]["attributes"]["agent_os.failure_category"]), ("contract_break", "tampering"))
        self.assertTrue(all(telemetry.validate_span(sp) == [] for sp in by_stage.values()))

    def test_boundary_category_and_installed_binary_feature_probe(self) -> None:
        repo = self._repo(with_catalog=True)
        with mock.patch("shutil.which", return_value="/usr/local/bin/repo-guard"), mock.patch("subprocess.run", side_effect=lambda c, **_kw: subprocess.CompletedProcess(c, 0, NEW_CONTRACTS_HELP, "") if "--help" in c else subprocess.CompletedProcess(c, 1, BOUNDARY_FAIL, "")):
            cd = repo_guard_bridge.run_contract_drift_check(repo, diff_base="main")
        self.assertEqual((cd["status"], telemetry.read_spans()[-1]["attributes"]["agent_os.failure_category"]), ("FAIL", "boundary"))
        if shutil.which("repo-guard"):
            self.assertEqual(set(repo_guard_bridge.detect_repo_guard_features(cwd=repo)), {"contracts_catalog", "test_tampering"})

    def test_severity_sort_total_count_real_r4_boundary_and_parent_summary(self) -> None:
        repo = self._repo(with_catalog=True)
        many = [{"severity": "info", "category": "contracts", "rule_id": "repo-guard/contracts/info", "file": f"f{i}.yaml", "line": i, "message": f"info {i}"} for i in range(11)]
        many.append({"severity": "high", "category": "contracts", "rule_id": "repo-guard/contracts/breaking-change", "file": "api.yaml", "line": 42, "message": "CRITICAL BREAK"})
        many_payload = json.dumps({"passed": False, "catalog": {"has_catalog": True, "degraded": False, "passed": False, "summary": {"apis": 1, "apis_checked": 1, "breaking_apis": 1}, "findings": many}})
        with mock.patch("shutil.which", return_value="/usr/local/bin/repo-guard"), mock.patch("subprocess.run", side_effect=lambda c, **_kw: subprocess.CompletedProcess(c, 0, NEW_CONTRACTS_HELP, "") if "--help" in c else subprocess.CompletedProcess(c, 1, many_payload, "")):
            cd = repo_guard_bridge.run_contract_drift_check(repo, diff_base="main")
        self.assertEqual(cd["findings"][0]["message"], "CRITICAL BREAK")
        self.assertIn("12 finding(s)", cd["summary"])
        r4_boundary = json.dumps({"passed": False, "catalog": {"has_catalog": True, "degraded": False, "passed": False, "summary": {"apis": 1, "apis_checked": 1, "breaking_apis": 0, "boundary_findings": 1}, "findings": [{"severity": "high", "category": "contracts", "rule_id": "repo-guard/contracts/cross-service-import", "file": "services/billing/app.py", "line": 3, "message": "Cross-service import"}]}})
        def fake_r4(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            if "--help" in cmd:
                return subprocess.CompletedProcess(cmd, 0, NEW_CONTRACTS_HELP, "")
            if cmd[1] == "contracts":
                return subprocess.CompletedProcess(cmd, 1, r4_boundary, "")
            return subprocess.CompletedProcess(cmd, 0, CHECK_PASS, "")
        with mock.patch("shutil.which", return_value="/usr/local/bin/repo-guard"), mock.patch("subprocess.run", side_effect=fake_r4):
            res = repo_guard_bridge.run_repo_guard_check(repo, include_value_stream=False)
        self.assertIn("contract_drift=FAIL", res["summary"])
        by_stage = {s["attributes"]["agent_os.stage"]: s for s in telemetry.read_spans()[-2:]}
        self.assertEqual((by_stage["gate.contract_drift"]["attributes"]["agent_os.failure_category"], by_stage["gate.repo_guard"]["attributes"]["agent_os.failure_category"]), ("boundary", "boundary"))
        with mock.patch("shutil.which", return_value="/usr/local/bin/repo-guard"), mock.patch("subprocess.run", side_effect=AssertionError("must validate diff_base before running")):
            with self.assertRaises(ValueError):
                repo_guard_bridge.run_repo_guard_check(repo, diff_base="--evil")


if __name__ == "__main__":
    unittest.main()
