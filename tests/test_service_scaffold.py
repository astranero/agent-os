"""Behavioral tests for `agent_os.service_scaffold` (slice A7)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import context_fit as cf, service_catalog as sc, service_scaffold as ss, telemetry  # noqa: E402


class ServiceScaffoldCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.tel_dir = self.base / "_telemetry"
        env_patch = mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_DIR": str(self.tel_dir), "AGENT_OS_TELEMETRY": "1"})
        env_patch.start()
        self.addCleanup(env_patch.stop)

    def test_scaffold_http_py_and_events_ts_pass_catalog_validate_fit_and_contract_test(self) -> None:
        root = self.base / "monolith-app"
        root.mkdir()
        res = ss.scaffold_service(root, ss.ServiceSpec("accounts", "http", "py", "modular-monolith", "shop", "team-a"))
        self.assertEqual((res.name, res.system, res.topology), ("accounts", "shop", "modular-monolith"))
        for rel in (
            "catalog-info.yaml", "services/accounts/catalog-info.yaml", "services/accounts/contracts/openapi.yaml",
            "services/accounts/README.md", "services/accounts/PROGRESS.md", "services/accounts/tests/contract/test_contract.py",
        ):
            self.assertTrue((root / rel).is_file(), f"missing {rel}")
        self.assertFalse((root / "services/accounts/Dockerfile").exists())

        ss.scaffold_service(root, ss.ServiceSpec("billing", "events", "ts", "modular-monolith"))
        self.assertTrue((root / "services/billing/contracts/asyncapi.yaml").is_file())
        self.assertTrue((root / "services/billing/tests/contract/contract.test.ts").is_file())
        self.assertEqual(sc.validate_catalog(root), [])
        self.assertEqual(sc.build_index(root).services["billing"].system, "shop")
        fit = cf.evaluate_catalog_fit(root, prefer_bpe=False)
        self.assertEqual((fit.status, fit.passed), ("green", True))

        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", str(root / "services/accounts/tests/contract")],
            capture_output=True, text=True, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_single_target_upgrade_invalid_names_duplicates_and_telemetry_spans(self) -> None:
        single = self.base / "single-target"
        single.mkdir()
        (single / "catalog-info.yaml").write_text(
            "apiVersion: backstage.io/v1alpha1\nkind: System\nmetadata: {name: core}\nspec: {owner: team}\n---\n"
            "apiVersion: backstage.io/v1alpha1\nkind: Location\nmetadata: {name: loc}\n"
            "spec: {type: file, target: ./services/alpha/catalog-info.yaml}\n",
            encoding="utf-8",
        )
        ss.scaffold_service(single, ss.ServiceSpec("alpha", "http", "py", "modular-monolith"))
        ss.scaffold_service(single, ss.ServiceSpec("beta", "events", "py", "modular-monolith"))
        self.assertEqual(sc.validate_catalog(single), [])
        self.assertEqual(sorted(sc.build_index(single).services), ["alpha", "beta"])

        for bad in ("../escape", "bad name", "", "a" * 64):
            with self.assertRaises(ValueError):
                ss.scaffold_service(single, ss.ServiceSpec(bad, "http", "py"))
        with self.assertRaises(FileExistsError):
            ss.scaffold_service(single, ss.ServiceSpec("alpha", "http", "py"))

        spans = [s for s in telemetry.read_spans(self.tel_dir) if s["attributes"]["agent_os.stage"] == "service.scaffold"]
        self.assertEqual(len([s for s in spans if s["status"] == "ok"]), 2)
        self.assertGreaterEqual(len([s for s in spans if s["status"] == "error"]), 5)
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [])


if __name__ == "__main__":
    unittest.main()
