"""Behavioral tests for `agent_os.service_scaffold` (slice A7)."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import cli, context_fit as cf, service_catalog as sc, service_scaffold as ss, telemetry, verify_harness  # noqa: E402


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

    def test_glob_boundaries_compose_port_formats_corrupt_compose_and_topology_inherit(self) -> None:
        bad_glob = self.base / "bad-glob"
        bad_glob.mkdir()
        (bad_glob / "catalog-info.yaml").write_text(
            "apiVersion: backstage.io/v1alpha1\nkind: System\nmetadata: {name: core, annotations: {agent-os.dev/topology: microservices}}\nspec: {owner: team}\n---\n"
            "apiVersion: backstage.io/v1alpha1\nkind: Location\nmetadata: {name: loc}\n"
            "spec: {type: file, targets: [./services/*]}\n",
            encoding="utf-8",
        )
        (bad_glob / "compose.yaml").write_text(
            "services:\n  existing:\n    ports:\n      - '127.0.0.1:8001:8000'\n      - target: 8000\n        published: 8002\n",
            encoding="utf-8",
        )
        res = ss.scaffold_service(bad_glob, ss.ServiceSpec("alpha", "http", "py"))
        self.assertEqual(res.topology, "microservices")
        self.assertIn("alpha", sc.build_index(bad_glob).services)
        self.assertTrue((bad_glob / "services/alpha/Dockerfile").is_file())
        self.assertNotIn("-m", (bad_glob / "services/alpha/Dockerfile").read_text(encoding="utf-8"))
        self.assertIn("/health", (bad_glob / "services/alpha/Dockerfile").read_text(encoding="utf-8"))
        compose = yaml.safe_load((bad_glob / "compose.yaml").read_text(encoding="utf-8"))
        self.assertEqual(compose["services"]["alpha"]["ports"], ["8003:8000"])

        corrupt = self.base / "corrupt-compose"
        corrupt.mkdir()
        (corrupt / "compose.yaml").write_text("services: [not-a-dict]\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            ss.scaffold_service(corrupt, ss.ServiceSpec("alpha", "http", "py", "microservices"))
        self.assertEqual(sorted(p.relative_to(corrupt).as_posix() for p in corrupt.rglob("*") if p.is_file()), ["compose.yaml"])


class ServiceScaffoldMicroservicesAndCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve() / "micro-app"
        self.root.mkdir()
        self.tel_dir = Path(self._tmp.name).resolve() / "_telemetry"
        env_patch = mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_DIR": str(self.tel_dir), "AGENT_OS_TELEMETRY": "1"})
        env_patch.start()
        self.addCleanup(env_patch.stop)

    def _run_cli(self, args: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_cli_service_new_microservices_dockerfile_compose_and_immediate_validate_fit(self) -> None:
        code1, out1, err1 = self._run_cli([
            "service", "new", "billing", "--kind", "events", "--lang", "ts",
            "--topology", "microservices", "--system", "commerce", "--owner", "team-b",
            "--root", str(self.root), "--json",
        ])
        self.assertEqual(code1, 0, err1)
        data1 = json.loads(out1)
        self.assertEqual((data1["name"], data1["topology"], data1["system"]), ("billing", "microservices", "commerce"))
        self.assertTrue((self.root / "services/billing/Dockerfile").is_file())
        self.assertTrue((self.root / "compose.yaml").is_file())

        code2, _, err2 = self._run_cli([
            "service", "new", "ledger", "--kind", "http", "--lang", "py",
            "--root", str(self.root),
        ])
        self.assertEqual(code2, 0, err2)
        self.assertTrue((self.root / "services/ledger/Dockerfile").is_file())

        code3, _, err3 = self._run_cli([
            "service", "new", "orders", "--kind", "http", "--lang", "ts",
            "--topology", "microservices", "--root", str(self.root),
        ])
        self.assertEqual(code3, 0, err3)

        compose = yaml.safe_load((self.root / "compose.yaml").read_text(encoding="utf-8"))
        self.assertEqual(sorted(compose["services"]), ["billing", "ledger", "orders"])
        self.assertNotEqual(compose["services"]["billing"]["ports"], compose["services"]["orders"]["ports"])

        # Duplicate service fails cleanly via CLI
        code_dup, _, err_dup = self._run_cli([
            "service", "new", "ledger", "--kind", "http", "--lang", "py",
            "--topology", "microservices", "--root", str(self.root),
        ])
        self.assertEqual(code_dup, 1)
        self.assertIn("already exists", err_dup)

        # Generated scaffold passes `agent-os catalog validate --fit`, `query`, `graph`, and `verify_harness`
        code_v, out_v, err_v = self._run_cli(["catalog", "validate", "--fit", "--root", str(self.root), "--json"])
        self.assertEqual(code_v, 0, out_v + err_v)
        val_json = json.loads(out_v)
        self.assertTrue(val_json["passed"] and val_json["fit"]["passed"])

        code_q, out_q, _ = self._run_cli(["catalog", "query", "billing ledger health", "--root", str(self.root), "--json"])
        self.assertEqual(code_q, 0)
        self.assertEqual(json.loads(out_q)["gaps"], [])

        rep = verify_harness.build_verification_report(self.root, no_repo_guard=True)
        by_name = {c["name"]: c for c in rep["checks"]}
        self.assertEqual((by_name["service-catalog"]["status"], rep["overall_status"]), ("PASS", "PASS"))

        if shutil.which("node"):
            for rel in ("services/billing/tests/contract/contract.test.ts", "services/orders/tests/contract/contract.test.ts"):
                ts_proc = subprocess.run(["node", "--test", str(self.root / rel)], capture_output=True, text=True, check=False)
                self.assertEqual(ts_proc.returncode, 0, ts_proc.stdout + ts_proc.stderr)


if __name__ == "__main__":
    unittest.main()
