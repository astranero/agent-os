"""Behavioral tests for A12: concurrent service integration, teardown, and telemetry."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import service_scaffold, telemetry  # noqa: E402


def _make_repo(root: Path, topology: str = "microservices", *, with_flow: bool = True) -> None:
    service_scaffold.scaffold_service(root, service_scaffold.ServiceSpec("accounts", "http", "py", topology=topology))
    if with_flow:
        flows = root / "flows"
        flows.mkdir(parents=True, exist_ok=True)
        (flows / "smoke.arazzo.yaml").write_text(
            "arazzo: 1.1.0\ninfo:\n  title: Smoke\n  version: 0.1.0\nsourceDescriptions: []\nworkflows: []\n",
            encoding="utf-8",
        )


class ServiceIntegrateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "repo"
        self.root.mkdir()
        self.telemetry_dir = Path(self._tmp.name) / "telemetry"
        self._env = mock.patch.dict(
            os.environ, {"AGENT_OS_TELEMETRY_DIR": str(self.telemetry_dir), "AGENT_OS_TELEMETRY": "1"}
        )
        self._env.start()
        os.environ.pop("TRACEPARENT", None)
        telemetry.reset_warning_state()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def test_microservices_concurrent_otel_lgtm_and_span_tree(self) -> None:
        from agent_os import service_integrate as si

        _make_repo(self.root, "microservices", with_flow=True)
        barrier, seen_cmds, seen_envs, overlays, lock = threading.Barrier(3, timeout=3.0), [], {}, [], threading.Lock()

        def fake_runner(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> si.CommandResult:
            with lock:
                seen_cmds.append(list(cmd))
                if cmd[0].endswith("docker") and "up" in cmd:
                    f_args = [cmd[i + 1] for i, t in enumerate(cmd) if t == "-f"]
                    if len(f_args) == 2:
                        overlays.append(Path(f_args[1]).read_text(encoding="utf-8"))
                    seen_envs["compose_up"] = env.get("TRACEPARENT", "")
                    return si.CommandResult(0, "started", "")
                if cmd[0].endswith("docker") and "down" in cmd:
                    seen_envs["teardown"] = env.get("TRACEPARENT", "")
                    return si.CommandResult(0, "stopped", "")
            for name in ("schemathesis", "arazzo-cli", "repo-guard"):
                if cmd[0].endswith(name):
                    if name != "repo-guard" or "check" in cmd:
                        seen_envs[name] = env.get("TRACEPARENT", "")
                        barrier.wait()
                    return si.CommandResult(0, json.dumps({"passed": True, "findings": []}), "")
            return si.CommandResult(1, "", f"unexpected: {cmd}")

        tools = {k: f"/usr/bin/{k}" for k in ("docker", "schemathesis", "arazzo-cli", "repo-guard")}
        opts = si.IntegrationOptions(runner=fake_runner, which=tools.get)
        receipt = si.run_integration(self.root, otel_lgtm=True, timeout_s=60, max_workers=3, options=opts)
        self.assertEqual(
            (receipt.passed, receipt.status, receipt.topology, receipt.unverified_surfaces),
            (True, "PASS", "microservices", ()),
        )
        self.assertTrue(overlays and "grafana/docker-otel-lgtm" in overlays[0])
        self.assertTrue(any("down" in c and "--remove-orphans" in c for c in seen_cmds))

        int_spans = [
            s for s in telemetry.read_spans() if str(s["attributes"]["agent_os.stage"]).startswith("integrate")
        ]
        by_stage = {s["attributes"]["agent_os.stage"]: s for s in int_spans}
        expected = {
            "integrate", "integrate.compose_up", "integrate.schemathesis",
            "integrate.arazzo", "integrate.repo_guard", "integrate.teardown",
        }
        self.assertEqual(set(by_stage), expected)
        root_sp = by_stage["integrate"]
        for stage, sp in by_stage.items():
            self.assertEqual(telemetry.validate_span(sp), [], sp)
            self.assertEqual(sp["trace_id"], root_sp["trace_id"])
            if stage != "integrate":
                self.assertEqual(sp["parent_span_id"], root_sp["span_id"])
        for key, tp in seen_envs.items():
            self.assertTrue(tp.startswith(f"00-{root_sp['trace_id']}-"), (key, tp))

    def test_teardown_on_failure_and_unexpected_exception_plus_categories(self) -> None:
        from agent_os import service_integrate as si

        _make_repo(self.root, "microservices", with_flow=True)
        downs: list[list[str]] = []

        def failing_runner(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> si.CommandResult:
            if cmd[0].endswith("docker") and "down" in cmd:
                downs.append(cmd)
                return si.CommandResult(0, "cleaned", "")
            if cmd[0].endswith("docker"):
                return si.CommandResult(0, "up", "")
            if cmd[0].endswith("schemathesis"):
                return si.CommandResult(1, "", "500 not in OpenAPI schema")
            if cmd[0].endswith("uvx"):
                raise subprocess.TimeoutExpired(cmd, timeout_s)
            if "contracts" in cmd:
                return si.CommandResult(1, json.dumps({"passed": False, "findings": [{"category": "contract"}]}), "")
            return si.CommandResult(0, json.dumps({"passed": True, "findings": []}), "")

        tools = {k: f"/usr/bin/{k}" for k in ("docker", "schemathesis", "uvx", "repo-guard")}
        receipt = si.run_integration(self.root, options=si.IntegrationOptions(runner=failing_runner, which=tools.get))
        self.assertEqual((len(downs), receipt.passed, receipt.status), (1, False, "FAIL"))
        stages = {s.name: s for s in receipt.stages}
        self.assertEqual(stages["schemathesis"].failure_category, "contract_break")
        self.assertEqual(stages["arazzo"].failure_category, "timeout")
        self.assertEqual(stages["repo_guard"].failure_category, "contract_break")

        def exploding_runner(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> si.CommandResult:
            if cmd[0].endswith("docker") and "down" in cmd:
                downs.append(cmd)
                return si.CommandResult(0, "cleaned", "")
            if cmd[0].endswith("docker"):
                return si.CommandResult(0, "up", "")
            raise RuntimeError("runner crashed")

        with self.assertRaises(RuntimeError):
            si.run_integration(self.root, options=si.IntegrationOptions(runner=exploding_runner, which=tools.get))
        self.assertEqual(len(downs), 2)

    def test_missing_tools_monolith_modes_and_edge_cases(self) -> None:
        from agent_os import service_integrate as si

        _make_repo(self.root, "microservices", with_flow=True)
        opts_min = si.IntegrationOptions(
            runner=lambda *a: si.CommandResult(0, "ok", ""), which={"docker": "/usr/bin/docker"}.get
        )
        receipt = si.run_integration(self.root, options=opts_min)
        self.assertEqual((receipt.passed, receipt.status, len(receipt.unverified_surfaces)), (False, "UNVERIFIED", 3))
        self.assertTrue(all(st.status == "unverified" for st in receipt.stages))

        mono_root = Path(self._tmp.name) / "mono"
        mono_root.mkdir()
        _make_repo(mono_root, "modular-monolith", with_flow=False)
        proc = mock.MagicMock()
        proc.poll.return_value = None
        proc.wait.return_value = 0
        ok_rg = lambda cmd, *a: si.CommandResult(0, json.dumps({"passed": True, "findings": []}), "")
        tools = {"uvx": "/usr/bin/uvx", "repo-guard": "/usr/bin/repo-guard"}
        mono = si.run_integration(
            mono_root,
            inprocess_cmd=["python3", "-m", "http.server", "8000"],
            health_url="http://127.0.0.1:8000/health",
            runner=ok_rg, which=tools.get, health_probe=lambda url, t: True, popen=lambda *a, **kw: proc,
        )
        self.assertEqual((mono.topology, mono.status, mono.passed), ("modular-monolith", "PASS", True))
        proc.terminate.assert_called_once()
        self.assertEqual({s.name: s.status for s in mono.stages}["arazzo"], "skipped")
        with self.assertRaises(TypeError):
            si.run_integration(mono_root, unknown_flag=123)

        unstarted = si.run_integration(mono_root, options=si.IntegrationOptions(runner=ok_rg, which=tools.get))
        self.assertEqual((unstarted.status, unstarted.passed), ("UNVERIFIED", False))
        self.assertTrue(any("schemathesis" in u for u in unstarted.unverified_surfaces))

        empty = Path(self._tmp.name) / "empty"
        empty.mkdir()
        with self.assertRaises(si.IntegrationError):
            si.run_integration(empty, options=si.IntegrationOptions(which=tools.get))

        # Compose up failing partway still triggers docker compose down --remove-orphans
        down_after_boot_fail: list[list[str]] = []

        def boot_fail_runner(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> si.CommandResult:
            if "down" in cmd:
                down_after_boot_fail.append(cmd)
                return si.CommandResult(0, "cleaned", "")
            return si.CommandResult(1, "", "container unhealthy")

        boot_fail = si.run_integration(
            self.root, options=si.IntegrationOptions(runner=boot_fail_runner, which={"docker": "/usr/bin/docker"}.get)
        )
        self.assertEqual(
            (boot_fail.status, boot_fail.boot.failure_category, len(down_after_boot_fail)), ("FAIL", "infra", 1)
        )
        self.assertEqual(boot_fail.stages, ())

        # Symlinked flow escaping repo root is rejected
        outside = Path(self._tmp.name) / "outside.arazzo.yaml"
        outside.write_text("arazzo: 1.1.0\n", encoding="utf-8")
        (self.root / "flows" / "escape.arazzo.yaml").symlink_to(outside)
        with self.assertRaises(si.IntegrationError):
            si.run_integration(self.root, options=si.IntegrationOptions(which=tools.get))


if __name__ == "__main__":
    unittest.main()
