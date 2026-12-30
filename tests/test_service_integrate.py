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
            "arazzo: 1.1.0\ninfo:\n  title: Smoke\n  version: 0.1.0\nsourceDescriptions: []\n"
            "workflows:\n  - workflowId: smoke-flow\n    steps: []\n",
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

    def test_port_parsing_health_fallback_and_input_validation(self) -> None:
        from agent_os import service_integrate as si

        compose = self.root / "custom-compose.yaml"
        compose.write_text(
            "services:\n"
            "  bind_v4:\n    ports: ['127.0.0.1:8001:8000']\n"
            "  bind_v6:\n    ports: ['[::1]:8002:8000/tcp']\n"
            "  container_only:\n    ports: ['8000']\n"
            "  second_valid:\n    ports: ['8000/tcp', '127.0.0.1:8003:8000/udp']\n"
            "  long_range:\n    ports:\n      - target: 8000\n        published: '8004-8005'\n",
            encoding="utf-8",
        )
        urls = si._compose_urls(compose)
        self.assertEqual(
            urls,
            {
                "bind_v4": "http://127.0.0.1:8001",
                "bind_v6": "http://127.0.0.1:8002",
                "second_valid": "http://127.0.0.1:8003",
                "long_range": "http://127.0.0.1:8004",
            },
        )
        self.assertFalse(si._default_health_probe("http://127.0.0.1:19999/health", -1.0))

        mono_root = Path(self._tmp.name) / "mono_val"
        mono_root.mkdir()
        _make_repo(mono_root, "modular-monolith", with_flow=False)
        seen_urls: list[str] = []

        def capture_runner(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> si.CommandResult:
            if "--url" in cmd:
                seen_urls.append(cmd[cmd.index("--url") + 1])
            return si.CommandResult(0, json.dumps({"passed": True, "findings": []}), "")

        tools = {"schemathesis": "/usr/bin/schemathesis", "repo-guard": "/usr/bin/repo-guard"}
        rec = si.run_integration(
            mono_root,
            health_url="http://127.0.0.1:9123/api/ready?check=1",
            health_probe=lambda url, t: True,
            runner=capture_runner,
            which=tools.get,
        )
        self.assertTrue(rec.passed)
        self.assertEqual(seen_urls, ["http://127.0.0.1:9123"])

        with self.assertRaises(si.IntegrationError):
            si.run_integration(mono_root, timeout_s=0, which={}.get)
        with self.assertRaises(si.IntegrationError):
            si.run_integration(mono_root, max_workers=0, which={}.get)

        _make_repo(self.root, "microservices", with_flow=False)
        with self.assertRaises(si.IntegrationError):
            si.run_integration(self.root, compose_file="../outside.yaml", which={}.get)

        # Relative compose_file resolves against root and multi-service Schemathesis checks ALL services
        service_scaffold.scaffold_service(
            self.root, service_scaffold.ServiceSpec("billing", "http", "py", topology="microservices")
        )
        (self.root / "deploy").mkdir(exist_ok=True)
        (self.root / "deploy" / "compose.yaml").write_text(
            "services:\n  accounts:\n    ports: ['127.0.0.1:8011:8000']\n"
            "  billing:\n    ports: ['127.0.0.1:8012:8000']\n",
            encoding="utf-8",
        )
        called_specs: list[str] = []

        def multi_runner(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> si.CommandResult:
            if cmd[0].endswith("schemathesis"):
                url = cmd[cmd.index("--url") + 1]
                called_specs.append(url)
                return si.CommandResult(1 if "8011" in url else 0, "", "drift on accounts" if "8011" in url else "")
            if cmd[0].endswith("repo-guard"):
                payload = {"gate": {"passed": False}} if "check" in cmd else {"passed": True}
                return si.CommandResult(0, json.dumps(payload), "")
            return si.CommandResult(0, "ok", "")

        m_tools = {k: f"/usr/bin/{k}" for k in ("docker", "schemathesis", "repo-guard")}
        m_rec = si.run_integration(
            self.root, compose_file="deploy/compose.yaml",
            options=si.IntegrationOptions(runner=multi_runner, which=m_tools.get),
        )
        self.assertEqual(called_specs, ["http://127.0.0.1:8011", "http://127.0.0.1:8012"])
        st_map = {s.name: s for s in m_rec.stages}
        self.assertEqual((st_map["schemathesis"].status, len(st_map["schemathesis"].details)), ("failed", 2))
        self.assertEqual((st_map["repo_guard"].status, len(st_map["repo_guard"].details)), ("failed", 2))

    def test_boot_exception_teardown_rg_invalid_json_and_live_http_server(self) -> None:
        from agent_os import service_integrate as si

        # 1) Microservices exception mid-compose_up MUST still run compose down & clean overlay
        _make_repo(self.root, "microservices", with_flow=False)
        downs: list[list[str]] = []

        def up_explodes(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> si.CommandResult:
            if "down" in cmd:
                downs.append(list(cmd))
                return si.CommandResult(0, "cleaned", "")
            raise RuntimeError("compose up crashed")

        with self.assertRaises(RuntimeError):
            si.run_integration(
                self.root, otel_lgtm=True,
                options=si.IntegrationOptions(runner=up_explodes, which={"docker": "/usr/bin/docker"}.get),
            )
        self.assertEqual(len(downs), 1)
        self.assertIn("--remove-orphans", downs[0])

        # 2) Monolith probe exception MUST still terminate started process; dead cmd fails fast
        mono_root = Path(self._tmp.name) / "mono_live"
        mono_root.mkdir()
        _make_repo(mono_root, "modular-monolith", with_flow=False)
        tracked: list[subprocess.Popen[bytes]] = []

        def track_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
            p = subprocess.Popen(*args, **kwargs)  # type: ignore[arg-type]
            tracked.append(p)
            return p

        with self.assertRaises(RuntimeError):
            si.run_integration(
                mono_root,
                inprocess_cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
                health_url="http://127.0.0.1:19997/health",
                health_probe=lambda url, t: (_ for _ in ()).throw(RuntimeError("probe boom")),
                popen=track_popen,
                which={}.get,
            )
        self.assertEqual(len(tracked), 1)
        self.assertIsNotNone(tracked[0].poll())

        dead = si.run_integration(
            mono_root,
            timeout_s=15,
            inprocess_cmd=[sys.executable, "-c", "import sys; sys.exit(2)"],
            health_url="http://127.0.0.1:19996/health",
            which={}.get,
        )
        self.assertEqual((dead.boot.status, dead.boot.failure_category), ("failed", "infra"))
        self.assertLess(dead.boot.duration_ms, 5000)

        # 3) Real local HTTP server + real _default_health_probe + real SIGTERM/SIGKILL teardown
        import socket

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        srv_code = (
            "import http.server, signal\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
            "    def log_message(self, *a): pass\n"
            f"http.server.HTTPServer(('127.0.0.1', {port}), H).serve_forever()\n"
        )
        bad_rg = lambda cmd, *a: si.CommandResult(0, "not-valid-json", "")
        live_rec = si.run_integration(
            mono_root,
            timeout_s=10,
            inprocess_cmd=[sys.executable, "-c", srv_code],
            health_url=f"http://127.0.0.1:{port}/health",
            runner=bad_rg,
            which={"repo-guard": "/usr/bin/repo-guard"}.get,
        )
        self.assertEqual((live_rec.boot.status, live_rec.teardown.status), ("passed", "passed"))
        rg_stage = next(s for s in live_rec.stages if s.name == "repo_guard")
        self.assertEqual((rg_stage.status, rg_stage.failure_category), ("failed", "infra"))
        self.assertEqual(len(rg_stage.details), 2)

    def test_pinned_uvx_lgtm_absolute_compose_escape_and_asyncapi_grpc_unverified(self) -> None:
        from agent_os import service_integrate as si

        # 1) Pinned OTEL_LGTM_OVERLAY image tag (no :latest) and pinned uvx versions
        lgtm_img = si.OTEL_LGTM_OVERLAY["services"]["otel-lgtm"]["image"]
        self.assertIn("grafana/docker-otel-lgtm:", lgtm_img)
        self.assertNotIn(":latest", lgtm_img)
        self.assertIn("==", si.PINNED_SCHEMATHESIS)
        self.assertIn("==", si.PINNED_ARAZZO_RUNNER)

        # 2) Absolute --compose-file outside repo root MUST be rejected
        _make_repo(self.root, "microservices", with_flow=True)
        outside_compose = Path(self._tmp.name) / "outside-compose.yaml"
        outside_compose.write_text("services:\n  accounts:\n    ports: ['8000:8000']\n", encoding="utf-8")
        with self.assertRaises(si.IntegrationError):
            si.run_integration(self.root, compose_file=str(outside_compose.resolve()), which={}.get)

        # 3) uvx commands use pinned versions and default safe schemathesis args
        seen_cmds: list[list[str]] = []

        def capture_uvx(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> si.CommandResult:
            seen_cmds.append(list(cmd))
            return si.CommandResult(0, json.dumps({"passed": True, "findings": []}), "")

        # Add an asyncapi service and a grpc API to catalog
        service_scaffold.scaffold_service(
            self.root, service_scaffold.ServiceSpec("events", "events", "py", topology="microservices")
        )
        ledger_dir = self.root / "services" / "ledger"
        (ledger_dir / "contracts").mkdir(parents=True, exist_ok=True)
        (ledger_dir / "contracts" / "ledger.proto").write_text('syntax = "proto3";\npackage ledger.v1;\n', encoding="utf-8")
        (ledger_dir / "README.md").write_text(
            "# ledger\n" + "".join(f"## {h}\nOk.\n" for h in ("Purpose", "Owns data", "Provides", "Consumes", "Invariants", "Failure modes", "Run/Test")),
            encoding="utf-8",
        )
        (ledger_dir / "catalog-info.yaml").write_text(
            "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: ledger}\n"
            "spec: {type: service, lifecycle: experimental, owner: platform-team, system: repo, providesApis: [ledger-grpc]}\n---\n"
            "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: ledger-grpc}\n"
            "spec: {type: grpc, lifecycle: experimental, owner: platform-team, system: repo, definition: {$text: ./contracts/ledger.proto}}\n",
            encoding="utf-8",
        )
        root_cat = self.root / "catalog-info.yaml"
        root_cat.write_text(
            root_cat.read_text(encoding="utf-8").replace(
                "  - ./services/events/catalog-info.yaml",
                "  - ./services/events/catalog-info.yaml\n  - ./services/ledger/catalog-info.yaml",
            ),
            encoding="utf-8",
        )
        uvx_tools = {"docker": "/usr/bin/docker", "uvx": "/usr/bin/uvx", "repo-guard": "/usr/bin/repo-guard"}
        rec = si.run_integration(
            self.root,
            options=si.IntegrationOptions(runner=capture_uvx, which=uvx_tools.get),
        )
        st_cmd = next(c for c in seen_cmds if si.PINNED_SCHEMATHESIS in c)
        ar_cmd = next(c for c in seen_cmds if si.PINNED_ARAZZO_RUNNER in c)
        self.assertIn("--max-examples", st_cmd)
        self.assertIn("50", st_cmd)
        self.assertIn("--workers", st_cmd)
        self.assertIn("2", st_cmd)
        self.assertIn("execute-workflow", ar_cmd)
        self.assertIn("--workflow-id", ar_cmd)
        self.assertIn("smoke-flow", ar_cmd)
        self.assertNotIn("run", ar_cmd)
        # AsyncAPI and gRPC APIs MUST appear explicitly in unverified_surfaces
        joined_uv = "\n".join(rec.unverified_surfaces).lower()
        self.assertEqual(rec.status, "UNVERIFIED")
        self.assertIn("asyncapi", joined_uv)
        self.assertIn("grpc", joined_uv)

    def test_auth_header_redaction_state_reset_order_feature_detection_and_pgroup_kill(self) -> None:
        from agent_os import service_integrate as si

        mono_root = Path(self._tmp.name) / "mono_hardened"
        mono_root.mkdir()
        _make_repo(mono_root, "modular-monolith", with_flow=True)

        # 1) Auth header env + custom schemathesis_args + state_reset_cmd between Arazzo and Schemathesis + feature detection
        exec_order: list[str] = []
        captured_cmds: list[list[str]] = []

        def ordered_runner(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> si.CommandResult:
            captured_cmds.append(list(cmd))
            if cmd[0].endswith("arazzo-cli"):
                exec_order.append("arazzo")
            elif cmd[0] == "reset-db":
                exec_order.append("state_reset")
            elif cmd[0].endswith("schemathesis"):
                exec_order.append("schemathesis")
            return si.CommandResult(0, json.dumps({"passed": True, "findings": []}), "")

        tools = {k: f"/usr/bin/{k}" for k in ("schemathesis", "arazzo-cli", "repo-guard")}
        secret_tok = "tok_secret_integration_999888777"
        with mock.patch.dict(os.environ, {"ACCOUNTS_API_TOKEN": secret_tok}):
            rec = si.run_integration(
                mono_root,
                health_url="http://127.0.0.1:8080/health",
                health_probe=lambda url, t: True,
                auth_header_env={"accounts": "ACCOUNTS_API_TOKEN"},
                schemathesis_args=("--max-examples", "25", "--workers", "1"),
                state_reset_cmd=["reset-db", "--clean"],
                detect_features=lambda binary, cwd: {"contracts_catalog": False, "test_tampering": True},
                runner=ordered_runner,
                which=tools.get,
            )
        self.assertEqual(exec_order, ["arazzo", "state_reset", "schemathesis"])
        st_raw = next(c for c in captured_cmds if c[0].endswith("schemathesis"))
        self.assertIn("-H", st_raw)
        self.assertIn(f"Authorization: Bearer {secret_tok}", st_raw)
        self.assertIn("25", st_raw)
        # Receipt stage command MUST redact the secret token
        st_stage = next(s for s in rec.stages if s.name == "schemathesis")
        self.assertNotIn(secret_tok, " ".join(st_stage.command))
        # Feature detection skipped `contracts --catalog` and recorded unverified surface
        self.assertFalse(any("contracts" in c for c in captured_cmds))
        self.assertTrue(any("contracts --catalog" in u for u in rec.unverified_surfaces))

        # 2) Real process-group teardown kills BOTH parent and grandchild processes (no orphans!)
        child_pid_file = Path(self._tmp.name) / "grandchild.pid"
        parent_code = (
            "import subprocess, sys, time\n"
            f"child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"open({str(child_pid_file)!r}, 'w').write(str(child.pid))\n"
            "time.sleep(60)\n"
        )

        def wait_for_pid(_url: str, _t: float) -> bool:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if child_pid_file.is_file() and child_pid_file.read_text(encoding="utf-8").strip().isdigit():
                    return True
                time.sleep(0.05)
            return False

        import time
        pg_rec = si.run_integration(
            mono_root,
            inprocess_cmd=[sys.executable, "-c", parent_code],
            health_url="http://127.0.0.1:19995/health",
            health_probe=wait_for_pid,
            runner=lambda *a: si.CommandResult(0, json.dumps({"passed": True, "findings": []}), ""),
            which={"repo-guard": "/usr/bin/repo-guard"}.get,
        )
        self.assertEqual(pg_rec.teardown.status, "passed")
        child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
        # Verify grandchild process is no longer alive (ESRCH or Linux zombie awaiting init reap)
        alive = True
        for _ in range(20):
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            stat_path = Path(f"/proc/{child_pid}/stat")
            if stat_path.is_file():
                try:
                    stat_txt = stat_path.read_text(encoding="utf-8", errors="ignore")
                    if ") Z " in stat_txt:
                        alive = False
                        break
                except OSError:
                    alive = False
                    break
            time.sleep(0.05)
        self.assertFalse(alive, f"grandchild PID {child_pid} leaked as orphan after teardown!")

    def test_arazzo_runner_preferred_over_uvx_emits_execute_workflow_and_flags_empty_flows(self) -> None:
        import shutil
        from agent_os import service_integrate as si, service_integrate_spec as spec

        _make_repo(self.root, "modular-monolith", with_flow=False)
        flows = self.root / "flows"
        flows.mkdir(parents=True, exist_ok=True)
        multi = flows / "checkout.arazzo.yaml"
        multi.write_text(
            "arazzo: 1.1.0\ninfo:\n  title: Checkout\n  version: 0.1.0\nsourceDescriptions: []\n"
            "workflows:\n  - workflowId: wf-alpha\n    steps: []\n  - workflowId: wf-beta\n    steps: []\n",
            encoding="utf-8",
        )
        # 1) arazzo-runner on PATH is preferred over uvx and emits one execute-workflow command per workflowId
        both = {"arazzo-runner": "/usr/local/bin/arazzo-runner", "uvx": "/usr/bin/uvx"}
        st = spec.build_arazzo_spec(self.root, both.get)
        self.assertEqual(len(st.items), 2)
        self.assertEqual(st.items[0][1], ("/usr/local/bin/arazzo-runner", "execute-workflow", "--workflow-id", "wf-alpha", str(multi)))
        self.assertEqual(st.items[1][1], ("/usr/local/bin/arazzo-runner", "execute-workflow", "--workflow-id", "wf-beta", str(multi)))

        # 2) Flow without workflows/workflowId records clear unverified item instead of invalid `run`
        multi.unlink()
        (flows / "empty.arazzo.yaml").write_text("arazzo: 1.1.0\nworkflows: []\n", encoding="utf-8")
        ran_cmds: list[list[str]] = []
        rec = si.run_integration(
            self.root,
            health_url="http://127.0.0.1:8080/health",
            health_probe=lambda _u, _t: True,
            runner=lambda cmd, *a: (ran_cmds.append(list(cmd)), si.CommandResult(0, '{"passed": true}', ""))[1],
            which={"arazzo-runner": "/usr/local/bin/arazzo-runner", "repo-guard": "/usr/bin/repo-guard"}.get,
        )
        ar_stage = next(s for s in rec.stages if s.name == "arazzo")
        self.assertEqual((ar_stage.status, rec.status, rec.passed), ("unverified", "UNVERIFIED", False))
        self.assertTrue(any("workflow" in u.lower() for u in rec.unverified_surfaces))
        self.assertFalse(any("arazzo-runner" in c[0] for c in ran_cmds))

        # 3) Live arazzo-runner CLI syntax check when installed on PATH
        if live_bin := shutil.which("arazzo-runner"):
            help_proc = subprocess.run([live_bin, "execute-workflow", "--help"], capture_output=True, text=True, check=False)
            self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
            self.assertIn("--workflow-id", help_proc.stdout)


if __name__ == "__main__":
    unittest.main()
