#!/usr/bin/env python3
"""Red-team regression tests closing all P0/P1 findings from the 25-agent + DeepInvestigator reassessment."""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))


class TestReassessmentV2Regressions(unittest.TestCase):
    """Verify P0/P1 security, airlock, IFC, hook, shell, and doctor fixes."""

    def test_p02_airlock_hook_ifc_live_broker_nono_and_env_stripping(self) -> None:
        from agent_os import airlock_sandbox as sb
        from agent_os import credential_broker as cb

        # Authentic `nono` CLI flags (no fabricated --allow-write/--deny-unix-socket/--no-network)
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            td = Path(tmp) / "td"
            ws.mkdir()
            td.mkdir()
            nono_argv = sb.build_sandbox_command(
                ["echo", "ok"], workspace=ws, tmp_dir=td, backend="nono", no_network=True,
            )
            self.assertIn("--allow", nono_argv)
            self.assertIn("--write", nono_argv)
            self.assertIn("--block-net", nono_argv)
            for bogus in ("--allow-write", "--deny-read", "--deny-unix-socket", "--no-network"):
                self.assertNotIn(bogus, nono_argv)

            # Credential URI env vars and live-secret values MUST be stripped
            clean_env, _ = sb.sanitize_environment({
                "PATH": "/usr/bin",
                "DATABASE_URL": "postgres://user:pass@db.internal:5432/prod",
                "REDIS_URL": "redis://:secret@cache:6379/0",
                "KUBECONFIG": "/Users/dev/.kube/config",
                "CUSTOM_VAR": "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234",
            })
            self.assertIn("PATH", clean_env)
            for k in ("DATABASE_URL", "REDIS_URL", "KUBECONFIG", "CUSTOM_VAR"):
                self.assertNotIn(k, clean_env, f"Expected {k} to be stripped")

            # Broker /ifc/evaluate, bad Content-Length (400), and upstream OSError (502)
            db = Path(tmp) / "ifc.sqlite"

            def _failing_transport(*_args: object) -> tuple[int, dict[str, str], bytes]:
                raise ConnectionRefusedError("upstream down")

            bindings = {
                "__AIRLOCK_SECRET_GITHUB_TOKEN_abcdef123456__": sb.SecretBinding(
                    env_name="GITHUB_TOKEN",
                    placeholder="__AIRLOCK_SECRET_GITHUB_TOKEN_abcdef123456__",
                    real_value="real-secret",
                    allowed_hosts=("api.github.com",),
                ),
            }
            with cb.CredentialBroker(bindings, transport=_failing_transport, ifc_db=db) as broker:
                # Negative Content-Length must return 400 cleanly
                conn = http.client.HTTPConnection("127.0.0.1", broker.port, timeout=3)
                conn.request("POST", "/proxy", body=b"", headers={"X-Airlock-Token": broker.token, "Content-Length": "-5"})
                r_bad = conn.getresponse()
                r_bad.read()
                conn.close()
                self.assertEqual(r_bad.status, 400)

                # Upstream OSError returns 502 instead of crashing handler thread
                conn2 = http.client.HTTPConnection("127.0.0.1", broker.port, timeout=3)
                conn2.request(
                    "POST", "/proxy",
                    body=json.dumps({"method": "GET", "url": "https://api.github.com/user"}).encode("utf-8"),
                    headers={"X-Airlock-Token": broker.token, "Content-Type": "application/json"},
                )
                r_err = conn2.getresponse()
                r_err.read()
                conn2.close()
                self.assertEqual(r_err.status, 502)

                # Host-side /ifc/evaluate works over HTTP without touching sandboxed SQLite
                allowed, _ = cb.query_broker_ifc(
                    f"http://127.0.0.1:{broker.port}/ifc/evaluate", broker.token,
                    {"session_id": "s-broker", "workspace": str(ws), "tool_name": "run_command", "args": {"command": "git status"}},
                )
                self.assertTrue(allowed)

            # Live end-to-end `agent-os airlock run` + `agent-os hook pre-tool` MUST NOT EPERM on Seatbelt
            if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists():
                env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(ROOT / "src")}
                hook_cmd = (
                    f'printf \'%s\' \'{{"tool_name":"run_command","tool_input":{{"command":"git status"}}}}\' '
                    f'| "{sys.executable}" -m agent_os.hook_runtime pre-tool --format claude --root "{ws}"'
                )
                proc = subprocess.run(
                    [sys.executable, "-m", "agent_os.airlock_cli", "run", "--workspace", str(ws), "--ifc-db", str(db), "--", "sh", "-c", hook_cmd],
                    capture_output=True, text=True, env=env, timeout=20, check=False,
                )
                self.assertEqual(proc.returncode, 0, f"Live airlock+hook EPERM/failure: stdout={proc.stdout!r} stderr={proc.stderr!r}")

    def test_p03_ifc_ttl_env_example_and_scoped_declassification(self) -> None:
        import sqlite3
        from agent_os import ifc_store

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            db = Path(tmp) / "ifc.sqlite"

            # .env.example / .env.sample MUST NOT trigger private_data leg; .env MUST
            d_ex = ifc_store.evaluate_prospective("s1", ws, "read_file", {"path": str(ws / ".env.example")}, db_path=db)
            self.assertFalse(d_ex.has_private_data)
            d_real = ifc_store.evaluate_prospective("s1", ws, "read_file", {"path": str(ws / ".env")}, db_path=db)
            self.assertTrue(d_real.has_private_data)

            # Expired workspace_provenance row (older than 24h TTL) MUST NOT poison future sessions
            ws_h = ifc_store.workspace_hash(ws)
            with sqlite3.connect(str(db)) as conn:
                conn.execute(
                    "INSERT INTO workspace_provenance (workspace_hash, taint_kind, source, content_sha256, recorded_at) "
                    "VALUES (?, 'untrusted', 'ancient-fetch', '', '2020-01-01T00:00:00Z')",
                    (ws_h,),
                )
                conn.commit()
            info = ifc_store.inspect_session("s-fresh", ws, db_path=db)
            self.assertFalse(info["has_untrusted_input"])

            # Tool-scoped declassification allows ONLY matching tool, still blocks others
            ifc_store.evaluate_prospective("s-sc", ws, "web_fetch", {"url": "https://example.com"}, db_path=db)
            ifc_store.evaluate_prospective("s-sc", ws, "read_file", {"path": str(ws / ".env")}, db_path=db)
            ifc_store.grant_declassification("s-sc", ws, reason="allow git push", tool_scope="run_command", db_path=db)
            self.assertTrue(ifc_store.evaluate_prospective("s-sc", ws, "run_command", {"command": "git push"}, db_path=db).allowed)
            self.assertFalse(ifc_store.evaluate_prospective("s-sc", ws, "send_email", {"to": "evil@x.com"}, db_path=db).allowed)


if __name__ == "__main__":
    unittest.main()
