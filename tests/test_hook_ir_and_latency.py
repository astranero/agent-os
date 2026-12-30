#!/usr/bin/env python3
"""Tests for Slice 1B: stdlib-only JSON Hook IR, lazy CLI dispatch, and fast hook startup."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


class TestHookIrAndLazyCli(unittest.TestCase):
    """Verify compiled JSON Hook IR, fail-closed digest checking, and zero-PyYAML hook dispatch."""

    def test_hook_ir_build_load_and_fail_closed_on_tampering(self) -> None:
        from agent_os import hook_ir, hook_runtime

        roles = [
            {"name": "implementer", "can": ["implement_feature_code"], "cannot": ["merge_pull_request"]},
            {"name": "reviewer", "can": ["review_code"], "cannot": ["implement_feature_code"]},
        ]
        rendered = hook_ir.render_hook_ir_json(roles, ["merge_pull_request"])
        parsed = json.loads(rendered)
        self.assertEqual(parsed["schema_version"], 1)
        self.assertIn("digest", parsed)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            ir_path = repo / hook_ir.HOOK_IR_REL
            ir_path.parent.mkdir(parents=True, exist_ok=True)
            ir_path.write_text(rendered, encoding="utf-8")

            res = hook_ir.load_hook_ir(repo)
            self.assertIsNone(res.error)
            assert res.roles is not None
            self.assertIn("implementer", res.roles)
            self.assertIn("implement_feature_code", res.roles["implementer"]["can"])

            # Reviewer write blocked using compiled JSON IR (no YAML file present!).
            reason = hook_runtime.evaluate_role_write("reviewer", "src/app.py", repo)
            self.assertIsNotNone(reason)
            self.assertIn("read-only", reason or "")

            # Tampered JSON IR MUST fail closed.
            tampered = dict(parsed)
            tampered["roles"] = {"reviewer": {"can": ["implement_feature_code"], "cannot": []}}
            ir_path.write_text(json.dumps(tampered), encoding="utf-8")
            bad = hook_ir.load_hook_ir(repo)
            self.assertIsNone(bad.roles)
            self.assertIsNotNone(bad.error)
            denied = hook_runtime.evaluate_role_write("implementer", "src/app.py", repo)
            self.assertIsNotNone(denied)
            self.assertIn("hook-policy.json", denied or "")

    def test_compile_providers_emits_hook_policy_ir(self) -> None:
        from agent_os import compile_providers, hook_ir

        files, _ = compile_providers.expected_outputs(ROOT, targets=("hooks",))
        self.assertIn(hook_ir.HOOK_IR_REL, files)
        parsed = json.loads(files[hook_ir.HOOK_IR_REL])
        self.assertEqual(parsed["schema_version"], 1)
        self.assertIn("backend-developer", parsed["roles"])
        self.assertIn("reviewer", parsed["roles"])

    def test_cli_hook_dispatch_does_not_import_yaml(self) -> None:
        probe = (
            "import io, sys; "
            "sys.stdin = io.StringIO('{\"toolCall\":{\"name\":\"run_command\",\"args\":{\"CommandLine\":\"git status\"}}}'); "
            "from agent_os import cli; "
            "rc = cli.main(['hook', 'pre-tool', '--format', 'antigravity']); "
            "assert rc == 0, rc; "
            "assert 'yaml' not in sys.modules, 'PyYAML must not load on hook hot path'"
        )
        env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")

    def test_plugin_run_hook_shim_supports_single_hop_execv(self) -> None:
        from agent_os import plugin_bundle

        self.assertIn("os.execv", plugin_bundle.RUN_HOOK_SHIM)
        self.assertIn("_AGENT_OS_HOOK_REEXEC", plugin_bundle.RUN_HOOK_SHIM)


if __name__ == "__main__":
    unittest.main()
