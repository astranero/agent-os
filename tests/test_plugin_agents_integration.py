"""Integration tests for A4b: contract-retriever, compiler, harness adapter, and surface audit."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import audit_agent_surface, compile_providers, harness_adapters, plugin_agents  # noqa: E402


def _bad_agent_md(name: str, extra: str, tools: list[str]) -> str:
    tools_yaml = "\n".join(f"  - {t}" for t in tools)
    return (
        f"---\nname: {name}\ndescription: Test plugin agent manifest.\n"
        f"tools:\n{tools_yaml}\nmainAgent: true\nsubagent: true\ninheritMcp: false\n"
        f"{extra}---\n\n# {name}\n\nInstructions.\n"
    )


class PluginAgentsIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.repo = self.base / "repo"
        shutil.copytree(PROJECT_ROOT / ".ai", self.repo / ".ai")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_contract_retriever_source_manifest_meets_s1_and_readonly_spec(self) -> None:
        path = PROJECT_ROOT / ".ai" / "subagents" / "contract-retriever.md"
        self.assertTrue(path.is_file(), "missing .ai/subagents/contract-retriever.md")
        self.assertEqual(plugin_agents.validate_agent_file(path), [])
        text = path.read_text(encoding="utf-8")
        meta = yaml.safe_load(text.split("---\n", 2)[1])
        self.assertIs(meta["mainAgent"], True)
        self.assertIs(meta["subagent"], True)
        self.assertIs(meta["inheritMcp"], False)
        self.assertEqual(meta["commandExecutionPolicy"], "auto")
        self.assertEqual(set(meta["tools"]), {"read_file", "run_command", "finish"})
        for required_cue in ("agent-os catalog query", "repo-guard jit-context", "Gaps", "read-only"):
            self.assertIn(required_cue, text)

    def test_service_coder_and_verifier_manifests_meet_s1_and_isolation_invariants(self) -> None:
        coder_path = PROJECT_ROOT / ".ai" / "subagents" / "service-coder.md"
        verifier_path = PROJECT_ROOT / ".ai" / "subagents" / "service-verifier.md"
        self.assertTrue(coder_path.is_file(), "missing .ai/subagents/service-coder.md")
        self.assertTrue(verifier_path.is_file(), "missing .ai/subagents/service-verifier.md")
        self.assertEqual(plugin_agents.validate_agent_file(coder_path), [])
        self.assertEqual(plugin_agents.validate_agent_file(verifier_path), [])

        coder_text = coder_path.read_text(encoding="utf-8")
        coder_meta = yaml.safe_load(coder_text.split("---\n", 2)[1])
        self.assertIs(coder_meta["mainAgent"], True)
        self.assertIs(coder_meta["subagent"], True)
        self.assertIs(coder_meta["inheritMcp"], False)
        self.assertEqual(coder_meta["commandExecutionPolicy"], "off")
        self.assertEqual(set(coder_meta["tools"]), {"read_file", "write_file", "edit_file", "run_command", "finish"})
        for cue in ("TDD", "needs_human", "1.5K", "finish", "JSON"):
            self.assertIn(cue, coder_text)

        verifier_text = verifier_path.read_text(encoding="utf-8")
        verifier_meta = yaml.safe_load(verifier_text.split("---\n", 2)[1])
        self.assertIs(verifier_meta["mainAgent"], True)
        self.assertIs(verifier_meta["subagent"], True)
        self.assertIs(verifier_meta["inheritMcp"], False)
        self.assertNotIn("commandExecutionPolicy", verifier_meta)
        self.assertEqual(set(verifier_meta["tools"]), {"read_file", "finish"})
        self.assertNotIn("run_command", verifier_meta["tools"])
        for cue in ("read-only", "test_tampering", "verdict", "finish", "gate"):
            self.assertIn(cue, verifier_text)

    def test_compiler_renders_and_prunes_plugin_agents_and_wraps_validation_error(self) -> None:
        compile_providers.write_all(self.repo, targets=("plugin",))
        agents_dir = self.repo / "plugins" / "agent-os" / "agents"
        rendered = agents_dir / "contract-retriever.md"
        self.assertEqual(
            sorted(p.name for p in agents_dir.glob("*.md")),
            ["contract-retriever.md", "service-coder.md", "service-verifier.md"],
        )
        self.assertTrue(rendered.is_file())
        self.assertEqual(compile_providers.find_drift(self.repo, targets=("plugin",)), [])

        orphan = rendered.parent / "obsolete-agent.md"
        orphan.write_text("# stale\n", encoding="utf-8")
        drift = dict(compile_providers.find_drift(self.repo, targets=("plugin",)))
        self.assertIn("plugins/agent-os/agents/obsolete-agent.md", drift)

        compile_providers.write_all(self.repo, targets=("plugin",))
        self.assertFalse(orphan.exists())
        self.assertEqual(compile_providers.find_drift(self.repo, targets=("plugin",)), [])

        (self.repo / ".ai" / "subagents" / "broken.md").write_text(
            _bad_agent_md("broken", "excludeDefaultComponents: true\n", ["read_file", "finish"]),
            encoding="utf-8",
        )
        with self.assertRaises(compile_providers.CompilationError):
            compile_providers.expected_outputs(self.repo, targets=("plugin",))

    def test_harness_adapter_syncs_plugin_agents_and_prunes_orphans(self) -> None:
        bundle = harness_adapters.build_user_bundle(self.repo / ".ai")
        self.assertIn("agents/contract-retriever.md", bundle.plugin_files)

        home = self.base / "home"
        plugin_root = home / ".gemini" / "config" / "plugins" / "agent-os"
        orphan = plugin_root / "agents" / "legacy.md"
        orphan.parent.mkdir(parents=True)
        orphan.write_text("# old\n", encoding="utf-8")

        dry = harness_adapters.get_adapter("antigravity").install_user(home, dry_run=True, bundle=bundle)
        self.assertTrue(orphan.exists())
        self.assertTrue(any(a["action"] == "prune" and a["path"].endswith("legacy.md") for a in dry["actions"]))

        harness_adapters.get_adapter("antigravity").install_user(home, dry_run=False, bundle=bundle)
        self.assertTrue((plugin_root / "agents" / "contract-retriever.md").is_file())
        self.assertFalse(orphan.exists())

    def test_surface_auditor_scans_and_flags_unsafe_plugin_agents(self) -> None:
        compile_providers.write_all(self.repo, targets=("plugin",))
        clean = audit_agent_surface.audit_repository(self.repo)
        self.assertEqual(clean["status"], "PASS", clean["findings"])

        agents_dir = self.repo / "plugins" / "other-plugin" / "agents"
        agents_dir.mkdir(parents=True)
        (agents_dir / "unsafe-writer.md").write_text(
            _bad_agent_md("unsafe-writer", "commandExecutionPolicy: auto\n", ["read_file", "write_file", "finish"]),
            encoding="utf-8",
        )
        (agents_dir / "legacy-tools.md").write_text(
            _bad_agent_md("legacy-tools", "excludeDefaultComponents: true\n", ["read_file", "grep_search", "finish"]),
            encoding="utf-8",
        )
        report = audit_agent_surface.audit_repository(self.repo)
        self.assertEqual(report["status"], "FAIL")
        msgs = "\n".join(f["message"] for f in report["findings"] if f["category"] == "agent-compliance")
        self.assertIn("commandExecutionPolicy 'auto'", msgs)
        self.assertIn("deprecated tool 'grep_search'", msgs)
        self.assertIn("excludeDefaultComponents: true", msgs)

        # Plugin-directory audit (used by `agent-os doctor`) also validates `agents/*.md`
        plug = self.base / "standalone-plugin"
        (plug / "agents").mkdir(parents=True)
        (plug / "plugin.json").write_text(json.dumps({"name": "standalone", "version": "0.1.0"}) + "\n", encoding="utf-8")
        (plug / "agents" / "bad.md").write_text(
            _bad_agent_md("bad", "commandExecutionPolicy: auto\n", ["read_file", "edit_file", "finish"]),
            encoding="utf-8",
        )
        dir_report = audit_agent_surface.audit_surface_directory(plug)
        self.assertEqual(dir_report["status"], "FAIL")
        self.assertTrue(any(f["category"] == "agent-compliance" for f in dir_report["findings"]))

    def test_surface_auditor_allows_safe_third_party_plugin_and_rejects_corrupt_utf8_agents(self) -> None:
        compile_providers.write_all(self.repo, targets=("plugin",))
        watchdog_dir = self.repo / "plugins" / "subagent-watchdog"
        (watchdog_dir / "agents").mkdir(parents=True)
        (watchdog_dir / "plugin.json").write_text(
            json.dumps({"name": "subagent-watchdog", "version": "0.1.0"}) + "\n", encoding="utf-8"
        )
        (watchdog_dir / "agents" / "subagent-watchdog.md").write_text(
            "---\nname: subagent-watchdog\ndescription: Read-only watchdog.\n"
            "tools:\n  - read_file\n  - run_command\n  - schedule\n  - manage_task\n"
            "mainAgent: false\nsubagent: true\ncommandExecutionPolicy: auto\n---\n\n# Watchdog\n",
            encoding="utf-8",
        )
        self.assertEqual(audit_agent_surface.audit_repository(self.repo)["status"], "PASS")
        self.assertEqual(audit_agent_surface.audit_surface_directory(watchdog_dir)["status"], "PASS")

        # Strict S1 checks still apply to standalone agent-os plugin root
        aos_plug = self.repo / "plugins" / "agent-os"
        (aos_plug / "agents" / "bad-s1.md").write_text(
            "---\nname: bad-s1\ndescription: Missing inheritMcp false.\n"
            "tools:\n  - read_file\n  - finish\nmainAgent: false\nsubagent: true\ninheritMcp: true\n---\n\n# Bad\n",
            encoding="utf-8",
        )
        aos_rep = audit_agent_surface.audit_surface_directory(aos_plug)
        self.assertEqual(aos_rep["status"], "FAIL")
        self.assertIn("inheritMcp", "\n".join(f["message"] for f in aos_rep["findings"]))
        (aos_plug / "agents" / "bad-s1.md").unlink()

        # Non-UTF-8 corrupt agent file must NOT silently pass audit or crash compiler with raw UnicodeDecodeError
        corrupt = self.repo / "plugins" / "agent-os" / "agents" / "corrupt.md"
        corrupt.write_bytes(b"\xff\xfe\x00invalid-utf8")
        corrupt_rep = audit_agent_surface.audit_repository(self.repo)
        self.assertEqual(corrupt_rep["status"], "FAIL")
        self.assertTrue(any(f["category"] == "agent-compliance" and f["path"].endswith("corrupt.md") for f in corrupt_rep["findings"]))

        (self.repo / ".ai" / "subagents" / "corrupt.md").write_bytes(b"\xff\xfe\x00invalid-utf8")
        with self.assertRaises(compile_providers.CompilationError):
            compile_providers.expected_outputs(self.repo, targets=("plugin",))

    def test_default_bundled_user_bundle_ships_agent_and_prune_skips_directories(self) -> None:
        default_bundle = harness_adapters.build_user_bundle()
        for agent_rel in ("agents/contract-retriever.md", "agents/service-coder.md", "agents/service-verifier.md"):
            self.assertIn(agent_rel, default_bundle.plugin_files)

        home = self.base / "home-dir-edge"
        stray_dir = home / ".gemini" / "config" / "plugins" / "agent-os" / "agents" / "stray.md"
        stray_dir.mkdir(parents=True)
        harness_adapters.get_adapter("antigravity").install_user(home, dry_run=False, bundle=default_bundle)
        self.assertTrue(stray_dir.is_dir())
        self.assertTrue((stray_dir.parent / "contract-retriever.md").is_file())


if __name__ == "__main__":
    unittest.main()
