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

    def test_compiler_renders_and_prunes_plugin_agents_and_wraps_validation_error(self) -> None:
        compile_providers.write_all(self.repo, targets=("plugin",))
        rendered = self.repo / "plugins" / "agent-os" / "agents" / "contract-retriever.md"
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


if __name__ == "__main__":
    unittest.main()
