"""Behavior tests for the multi-provider compiler (`tools/compile_providers.py`)."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import compile_providers as compiler  # noqa: E402
import validate_constitution as constitution  # noqa: E402

COMPILER_SCRIPT = PROJECT_ROOT / "tools" / "compile_providers.py"


class ProviderCompilerTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name) / "repo"
        shutil.copytree(PROJECT_ROOT / ".ai", self.root / ".ai")

    def tearDown(self):
        self.temporary_directory.cleanup()

    def test_compiles_all_five_targets_cleanly_and_passes_drift_check(self):
        written = compiler.write_all(self.root)
        self.assertGreaterEqual(len(written), 24)
        self.assertEqual(compiler.find_drift(self.root), [])

        agents_md = (self.root / "AGENTS.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(agents_md.splitlines()), compiler.AGENTS_MD_MAX_LINES)
        self.assertLess(len(agents_md.encode("utf-8")), compiler.AGENTS_MD_MAX_BYTES)
        self.assertNotIn("TODO", agents_md)
        self.assertIn("agent-os compile --check", agents_md)
        self.assertNotIn("tools/verify_harness.py", agents_md)
        self.assertNotIn("--no-repo-guard", agents_md)

        # Vendored-tools repo emits tools/compile_providers.py --check
        (self.root / "tools").mkdir(parents=True, exist_ok=True)
        (self.root / "tools" / "verify_harness.py").write_text("# shim\n", encoding="utf-8")
        (self.root / "tools" / "compile_providers.py").write_text("# shim\n", encoding="utf-8")
        compiler.write_all(self.root, targets=("agents-md",))
        vendored_agents = (self.root / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("tools/compile_providers.py --check", vendored_agents)

        claude_md = self.root / "CLAUDE.md"
        self.assertTrue(claude_md.is_symlink())
        self.assertEqual(os.readlink(claude_md), "AGENTS.md")

    def test_compiled_skills_have_strict_yaml_and_matching_folder_names(self):
        compiler.write_all(self.root, targets=("skills",))
        skill_files = sorted((self.root / ".agents" / "skills").glob("*/SKILL.md"))
        self.assertEqual(len(skill_files), 16)
        for skill_path in skill_files:
            with self.subTest(skill=skill_path.parent.name):
                text = skill_path.read_text(encoding="utf-8")
                self.assertTrue(text.startswith("---\n"))
                meta = yaml.safe_load(text.split("---\n", 2)[1])
                self.assertEqual(meta["name"], skill_path.parent.name)
                desc = " ".join(str(meta["description"]).split())
                self.assertGreaterEqual(len(desc), 200)
                self.assertLessEqual(len(desc), 350)
                self.assertLess(len(text.splitlines()), compiler.SKILL_MAX_LINES)
                self.assertLess(len(text.encode("utf-8")), compiler.SKILL_MAX_BYTES)

    def test_compiled_hooks_json_follows_antigravity_camel_case_schema(self):
        # Thin-mode repo (no vendored tools/hook_runtime.py) invokes `agent-os hook`
        compiler.write_all(self.root, targets=("hooks",))
        thin_hooks = json.loads((self.root / ".agents" / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("agent-os-guardrails", thin_hooks)
        thin_spec = thin_hooks["agent-os-guardrails"]
        self.assertEqual(set(thin_spec.keys()), {"PreToolUse", "PostToolUse", "PreInvocation", "Stop"})
        for grouped_event in ("PreToolUse", "PostToolUse"):
            self.assertIn("matcher", thin_spec[grouped_event][0])
            self.assertIn("agent-os hook", thin_spec[grouped_event][0]["hooks"][0]["command"])
        for flat_event in ("PreInvocation", "Stop"):
            self.assertIn("agent-os hook", thin_spec[flat_event][0]["command"])

        # Vendored-tools repo invokes `../tools/hook_runtime.py`
        (self.root / "tools").mkdir(parents=True, exist_ok=True)
        (self.root / "tools" / "hook_runtime.py").write_text("# shim\n", encoding="utf-8")
        compiler.write_all(self.root, targets=("hooks",))
        spec = json.loads((self.root / ".agents" / "hooks.json").read_text(encoding="utf-8"))["agent-os-guardrails"]
        for grouped_event in ("PreToolUse", "PostToolUse"):
            self.assertIn("hook_runtime.py", spec[grouped_event][0]["hooks"][0]["command"])
        for flat_event in ("PreInvocation", "Stop"):
            self.assertIn("hook_runtime.py", spec[flat_event][0]["command"])

    def test_compiled_github_agents_include_role_capabilities_and_never_grantables(self):
        compiler.write_all(self.root, targets=("github",))
        copilot_path = self.root / ".github" / "copilot-instructions.md"
        self.assertTrue(copilot_path.is_file())
        self.assertIn("agent-os verify", copilot_path.read_text(encoding="utf-8"))
        self.assertNotIn("validate_constitution.py", copilot_path.read_text(encoding="utf-8"))

        architect_text = (self.root / ".github" / "agents" / "architect.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("name: architect", architect_text)
        self.assertIn("`write_adr`", architect_text)
        self.assertIn("`implement_feature_code`", architect_text)
        for forbidden in constitution.NEVER_GRANTABLE_CAPABILITIES:
            self.assertIn(f"`{forbidden}`", architect_text)

    def test_compiled_cursor_rules_have_valid_frontmatter(self):
        compiler.write_all(self.root, targets=("cursor",))
        rules = sorted((self.root / ".cursor" / "rules").glob("*.mdc"))
        self.assertEqual(len(rules), 4)
        for rule_path in rules:
            with self.subTest(rule=rule_path.name):
                text = rule_path.read_text(encoding="utf-8")
                meta = yaml.safe_load(text.split("---\n", 2)[1])
                self.assertIn("description", meta)
                self.assertIn("alwaysApply", meta)

    def test_drift_check_detects_edits_broken_symlink_and_orphans(self):
        compiler.write_all(self.root)
        # 1. Hand-edit a generated file
        (self.root / "AGENTS.md").write_text("# Hand edited\n", encoding="utf-8")
        # 2. Replace CLAUDE.md symlink with a regular file
        (self.root / "CLAUDE.md").unlink()
        (self.root / "CLAUDE.md").write_text("regular file\n", encoding="utf-8")
        # 3. Plant an orphaned compiled agent file
        orphan = self.root / ".github" / "agents" / "obsolete.md"
        orphan.write_text("# Old\n", encoding="utf-8")

        drift = dict(compiler.find_drift(self.root))
        self.assertIn("AGENTS.md", drift)
        self.assertIn("--- a/AGENTS.md", drift["AGENTS.md"])
        self.assertIn("CLAUDE.md", drift)
        self.assertIn("expected symlink -> AGENTS.md", drift["CLAUDE.md"])
        self.assertIn(".github/agents/obsolete.md", drift)

        # Re-running write_all heals drift and deletes orphaned files
        compiler.write_all(self.root)
        self.assertFalse(orphan.exists())
        self.assertEqual(compiler.find_drift(self.root), [])

    def test_targets_subset_and_unknown_target_handling(self):
        compiler.write_all(self.root, targets=("hooks",))
        self.assertTrue((self.root / ".agents" / "hooks.json").is_file())
        self.assertFalse((self.root / "AGENTS.md").exists())
        self.assertEqual(compiler.find_drift(self.root, targets=("hooks",)), [])
        with self.assertRaises(compiler.CompilationError):
            compiler.parse_targets("hooks,invalid-target")


class RealRepositoryProviderTests(unittest.TestCase):
    def test_real_repository_has_zero_provider_drift_and_valid_plugin_manifest(self):
        completed = subprocess.run(
            [sys.executable, str(COMPILER_SCRIPT), "--check", "--root", str(PROJECT_ROOT)],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("OK:", completed.stdout)

        plugin_root = PROJECT_ROOT / "plugins" / "agent-os"
        plugin_manifest = json.loads(
            (plugin_root / "plugin.json").read_text(encoding="utf-8")
        )
        self.assertEqual(plugin_manifest["name"], "agent-os")
        self.assertEqual(plugin_manifest["version"], "0.4.0")
        self.assertEqual(plugin_manifest["logo"], "assets/logo.svg")
        self.assertTrue((plugin_root / "assets" / "logo.svg").is_file())
        self.assertTrue((plugin_root / "rules" / "AGENTS.md").is_file())
        self.assertTrue((plugin_root / "hooks.json").is_file())
        self.assertTrue((plugin_root / "hooks" / "run_hook.py").is_file())
        self.assertEqual(len(list((plugin_root / "skills").glob("*/SKILL.md"))), 16)
        self.assertEqual(len(list((plugin_root / "agents").glob("*.md"))), 3)


if __name__ == "__main__":
    unittest.main()
