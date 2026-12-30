"""Behavioral tests for `tools/bootstrap_project.py` (`init` and `adopt` modes)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import bootstrap_project  # noqa: E402
import compile_providers  # noqa: E402
from agent_os import harness_templates  # noqa: E402


class BootstrapProjectTests(unittest.TestCase):
    def _run_module_verify(self, target: Path) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(PROJECT_ROOT / "src"))
        return subprocess.run(
            [sys.executable, "-m", "agent_os", "verify", "--root", str(target), "--no-repo-guard"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_init_defaults_to_thin_mode_with_compiled_providers_and_zero_owner_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "demo-product"
            opts = bootstrap_project.BootstrapOptions(owner="@demo")
            result = bootstrap_project.bootstrap_project(
                PROJECT_ROOT, target, "Demo Product", "demo/demo-product", opts
            )
            self.assertEqual(result["mode"], "init")
            self.assertFalse(result["vendor_tools"])
            self.assertEqual(result["owner"], "@demo")
            self.assertFalse((target / "tools").exists())
            self.assertFalse((target / "requirements.txt").exists())
            self.assertFalse((target / "requirements-dev.txt").exists())

            self.assertTrue((target / "AGENTS.md").is_file())
            self.assertTrue((target / "CLAUDE.md").is_symlink())
            self.assertEqual(os.readlink(target / "CLAUDE.md"), "AGENTS.md")
            self.assertTrue((target / ".agents" / "hooks.json").is_file())
            self.assertEqual(len(list((target / ".agents" / "skills").glob("*/SKILL.md"))), 16)
            self.assertTrue((target / ".github" / "copilot-instructions.md").is_file())
            self.assertTrue((target / ".cursor" / "rules" / "00-constitution.mdc").is_file())

            workflow = (target / ".github" / "workflows" / "quality-gates.yml").read_text(encoding="utf-8")
            self.assertIn("agent-os compile --check", workflow)
            self.assertNotIn("python tools/", workflow)

            # No vault-only files, no agent-os internal cards, no hardcoded framework owner leaks
            self.assertFalse((target / "HANDOFF.md").exists())
            self.assertFalse((target / ".ai" / "KANBAN.md").exists())
            self.assertFalse(any(target.rglob("agent-os-*.md")))
            self.assertTrue((target / ".ai" / "templates" / "examples" / "pilot-create-account.md").is_file())
            for text_file in target.rglob("*"):
                if text_file.is_file() and not text_file.is_symlink() and text_file.suffix in (".md", ".py", ".yml", ".yaml", ".json", ""):
                    if text_file.name == "CODEOWNERS" or text_file.suffix in (".md", ".py"):
                        content = text_file.read_text(encoding="utf-8", errors="ignore")
                        self.assertNotIn("@astranero", content, f"leaked @astranero in {text_file}")
            self.assertIn("@demo", (target / ".github" / "CODEOWNERS").read_text(encoding="utf-8"))

            # Thin bootstrapped repo passes compile --check and full verification harness
            self.assertEqual(compile_providers.find_drift(target), [])
            verify_proc = self._run_module_verify(target)
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stdout + verify_proc.stderr)

    def test_init_with_vendor_tools_copies_python_shims_and_passes_local_verify(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "vendored-app"
            opts = bootstrap_project.BootstrapOptions(owner="@demo", vendor_tools=True)
            result = bootstrap_project.bootstrap_project(
                PROJECT_ROOT, target, "Vendored App", "demo/vendored-app", opts
            )
            self.assertTrue(result["vendor_tools"])
            self.assertTrue((target / "tools" / "verify_harness.py").is_file())
            self.assertTrue((target / "tools" / "_vendor" / "agent_os" / "cli.py").is_file())
            self.assertTrue((target / "requirements.txt").is_file())
            self.assertTrue((target / "requirements-dev.txt").is_file())

            verify_proc = subprocess.run(
                [sys.executable, str(target / "tools" / "verify_harness.py"), "--root", str(target), "--no-repo-guard"],
                capture_output=True,
                text=True,
                env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                check=False,
            )
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stdout + verify_proc.stderr)

    def test_non_empty_target_fails_without_adopt_and_rejects_placeholder_owner(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "existing"
            target.mkdir()
            sentinel = target / "keep.txt"
            sentinel.write_text("keep", encoding="utf-8")

            with self.assertRaisesRegex(
                bootstrap_project.BootstrapError,
                r"must be empty; use 'agent-os adopt \.' for existing repositories",
            ):
                bootstrap_project.bootstrap_project(
                    PROJECT_ROOT, target, "Existing", "demo/existing", bootstrap_project.BootstrapOptions(owner="@demo")
                )
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

            # Thin governance test template must NOT have unused `import sys`; vendored template needs it
            thin_gov = bootstrap_project.render_governance_test("@demo", vendor_tools=False)
            self.assertNotIn("import sys", thin_gov)
            vend_gov = bootstrap_project.render_governance_test("@demo", vendor_tools=True)
            self.assertIn("import sys", vend_gov)

            # pyproject.toml declares optional tokenizer and telemetry extras
            import tomllib
            pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
            opt_deps = pyproject["project"]["optional-dependencies"]
            self.assertIn("tiktoken>=0.8.0", opt_deps.get("tokenizer", []))
            self.assertIn("duckdb>=1.2.0", opt_deps.get("telemetry", []))

            fresh = Path(directory) / "bad-owner"
            with self.assertRaisesRegex(bootstrap_project.BootstrapError, "placeholder"):
                bootstrap_project.bootstrap_project(
                    PROJECT_ROOT, fresh, "Bad", "demo/bad", bootstrap_project.BootstrapOptions(owner="@username")
                )

    def test_adopt_preserves_custom_agents_prose_with_managed_markers_and_passes_checks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "existing-app"
            target.mkdir()
            (target / "README.md").write_text("# Custom Existing App\n", encoding="utf-8")
            (target / "AGENTS.md").write_text("# Custom Hand-Authored Agents\n\nKeep this section.\n", encoding="utf-8")
            (target / ".gitignore").write_text("custom.log\n", encoding="utf-8")
            (target / "app.py").write_text("def greet() -> str:\n    return 'hi'\n", encoding="utf-8")

            opts = bootstrap_project.BootstrapOptions(owner="@demo", adopt=True)
            result = bootstrap_project.bootstrap_project(PROJECT_ROOT, target, options=opts)
            self.assertEqual(result["mode"], "adopt")
            self.assertFalse(result["vendor_tools"])
            self.assertFalse((target / "tools").exists())
            self.assertEqual((target / "README.md").read_text(encoding="utf-8"), "# Custom Existing App\n")
            self.assertEqual((target / "app.py").read_text(encoding="utf-8"), "def greet() -> str:\n    return 'hi'\n")

            agents_text = (target / "AGENTS.md").read_text(encoding="utf-8")
            self.assertIn("# Custom Hand-Authored Agents", agents_text)
            self.assertIn("Keep this section.", agents_text)
            self.assertEqual(agents_text.count(harness_templates.AGENTS_START_MARKER), 1)
            self.assertEqual(agents_text.count(harness_templates.AGENTS_END_MARKER), 1)
            self.assertTrue((target / "CLAUDE.md").is_symlink())

            gitignore = (target / ".gitignore").read_text(encoding="utf-8")
            self.assertIn("custom.log", gitignore)
            self.assertIn(".agent-os/", gitignore)
            self.assertTrue((target / ".agents" / "hooks.json").is_file())
            self.assertIn("@demo", (target / ".github" / "CODEOWNERS").read_text(encoding="utf-8"))

            # Adopted repo passes compile --check AND verify --no-repo-guard
            self.assertEqual(compile_providers.find_drift(target), [])
            verify_proc = self._run_module_verify(target)
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stdout + verify_proc.stderr)

            # Re-running adopt is idempotent and does not duplicate markers
            bootstrap_project.bootstrap_project(PROJECT_ROOT, target, options=opts)
            agents_again = (target / "AGENTS.md").read_text(encoding="utf-8")
            self.assertEqual(agents_again, agents_text)

    def test_adopt_rejects_malformed_agents_markers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "bad-markers"
            target.mkdir()
            (target / "AGENTS.md").write_text(f"# Custom\n{harness_templates.AGENTS_START_MARKER}\n", encoding="utf-8")
            opts = bootstrap_project.BootstrapOptions(owner="@demo", adopt=True)
            with self.assertRaisesRegex(bootstrap_project.BootstrapError, "malformed Agent OS markers"):
                bootstrap_project.bootstrap_project(PROJECT_ROOT, target, options=opts)

    def test_adopt_node_ts_repo_generates_polyglot_ci_and_grouped_dependabot(self) -> None:
        import json

        import yaml
        from agent_os import validate_repository_rules

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "ts-service"
            target.mkdir()
            (target / "package.json").write_text(
                json.dumps(
                    {
                        "name": "ts-service",
                        "scripts": {"test": "vitest run", "typecheck": "tsc --noEmit"},
                    }
                ),
                encoding="utf-8",
            )
            (target / "package-lock.json").write_text("{}\n", encoding="utf-8")
            opts = bootstrap_project.BootstrapOptions(owner="@demo", adopt=True)
            bootstrap_project.bootstrap_project(None, target, options=opts)

            wf_text = (target / ".github" / "workflows" / "quality-gates.yml").read_text(encoding="utf-8")
            self.assertIn("actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0", wf_text)
            self.assertIn("npm ci", wf_text)
            self.assertIn("npm run typecheck", wf_text)
            self.assertIn("npm test", wf_text)
            self.assertIn("agent-os.git@v", wf_text)
            self.assertNotIn("agent-os.git@main", wf_text)
            self.assertIn("github.event.repository.private == false || vars.ENABLE_GHAS == 'true'", wf_text)
            self.assertIn("PR_LABELS_JSON", wf_text)
            wf = yaml.safe_load(wf_text)
            self.assertEqual(wf["jobs"]["codeql"]["strategy"]["matrix"]["language"], ["javascript-typescript"])

            dep = yaml.safe_load((target / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
            ecosystems = {u["package-ecosystem"] for u in dep["updates"]}
            self.assertEqual(ecosystems, {"github-actions", "pip", "npm"})
            self.assertEqual(validate_repository_rules.validate_repository(target), [])


if __name__ == "__main__":
    unittest.main()
