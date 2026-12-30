"""Behavioral tests for polyglot, private-repo-safe GitHub Actions CI generation."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import ci_workflows, validate_repository_rules  # noqa: E402

PINNED_ACTION_RE = re.compile(
    r"uses:\s+[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@[0-9a-f]{40}\s+#\s+v[0-9]+"
)
GHAS_GUARD = "github.event.repository.private == false || vars.ENABLE_GHAS == 'true'"


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _assert_all_actions_pinned_and_safe(case: unittest.TestCase, workflow_text: str) -> dict:
    parsed = yaml.safe_load(workflow_text)
    case.assertIsInstance(parsed, dict)
    action_lines = [line.strip() for line in workflow_text.splitlines() if "uses:" in line]
    case.assertTrue(action_lines, "workflow must declare pinned GitHub Actions")
    for line in action_lines:
        case.assertRegex(line, PINNED_ACTION_RE)
    for job in parsed["jobs"].values():
        for step in job.get("steps", []):
            if "run" in step:
                case.assertNotIn("${{ github.event", step["run"])
                case.assertNotIn("${{ github.head_ref", step["run"])
    return parsed


class DetectStackTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_empty_repo_defaults_safely(self) -> None:
        stack = ci_workflows.detect_repo_ci_stack(self.root)
        self.assertFalse(stack.has_python)
        self.assertFalse(stack.has_node)
        self.assertFalse(stack.has_go)
        self.assertFalse(stack.has_rust)
        self.assertFalse(stack.has_catalog)
        self.assertFalse(stack.has_ai)
        self.assertEqual(stack.codeql_languages, ("python",))

    def test_detects_node_lockfile_scripts_and_ignores_npm_init_placeholder(self) -> None:
        _write(
            self.root,
            "package.json",
            json.dumps(
                {
                    "name": "web-app",
                    "scripts": {
                        "test": "vitest run",
                        "typecheck": "tsc --noEmit",
                    },
                }
            ),
        )
        _write(self.root, "package-lock.json", "{}\n")
        stack = ci_workflows.detect_repo_ci_stack(self.root)
        self.assertTrue(stack.has_node)
        self.assertTrue(stack.has_node_lockfile)
        self.assertTrue(stack.node_has_test)
        self.assertEqual(stack.node_typecheck_script, "typecheck")
        self.assertEqual(stack.codeql_languages, ("javascript-typescript",))

        placeholder_dir = self.root / "placeholder"
        _write(
            placeholder_dir,
            "package.json",
            json.dumps(
                {
                    "name": "fresh-pkg",
                    "scripts": {"test": 'echo "Error: no test specified" && exit 1'},
                }
            ),
        )
        p_stack = ci_workflows.detect_repo_ci_stack(placeholder_dir)
        self.assertTrue(p_stack.has_node)
        self.assertFalse(p_stack.has_node_lockfile)
        self.assertFalse(p_stack.node_has_test)
        self.assertIsNone(p_stack.node_typecheck_script)

    def test_detects_polyglot_python_pytest_node_go_rust_and_catalog(self) -> None:
        _write(
            self.root,
            "pyproject.toml",
            "[project]\nname = 'poly'\n[tool.pytest.ini_options]\ntestpaths = ['tests']\n",
        )
        _write(self.root, "package.json", json.dumps({"scripts": {"test": "node --test"}}))
        _write(self.root, "go.mod", "module example.com/poly\n\ngo 1.23\n")
        _write(self.root, "Cargo.toml", "[package]\nname = 'poly'\nversion = '0.1.0'\n")
        _write(self.root, "catalog-info.yaml", "apiVersion: backstage.io/v1alpha1\nkind: System\n")
        stack = ci_workflows.detect_repo_ci_stack(self.root)
        self.assertTrue(stack.has_python)
        self.assertTrue(stack.has_pytest)
        self.assertTrue(stack.pyproject_installable)
        self.assertTrue(stack.has_node)
        self.assertTrue(stack.has_go)
        self.assertTrue(stack.has_rust)
        self.assertTrue(stack.has_catalog)
        self.assertEqual(stack.codeql_languages, ("python", "javascript-typescript", "go"))

    def test_malformed_package_json_does_not_crash_detection(self) -> None:
        _write(self.root, "package.json", "{not valid json")
        stack = ci_workflows.detect_repo_ci_stack(self.root)
        self.assertTrue(stack.has_node)
        self.assertFalse(stack.node_has_test)


class RenderWorkflowsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_thin_workflow_has_tag_to_main_fallback_pr_waivers_and_private_repo_guards(self) -> None:
        _write(
            self.root,
            "package.json",
            json.dumps({"scripts": {"test": "npm --version", "typecheck": "tsc --noEmit"}}),
        )
        _write(self.root, "package-lock.json", "{}\n")
        stack = ci_workflows.detect_repo_ci_stack(self.root)
        workflow_text = ci_workflows.render_thin_quality_gates_workflow("0.5.0", stack)
        parsed = _assert_all_actions_pinned_and_safe(self, workflow_text)

        triggers = parsed.get("on", parsed.get(True))
        self.assertIn("push", triggers)
        self.assertNotIn("branches", triggers["push"] or {})
        self.assertIn("workflow_dispatch", triggers)
        self.assertIn("labeled", triggers["pull_request"]["types"])
        self.assertEqual(
            {job["name"] for job in parsed["jobs"].values()},
            {
                "Tests, constitution, and template drift",
                "Pull request and linked card",
                "Dependency review",
                "CodeQL",
            },
        )
        # Pinned release tag (NO mutable @main fallback!)
        self.assertIn("agent-os.git@v0.5.0", workflow_text)
        self.assertNotIn("agent-os.git@main", workflow_text)
        # Node-24 pinned setup-node + npm ci + typecheck + test + CodeQL javascript-typescript
        self.assertIn("actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0", workflow_text)
        self.assertIn("npm ci", workflow_text)
        self.assertIn("npm run typecheck", workflow_text)
        self.assertIn("npm test", workflow_text)
        self.assertEqual(parsed["jobs"]["codeql"]["strategy"]["matrix"]["language"], ["javascript-typescript"])

        # Private-repo GHAS guards on GHAS-only actions + OSS fallback steps on private repos
        for job_key in ("dependency-review", "codeql"):
            ghas_steps = [
                s for s in parsed["jobs"][job_key]["steps"]
                if "uses" in s and ("dependency-review-action" in s["uses"] or "codeql-action" in s["uses"])
            ]
            self.assertTrue(ghas_steps)
            for step in ghas_steps:
                self.assertEqual(step.get("if"), GHAS_GUARD)
        dep_steps_text = json.dumps(parsed["jobs"]["dependency-review"]["steps"])
        self.assertIn("npm audit", dep_steps_text)
        codeql_steps_text = json.dumps(parsed["jobs"]["codeql"]["steps"])
        self.assertIn("gitleaks", codeql_steps_text)

        # PR waiver labels forwarded via env
        pr_steps = parsed["jobs"]["pull-request-gate"]["steps"]
        check_step = next(s for s in pr_steps if "agent-os pr check" in s.get("run", ""))
        self.assertEqual(
            check_step["env"]["PR_LABELS_JSON"],
            "${{ toJSON(github.event.pull_request.labels.*.name) }}",
        )
        self.assertIn("--label", check_step["run"])

    def test_standalone_ci_tailors_to_polyglot_stack_and_catalog(self) -> None:
        _write(self.root, "package.json", json.dumps({"scripts": {"test": "vitest run"}}))
        _write(self.root, "go.mod", "module example.com/svc\n")
        _write(self.root, "Cargo.toml", "[package]\nname='svc'\n")
        _write(self.root, "catalog-info.yaml", "kind: System\n")
        stack = ci_workflows.detect_repo_ci_stack(self.root)
        workflow_text = ci_workflows.render_standalone_ci_workflow(stack, version="0.5.0")
        parsed = _assert_all_actions_pinned_and_safe(self, workflow_text)

        self.assertEqual(parsed["name"], "CI")
        triggers = parsed.get("on", parsed.get(True))
        self.assertIn("push", triggers)
        self.assertIn("pull_request", triggers)
        self.assertIn("workflow_dispatch", triggers)
        self.assertNotIn("validate_constitution", workflow_text)
        self.assertIn("npm install", workflow_text)
        self.assertNotIn("cache: npm", workflow_text)
        self.assertIn("npm test", workflow_text)
        self.assertIn("go test ./...", workflow_text)
        self.assertIn("cargo test", workflow_text)
        self.assertIn("agent-os catalog validate --fit", workflow_text)
        self.assertEqual(
            parsed["jobs"]["codeql"]["strategy"]["matrix"]["language"],
            ["javascript-typescript", "go"],
        )

    def test_standalone_empty_repo_renders_safe_green_workflow(self) -> None:
        stack = ci_workflows.detect_repo_ci_stack(self.root)
        workflow_text = ci_workflows.render_standalone_ci_workflow(stack, version="0.5.0")
        parsed = _assert_all_actions_pinned_and_safe(self, workflow_text)
        self.assertIn("checks", parsed["jobs"])
        self.assertIn("No stack test runner detected", workflow_text)

    def test_services_subdirs_pnpm_yarn_bun_rust_only_and_no_floating_pytest(self) -> None:
        # 1) Polyglot services/* scanning (Python pytest with dev deps, pnpm Node, Go, Rust)
        _write(
            self.root,
            "services/billing/pyproject.toml",
            "[project]\nname = 'billing'\n[project.optional-dependencies]\ndev = ['pytest==8.3.5']\n[tool.pytest.ini_options]\n",
        )
        _write(
            self.root,
            "services/web/package.json",
            json.dumps({"name": "web", "scripts": {"test": "vitest run", "typecheck": "tsc --noEmit"}}),
        )
        _write(self.root, "services/web/pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
        _write(self.root, "services/edge/go.mod", "module example.com/edge\n\ngo 1.23\n")
        _write(self.root, "services/engine/Cargo.toml", "[package]\nname = 'engine'\nversion = '0.1.0'\n")
        stack = ci_workflows.detect_repo_ci_stack(self.root)
        self.assertEqual([s.name for s in stack.services], ["billing", "edge", "engine", "web"])
        self.assertEqual(stack.codeql_languages, ("python", "javascript-typescript", "go"))
        wf = ci_workflows.render_standalone_ci_workflow(stack, version="0.5.0")
        parsed = _assert_all_actions_pinned_and_safe(self, wf)
        self.assertIn("working-directory: services/billing", wf)
        self.assertIn(".[dev]", wf)
        self.assertNotIn("pip install --no-cache-dir pytest", wf)
        self.assertIn("working-directory: services/web", wf)
        self.assertIn("pnpm install --frozen-lockfile", wf)
        self.assertIn("pnpm run typecheck", wf)
        self.assertIn("pnpm test", wf)
        self.assertIn("working-directory: services/edge", wf)
        self.assertIn("working-directory: services/engine", wf)
        self.assertIn("pip-audit", json.dumps(parsed["jobs"]["dependency-review"]["steps"]))

        # 2) yarn.lock and bun.lock detection
        yarn_dir = self.root / "yarn-app"
        _write(yarn_dir, "package.json", json.dumps({"scripts": {"test": "jest"}}))
        _write(yarn_dir, "yarn.lock", "# yarn lockfile v1\n")
        y_stack = ci_workflows.detect_repo_ci_stack(yarn_dir)
        self.assertEqual(y_stack.node_pkg_manager, "yarn")
        self.assertTrue(y_stack.has_node_lockfile)
        self.assertIn("yarn install", ci_workflows.render_standalone_ci_workflow(y_stack))

        bun_dir = self.root / "bun-app"
        _write(bun_dir, "package.json", json.dumps({"scripts": {"test": "bun test"}}))
        _write(bun_dir, "bun.lock", "{}\n")
        b_stack = ci_workflows.detect_repo_ci_stack(bun_dir)
        self.assertEqual(b_stack.node_pkg_manager, "bun")
        self.assertTrue(b_stack.has_node_lockfile)
        self.assertIn("bun install --frozen-lockfile", ci_workflows.render_standalone_ci_workflow(b_stack))

        # 3) Rust-only repo MUST NOT default CodeQL to ("python",)
        rust_dir = self.root / "rust-only"
        _write(rust_dir, "Cargo.toml", "[package]\nname = 'r'\nversion = '0.1.0'\n")
        r_stack = ci_workflows.detect_repo_ci_stack(rust_dir)
        self.assertEqual(r_stack.codeql_languages, ())
        r_wf = ci_workflows.render_standalone_ci_workflow(r_stack)
        r_parsed = _assert_all_actions_pinned_and_safe(self, r_wf)
        self.assertNotIn("strategy", r_parsed["jobs"]["codeql"])
        self.assertIn("Rust", json.dumps(r_parsed["jobs"]["codeql"]["steps"]))

    def test_repo_action_quality_gates_and_release_workflow_hardening(self) -> None:
        # 1) Reusable action pins v0.5.0 and removes floating pip upgrade
        action_text = (PROJECT_ROOT / ".github" / "actions" / "agent-os-gate" / "action.yml").read_text(encoding="utf-8")
        action_yaml = yaml.safe_load(action_text)
        self.assertEqual(action_yaml["inputs"]["agent_os_ref"]["default"], "v0.5.0")
        self.assertNotIn("pip install --upgrade pip", action_text)

        # 2) quality-gates.yml has explicit timeout-minutes on every job + gitleaks + private-repo OSS fallbacks
        qg_text = (PROJECT_ROOT / ".github" / "workflows" / "quality-gates.yml").read_text(encoding="utf-8")
        qg = _assert_all_actions_pinned_and_safe(self, qg_text)
        for jname, job in qg["jobs"].items():
            self.assertIn("timeout-minutes", job, f"job {jname} missing timeout-minutes")
        self.assertIn("gitleaks", qg_text)
        self.assertIn("pip-audit", json.dumps(qg["jobs"]["dependency-review"]["steps"]))

        # 3) release.yml uses PyPI OIDC Trusted Publishing, CycloneDX SBOM, and SHA-pinned attest-build-provenance
        rel_path = PROJECT_ROOT / ".github" / "workflows" / "release.yml"
        self.assertTrue(rel_path.is_file(), "release.yml must exist")
        rel_text = rel_path.read_text(encoding="utf-8")
        rel = _assert_all_actions_pinned_and_safe(self, rel_text)
        self.assertIn("actions/attest-build-provenance@", rel_text)
        self.assertIn("pypa/gh-action-pypi-publish@", rel_text)
        self.assertIn("cyclonedx", rel_text.lower())
        pub_job = rel["jobs"]["publish-pypi"]
        self.assertEqual(pub_job["permissions"].get("id-token"), "write")
        self.assertNotIn("PYPI_API_TOKEN", rel_text)
        for jname, job in rel["jobs"].items():
            self.assertIn("timeout-minutes", job, f"release job {jname} missing timeout-minutes")

    def test_dependabot_groups_codeql_and_includes_detected_ecosystems(self) -> None:
        _write(self.root, "package.json", "{}\n")
        _write(self.root, "go.mod", "module x\n")
        _write(self.root, "Cargo.toml", "[package]\n")
        stack = ci_workflows.detect_repo_ci_stack(self.root)
        dep_text = ci_workflows.render_dependabot_yml(stack, include_pip=True)
        parsed = yaml.safe_load(dep_text)
        self.assertEqual(validate_repository_rules.find_dependabot_problems(parsed), [])
        ecosystems = {u["package-ecosystem"] for u in parsed["updates"]}
        self.assertEqual(ecosystems, {"github-actions", "pip", "npm", "gomod", "cargo"})


class CiInitCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_ci_init_auto_selects_standalone_without_ai_and_thin_with_ai(self) -> None:
        standalone = self.root / "platform"
        _write(standalone, "package.json", json.dumps({"scripts": {"test": "node --test"}}))
        _write(standalone, "package-lock.json", "{}\n")
        res = ci_workflows.init_ci_workflows(standalone)
        self.assertEqual(res["mode"], "standalone")
        self.assertTrue((standalone / ".github" / "workflows" / "ci.yml").is_file())
        self.assertFalse((standalone / ".github" / "workflows" / "quality-gates.yml").exists())
        self.assertTrue((standalone / ".github" / "dependabot.yml").is_file())

        # Second call without --force preserves existing files
        res2 = ci_workflows.init_ci_workflows(standalone)
        self.assertEqual(res2["written"], [])
        self.assertEqual(len(res2["skipped"]), 2)

        # With --force overwrites existing files
        res3 = ci_workflows.init_ci_workflows(standalone, force=True)
        self.assertEqual(len(res3["written"]), 2)

        # Repo with .ai/ auto-selects thin mode and generates valid 4-job quality-gates.yml
        governed = self.root / "governed"
        (governed / ".ai" / "policies").mkdir(parents=True)
        _write(
            governed,
            ".ai/policies/main-branch-ruleset.json",
            (PROJECT_ROOT / ".ai" / "policies" / "main-branch-ruleset.json").read_text(encoding="utf-8"),
        )
        _write(
            governed,
            ".github/CODEOWNERS",
            "/.ai/ @demo\n/.agents/ @demo\n/tools/ @demo\n/.github/ @demo\n",
        )
        _write(governed, "pyproject.toml", "[project]\nname='g'\n[tool.pytest.ini_options]\n")
        res_gov = ci_workflows.init_ci_workflows(governed)
        self.assertEqual(res_gov["mode"], "thin")
        self.assertTrue((governed / ".github" / "workflows" / "quality-gates.yml").is_file())
        self.assertEqual(validate_repository_rules.validate_repository(governed), [])

    def test_ci_init_cli_supports_mode_override_and_json_output(self) -> None:
        target = self.root / "cli-repo"
        _write(target, "go.mod", "module example.com/cli\n")
        rc = ci_workflows.main(["init", "--root", str(target), "--mode", "standalone", "--force"])
        self.assertEqual(rc, 0)
        wf = (target / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("go test ./...", wf)

    def test_ci_init_refuses_symlink_escaped_github_dir(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        target = self.root / "escaped"
        target.mkdir()
        (target / ".github").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "symlink-escaped"):
            ci_workflows.init_ci_workflows(target)
        self.assertFalse((outside / "dependabot.yml").exists())

    def test_private_repo_fallbacks_audit_all_python_targets_run_real_secret_scan_and_rust_clippy(self) -> None:
        import subprocess

        # 1) Root requirements + service requirements + service pyproject all audited (never bare `pip-audit`)
        _write(self.root, "requirements.txt", "PyYAML==6.0.3\n")
        _write(self.root, "services/billing/requirements.txt", "pydantic==2.10.0\n")
        _write(self.root, "services/orders/pyproject.toml", "[project]\nname = 'orders'\nversion = '0.1.0'\n")
        stack = ci_workflows.detect_repo_ci_stack(self.root)
        wf = ci_workflows.render_standalone_ci_workflow(stack, version="0.5.0")
        parsed = _assert_all_actions_pinned_and_safe(self, wf)
        dep_run = next(
            s["run"] for s in parsed["jobs"]["dependency-review"]["steps"] if "run" in s
        )
        self.assertIn('pip-audit -r "$RUNNER_TEMP/repo/requirements.txt"', dep_run)
        self.assertIn('pip-audit -r "$RUNNER_TEMP/repo/services/billing/requirements.txt"', dep_run)
        self.assertIn('pip-audit "$RUNNER_TEMP/repo/services/orders"', dep_run)
        for line in dep_run.splitlines():
            self.assertNotEqual(line.strip(), "pip-audit", "bare global pip-audit must never be emitted")

        # 2) GITLEAKS_FALLBACK_YAML runs real inline Python regex secret scan (no silent exit-0 notice)
        codeql_fallback = next(s["run"] for s in parsed["jobs"]["codeql"]["steps"] if "run" in s)
        self.assertNotIn("Install gitleaks or repo-guard on runner", codeql_fallback)
        self.assertIn("python3", codeql_fallback)
        self.assertIn("AKIA", codeql_fallback)
        # Execute the embedded Python fallback against a temp repo with a live secret pattern -> MUST exit 1!
        py_match = re.search(r"python3 - [^\n]+<<'PY'\n(.*?)\nPY", codeql_fallback, re.DOTALL)
        self.assertIsNotNone(py_match, "expected inline Python secret scanner heredoc")
        scan_repo = self.root / "scan-repo"
        scan_repo.mkdir()
        for cmd in (["git", "init", "-q"], ["git", "config", "user.email", "t@e"], ["git", "config", "user.name", "t"]):
            subprocess.run(cmd, cwd=scan_repo, check=True)
        (scan_repo / "app.py").write_text("KEY = 'AKIA" + "1234567890ABCDEF'\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=scan_repo, check=True)
        bad_scan = subprocess.run(
            [sys.executable, "-", str(scan_repo)],
            input=py_match.group(1), capture_output=True, text=True, check=False,
        )
        self.assertEqual(bad_scan.returncode, 1, f"secret scan should fail: {bad_scan.stdout} {bad_scan.stderr}")
        (scan_repo / "app.py").write_text("VALUE = 'clean'\n", encoding="utf-8")
        ok_scan = subprocess.run(
            [sys.executable, "-", str(scan_repo)],
            input=py_match.group(1), capture_output=True, text=True, check=False,
        )
        self.assertEqual(ok_scan.returncode, 0, f"clean scan should pass: {ok_scan.stdout} {ok_scan.stderr}")

        # 3) Rust-only CodeQL job runs real cargo clippy / cargo audit + secret scan (no silent no-op)
        rust_dir = self.root / "rust-check"
        _write(rust_dir, "Cargo.toml", "[package]\nname = 'r'\nversion = '0.1.0'\n")
        r_wf = ci_workflows.render_standalone_ci_workflow(ci_workflows.detect_repo_ci_stack(rust_dir))
        r_parsed = _assert_all_actions_pinned_and_safe(self, r_wf)
        rust_run = next(s["run"] for s in r_parsed["jobs"]["codeql"]["steps"] if "run" in s)
        self.assertIn("cargo clippy", rust_run)
        self.assertIn("-D warnings", rust_run)
        self.assertNotIn("CodeQL skipped for Rust-only repo; install", rust_run)
        for script_body in (dep_run, codeql_fallback, rust_run):
            chk = subprocess.run(["bash", "-n"], input=script_body, capture_output=True, text=True, check=False)
            self.assertEqual(chk.returncode, 0, f"invalid bash syntax: {chk.stderr}")


if __name__ == "__main__":
    unittest.main()
