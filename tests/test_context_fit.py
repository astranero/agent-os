"""Behavioral tests for `agent_os.context_fit` (slice A9)."""

from __future__ import annotations

import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import context_fit as cf  # noqa: E402


class ContextBudgetPolicyAndTokenizerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_load_budget_policy_from_repo_bundled_fallback_and_overrides(self) -> None:
        repo_policy = cf.load_budget_policy(PROJECT_ROOT)
        self.assertEqual((repo_policy.green_max, repo_policy.amber_max), (25000, 50000))
        self.assertEqual((repo_policy.public_surface_default_max, repo_policy.public_surface_hard_max), (3000, 5000))
        self.assertEqual((repo_policy.consumes_apis_max, repo_policy.consumed_by_warn, repo_policy.consumed_by_max), (5, 5, 8))
        self.assertEqual((repo_policy.system_services_max, repo_policy.bpe_encoding), (15, "o200k_base"))
        self.assertEqual((repo_policy.divisor_code, repo_policy.divisor_structured, repo_policy.divisor_markdown, repo_policy.calibration_factor), (3.2, 2.8, 4.2, 1.0))
        self.assertEqual(cf.load_budget_policy(self.root), repo_policy)

        policy_file = self.root / ".ai" / "policies" / "context-budget.yaml"
        policy_file.parent.mkdir(parents=True)
        policy_file.write_text(
            "service_tokens:\n  green_max: 20000\ntoken_counting:\n  divisors:\n    structured: 2.5\n  calibration_factor: 1.25\n",
            encoding="utf-8",
        )
        custom = cf.load_budget_policy(self.root)
        self.assertEqual((custom.green_max, custom.amber_max), (20000, 50000))
        self.assertEqual((custom.divisor_structured, custom.calibration_factor), (2.5, 1.25))

        for bad in (
            "token_counting:\n  divisors:\n    code: 0\n",
            "token_counting:\n  method: chars_div_4\n",
            ":\n  - [\n",
        ):
            policy_file.write_text(bad, encoding="utf-8")
            with self.assertRaises(ValueError):
                cf.load_budget_policy(self.root)

        outside = self.root.parent / "outside-budget.yaml"
        outside.write_text("service_tokens:\n  green_max: 999999\n  amber_max: 999999\n", encoding="utf-8")
        policy_file.unlink()
        policy_file.symlink_to(outside)
        with self.assertRaises(ValueError):
            cf.load_budget_policy(self.root)

    def test_classify_file_type_and_weighted_divisors_never_chars_div_4(self) -> None:
        for ext in (".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs", ".java", ".c", ".cpp", ".h"):
            self.assertEqual(cf.classify_file_type(f"src/file{ext}"), "code")
        for ext in (".json", ".yaml", ".yml", ".proto", ".toml"):
            self.assertEqual(cf.classify_file_type(f"contracts/spec{ext}"), "structured")
        for ext in (".md", ".txt", ".rst"):
            self.assertEqual(cf.classify_file_type(f"docs/guide{ext}"), "markdown")
        self.assertEqual(cf.classify_file_type("Dockerfile"), "code")

        self.assertEqual((cf.count_tokens("", path="a.yaml", prefer_bpe=False), cf.count_tokens("x" * 100_000, path="openapi.yaml", prefer_bpe=False)), (0, 35715))
        self.assertEqual((cf.count_tokens("a" * 32_000, path="app.py", prefer_bpe=False), cf.count_tokens("w" * 42_000, path="README.md", prefer_bpe=False)), (10000, 10000))
        self.assertEqual(cf.count_tokens("a" * 32_000, path="app.py", policy=cf.ContextBudgetPolicy(calibration_factor=1.2), prefer_bpe=False), 12000)

    def test_tiktoken_auto_detection_and_offline_fallback(self) -> None:
        fake_enc = mock.MagicMock()
        fake_enc.encode.return_value = [1, 2, 3, 4, 5, 6, 7]
        fake_tiktoken = types.ModuleType("tiktoken")
        fake_tiktoken.get_encoding = mock.MagicMock(return_value=fake_enc)  # type: ignore[attr-defined]
        bpe_policy = cf.ContextBudgetPolicy(counting_method="bpe")
        weighted_policy = cf.ContextBudgetPolicy(counting_method="weighted")
        with mock.patch.dict(sys.modules, {"tiktoken": fake_tiktoken}):
            cf.clear_encoder_cache()
            # When method="weighted", ALWAYS use weighted divisors even if tiktoken is installed
            self.assertEqual(cf.active_counter_method(weighted_policy), "weighted")
            self.assertEqual(cf.count_tokens("x" * 28, path="openapi.yaml", policy=weighted_policy), 10)
            self.assertEqual(cf.active_counter_method(), "weighted")
            # When method="bpe" and tiktoken is installed, use tiktoken BPE
            self.assertEqual(cf.active_counter_method(bpe_policy), "bpe:o200k_base")
            self.assertEqual(cf.count_tokens("hello world", path="openapi.yaml", policy=bpe_policy), 7)
            fake_enc.encode.assert_called_with("hello world", disallowed_special=())
            self.assertEqual(
                cf.count_tokens(
                    "hello world",
                    path="openapi.yaml",
                    policy=cf.ContextBudgetPolicy(counting_method="bpe", calibration_factor=1.5),
                ),
                11,
            )
            self.assertEqual(cf.active_counter_method(bpe_policy, prefer_bpe=False), "weighted")
            self.assertEqual(cf.count_tokens("x" * 28, path="openapi.yaml", policy=bpe_policy, prefer_bpe=False), 10)

        broken = types.ModuleType("tiktoken")
        broken.get_encoding = mock.MagicMock(side_effect=RuntimeError("offline"))  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"tiktoken": broken}):
            cf.clear_encoder_cache()
            method, fallback, warning = cf.resolve_counter_method(bpe_policy)
            self.assertEqual(method, "weighted")
            self.assertEqual(fallback, "weighted")
            self.assertIsNotNone(warning)
            self.assertEqual(cf.active_counter_method(bpe_policy), "weighted")
            self.assertEqual(cf.count_tokens("x" * 28, path="openapi.yaml", policy=bpe_policy), 10)
        cf.clear_encoder_cache()

    def test_count_file_tokens_and_excluded_paths(self) -> None:
        for rel in ("uv.lock", "node_modules/pkg/index.js", "dist/bundle.js", "vendor/lib.go", "assets/logo.png"):
            self.assertTrue(cf.is_excluded_path(Path(rel)))
        for rel in ("contracts/openapi.yaml", "src/app.py"):
            self.assertFalse(cf.is_excluded_path(Path(rel)))
        yaml_file, bin_file = self.root / "openapi.yaml", self.root / "data.bin"
        yaml_file.write_text("k" * 280, encoding="utf-8")
        bin_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00")
        self.assertEqual((cf.count_file_tokens(yaml_file, prefer_bpe=False), cf.count_file_tokens(bin_file, prefer_bpe=False)), (100, 0))


class CatalogContextFitEvaluationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve() / "case0"
        self.tel_dir = Path(self._tmp.name).resolve() / "_telemetry"
        env_patch = mock.patch.dict("os.environ", {"AGENT_OS_TELEMETRY_DIR": str(self.tel_dir), "AGENT_OS_TELEMETRY": "1"})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self._idx = 0

    def _fresh_root(self) -> Path:
        self._idx += 1
        self.root = Path(self._tmp.name).resolve() / f"case{self._idx}"
        return self.root

    def _write(self, rel: str, content: str) -> Path:
        target = self.root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def _make_catalog(self, services: list[tuple[str, list[str], list[str]]]) -> None:
        self._fresh_root()
        self._write(
            "catalog-info.yaml",
            "apiVersion: backstage.io/v1alpha1\nkind: System\nmetadata: {name: core}\nspec: {owner: team}\n---\n"
            "apiVersion: backstage.io/v1alpha1\nkind: Location\nmetadata: {name: svcs}\n"
            "spec: {type: file, targets: [./services/*/catalog-info.yaml]}\n",
        )
        readme = "# svc\n" + "".join(f"## {s}\nOk.\n" for s in ("Purpose", "Owns data", "Provides", "Consumes", "Invariants", "Failure modes", "Run/Test"))
        for name, provides, consumes in services:
            ann = ", annotations: {agent-os.dev/base-url-env: API_URL}" if consumes else ""
            docs = [
                f"apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {{name: {name}{ann}}}\n"
                f"spec: {{type: service, lifecycle: experimental, owner: team, system: core, providesApis: {provides}, consumesApis: {consumes}}}\n"
            ]
            for api in provides:
                docs.append(
                    f"apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {{name: {api}}}\n"
                    f"spec: {{type: openapi, lifecycle: experimental, owner: team, system: core, definition: {{$text: ./contracts/{api}.yaml}}}}\n"
                )
                self._write(f"services/{name}/contracts/{api}.yaml", "openapi: 3.1.0\ninfo: {title: T, version: 0.1.0}\npaths: {}\n")
            self._write(f"services/{name}/catalog-info.yaml", "---\n".join(docs))
            self._write(f"services/{name}/README.md", readme)

    def _pad_service_to(self, name: str, target_tokens: int) -> None:
        base = cf.evaluate_catalog_fit(self.root, prefer_bpe=False).services[0].service_tokens
        self._write(f"services/{name}/src/pad.py", "a" * int((target_tokens - base) * 3.2))

    def test_service_token_boundaries_dense_yaml_and_exclusions(self) -> None:
        self._make_catalog([("alpha", ["alpha-http"], [])])
        self._write("services/alpha/uv.lock", "z" * 400_000)
        self._write("services/alpha/dist/bundle.js", "z" * 400_000)
        self._pad_service_to("alpha", 25000)
        rep = cf.evaluate_catalog_fit(self.root, prefer_bpe=False)
        self.assertEqual((rep.status, rep.passed, rep.services[0].service_tokens), ("green", True, 25000))

        pad = self.root / "services/alpha/src/pad.py"
        pad.write_text(pad.read_text(encoding="utf-8") + "a" * 4, encoding="utf-8")
        self.assertEqual(cf.evaluate_catalog_fit(self.root, prefer_bpe=False).status, "amber")

        pad.unlink()
        self._pad_service_to("alpha", 50000)
        self.assertEqual(cf.evaluate_catalog_fit(self.root, prefer_bpe=False).status, "amber")
        pad.write_text(pad.read_text(encoding="utf-8") + "a" * 4, encoding="utf-8")
        rep_red = cf.evaluate_catalog_fit(self.root, prefer_bpe=False)
        self.assertEqual((rep_red.status, rep_red.passed), ("red", False))

        pad.unlink()
        self._write("services/alpha/config/dense.yaml", "k" * 100_000)
        dense = cf.evaluate_catalog_fit(self.root, prefer_bpe=False)
        self.assertEqual((dense.status, dense.passed), ("amber", True))
        self.assertGreater(dense.services[0].service_tokens, 35700)
        self.assertIn("alpha", cf.render_fit_report(dense))

    def test_public_surface_fan_out_fan_in_and_system_boundaries(self) -> None:
        self._make_catalog([("pub", ["pub-http"], [])])
        self._write("services/pub/contracts/pub-http.yaml", "x" * 10_000)
        self.assertEqual(cf.evaluate_catalog_fit(self.root, prefer_bpe=False).status, "amber")
        self._write("services/pub/contracts/pub-http.yaml", "x" * 15_000)
        rep_pub = cf.evaluate_catalog_fit(self.root, prefer_bpe=False)
        self.assertEqual((rep_pub.status, rep_pub.passed), ("red", False))
        self.assertTrue(any(f.metric == "public_surface_tokens" and f.status == "red" for f in rep_pub.findings))

        providers = [(f"p{i}", [f"p{i}-api"], []) for i in range(6)]
        self._make_catalog([*providers, ("gw", [], [f"p{i}-api" for i in range(5)])])
        self.assertEqual(cf.evaluate_catalog_fit(self.root, prefer_bpe=False).status, "green")
        self._make_catalog([*providers, ("gw", [], [f"p{i}-api" for i in range(6)])])
        rep_fo = cf.evaluate_catalog_fit(self.root, prefer_bpe=False)
        self.assertEqual((rep_fo.status, rep_fo.passed), ("red", False))
        self.assertTrue(any(f.target == "gw" and f.metric == "fan_out" for f in rep_fo.findings))

        for n, expected in ((5, "green"), (6, "amber"), (8, "amber"), (9, "red")):
            self._make_catalog([("core-auth", ["auth-api"], []), *[(f"c{i}", [], ["auth-api"]) for i in range(n)]])
            self.assertEqual(cf.evaluate_catalog_fit(self.root, prefer_bpe=False).status, expected, f"fan_in={n}")

        for n, expected in ((15, "green"), (16, "red")):
            self._make_catalog([(f"s{i}", [f"s{i}-api"], []) for i in range(n)])
            self.assertEqual(cf.evaluate_catalog_fit(self.root, prefer_bpe=False).status, expected, f"services={n}")

        # Inline API defined outside service_dir still counts toward service_tokens (>= public_surface_tokens)
        self._fresh_root()
        self._write(
            "catalog-info.yaml",
            "apiVersion: backstage.io/v1alpha1\nkind: System\nmetadata: {name: core}\nspec: {owner: team}\n---\n"
            "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: inline-http}\n"
            f"spec: {{type: openapi, lifecycle: experimental, owner: team, system: core, definition: '{'x' * 2800}'}}\n---\n"
            "apiVersion: backstage.io/v1alpha1\nkind: Location\nmetadata: {name: svcs}\n"
            "spec: {type: file, targets: [./services/*/catalog-info.yaml]}\n",
        )
        self._write(
            "services/ext/catalog-info.yaml",
            "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: ext}\n"
            "spec: {type: service, lifecycle: experimental, owner: team, system: core, providesApis: [inline-http]}\n",
        )
        readme = "# svc\n" + "".join(f"## {s}\nOk.\n" for s in ("Purpose", "Owns data", "Provides", "Consumes", "Invariants", "Failure modes", "Run/Test"))
        self._write("services/ext/README.md", readme)
        rep_inline = cf.evaluate_catalog_fit(self.root, prefer_bpe=False)
        self.assertGreaterEqual(rep_inline.services[0].service_tokens, rep_inline.services[0].public_surface_tokens)
        self.assertGreaterEqual(rep_inline.services[0].public_surface_tokens, 1000)

    def test_gate_context_fit_span_and_fit_red_category(self) -> None:
        from agent_os import telemetry

        self._make_catalog([("small", ["small-http"], [])])
        self.assertTrue(cf.evaluate_catalog_fit(self.root, prefer_bpe=False).passed)
        self._write("services/small/src/huge.py", "x" * 170_000)
        self.assertFalse(cf.evaluate_catalog_fit(self.root, prefer_bpe=False).passed)

        fit_spans = [s for s in telemetry.read_spans(self.tel_dir) if s["attributes"]["agent_os.stage"] == "gate.context_fit"]
        self.assertEqual(len(fit_spans), 2)
        self.assertEqual((fit_spans[0]["status"], fit_spans[0]["attributes"]["agent_os.fit.status"]), ("ok", "green"))
        self.assertEqual((fit_spans[1]["status"], fit_spans[1]["attributes"]["agent_os.failure_category"], fit_spans[1]["attributes"]["agent_os.service"]), ("error", "fit_red", "small"))
        self.assertGreater(fit_spans[1]["attributes"]["agent_os.fit.max_service_tokens"], 50000)
        for sp in fit_spans:
            self.assertEqual(telemetry.validate_span(sp), [])
        # Fail-open check with read-only telemetry store
        self.tel_dir.chmod(0o500)
        try:
            self.assertFalse(cf.evaluate_catalog_fit(self.root, prefer_bpe=False).passed)
        finally:
            self.tel_dir.chmod(0o700)

    def test_catalog_fit_respects_counting_method_and_records_bpe_fallback_warning(self) -> None:
        from agent_os import telemetry

        self._make_catalog([("alpha", ["alpha-http"], [])])
        fake_enc = mock.MagicMock()
        fake_enc.encode.side_effect = lambda text, disallowed_special=(): list(range(len(text)))
        fake_tiktoken = types.ModuleType("tiktoken")
        fake_tiktoken.get_encoding = mock.MagicMock(return_value=fake_enc)  # type: ignore[attr-defined]

        # 1) Weighted policy ignores installed tiktoken completely
        with mock.patch.dict(sys.modules, {"tiktoken": fake_tiktoken}):
            cf.clear_encoder_cache()
            rep_w = cf.evaluate_catalog_fit(self.root, policy=cf.ContextBudgetPolicy(counting_method="weighted"))
            self.assertEqual(rep_w.counter_method, "weighted")
            self.assertIsNone(rep_w.counting_method_fallback)
            self.assertEqual(rep_w.warnings, ())
            fake_enc.encode.assert_not_called()

            # 2) BPE policy uses installed tiktoken with no fallback
            rep_bpe = cf.evaluate_catalog_fit(self.root, policy=cf.ContextBudgetPolicy(counting_method="bpe"))
            self.assertEqual(rep_bpe.counter_method, "bpe:o200k_base")
            self.assertIsNone(rep_bpe.counting_method_fallback)
            self.assertEqual(rep_bpe.warnings, ())
            self.assertGreater(rep_bpe.services[0].service_tokens, rep_w.services[0].service_tokens)

        # 3) BPE policy when tiktoken is missing records counting_method_fallback="weighted" + warning
        broken = types.ModuleType("tiktoken")
        broken.get_encoding = mock.MagicMock(side_effect=ImportError("no tiktoken"))  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"tiktoken": broken}):
            cf.clear_encoder_cache()
            rep_fb = cf.evaluate_catalog_fit(self.root, policy=cf.ContextBudgetPolicy(counting_method="bpe"))
            self.assertEqual(rep_fb.counter_method, "weighted")
            self.assertEqual(rep_fb.counting_method_fallback, "weighted")
            self.assertEqual(len(rep_fb.warnings), 1)
            self.assertIn("weighted", rep_fb.warnings[0])
            self.assertIn("weighted", cf.render_fit_report(rep_fb))
            last_span = telemetry.read_spans(self.tel_dir)[-1]
            self.assertEqual(last_span["attributes"].get("agent_os.fit.counting_method_fallback"), "weighted")
        cf.clear_encoder_cache()


if __name__ == "__main__":
    unittest.main()
