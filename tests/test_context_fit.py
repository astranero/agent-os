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

        for bad in ("token_counting:\n  divisors:\n    code: 0\n", ":\n  - [\n"):
            policy_file.write_text(bad, encoding="utf-8")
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
        with mock.patch.dict(sys.modules, {"tiktoken": fake_tiktoken}):
            cf.clear_encoder_cache()
            self.assertEqual(cf.active_counter_method(), "bpe:o200k_base")
            self.assertEqual(cf.count_tokens("hello world", path="openapi.yaml"), 7)
            fake_enc.encode.assert_called_with("hello world", disallowed_special=())
            self.assertEqual(cf.count_tokens("hello world", path="openapi.yaml", policy=cf.ContextBudgetPolicy(calibration_factor=1.5)), 11)
            self.assertEqual(cf.active_counter_method(prefer_bpe=False), "weighted")
            self.assertEqual(cf.count_tokens("x" * 28, path="openapi.yaml", prefer_bpe=False), 10)

        broken = types.ModuleType("tiktoken")
        broken.get_encoding = mock.MagicMock(side_effect=RuntimeError("offline"))  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"tiktoken": broken}):
            cf.clear_encoder_cache()
            self.assertEqual(cf.active_counter_method(), "weighted")
            self.assertEqual(cf.count_tokens("x" * 28, path="openapi.yaml"), 10)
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


if __name__ == "__main__":
    unittest.main()
