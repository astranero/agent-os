"""Behavioral tests for v0.5 service templates and the context-budget policy (slice A1)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
AI = PROJECT_ROOT / ".ai"
README_SECTIONS = (
    "Purpose",
    "Owns data",
    "Provides",
    "Consumes",
    "Invariants",
    "Failure modes",
    "Run/Test",
)


def _read(rel: str) -> str:
    return (AI / rel).read_text(encoding="utf-8")


class ServiceTemplateTests(unittest.TestCase):
    def test_service_readme_template_has_fixed_sections_in_order(self) -> None:
        headings = re.findall(r"^##\s+(.+?)\s*$", _read("templates/service-readme.md"), re.M)
        self.assertEqual(tuple(headings), README_SECTIONS)

    def test_catalog_info_template_is_component_and_api_with_text_link(self) -> None:
        docs = list(yaml.safe_load_all(_read("templates/catalog-info.yaml")))
        kinds = [doc["kind"] for doc in docs]
        self.assertEqual(kinds, ["Component", "API"])
        for doc in docs:
            self.assertEqual(doc["apiVersion"], "backstage.io/v1alpha1")
        component, api = docs
        self.assertIn(api["metadata"]["name"], component["spec"]["providesApis"])
        self.assertTrue(api["spec"]["definition"]["$text"].startswith("./contracts/"))
        self.assertIn("agent-os.dev/base-url-env", component["metadata"]["annotations"])


class ContextBudgetPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = yaml.safe_load(_read("policies/context-budget.yaml"))

    def test_service_and_worker_limits_match_plan_defaults(self) -> None:
        service = self.policy["service_tokens"]
        self.assertEqual((service["green_max"], service["amber_max"]), (25000, 50000))
        self.assertEqual(self.policy["worker"]["peak_context_tokens_max"], 100000)
        self.assertEqual(self.policy["worker"]["return_tokens_max"], 1500)
        surface = self.policy["public_surface_tokens"]
        self.assertEqual((surface["default_max"], surface["hard_max"]), (3000, 5000))

    def test_card_fanout_and_system_limits(self) -> None:
        self.assertEqual(self.policy["card"]["net_loc_max"], 300)
        self.assertEqual(self.policy["card"]["files_max"], 5)
        self.assertEqual(self.policy["fan_out"]["consumes_apis_max"], 5)
        self.assertEqual(self.policy["fan_in"]["consumed_by_warn"], 5)
        self.assertEqual(self.policy["fan_in"]["consumed_by_max"], 8)
        self.assertEqual(self.policy["system"]["services_max"], 15)

    def test_token_counting_is_weighted_never_chars_over_four(self) -> None:
        counting = self.policy["token_counting"]
        self.assertEqual(counting["divisors"], {"code": 3.2, "structured": 2.8, "markdown": 4.2})
        self.assertEqual(counting["tokenizer"], "o200k_base")
        self.assertNotIn(4.0, counting["divisors"].values())
        self.assertEqual(self.policy["calibration"]["min_samples_recalibrate"], 80)


if __name__ == "__main__":
    unittest.main()
