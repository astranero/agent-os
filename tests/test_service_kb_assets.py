"""Behavioral tests for v0.5 constitution rules and contract-first doc updates (slice A1)."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import validate_card, validate_constitution  # noqa: E402

AI = PROJECT_ROOT / ".ai"


def _read(rel: str) -> str:
    return (AI / rel).read_text(encoding="utf-8")


def _rule_body(text: str, number: int) -> str:
    match = re.search(rf"^{number}\.\s+\*\*(.+?)(?=^\d+\.\s+\*\*|^## )", text, re.M | re.S)
    if match is None:
        raise AssertionError(f"constitution rule {number} not found")
    return " ".join(match.group(1).split())


class ConstitutionRulesTests(unittest.TestCase):
    def test_constitution_is_0_5_0_accepted_with_history_row(self) -> None:
        text = _read("principles/constitution.md")
        front = validate_constitution.read_front_matter(AI / "principles/constitution.md")
        self.assertEqual(front["version"], "0.5.0")
        self.assertEqual(front["status"], "accepted")
        self.assertRegex(text, r"\| 0\.5\.0 \| \d{4}-\d{2}-\d{2} \| Rules 17")

    def test_rule_17_contract_first_with_coequal_topologies(self) -> None:
        body = _rule_body(_read("principles/constitution.md"), 17)
        for phrase in ("Contract-first services", "services/<svc>/contracts/", "modular-monolith",
                       "microservices", "co-equal", "default"):
            self.assertIn(phrase, body)

    def test_rule_18_budgets_weighted_tokens_cache_order_isolated_verifier(self) -> None:
        body = _rule_body(_read("principles/constitution.md"), 18)
        for phrase in ("Context budgets", "context-budget.yaml", "BPE", "never `chars/4`",
                       "static-first", "transcript-isolated verifier", "target service",
                       "raw gate output"):
            self.assertIn(phrase, body)

    def test_control_tree_still_validates(self) -> None:
        self.assertEqual(validate_constitution.validate_control_tree(AI), [])


class ArchitectureAndTemplateTests(unittest.TestCase):
    def test_architecture_has_service_catalog_section(self) -> None:
        text = _read("principles/architecture.md")
        self.assertIn("## Service catalog", text)
        self.assertIn("services/<svc>/contracts/", text)
        self.assertIn("ADR-001", text)

    def test_contract_template_storage_comment_names_service_contracts(self) -> None:
        self.assertIn("services/<svc>/contracts/", _read("templates/contract.md"))

    def test_card_template_contract_points_to_service_contracts(self) -> None:
        sections = validate_card.parse_card(_read("templates/implementation-card.md"))["sections"]
        self.assertIn("services/<svc>/contracts/", sections["Contract"])

    def test_card_template_declares_depends_on_and_touches_leases(self) -> None:
        sections = validate_card.parse_card(_read("templates/implementation-card.md"))["sections"]
        self.assertRegex(sections["Dependencies"], r"(?m)^depends_on:")
        self.assertRegex(sections["Dependencies"], r"(?m)^touches:")


if __name__ == "__main__":
    unittest.main()
