"""Validation and 16-20 prompt trigger evaluation suites for v0.5 service workflow skills."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import compile_providers, plugin_bundle, validate_constitution  # noqa: E402

WORKFLOWS_DIR = PROJECT_ROOT / ".ai" / "workflows"
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset({
    "a", "an", "and", "any", "are", "as", "at", "be", "by", "do", "for", "from", "in", "into",
    "is", "it", "not", "of", "on", "or", "our", "per", "that", "the", "this", "to", "use", "with",
})

SERVICE_DECOMPOSITION_EVALS: tuple[tuple[str, bool], ...] = (
    # 9 Positive prompts (4 direct + 5 realistic paraphrases without naming the skill)
    ("Decompose this SaaS billing product goal into bounded Domain and System services with ADRs and Ready cards.", True),
    ("Run service-decomposition for our new multi-service backend and scaffold contract stubs.", True),
    ("Break our marketplace product goal into modular-monolith services, ADRs, contract stubs, and hidden holdout tests.", True),
    ("Split our booking platform into bounded microservices with file leases, Ready cards, and contract stubs.", True),
    ("Split this new e-commerce backend into small services with clear boundaries and contract stubs.", True),
    ("Design bounded service boundaries for a brand new SaaS payments backend with ADRs.", True),
    ("Turn our new inventory product goal into modular-monolith services with Ready cards and file leases.", True),
    ("Plan our new appointment backend as separate services with hidden holdout tests and Ready cards.", True),
    ("Break down a new healthcare platform backend into bounded services, ADRs, and implementation cards.", True),
    # 9 Negative prompts (near-misses for sibling skills or out-of-scope non-backend apps)
    ("Build a standalone CLI tool that converts CSV files locally with no backend.", False),
    ("Create a static site marketing page in HTML and CSS.", False),
    ("Build a retro pixel-art arcade game in HTML5 canvas.", False),
    ("Fix this bug causing a crash in handler.py with a minimal reproducer.", False),
    ("Edit an existing OpenAPI contract by adding a nullable field and migrating consumers.", False),
    ("Fetch the consumed contracts Context Pack before modifying a cross-service handler.", False),
    ("Review this git PR diff for security boundaries, complexity, and test integrity.", False),
    ("Audit a third-party MCP plugin for prompt injection and exfiltration combos.", False),
    ("Write a failing unit test first for one existing calculator function in RED-GREEN-REFACTOR loop.", False),
)

SERVICE_CONTRACTS_EVALS: tuple[tuple[str, bool], ...] = (
    # 9 Positive prompts (4 direct + 5 realistic paraphrases without naming the skill)
    ("Use service-contracts to evolve our billing OpenAPI 3.1 spec with expand-migrate-remove.", True),
    ("Update the AsyncAPI 3 events spec for payments using expand-migrate-remove and generated clients.", True),
    ("Add a new field to the protobuf contract, run Schemathesis conformance, and check contract drift gates.", True),
    ("Author a spec-first OpenAPI 3.1 contract with generated clients and drift gates before writing handler code.", True),
    ("Add a nullable discount field to the billing OpenAPI contract without breaking consumers.", True),
    ("Remove a deprecated endpoint from the orders API contract after all consumers migrated.", True),
    ("Evolve our payments AsyncAPI contract safely for consumers and regenerate typed clients.", True),
    ("Run Schemathesis conformance and drift gates on our updated protobuf API contract.", True),
    ("Write the OpenAPI 3.1 contract spec before coding handlers and verify non-breaking consumer compatibility.", True),
    # 9 Negative prompts (near-misses for sibling skills)
    ("Decompose this greenfield product goal into Domain/System bounded services with ADRs and hidden holdout tests.", False),
    ("Invoke the read-only contract-retriever subagent to assemble a static-first Context Pack with a Gaps section.", False),
    ("Fetch the consumed API contracts for billing before editing the payment client.", False),
    ("Run a structured adversarial pre-merge code review on this git PR diff.", False),
    ("Debug this intermittent 500 error using a minimal reproducer and 3-strike cap.", False),
    ("Write a failing unit test first for the tax rounding helper in RED-GREEN-REFACTOR TDD.", False),
    ("Create an isolated git worktree outside Google Drive for parallel branch work.", False),
    ("Author a new portable agent skill SKILL.md with a 16-20 prompt trigger eval set.", False),
    ("Audit our software delivery Value Stream with DORA 2025 metrics and Flow Efficiency.", False),
)

CONTRACT_RETRIEVAL_EVALS: tuple[tuple[str, bool], ...] = (
    # 9 Positive prompts (4 direct + 5 realistic paraphrases without naming the skill)
    ("Run contract-retrieval to call contract-retriever and build a static-first Context Pack before this cross-service change.", True),
    ("Invoke the read-only contract-retriever subagent to assemble a budgeted Context Pack with an explicit Gaps section.", True),
    ("Before editing this cross-service consumer, gather a static-first Context Pack via contract-retriever or CLI fallback.", True),
    ("Assemble a budgeted static-first Context Pack with Gaps section using contract-retriever before touching billing.", True),
    ("Fetch the consumed contracts Context Pack before modifying a cross-service handler.", True),
    ("Get the consumed API contracts and service READMEs for billing before editing the cross-service client.", True),
    ("Fetch the accounts API contract and service READMEs before making a cross-service edit in billing.", True),
    ("Load the consumed contracts for our cross-service edit and flag any undocumented fields in a Gaps section.", True),
    ("Use the read-only retriever or CLI fallback to fetch consumed contracts before editing another service integration.", True),
    # 9 Negative prompts (near-misses for sibling skills)
    ("Evolve the OpenAPI 3.1 spec with expand-migrate-remove, generated clients, and Schemathesis conformance.", False),
    ("Author a new OpenAPI 3.1 spec for the payments API and check contract drift gates.", False),
    ("Decompose a product goal into bounded Domain/System modular-monolith services with ADRs and Ready cards.", False),
    ("Review PR #99 diff for security boundaries, complexity, and test integrity.", False),
    ("Run a repository-wide multi-pass security and documentation drift review sweep.", False),
    ("Investigate a failing integration test with a 4-phase root-cause debugging protocol.", False),
    ("Implement this utility function using RED-GREEN-REFACTOR TDD.", False),
    ("Audit a third-party plugin and MCP server config for exfiltration combos and Trojan Source Unicode.", False),
    ("Promote recurring agent mistakes up the deterministic constraint ladder in harness hardening.", False),
)

SERVICE_BUILD_EVALS: tuple[tuple[str, bool], ...] = (
    # 9 Positive prompts (4 direct + 5 realistic paraphrases without naming the skill)
    ("Run service-build with agent-os build run across our Ready cards using parallel DAG scheduling.", True),
    ("Use service-build to execute agent-os build plan, run, integrate, and report in strict cost mode.", True),
    ("Resume our paused card via service-build and agent-os build next with diversified 3-strike retries.", True),
    ("Run the service-build loop with fail-fast gates and strict cost mode across billing cards.", True),
    ("Execute our Ready cards through agent-os build run with parallel DAG scheduling and fail-fast gates.", True),
    ("Plan and run the contract-first service build loop over Ready cards with diversified 3-strike retries.", True),
    ("Run agent-os build plan and agent-os build next to resume paused Ready cards in strict cost mode.", True),
    ("Run agent-os build integrate and agent-os build report after executing Ready cards with fail-fast gates.", True),
    ("Kick off the service build loop in parallel DAG mode over Ready cards and check fail-fast gates.", True),
    # 9 Negative prompts (near-misses for sibling skills)
    ("Split this new e-commerce product goal into bounded modular-monolith services with ADRs and contract stubs.", False),
    ("Evolve our billing OpenAPI 3.1 contract spec using expand-migrate-remove and regenerate typed clients.", False),
    ("Invoke the read-only contract-retriever subagent to fetch consumed contracts Context Pack with a Gaps section.", False),
    ("Review this git PR diff for security boundaries, complexity, and test integrity.", False),
    ("Run a repository-wide multi-pass security and documentation drift review sweep.", False),
    ("Debug this crash in calc.py with a minimal reproducer and root-cause hypothesis.", False),
    ("Write a failing unit test first for one calculator helper in RED-GREEN-REFACTOR TDD.", False),
    ("Audit a third-party MCP plugin for prompt injection and data exfiltration combos.", False),
    ("Author a new portable agent skill SKILL.md with YAML frontmatter and trigger eval sets.", False),
)


_PAREN_USE_RE = re.compile(r"\(use\s+[^)]+\)", re.IGNORECASE)


def _stem(tok: str) -> str:
    for suffix in ("ing", "ed", "es", "s"):
        if len(tok) > len(suffix) + 3 and tok.endswith(suffix):
            return tok[: -len(suffix)]
    return tok


def _stems(text: str) -> set[str]:
    return {_stem(t) for t in _TOKEN_RE.findall(text.lower()) if t not in _STOPWORDS and len(t) > 1}


def _skill_score(prompt: str, name: str, description: str) -> float:
    """Score prompt affinity using ONLY the skill's actual frontmatter name and description."""
    pos_text, _, neg_text = description.partition("Do not use for")
    p_stems = _stems(prompt)
    pos_stems = _stems(pos_text) | _stems(name.replace("-", " "))
    neg_stems = _stems(_PAREN_USE_RE.sub("", neg_text)) - pos_stems
    name_bonus = 3.0 if name in prompt.lower() else 0.0
    return name_bonus + len(p_stems & pos_stems) - (2.0 * len(p_stems & neg_stems))


def _triggers_target(prompt: str, target_name: str, workflows: dict[str, str]) -> bool:
    """Return True iff `target_name` meets minimum positive signal and outscores all sibling skills."""
    target_desc = workflows[target_name]
    target_score = _skill_score(prompt, target_name, target_desc)
    if target_score < 2.0:
        return False
    best_other = max(
        (_skill_score(prompt, other, desc) for other, desc in workflows.items() if other != target_name),
        default=0.0,
    )
    return target_score > best_other


class ServiceSkillTriggerTests(unittest.TestCase):
    def _all_workflow_descriptions(self) -> dict[str, str]:
        return {
            wf["name"]: wf["description"]
            for wf in compile_providers.load_workflows(PROJECT_ROOT / ".ai")
        }

    def _assert_trigger_eval_set(self, skill_name: str, evals: tuple[tuple[str, bool], ...]) -> None:
        self.assertGreaterEqual(len(evals), 16)
        self.assertLessEqual(len(evals), 20)
        positives = [p for p, want in evals if want]
        negatives = [p for p, want in evals if not want]
        self.assertGreaterEqual(len(positives), 8)
        self.assertGreaterEqual(len(negatives), 8)
        self.assertGreaterEqual(sum(1 for p in positives if skill_name not in p.lower()), 4)
        workflows = self._all_workflow_descriptions()
        self.assertIn(skill_name, workflows)
        for prompt, expected in evals:
            with self.subTest(skill=skill_name, prompt=prompt, expected=expected):
                self.assertEqual(_triggers_target(prompt, skill_name, workflows), expected)

    def test_service_decomposition_workflow_valid_and_triggers_accurately(self) -> None:
        path = WORKFLOWS_DIR / "service-decomposition.md"
        self.assertTrue(path.is_file())
        self.assertEqual(validate_constitution.validate_workflows(WORKFLOWS_DIR), [])
        text = path.read_text(encoding="utf-8")
        meta = validate_constitution.read_front_matter(path)
        self.assertEqual(meta["name"], "service-decomposition")
        self.assertEqual(str(meta["version"]), "0.5.0")
        self.assertIn(meta["status"], validate_constitution.ALLOWED_STATUSES)
        desc = " ".join(str(meta["description"]).split())
        self.assertTrue(200 <= len(desc) <= 350, f"len={len(desc)}: {desc}")
        self.assertIn("Do not use for", desc)
        self.assertLessEqual(len(text.splitlines()), 180)
        for cue in ("15 services", "25K", "modular-monolith", "microservices", "agent-os service new", "depends_on", "touches", "holdout"):
            self.assertIn(cue, text)
        wf = next(w for w in compile_providers.load_workflows(PROJECT_ROOT / ".ai") if w["name"] == "service-decomposition")
        rendered_skill = compile_providers.render_skill_md(wf)
        self.assertIn("name: service-decomposition", rendered_skill)
        self.assertEqual(yaml.safe_load(rendered_skill.split("---\n", 2)[1])["description"], desc)
        self._assert_trigger_eval_set("service-decomposition", SERVICE_DECOMPOSITION_EVALS)

    def _assert_workflow_basics(self, name: str, required_cues: tuple[str, ...]) -> None:
        path = WORKFLOWS_DIR / f"{name}.md"
        self.assertTrue(path.is_file(), f"missing {path}")
        self.assertEqual(validate_constitution.validate_workflows(WORKFLOWS_DIR), [])
        text = path.read_text(encoding="utf-8")
        meta = validate_constitution.read_front_matter(path)
        self.assertEqual(meta["name"], name)
        self.assertEqual(str(meta["version"]), "0.5.0")
        self.assertIn(meta["status"], validate_constitution.ALLOWED_STATUSES)
        desc = " ".join(str(meta["description"]).split())
        self.assertTrue(200 <= len(desc) <= 350, f"{name} len={len(desc)}: {desc}")
        self.assertIn("Do not use for", desc)
        self.assertLessEqual(len(text.splitlines()), 180)
        for cue in required_cues:
            self.assertIn(cue, text)
        wf = next(w for w in compile_providers.load_workflows(PROJECT_ROOT / ".ai") if w["name"] == name)
        rendered_skill = compile_providers.render_skill_md(wf)
        self.assertIn(f"name: {name}", rendered_skill)
        self.assertEqual(yaml.safe_load(rendered_skill.split("---\n", 2)[1])["description"], desc)

    def test_service_contracts_workflow_valid_and_triggers_accurately(self) -> None:
        self._assert_workflow_basics(
            "service-contracts",
            (
                "OpenAPI 3.1",
                "AsyncAPI 3",
                "proto",
                "expand",
                "migrate",
                "remove",
                "Schemathesis",
                "agent-os catalog validate --fit",
                "repo-guard contracts . --catalog --base",
                "## Stop-and-Ask boundaries",
                "## Verification gate",
            ),
        )
        self._assert_trigger_eval_set("service-contracts", SERVICE_CONTRACTS_EVALS)

    def test_contract_retrieval_workflow_valid_and_triggers_accurately(self) -> None:
        self._assert_workflow_basics(
            "contract-retrieval",
            (
                "contract-retriever",
                "static-first",
                "Context Pack",
                "agent-os catalog query",
                "## Gaps",
                "## Stop-and-Ask boundaries",
                "## Verification gate",
            ),
        )
        self._assert_trigger_eval_set("contract-retrieval", CONTRACT_RETRIEVAL_EVALS)

    def test_service_build_workflow_valid_and_triggers_accurately(self) -> None:
        self._assert_workflow_basics(
            "service-build",
            (
                "agent-os build plan",
                "agent-os build run",
                "agent-os build next",
                "agent-os build integrate",
                "agent-os build report",
                "--parallel 1",
                "3-strike",
                "strict",
                "needs_human",
                "## Stop-and-Ask boundaries",
                "## Verification gate",
            ),
        )
        self._assert_trigger_eval_set("service-build", SERVICE_BUILD_EVALS)

    def test_global_rules_include_single_conditional_service_catalog_bullet_within_module_ceiling(self) -> None:
        bundle_src = PROJECT_ROOT / "src" / "agent_os" / "plugin_bundle.py"
        self.assertLessEqual(len(bundle_src.read_text(encoding="utf-8").splitlines()), 600)
        workflows = compile_providers.load_workflows(PROJECT_ROOT / ".ai")
        rules = plugin_bundle.render_global_rules_md("0.5.0", validate_constitution.NEVER_GRANTABLE_CAPABILITIES, workflows)
        self.assertIn("catalog-info.yaml", rules)
        self.assertIn("contract-retriever", rules)
        self.assertIn("agent-os catalog validate --fit", rules)
        self.assertNotIn("tools/", rules)


if __name__ == "__main__":
    unittest.main()
