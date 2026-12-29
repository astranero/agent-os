"""Validation and 16-20 prompt trigger evaluation suites for v0.5 service workflow skills."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import compile_providers, validate_constitution  # noqa: E402

WORKFLOWS_DIR = PROJECT_ROOT / ".ai" / "workflows"
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset({
    "a", "an", "and", "any", "are", "as", "at", "be", "by", "do", "for", "from", "in", "into",
    "is", "it", "not", "of", "on", "or", "our", "per", "that", "the", "this", "to", "use", "with",
})

SERVICE_DECOMPOSITION_EVALS: tuple[tuple[str, bool], ...] = (
    # 9 Positive prompts (4 direct + 5 natural paraphrases without naming the skill)
    ("Decompose this SaaS billing product goal into bounded Domain and System services with ADRs and Ready cards.", True),
    ("Run service-decomposition for our new multi-service backend and scaffold contract stubs.", True),
    ("Break our marketplace product goal into modular-monolith services, ADRs, contract stubs, and hidden holdout tests.", True),
    ("Split our booking platform into bounded microservices with file leases, Ready cards, and contract stubs.", True),
    ("Design the Domain and System bounded services for a new payments backend using modular-monolith with ADRs and Ready cards.", True),
    ("Plan our new inventory backend as bounded microservices with contract stubs, file leases, and hidden holdout tests.", True),
    ("Slice this new multi-service appointment app into Domain/System bounded services with Ready cards and holdout tests.", True),
    ("Architect a new healthcare backend into bounded modular-monolith services, contract stubs, and file leases.", True),
    ("Turn these subscription requirements into bounded Domain/System services with ADRs, contract stubs, and Ready cards.", True),
    # 9 Negative prompts (near-misses for sibling skills or out-of-scope non-backend apps)
    ("Build a standalone CLI tool that converts CSV files locally with no backend.", False),
    ("Create a static site marketing page in HTML and CSS.", False),
    ("Build a retro pixel-art arcade game in HTML5 canvas.", False),
    ("Fix this bug causing a crash in handler.py with a minimal reproducer.", False),
    ("Editing an existing OpenAPI contract by adding a field and migrating consumers.", False),
    ("Review this git PR diff for security boundaries, complexity, and test integrity.", False),
    ("Audit a third-party MCP plugin for prompt injection and exfiltration combos.", False),
    ("Write a failing unit test first for one existing calculator function in RED-GREEN-REFACTOR loop.", False),
    ("Run a repository-wide documentation and architecture drift review sweep.", False),
)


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
    name_bonus = 3.0 if name in prompt.lower() else 0.0
    pos_hits = len(p_stems & (_stems(pos_text) | _stems(name.replace("-", " "))))
    neg_hits = len(p_stems & _stems(neg_text))
    return name_bonus + pos_hits - (2.0 * neg_hits)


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
        self.assertIn("name: service-decomposition", compile_providers.render_skill_md(wf))
        self._assert_trigger_eval_set("service-decomposition", SERVICE_DECOMPOSITION_EVALS)


if __name__ == "__main__":
    unittest.main()
