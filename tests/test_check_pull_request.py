"""Behavior tests for the pull-request gate and the CI workflow policy."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import check_pull_request as gate  # noqa: E402

CHECK_SCRIPT = PROJECT_ROOT / "tools" / "check_pull_request.py"
WORKFLOW_PATH = PROJECT_ROOT / ".github" / "workflows" / "quality-gates.yml"
WORKFLOW_TEXT = WORKFLOW_PATH.read_text(encoding="utf-8")
PILOT_CARD_PATH = PROJECT_ROOT / ".ai" / "templates" / "examples" / "pilot-create-account.md"
PULL_REQUEST_TEMPLATE_PATH = PROJECT_ROOT / ".ai" / "templates" / "pull-request.md"

# Reuse-first rule: only GitHub's own open-source actions, no third parties.
ALLOWED_ACTIONS = (
    "actions/checkout",
    "actions/setup-python",
    "github/codeql-action/init",
    "github/codeql-action/autobuild",
    "github/codeql-action/analyze",
    "actions/dependency-review-action",
)

FILLED_PULL_REQUEST = """\
## Card

Closes #12 — PILOT-01 A visitor creates an account

## Summary

Visitors can sign up and see a welcome screen.

## Scope check

- [x] The diff only contains what the card's Scope names.

## Reuse and cost

Decision: open-source
New dependencies: argon2 (MIT) for password hashing.

## Traceability

| Acceptance criterion | Test | Result |
|---|---|---|
| A visitor creates an account with valid details | features/account-creation.feature:7 | Passed |

## Test evidence

- Failing run before implementation: `npm test -- accounts` failed, 3 tests.
- Passing run after implementation: `npm test -- accounts` passed, 3 tests.

## Security

- Scanners run: CodeQL and dependency scan, no findings.

## Preview

https://preview.example.com/pr-12

## Residual risks

Rate limiting is basic; follow-up card PILOT-02.
"""


def pilot_card(result="Pending"):
    text = PILOT_CARD_PATH.read_text(encoding="utf-8")
    return text.replace("| Pending |", f"| {result} |")


class LinkedCardTests(unittest.TestCase):
    def test_closing_keywords_link_a_card(self):
        for keyword in ("Closes", "closes", "Fixes", "Resolves", "fixed", "resolve"):
            with self.subTest(keyword=keyword):
                self.assertEqual(gate.linked_issue_numbers(f"{keyword} #42"), [42])

    def test_plain_mention_does_not_link_a_card(self):
        self.assertEqual(gate.linked_issue_numbers("See #42 for context"), [])

    def test_link_inside_a_comment_is_ignored(self):
        self.assertEqual(gate.linked_issue_numbers("<!-- Closes #42 -->"), [])

    def test_same_card_linked_twice_counts_once(self):
        self.assertEqual(gate.linked_issue_numbers("Closes #42. Fixes #42."), [42])


class PullRequestGateTests(unittest.TestCase):
    def assertReports(self, errors, expected_fragment):
        matching = [error for error in errors if expected_fragment in error]
        self.assertTrue(
            matching, f"expected an error containing {expected_fragment!r}, got {errors!r}"
        )

    def test_complete_ready_pull_request_with_passed_card_passes(self):
        errors = gate.check_pull_request(
            FILLED_PULL_REQUEST, pilot_card("Passed"), draft=False
        )
        self.assertEqual(errors, [])

    def test_pull_request_without_linked_card_fails(self):
        body = FILLED_PULL_REQUEST.replace("Closes #12", "About #12")
        self.assertReports(
            gate.check_pull_request(body, pilot_card(), draft=True), "no linked card"
        )

    def test_pull_request_linking_two_cards_fails(self):
        body = FILLED_PULL_REQUEST.replace("Closes #12", "Closes #12, closes #13")
        self.assertReports(
            gate.check_pull_request(body, pilot_card(), draft=True),
            "links 2 cards (#12, #13)",
        )

    def test_missing_pull_request_section_fails(self):
        body = FILLED_PULL_REQUEST.replace("## Residual risks\n", "## Notes\n")
        self.assertReports(
            gate.check_pull_request(body, pilot_card(), draft=True),
            "pull request: missing section 'Residual risks'",
        )

    def test_placeholders_block_a_pull_request_that_is_ready_for_review(self):
        body = FILLED_PULL_REQUEST.replace(
            "https://preview.example.com/pr-12", "<preview URL>"
        )
        self.assertReports(
            gate.check_pull_request(body, pilot_card("Passed"), draft=False),
            "pull request: section 'Preview' contains placeholder",
        )

    def test_placeholders_are_allowed_while_the_pull_request_is_a_draft(self):
        body = FILLED_PULL_REQUEST.replace(
            "https://preview.example.com/pr-12", "<preview URL>"
        )
        self.assertEqual(gate.check_pull_request(body, pilot_card(), draft=True), [])

    def test_draft_pull_request_validates_the_card_at_ready_stage(self):
        self.assertEqual(
            gate.check_pull_request(FILLED_PULL_REQUEST, pilot_card("Pending"), draft=True),
            [],
        )

    def test_ready_pull_request_requires_every_card_result_passed(self):
        self.assertReports(
            gate.check_pull_request(FILLED_PULL_REQUEST, pilot_card("Pending"), draft=False),
            "card: traceability row",
        )

    def test_card_that_is_not_ready_fails_even_for_a_draft(self):
        broken_card = pilot_card().replace("  @failure\n", "")
        self.assertReports(
            gate.check_pull_request(FILLED_PULL_REQUEST, broken_card, draft=True),
            "card: Acceptance criteria: no scenario tagged @failure",
        )

    def test_unfilled_pull_request_template_fails_for_review(self):
        template = PULL_REQUEST_TEMPLATE_PATH.read_text(encoding="utf-8")
        errors = gate.check_pull_request(template, pilot_card("Passed"), draft=False)
        self.assertReports(errors, "no linked card")
        self.assertReports(errors, "contains placeholder")

    def test_oversized_ready_pull_request_fails_small_batch_gate(self):
        errors = gate.check_pull_request(
            FILLED_PULL_REQUEST, pilot_card("Passed"), draft=False, changed_lines=650
        )
        self.assertReports(errors, "batch size 650 changed lines exceeds small-batch ceiling of 400")

    def test_small_or_waived_or_draft_pull_request_passes_batch_gate(self):
        self.assertEqual(
            gate.check_pull_request(
                FILLED_PULL_REQUEST, pilot_card("Passed"), draft=False, changed_lines=250
            ),
            [],
        )
        self.assertEqual(
            gate.check_pull_request(
                FILLED_PULL_REQUEST,
                pilot_card("Passed"),
                draft=False,
                changed_lines=650,
                allow_large_pr=True,
            ),
            [],
        )
        self.assertEqual(
            gate.check_pull_request(
                FILLED_PULL_REQUEST, pilot_card("Pending"), draft=True, changed_lines=650
            ),
            [],
        )

    def test_lockfiles_and_generated_files_are_excluded_from_batch_ceiling(self):
        file_changes = [
            {"filename": "uv.lock", "additions": 900, "deletions": 200},
            {"filename": "package-lock.json", "additions": 600, "deletions": 100},
            {"filename": "Cargo.lock", "additions": 500, "deletions": 0},
            {"filename": ".github/ISSUE_TEMPLATE/implementation-card.md", "additions": 120, "deletions": 80},
            {"filename": ".github/agents/architect.md", "additions": 180, "deletions": 0},
            {"filename": ".agents/skills/tdd/SKILL.md", "additions": 200, "deletions": 0},
            {"filename": ".cursor/rules/00-constitution.mdc", "additions": 150, "deletions": 0},
            {"filename": "tools/check_pull_request.py", "additions": 120, "deletions": 30},
        ]
        self.assertEqual(gate.count_batch_changed_lines(file_changes), 150)
        self.assertEqual(
            gate.check_pull_request(
                FILLED_PULL_REQUEST,
                pilot_card("Passed"),
                draft=False,
                file_changes=file_changes,
            ),
            [],
        )

    def test_non_excluded_files_exceeding_ceiling_still_fail(self):
        file_changes = [
            {"filename": "uv.lock", "additions": 900, "deletions": 0},
            {"filename": "tools/validate_card.py", "additions": 300, "deletions": 150},
        ]
        errors = gate.check_pull_request(
            FILLED_PULL_REQUEST,
            pilot_card("Passed"),
            draft=False,
            file_changes=file_changes,
        )
        self.assertReports(errors, "batch size 450 changed lines exceeds small-batch ceiling of 400")

    def test_size_waived_label_requires_rationale_and_passes_with_one(self):
        missing_rationale = gate.check_pull_request(
            FILLED_PULL_REQUEST,
            pilot_card("Passed"),
            draft=False,
            changed_lines=650,
            labels=["size/waived"],
        )
        self.assertReports(missing_rationale, "requires a recorded rationale")

        with_explicit_reason = gate.check_pull_request(
            FILLED_PULL_REQUEST,
            pilot_card("Passed"),
            draft=False,
            changed_lines=650,
            labels=["size/waived"],
            waiver_reason="Mechanical schema migration across fixtures",
        )
        self.assertEqual(with_explicit_reason, [])

        body_with_rationale = (
            FILLED_PULL_REQUEST + "\nSize waiver: Atomic mechanical rename across modules.\n"
        )
        with_body_reason = gate.check_pull_request(
            body_with_rationale,
            pilot_card("Passed"),
            draft=False,
            changed_lines=650,
            labels=["size/waived"],
        )
        self.assertEqual(with_body_reason, [])


class CommandLineTests(unittest.TestCase):
    def run_gate(self, *arguments):
        return subprocess.run(
            [sys.executable, str(CHECK_SCRIPT), *arguments],
            capture_output=True,
            text=True,
            check=False,
        )

    def write(self, directory, name, text):
        path = Path(directory) / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_linked_issue_command_prints_the_number(self):
        with tempfile.TemporaryDirectory() as directory:
            body = self.write(directory, "body.md", FILLED_PULL_REQUEST)
            completed = self.run_gate("linked-issue", body)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), "12")

    def test_linked_issue_command_fails_without_a_link(self):
        with tempfile.TemporaryDirectory() as directory:
            body = self.write(directory, "body.md", "No link here.")
            completed = self.run_gate("linked-issue", body)
        self.assertEqual(completed.returncode, 1)

    def test_check_command_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            body = self.write(directory, "body.md", FILLED_PULL_REQUEST)
            passed_card = self.write(directory, "passed.md", pilot_card("Passed"))
            pending_card = self.write(directory, "pending.md", pilot_card("Pending"))
            passing = self.run_gate(
                "check", "--pr-body", body, "--card", passed_card, "--draft", "false"
            )
            failing = self.run_gate(
                "check", "--pr-body", body, "--card", pending_card, "--draft", "false"
            )
        self.assertEqual(passing.returncode, 0, passing.stdout)
        self.assertEqual(failing.returncode, 1)
        self.assertIn("ERROR: card:", failing.stdout)

    def test_check_command_supports_files_json_and_size_waiver(self):
        import json

        with tempfile.TemporaryDirectory() as directory:
            body = self.write(directory, "body.md", FILLED_PULL_REQUEST)
            passed_card = self.write(directory, "passed.md", pilot_card("Passed"))
            files_json = self.write(
                directory,
                "files.json",
                json.dumps(
                    [
                        {"filename": "uv.lock", "additions": 1000, "deletions": 0},
                        {"filename": "tools/a.py", "additions": 200, "deletions": 50},
                    ]
                ),
            )
            filtered_pass = self.run_gate(
                "check",
                "--pr-body",
                body,
                "--card",
                passed_card,
                "--draft",
                "false",
                "--files-json",
                files_json,
            )
            waived_fail = self.run_gate(
                "check",
                "--pr-body",
                body,
                "--card",
                passed_card,
                "--draft",
                "false",
                "--changed-lines",
                "550",
                "--label",
                "size/waived",
            )
            waived_pass = self.run_gate(
                "check",
                "--pr-body",
                body,
                "--card",
                passed_card,
                "--draft",
                "false",
                "--changed-lines",
                "550",
                "--label",
                "size/waived",
                "--waiver-reason",
                "Approved mechanical migration",
            )
        self.assertEqual(filtered_pass.returncode, 0, filtered_pass.stdout)
        self.assertEqual(waived_fail.returncode, 1)
        self.assertIn("requires a recorded rationale", waived_fail.stdout)
        self.assertEqual(waived_pass.returncode, 0, waived_pass.stdout)


class WorkflowPolicyTests(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
        self.steps = [
            step for job in self.workflow["jobs"].values() for step in job["steps"]
        ]
        self.run_scripts = [step["run"] for step in self.steps if "run" in step]

    def triggers(self):
        # PyYAML reads the bare key `on` as the boolean True.
        return self.workflow.get("on", self.workflow.get(True))

    def test_workflow_runs_on_pull_requests_and_pushes_to_main(self):
        triggers = self.triggers()
        self.assertIn("ready_for_review", triggers["pull_request"]["types"])
        self.assertIn("edited", triggers["pull_request"]["types"])
        self.assertIn("labeled", triggers["pull_request"]["types"])
        self.assertIn("unlabeled", triggers["pull_request"]["types"])
        self.assertIn("push", triggers)
        self.assertNotIn("branches", triggers["push"] or {})
        self.assertIn("workflow_dispatch", triggers)
        self.assertEqual(
            self.workflow.get("concurrency"),
            {"group": "quality-gates-${{ github.ref }}", "cancel-in-progress": True},
        )

    def test_workflow_grants_only_read_permissions(self):
        permissions = self.workflow["permissions"]
        self.assertEqual(set(permissions.values()), {"read"})
        for job_key, job in self.workflow["jobs"].items():
            with self.subTest(job=job.get("name", job_key)):
                job_permissions = job.get("permissions", {"x": "read"})
                if job_key == "codeql":
                    self.assertEqual(job_permissions.get("security-events"), "write")
                    other_perms = {k: v for k, v in job_permissions.items() if k != "security-events"}
                    self.assertTrue(set(other_perms.values()).issubset({"read"}))
                else:
                    self.assertEqual(set(job_permissions.values()), {"read"})

    def test_security_jobs_are_present_and_codeql_can_upload_results(self):
        self.assertEqual(self.workflow["jobs"]["codeql"]["name"], "CodeQL")
        self.assertEqual(
            self.workflow["jobs"]["dependency-review"]["name"],
            "Dependency review",
        )

    def test_workflow_uses_only_allowed_actions(self):
        for step in self.steps:
            if "uses" in step:
                with self.subTest(uses=step["uses"]):
                    action_name = step["uses"].split("@", 1)[0]
                    self.assertIn(action_name, ALLOWED_ACTIONS)

    def test_workflow_actions_are_pinned_to_commit_shas(self):
        action_lines = [line.strip() for line in WORKFLOW_TEXT.splitlines() if "uses:" in line]
        self.assertTrue(action_lines)
        for line in action_lines:
            with self.subTest(line=line):
                self.assertRegex(
                    line,
                    r"uses: [A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@[0-9a-f]{40} # v[0-9]+",
                )

    def test_event_text_never_appears_directly_in_shell_commands(self):
        for script in self.run_scripts:
            with self.subTest(script=script.splitlines()[0]):
                self.assertNotIn("${{ github.event", script)
                self.assertNotIn("${{ github.head_ref", script)

    def test_workflow_runs_every_gate(self):
        all_commands = "\n".join(self.run_scripts)
        for command in (
            "python -m unittest discover -s tests",
            "python tools/validate_constitution.py",
            "python tools/generate_github_templates.py --check",
            "python tools/check_pull_request.py check",
            "python -m agent_os.catalog_query validate --fit",
        ):
            with self.subTest(command=command):
                self.assertIn(command, all_commands)

    def test_workflow_uses_node24_pinned_actions_and_guards_ghas_for_private_repos(self):
        expected_pins = (
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
            "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0",
            "actions/dependency-review-action@bbc44d14a204704ccc493733616cd1e93a0321ec # v5.0.1",
            "github/codeql-action/init@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7",
            "github/codeql-action/autobuild@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7",
            "github/codeql-action/analyze@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7",
        )
        text = WORKFLOW_PATH.read_text(encoding="utf-8")
        for pin in expected_pins:
            with self.subTest(pin=pin):
                self.assertIn(pin, text)

        ghas_guard = "github.event.repository.private == false || vars.ENABLE_GHAS == 'true'"
        for job_key in ("dependency-review", "codeql"):
            steps = self.workflow["jobs"][job_key]["steps"]
            action_steps = [s for s in steps if "uses" in s]
            self.assertTrue(action_steps, f"{job_key} has no action steps")
            for step in action_steps:
                self.assertEqual(step.get("if"), ghas_guard)
            notice_steps = [s for s in steps if "run" in s and "ENABLE_GHAS" in s["run"]]
            self.assertTrue(notice_steps, f"{job_key} missing private-repo skip notice step")

    def test_workflow_forwards_pr_labels_via_env_and_not_inline_expression(self):
        pr_steps = self.workflow["jobs"]["pull-request-gate"]["steps"]
        check_step = next(s for s in pr_steps if "check_pull_request.py check" in s.get("run", ""))
        env = check_step.get("env", {})
        self.assertEqual(
            env.get("PR_LABELS_JSON"),
            "${{ toJSON(github.event.pull_request.labels.*.name) }}",
        )
        self.assertIn("--label", check_step["run"])
        self.assertNotIn("${{", check_step["run"])

    def test_pr_label_env_parsing_forwards_size_waived_to_cli(self):
        import os

        with tempfile.TemporaryDirectory() as directory:
            body_path = Path(directory) / "pr-body.md"
            card_path = Path(directory) / "card.md"
            body_path.write_text(
                FILLED_PULL_REQUEST + "\nSize waiver: Atomic mechanical migration.\n",
                encoding="utf-8",
            )
            card_path.write_text(pilot_card("Passed"), encoding="utf-8")
            script = (
                "set -e\n"
                "label_args=()\n"
                "while IFS= read -r label; do\n"
                '  [ -n "$label" ] && label_args+=(--label "$label")\n'
                "done < <(\"$PYTHON_BIN\" -c 'import json, os; [print(x) for x in (json.loads(os.environ.get(\"PR_LABELS_JSON\") or \"[]\") or []) if isinstance(x, str)]')\n"
                '"$PYTHON_BIN" "$CHECK_SCRIPT" check --pr-body "$PR_BODY_PATH" --card "$CARD_PATH" --draft false --changed-lines 650 "${label_args[@]}"\n'
            )
            base_env = dict(
                os.environ,
                PYTHON_BIN=sys.executable,
                CHECK_SCRIPT=str(CHECK_SCRIPT),
                PR_BODY_PATH=str(body_path),
                CARD_PATH=str(card_path),
            )
            waived = subprocess.run(
                ["bash", "-c", script],
                env=dict(base_env, PR_LABELS_JSON='["size/waived", "area: ci"]'),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(waived.returncode, 0, waived.stdout + waived.stderr)

            for raw_json in ("[]", "null", ""):
                with self.subTest(PR_LABELS_JSON=raw_json):
                    unwaived = subprocess.run(
                        ["bash", "-c", script],
                        env=dict(base_env, PR_LABELS_JSON=raw_json),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(unwaived.returncode, 1)
                    self.assertIn("small-batch ceiling", unwaived.stdout)


if __name__ == "__main__":
    unittest.main()
