#!/usr/bin/env python3
"""Check the repository rules that protect `main` before they reach GitHub.

Checks, all offline:

* `.ai/policies/main-branch-ruleset.json` (a GitHub repository ruleset)
  targets only `main`, has no bypass actors, blocks force pushes and
  deletion, requires pull requests without requiring an independent approval,
  and requires exactly the job names in the quality-gates workflow as status
  checks from GitHub Actions;
* `.github/CODEOWNERS` gives `.ai/`, `.agents/`, `tools/`, and `.github/` a
  real owner and has no ownerless line;
* `.github/dependabot.yml` updates GitHub Actions and pip dependencies.

Usage:
    python3 tools/validate_repository_rules.py [--root DIR]

Exit code 0 means valid; 1 means problems were printed.
"""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_os import yaml_fast
from agent_os.paths import resolve_project_root

RULESET_PATH = ".ai/policies/main-branch-ruleset.json"
CODEOWNERS_PATH = ".github/CODEOWNERS"
DEPENDABOT_PATH = ".github/dependabot.yml"
WORKFLOW_PATH = ".github/workflows/quality-gates.yml"

PROTECTED_BRANCH_REF = "refs/heads/main"

# GitHub's app ID for GitHub Actions. Pinning required checks to it stops
# another app or a personal token from posting a fake passing status with
# the same name.
GITHUB_ACTIONS_APP_ID = 15368

REQUIRED_RULE_TYPES = (
    "deletion",
    "non_fast_forward",
    "pull_request",
    "required_status_checks",
)

REQUIRED_REVIEW_SETTINGS = {
    "require_code_owner_review": False,
    "dismiss_stale_reviews_on_push": True,
    "require_last_push_approval": False,
}
SMALL_TEAM_REVIEW_SETTINGS = {
    "require_code_owner_review": True,
    "dismiss_stale_reviews_on_push": True,
    "require_last_push_approval": True,
}

CODE_OWNED_PATHS = ("/.ai/", "/.agents/", "/tools/", "/.github/")

GITHUB_OWNER_PATTERN = re.compile(
    r"^@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:/[A-Za-z0-9_.-]+)?$"
)
PLACEHOLDER_OWNERS = {
    "@username",
    "@user",
    "@owner",
    "@todo",
    "@tbd",
    "@yourname",
    "@your-name",
    "@example",
}

REQUIRED_DEPENDABOT_ECOSYSTEMS = ("github-actions", "pip")
CODEQL_ACTION_GROUP_PATTERNS = frozenset({"github/codeql-action*", "github/codeql-action/*"})


# ---------------------------------------------------------------- ruleset


def rules_by_type(ruleset: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Index ruleset rule definitions by their `type` field."""
    return {rule.get("type"): rule for rule in ruleset.get("rules", [])}


def required_check_names(ruleset: dict[str, Any]) -> set[str]:
    """Return the set of required status check context names in a ruleset."""
    checks = rules_by_type(ruleset).get("required_status_checks", {})
    entries = checks.get("parameters", {}).get("required_status_checks", [])
    return {entry.get("context") for entry in entries}


def find_ruleset_problems(
    ruleset: dict[str, Any], workflow_job_names_set: set[str], *, profile: str = "solo"
) -> list[str]:
    """Validate ruleset targeting, enforcement, bypasses, reviews (`solo` or `small-team`), and checks."""
    problems: list[str] = []

    if ruleset.get("target") != "branch":
        problems.append("ruleset: target must be 'branch'")
    if ruleset.get("enforcement") != "active":
        problems.append("ruleset: enforcement must be 'active'")
    if ruleset.get("bypass_actors"):
        problems.append(
            "ruleset: bypass_actors must be empty; nobody may bypass the gates"
        )

    included_refs = ruleset.get("conditions", {}).get("ref_name", {}).get("include")
    if included_refs != [PROTECTED_BRANCH_REF]:
        problems.append(
            f"ruleset: conditions.ref_name.include must be ['{PROTECTED_BRANCH_REF}']"
        )

    rules = rules_by_type(ruleset)
    for rule_type in REQUIRED_RULE_TYPES:
        if rule_type not in rules:
            problems.append(f"ruleset: missing rule '{rule_type}'")

    problems.extend(find_review_problems(rules.get("pull_request"), profile=profile))
    problems.extend(
        find_status_check_problems(
            rules.get("required_status_checks"), workflow_job_names_set
        )
    )
    return problems


def find_review_problems(
    pull_request_rule: dict[str, Any] | None, *, profile: str = "solo"
) -> list[str]:
    """Validate pull request review parameters for `'solo'` (default) or `'small-team'` profile."""
    if pull_request_rule is None:
        return []
    if profile not in ("solo", "small-team"):
        return [f"ruleset: unsupported profile '{profile}' (expected 'solo' or 'small-team')"]
    parameters = pull_request_rule.get("parameters", {})
    problems: list[str] = []
    count = parameters.get("required_approving_review_count")
    if profile == "solo":
        if count != 0:
            problems.append("ruleset: required_approving_review_count must be 0 in single-maintainer mode")
        expected = REQUIRED_REVIEW_SETTINGS
    else:
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            problems.append("ruleset: required_approving_review_count must be >= 1 in small-team mode")
        expected = SMALL_TEAM_REVIEW_SETTINGS
    for setting, required_value in expected.items():
        if parameters.get(setting) is not required_value:
            problems.append(f"ruleset: {setting} must be {str(required_value).lower()}")
    return problems


def find_status_check_problems(
    status_check_rule: dict[str, Any] | None, workflow_job_names_set: set[str]
) -> list[str]:
    """Verify strict status check policy, GitHub Actions app ID, and job lockstep."""
    if status_check_rule is None:
        return []
    parameters = status_check_rule.get("parameters", {})
    problems: list[str] = []

    if parameters.get("strict_required_status_checks_policy") is not True:
        problems.append(
            "ruleset: strict_required_status_checks_policy must be true "
            "(checks must pass on a branch that is up to date with main)"
        )

    for entry in parameters.get("required_status_checks", []):
        if entry.get("integration_id") != GITHUB_ACTIONS_APP_ID:
            problems.append(
                f"ruleset: required check '{entry.get('context')}' must have "
                f"integration_id {GITHUB_ACTIONS_APP_ID} (GitHub Actions)"
            )

    required_names = {
        entry.get("context") for entry in parameters.get("required_status_checks", [])
    }
    for job_name in sorted(workflow_job_names_set - required_names):
        problems.append(f"ruleset: workflow job '{job_name}' is not a required check")
    for check_name in sorted(required_names - workflow_job_names_set):
        problems.append(
            f"ruleset: required check '{check_name}' matches no job in {WORKFLOW_PATH} "
            "(a renamed job would block every merge)"
        )
    return problems


def workflow_job_names(root: Path | str) -> set[str]:
    """Read required GitHub status check names from `.github/workflows/quality-gates.yml`."""
    workflow = yaml_fast.load_single((Path(root) / WORKFLOW_PATH).read_text(encoding="utf-8"))
    # GitHub reports a job's check under its `name`, or its key if unnamed.
    return {job.get("name", key) for key, job in workflow["jobs"].items()}


# ------------------------------------------------------------- CODEOWNERS


def parse_codeowners(text: str) -> list[tuple[str, list[str]]]:
    """Return [(pattern, [owners])] for every non-comment line."""
    entries: list[tuple[str, list[str]]] = []
    for line in text.splitlines():
        content = line.split("#", 1)[0].strip()
        if content:
            pattern, *owners = content.split()
            entries.append((pattern, owners))
    return entries


def is_real_owner(owner: str) -> bool:
    """Return True if an owner handle is a valid non-placeholder GitHub handle."""
    return (
        bool(GITHUB_OWNER_PATTERN.match(owner))
        and owner.lower() not in PLACEHOLDER_OWNERS
    )


def find_codeowners_problems(text: str) -> list[str]:
    """Validate CODEOWNERS entries for real owners and all protected control paths."""
    entries = parse_codeowners(text)
    problems: list[str] = []

    for pattern, owners in entries:
        if not owners:
            problems.append(
                f"CODEOWNERS: '{pattern}' has no owner, which removes review for it"
            )
        for owner in owners:
            if not is_real_owner(owner):
                problems.append(
                    f"CODEOWNERS: '{pattern}' has placeholder or invalid owner '{owner}'"
                )

    owned_patterns = {pattern for pattern, owners in entries if owners}
    for path in CODE_OWNED_PATHS:
        if path not in owned_patterns:
            problems.append(f"CODEOWNERS: '{path}' must have an owner")
    return problems


# ------------------------------------------------------------- Dependabot


def _group_matches_codeql(group_cfg: Any) -> bool:
    """Return True if a single Dependabot group config matches `github/codeql-action*`."""
    if not isinstance(group_cfg, dict):
        return False
    patterns = group_cfg.get("patterns")
    if not isinstance(patterns, list):
        return False
    return any(isinstance(p, str) and p.strip() in CODEQL_ACTION_GROUP_PATTERNS for p in patterns)


def _has_codeql_action_group(updates: Sequence[Any]) -> bool:
    """Return True if a `github-actions` update entry groups `github/codeql-action*`."""
    for update in updates:
        if not isinstance(update, dict) or update.get("package-ecosystem") != "github-actions":
            continue
        groups = update.get("groups")
        if isinstance(groups, dict) and any(_group_matches_codeql(cfg) for cfg in groups.values()):
            return True
    return False


def find_dependabot_problems(config: dict[str, Any]) -> list[str]:
    """Verify Dependabot configuration version, scheduled ecosystems, and CodeQL grouping."""
    problems: list[str] = []
    if config.get("version") != 2:
        problems.append("dependabot.yml: version must be 2")

    updates = config.get("updates", [])
    watched = {
        update.get("package-ecosystem")
        for update in updates
        if isinstance(update, dict) and update.get("schedule", {}).get("interval")
    }
    for ecosystem in REQUIRED_DEPENDABOT_ECOSYSTEMS:
        if ecosystem not in watched:
            problems.append(f"dependabot.yml: must update '{ecosystem}' on a schedule")
    if "github-actions" in watched and not _has_codeql_action_group(updates):
        problems.append(
            "dependabot.yml: github-actions updates must group 'github/codeql-action*' "
            "so CodeQL actions stay on the same version"
        )
    return problems


# -------------------------------------------------------------- whole tree


def read_required_file(
    root: Path | str, relative_path: str, problems: list[str]
) -> str | None:
    """Read a required repository file or record a missing-file error."""
    path = Path(root) / relative_path
    if not path.is_file():
        problems.append(f"missing file: {relative_path}")
        return None
    return path.read_text(encoding="utf-8")


def validate_repository(root: Path | str, *, profile: str = "solo") -> list[str]:
    """Run all offline ruleset, CODEOWNERS, and Dependabot checks under `root`."""
    problems: list[str] = []
    ruleset_text = read_required_file(root, RULESET_PATH, problems)
    codeowners_text = read_required_file(root, CODEOWNERS_PATH, problems)
    dependabot_text = read_required_file(root, DEPENDABOT_PATH, problems)
    workflow_text = read_required_file(root, WORKFLOW_PATH, problems)

    if ruleset_text is not None and workflow_text is not None:
        problems.extend(
            find_ruleset_problems(json.loads(ruleset_text), workflow_job_names(root), profile=profile)
        )
    if codeowners_text is not None:
        problems.extend(find_codeowners_problems(codeowners_text))
    if dependabot_text is not None:
        problems.extend(
            find_dependabot_problems(yaml_fast.load_single(dependabot_text) or {})
        )
    return problems


def main(arguments: Sequence[str]) -> int:
    """CLI entrypoint for offline repository protection checks."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=None)
    parser.add_argument("--profile", choices=("solo", "small-team"), default="solo")
    options = parser.parse_args(list(arguments))
    root = resolve_project_root(options.root)

    problems = validate_repository(root, profile=options.profile)
    for problem in problems:
        print(f"ERROR: {problem}")
    if not problems:
        print("OK: main-branch ruleset, CODEOWNERS, and Dependabot are valid")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
