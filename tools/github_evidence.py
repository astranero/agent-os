#!/usr/bin/env python3
"""Collect review inputs from GitHub through read-only gh API calls."""

import datetime
import json
import re
import subprocess

import check_pull_request

_REVERT_OR_HOTFIX_RE = re.compile(r"\b(?:revert|hotfix)\b", re.IGNORECASE)


def compute_pr_flow_metrics(pull_request):
    """Extract DORA 2025 delivery-flow metrics from a GitHub PR API payload."""
    additions = int(pull_request.get("additions") or 0)
    deletions = int(pull_request.get("deletions") or 0)
    changed_lines = additions + deletions
    changed_files = int(pull_request.get("changed_files") or 0)

    def _parse_iso(raw):
        if not raw or not isinstance(raw, str):
            return None
        try:
            return datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None

    created = _parse_iso(pull_request.get("created_at"))
    merged = _parse_iso(pull_request.get("merged_at"))
    lead_time_hours = (
        round((merged - created).total_seconds() / 3600.0, 2)
        if created and merged and merged >= created
        else None
    )
    title = str(pull_request.get("title") or "")
    labels = [
        str(lbl.get("name") or "")
        for lbl in (pull_request.get("labels") or [])
        if isinstance(lbl, dict)
    ]
    is_rework = bool(
        _REVERT_OR_HOTFIX_RE.search(title)
        or any(_REVERT_OR_HOTFIX_RE.search(name) for name in labels)
    )
    return {
        "changed_lines": changed_lines,
        "changed_files": changed_files,
        "exceeds_small_batch": changed_lines > check_pull_request.DEFAULT_MAX_CHANGED_LINES,
        "lead_time_hours": lead_time_hours,
        "is_rework_or_revert": is_rework,
    }


class GitHubEvidenceError(RuntimeError):
    """Raised when live GitHub evidence cannot be collected safely."""


def _run_api(endpoint, runner):
    command = [
        "gh",
        "api",
        endpoint,
        "--header",
        "Accept: application/vnd.github+json",
    ]
    result = runner(command, capture_output=True, text=True)
    if result.returncode != 0:
        message = result.stderr.strip() or "gh api returned a non-zero exit status"
        raise GitHubEvidenceError(f"GitHub API request failed: {message}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise GitHubEvidenceError(
            f"GitHub API returned invalid JSON for {endpoint}"
        ) from error


def collect_review_inputs(repo, pull_request_number, runner=subprocess.run):
    """Return PR body, linked card, and check runs without writing to GitHub."""
    pr_endpoint = f"repos/{repo}/pulls/{pull_request_number}"
    pull_request = _run_api(pr_endpoint, runner)
    body = pull_request.get("body") or ""
    linked_issues = check_pull_request.linked_issue_numbers(body)
    if len(linked_issues) != 1:
        raise GitHubEvidenceError(
            "linked-card error: expected exactly one linked issue, found "
            f"{len(linked_issues)}"
        )

    issue_endpoint = f"repos/{repo}/issues/{linked_issues[0]}"
    issue = _run_api(issue_endpoint, runner)
    head_sha = pull_request.get("head", {}).get("sha")
    if not head_sha:
        raise GitHubEvidenceError("GitHub PR response has no head commit SHA")

    checks_endpoint = f"repos/{repo}/commits/{head_sha}/check-runs"
    checks = _run_api(checks_endpoint, runner)
    check_runs = checks.get("check_runs")
    if not isinstance(check_runs, list):
        raise GitHubEvidenceError("GitHub check-runs response has no check_runs list")

    return {
        "pr_body": body,
        "card": issue.get("body") or "",
        "check_runs": check_runs,
        "flow_metrics": compute_pr_flow_metrics(pull_request),
    }
