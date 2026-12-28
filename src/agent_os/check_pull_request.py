#!/usr/bin/env python3
"""Pull-request gate: one linked card, a complete description, a valid card.

A draft pull request is work in progress: its description must have every
section, and its linked card must pass the Ready stage. A pull request that is
ready for review must also have no template placeholders left, pass the small-batch
line ceiling (excluding lockfiles and generated files, unless waived with
`size/waived` and a recorded rationale), and have its card pass the Review stage.

Usage:
    python3 tools/check_pull_request.py linked-issue PR_BODY.md
        Print the linked card's issue number; exit 1 unless exactly one.
    python3 tools/check_pull_request.py check --pr-body PR_BODY.md \\
        --card CARD.md --draft true|false
        Exit 0 when the gate passes; 1 with one ERROR line per problem.
"""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_os import validate_card
from agent_os.generate_github_templates import REQUIRED_PULL_REQUEST_SECTIONS

# GitHub's closing keywords; only these link a pull request to an issue.
CLOSING_REFERENCE_PATTERN = re.compile(
    r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?):?\s+#(\d+)\b", re.IGNORECASE
)

DEFAULT_MAX_CHANGED_LINES = 400
SIZE_WAIVER_LABEL = "size/waived"
SIZE_WAIVER_REASON_PATTERN = re.compile(
    r"(?im)^(?:size\s+waiver|waiver\s+rationale):\s*(.+?)\s*$"
)

EXCLUDED_BATCH_SIZE_FILES = frozenset(
    {
        "uv.lock",
        "package-lock.json",
        "Cargo.lock",
        "poetry.lock",
        "pnpm-lock.yaml",
        "yarn.lock",
        "Pipfile.lock",
    }
)

EXCLUDED_BATCH_SIZE_PATHS = frozenset(
    {
        ".repo-guard/metrics-history.jsonl",
        ".repo-guard/rule-feedback.jsonl",
    }
)

EXCLUDED_BATCH_SIZE_PREFIXES = (
    ".github/ISSUE_TEMPLATE/",
    ".github/agents/",
    ".agents/skills/",
    ".cursor/rules/",
    "plugins/agent-os/",
    "src/agent_os/data/",
)


def linked_issue_numbers(pull_request_body: str) -> list[int]:
    """Return unique GitHub issue numbers linked with closing keywords."""
    visible_text = validate_card.COMMENT_PATTERN.sub("", pull_request_body)
    numbers: list[int] = []
    for match in CLOSING_REFERENCE_PATTERN.finditer(visible_text):
        number = int(match.group(1))
        if number not in numbers:
            numbers.append(number)
    return numbers


def is_excluded_from_batch_size(file_path: str) -> bool:
    """Return True if a path is a lockfile, generated artifact, or telemetry log."""
    normalized = file_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    if normalized in EXCLUDED_BATCH_SIZE_PATHS:
        return True
    file_name = normalized.rsplit("/", 1)[-1]
    if file_name in EXCLUDED_BATCH_SIZE_FILES:
        return True
    return normalized.startswith(EXCLUDED_BATCH_SIZE_PREFIXES)


def count_batch_changed_lines(file_changes: Sequence[dict[str, Any]]) -> int:
    """Sum additions and deletions excluding lockfiles and generated files."""
    total = 0
    for entry in file_changes:
        filename = str(entry.get("filename") or "")
        if is_excluded_from_batch_size(filename):
            continue
        total += int(entry.get("additions") or 0) + int(entry.get("deletions") or 0)
    return total


def extract_waiver_rationale(pull_request_body: str) -> str | None:
    """Extract an explicit `Size waiver: <reason>` rationale from a PR body."""
    visible_text = validate_card.COMMENT_PATTERN.sub("", pull_request_body)
    match = SIZE_WAIVER_REASON_PATTERN.search(visible_text)
    if not match:
        return None
    rationale = match.group(1).strip()
    return rationale or None


def _has_size_waiver_label(labels: Sequence[str] | None) -> bool:
    """Return True when the PR carries the explicit size waiver label."""
    if not labels:
        return False
    return any(label.strip().lower() == SIZE_WAIVER_LABEL for label in labels)


def check_batch_size(
    changed_lines: int | None,
    max_changed_lines: int = DEFAULT_MAX_CHANGED_LINES,
    allow_large_pr: bool = False,
    *,
    labels: Sequence[str] | None = None,
    waiver_reason: str | None = None,
) -> list[str]:
    """Enforce DORA 2025 small-batch ceiling matching .ai/principles/engineering.md."""
    if changed_lines is None or allow_large_pr or changed_lines <= max_changed_lines:
        return []
    if _has_size_waiver_label(labels):
        if waiver_reason and waiver_reason.strip():
            return []
        return [
            f"pull request: label '{SIZE_WAIVER_LABEL}' requires a recorded rationale "
            "(pass --waiver-reason or include 'Size waiver: <reason>' in the PR body)"
        ]
    return [
        f"pull request: batch size {changed_lines} changed lines exceeds "
        f"small-batch ceiling of {max_changed_lines} (split into smaller PRs, "
        f"apply '{SIZE_WAIVER_LABEL}' with a rationale, or pass --allow-large-pr "
        "with an approved waiver)"
    ]


@dataclass(frozen=True)
class PullRequestCheckOptions:
    """Optional batch-size and waiver settings for `check_pull_request`."""

    changed_lines: int | None = None
    max_changed_lines: int = DEFAULT_MAX_CHANGED_LINES
    allow_large_pr: bool = False
    file_changes: Sequence[dict[str, Any]] | None = None
    labels: Sequence[str] | None = None
    waiver_reason: str | None = None


def _resolve_check_options(
    options: PullRequestCheckOptions | None, overrides: dict[str, Any]
) -> PullRequestCheckOptions:
    """Build `PullRequestCheckOptions` from an optional dataclass and keyword overrides."""
    base = options or PullRequestCheckOptions()
    if not overrides:
        return base
    valid_fields = {
        "changed_lines",
        "max_changed_lines",
        "allow_large_pr",
        "file_changes",
        "labels",
        "waiver_reason",
    }
    unknown = sorted(set(overrides) - valid_fields)
    if unknown:
        raise TypeError(f"unexpected keyword argument(s): {', '.join(unknown)}")
    return PullRequestCheckOptions(
        changed_lines=overrides.get("changed_lines", base.changed_lines),
        max_changed_lines=overrides.get("max_changed_lines", base.max_changed_lines),
        allow_large_pr=overrides.get("allow_large_pr", base.allow_large_pr),
        file_changes=overrides.get("file_changes", base.file_changes),
        labels=overrides.get("labels", base.labels),
        waiver_reason=overrides.get("waiver_reason", base.waiver_reason),
    )


def check_pull_request(
    pull_request_body: str,
    card_text: str,
    draft: bool,
    options: PullRequestCheckOptions | None = None,
    **overrides: Any,
) -> list[str]:
    """Return a list of errors; an empty list means the gate passes."""
    cfg = _resolve_check_options(options, overrides)
    errors = check_linked_card(pull_request_body)
    errors.extend(check_description(pull_request_body, draft))
    if not draft:
        effective_lines = (
            count_batch_changed_lines(cfg.file_changes)
            if cfg.file_changes is not None
            else cfg.changed_lines
        )
        effective_waiver = cfg.waiver_reason or extract_waiver_rationale(pull_request_body)
        errors.extend(
            check_batch_size(
                effective_lines,
                cfg.max_changed_lines,
                cfg.allow_large_pr,
                labels=cfg.labels,
                waiver_reason=effective_waiver,
            )
        )
    card_stage = "ready" if draft else "review"
    errors.extend(
        f"card: {error}"
        for error in validate_card.validate_card(card_text, stage=card_stage)
    )
    return errors


def check_linked_card(pull_request_body: str) -> list[str]:
    """Verify the PR body links exactly one implementation card via closing keywords."""
    numbers = linked_issue_numbers(pull_request_body)
    if not numbers:
        return ["pull request: no linked card; add 'Closes #<issue>' to the Card section"]
    if len(numbers) > 1:
        listed = ", ".join(f"#{number}" for number in numbers)
        return [f"pull request: links {len(numbers)} cards ({listed}); link exactly one"]
    return []


def check_description(pull_request_body: str, draft: bool) -> list[str]:
    """Validate required PR sections and reject placeholders once ready for review."""
    _, sections = validate_card.split_sections(pull_request_body)
    errors: list[str] = []
    for name in REQUIRED_PULL_REQUEST_SECTIONS:
        if name not in sections:
            errors.append(f"pull request: missing section '{name}'")
            continue
        if draft:
            continue
        visible_text = validate_card.COMMENT_PATTERN.sub("", sections[name]).strip()
        if not visible_text:
            errors.append(f"pull request: section '{name}' is empty")
            continue
        prose = validate_card.CODE_PATTERN.sub("", visible_text)
        placeholder = validate_card.PLACEHOLDER_PATTERN.search(prose)
        if placeholder:
            errors.append(
                f"pull request: section '{name}' contains placeholder "
                f"'{placeholder.group(0)}'"
            )
    return errors


def parse_boolean(text: str) -> bool:
    """Parse a strict 'true' or 'false' CLI flag value."""
    normalized = text.strip().lower()
    if normalized not in ("true", "false"):
        raise argparse.ArgumentTypeError("expected 'true' or 'false'")
    return normalized == "true"


def build_argument_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for linked-issue extraction and PR checks."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    linked = commands.add_parser("linked-issue", help="print the linked issue number")
    linked.add_argument("pr_body", type=Path)

    check = commands.add_parser("check", help="run the pull-request gate")
    check.add_argument("--pr-body", type=Path, required=True)
    check.add_argument("--card", type=Path, required=True)
    check.add_argument("--draft", type=parse_boolean, required=True)
    check.add_argument("--changed-lines", type=int, default=None)
    check.add_argument("--files-json", type=Path, default=None)
    check.add_argument("--max-changed-lines", type=int, default=DEFAULT_MAX_CHANGED_LINES)
    check.add_argument("--allow-large-pr", action="store_true", default=False)
    check.add_argument("--label", action="append", dest="labels", default=[])
    check.add_argument("--waiver-reason", default=None)
    return parser


def _load_file_changes(path: Path | None) -> list[dict[str, Any]] | None:
    """Load an optional JSON list of changed file records."""
    if path is None:
        return None
    loaded = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, list):
        raise ValueError("--files-json must contain a JSON list of file objects")
    return [entry for entry in loaded if isinstance(entry, dict)]


def main(arguments: Sequence[str]) -> int:
    """CLI entrypoint for pull-request gate checks."""
    options = build_argument_parser().parse_args(list(arguments))

    if options.command == "linked-issue":
        body = options.pr_body.read_text(encoding="utf-8")
        problems = check_linked_card(body)
        if problems:
            print(f"ERROR: {problems[0]}", file=sys.stderr)
            return 1
        print(linked_issue_numbers(body)[0])
        return 0

    file_changes = _load_file_changes(options.files_json)
    errors = check_pull_request(
        options.pr_body.read_text(encoding="utf-8"),
        options.card.read_text(encoding="utf-8"),
        draft=options.draft,
        changed_lines=options.changed_lines,
        max_changed_lines=options.max_changed_lines,
        allow_large_pr=options.allow_large_pr,
        file_changes=file_changes,
        labels=options.labels,
        waiver_reason=options.waiver_reason,
    )
    for error in errors:
        print(f"ERROR: {error}")
    if errors:
        return 1
    stage = "Ready" if options.draft else "Review"
    print(f"OK: pull request and linked card pass the {stage} gate")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
