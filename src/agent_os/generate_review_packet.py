#!/usr/bin/env python3
"""Generate a deterministic local review packet from a PR body and card."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_os import (
    check_pull_request,
    github_evidence,
    validate_card,
    validate_traceability_report,
)

PACKET_SECTIONS = (
    "Summary",
    "Test evidence",
    "Security",
    "Preview",
    "Residual risks",
)


def read_sections(text: str) -> dict[str, str]:
    """Return Markdown H2 sections using the project's existing parser."""
    _, sections = validate_card.split_sections(text)
    return sections


def card_title(card_text: str) -> str:
    """Return the first level-one Markdown heading from a card."""
    for line in card_text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    raise ValueError("card: missing level-one title")


def _append_verified_report(
    lines: list[str], card_text: str, report_text: str
) -> None:
    """Append a verified JUnit traceability table to the packet lines."""
    rows = validate_traceability_report.verified_traceability_rows(
        card_text, report_text
    )
    lines.extend(
        (
            "",
            "## Verified test report",
            "",
            "| Acceptance criterion | Test | Qualified name | Result |",
            "|---|---|---|---|",
        )
    )
    for row in rows:
        lines.append(
            f"| {row['criterion']} | {row['test']} | "
            f"{row['qualified_name']} | {row['result']} |"
        )


def _append_verification_receipt(lines: list[str], receipt_text: str) -> None:
    """Append a Verification Receipt section (including Unverified surface)."""
    cleaned = receipt_text.strip()
    if not cleaned:
        raise ValueError("verification receipt is empty")
    lines.extend(("", "## Verification receipt", "", cleaned))


def _append_flow_metrics(
    lines: list[str], flow_metrics: dict[str, Any]
) -> None:
    """Append a DORA 2025 delivery-flow metrics table to the packet lines."""
    lead_time = flow_metrics.get("lead_time_hours")
    lead_time_display = "N/A" if lead_time is None else str(lead_time)
    exceeds = "Yes" if flow_metrics.get("exceeds_small_batch") else "No"
    rework = "Yes" if flow_metrics.get("is_rework_or_revert") else "No"
    lines.extend(
        (
            "",
            "## Delivery flow metrics",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Changed lines | {flow_metrics.get('changed_lines', 0)} |",
            f"| Changed files | {flow_metrics.get('changed_files', 0)} |",
            f"| Exceeds small batch | {exceeds} |",
            f"| Lead time (hours) | {lead_time_display} |",
            f"| Rework or revert | {rework} |",
        )
    )


def build_packet(
    pr_body: str,
    card_text: str,
    report_text: str | None = None,
    verification_receipt: str | None = None,
) -> str:
    """Validate inputs and return a stable review packet string."""
    errors = check_pull_request.check_pull_request(pr_body, card_text, draft=False)
    if errors:
        raise ValueError("\n".join(errors))

    card_sections = read_sections(card_text)
    pr_sections = read_sections(pr_body)
    lines = [
        f"# Review packet — {card_title(card_text)}",
        "",
        "## User story",
        "",
        card_sections["User story"].strip(),
        "",
        "## Scope",
        "",
        card_sections["Scope"].strip(),
        "",
        "## Acceptance traceability",
        "",
        card_sections["Traceability"].strip(),
    ]

    for section_name in PACKET_SECTIONS:
        lines.extend(("", f"## {section_name}", "", pr_sections[section_name].strip()))

    if report_text is not None:
        _append_verified_report(lines, card_text, report_text)
    if verification_receipt is not None:
        _append_verification_receipt(lines, verification_receipt)

    lines.append("")
    return "\n".join(lines)


def build_live_packet(
    review_inputs: dict[str, Any],
    report_text: str | None = None,
    verification_receipt: str | None = None,
) -> str:
    """Build a packet from collected inputs, live checks, and delivery flow metrics."""
    packet = build_packet(
        review_inputs["pr_body"],
        review_inputs["card"],
        report_text,
        verification_receipt=verification_receipt,
    )
    lines = packet.rstrip("\n").splitlines()
    if review_inputs.get("flow_metrics"):
        _append_flow_metrics(lines, review_inputs["flow_metrics"])
    lines.extend(
        ("", "## Live checks", "", "| Check | Status | Conclusion |", "|---|---|---|")
    )
    for check in review_inputs["check_runs"]:
        lines.append(
            f"| {check.get('name')} | {check.get('status')} | "
            f"{check.get('conclusion')} |"
        )
    lines.append("")
    return "\n".join(lines)


def build_argument_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for review-packet generation."""
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pr-body", type=Path)
    source.add_argument("--repo")
    parser.add_argument("--card", type=Path)
    parser.add_argument("--pr", type=int)
    parser.add_argument("--junit-xml", type=Path)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    return parser


def _read_optional_text(path: Path | None) -> str | None:
    """Read UTF-8 text from an optional path."""
    return path.read_text(encoding="utf-8") if path is not None else None


def main(arguments: Sequence[str]) -> int:
    """CLI entrypoint for offline or live GitHub review-packet generation."""
    options = build_argument_parser().parse_args(list(arguments))
    try:
        report_text = _read_optional_text(options.junit_xml)
        receipt_text = _read_optional_text(options.receipt)
        if options.repo:
            if options.pr is None or options.card is not None:
                raise ValueError("live mode requires --repo and --pr, without --card")
            packet = build_live_packet(
                github_evidence.collect_review_inputs(options.repo, options.pr),
                report_text,
                verification_receipt=receipt_text,
            )
        else:
            if options.card is None or options.pr is not None:
                raise ValueError("offline mode requires --pr-body and --card")
            packet = build_packet(
                options.pr_body.read_text(encoding="utf-8"),
                options.card.read_text(encoding="utf-8"),
                report_text,
                verification_receipt=receipt_text,
            )
    except (OSError, ValueError, github_evidence.GitHubEvidenceError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    options.output.write_text(packet, encoding="utf-8")
    print(f"OK: wrote review packet to {options.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
