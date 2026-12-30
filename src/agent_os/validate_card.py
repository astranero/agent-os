#!/usr/bin/env python3
"""Validate implementation cards for the Ready and Review stages.

A card is a Markdown document with a `# ID — Title` heading and the `##`
sections listed in REQUIRED_CARD_SECTIONS. Acceptance criteria are Gherkin
scenarios inside a ```gherkin block; the Traceability section maps every
scenario to a test.

Ready stage: every section is present and filled in, the user story has the
standard form, every scenario is well formed, at least one scenario is tagged
@failure, and every scenario has a traceability row with a test location, and
the Reuse and cost section records the decision (existing, open-source, build,
or paid) and the alternatives checked; a paid decision also names its human
approver.

Review stage: everything above, and every traceability result is Passed.

Usage:
    python3 tools/validate_card.py [--stage ready|review] [--json] CARD.md...

Exit code 0 means every card is valid; 1 means errors; 2 means bad usage.
"""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_os import telemetry

REQUIRED_CARD_SECTIONS = (
    "User story",
    "Scope",
    "Non-goals",
    "Acceptance criteria",
    "Contract",
    "Test plan",
    "Security impact",
    "Dependencies",
    "Reuse and cost",
    "Verification commands",
    "Traceability",
)

STAGES = ("ready", "review")

# Order of preference from engineering.md: reuse what the project already
# has, then a viable open-source project, then build, and pay only last.
REUSE_DECISIONS = ("existing", "open-source", "build", "paid")
PAID_DECISION = "paid"
RESULT_VALUES = ("Pending", "Passed", "Failed")
PASSED_RESULT = "Passed"
FAILURE_TAG = "@failure"
TRACEABILITY_HEADER = ("Acceptance criterion", "Test", "Result")

STEP_RANK = {"Given": 0, "When": 1, "Then": 2}
CONTINUATION_KEYWORDS = ("And", "But")

TITLE_PATTERN = re.compile(r"^#\s+(.+?)\s*$")
SECTION_PATTERN = re.compile(r"^##\s+(.+?)\s*$")
FENCE_PATTERN = re.compile(r"^\s*```")
GHERKIN_BLOCK_PATTERN = re.compile(r"```gherkin[^\n]*\n(.*?)```", re.DOTALL)
CODE_PATTERN = re.compile(r"```.*?```|`[^`\n]+`", re.DOTALL)
COMMENT_PATTERN = re.compile(r"<!--.*?-->", re.DOTALL)
_AS_PREFIX_RE = re.compile(r"^as ", re.IGNORECASE)
_ROLE_PREFIX_RE = re.compile(r"^(?:a|an|the) ", re.IGNORECASE)
_I_WANT_SPLIT_RE = re.compile(r" i want ", re.IGNORECASE)
_SO_THAT_SPLIT_RE = re.compile(r" so that ", re.IGNORECASE)
# Template placeholders may wrap across lines, so `<...>` may contain newlines.
PLACEHOLDER_PATTERN = re.compile(r"\bTBD\b|\bTODO\b|<[^<>]+>")
SEPARATOR_CELL_PATTERN = re.compile(r"^:?-+:?$")
SCENARIO_PATTERN = re.compile(r"^(?:Scenario|Scenario Outline|Example):\s*(.+)$")
STEP_PATTERN = re.compile(r"^(Given|When|Then|And|But)\s+(.+)$")
REUSE_FIELD_PATTERN = re.compile(
    r"^(Decision|Alternatives checked|Approved by):[ \t]*(.*)$", re.MULTILINE
)

# A heuristic, not proof: Then steps should describe what a user or caller
# observes, so wording about calls and code structure is rejected.
IMPLEMENTATION_DETAIL_PATTERN = re.compile(
    r"\b(is called|was called|are called|gets called|calls|invokes?|invoked|"
    r"method|function|private|mock(?:ed)?|stub(?:bed)?)\b",
    re.IGNORECASE,
)


def parse_card(card_text: str) -> dict[str, Any]:
    """Return the card model described by card-readiness.schema.json."""
    model, _ = parse_card_with_step_order_problems(card_text)
    return model


def validate_card(card_text: str, stage: str = "ready") -> list[str]:
    """Return a list of human-readable errors; an empty list means valid."""
    if stage not in STAGES:
        raise ValueError(f"stage must be one of {', '.join(STAGES)}, not {stage!r}")

    model, step_order_problems = parse_card_with_step_order_problems(card_text)
    errors: list[str] = []
    if model["title"] is None:
        errors.append("card has no '# ID — Title' heading")
    elif PLACEHOLDER_PATTERN.search(model["title"]):
        errors.append(f"title contains placeholder: {model['title']}")
    errors.extend(validate_sections(model["sections"]))
    if "User story" in model["sections"] and model["user_story"] is None:
        errors.append("User story: must read 'As a ..., I want ..., so that ...'")
    if "Reuse and cost" in model["sections"]:
        errors.extend(validate_reuse(model["reuse"]))
    errors.extend(validate_scenarios(model, step_order_problems))
    errors.extend(validate_traceability(model, stage))
    return errors


def parse_card_with_step_order_problems(
    card_text: str,
) -> tuple[dict[str, Any], dict[str, list[str]]]:
    """Parse a card into its structured model alongside Gherkin step-order errors."""
    title, sections = split_sections(card_text)
    scenarios, background, step_order_problems = parse_gherkin(
        sections.get("Acceptance criteria", "")
    )
    model = {
        "title": title,
        "sections": sections,
        "user_story": parse_user_story(sections.get("User story", "")),
        "background": background,
        "scenarios": scenarios,
        "traceability": parse_traceability(sections.get("Traceability", ""))[0],
        "reuse": parse_reuse(sections.get("Reuse and cost", "")),
    }
    return model, step_order_problems


def _match_heading(line: str, inside_fence: bool) -> tuple[str | None, str | None]:
    """Return `(section_name, title_name)` for a heading outside code fences."""
    if inside_fence:
        return None, None
    section_match = SECTION_PATTERN.match(line)
    if section_match:
        return section_match.group(1), None
    title_match = TITLE_PATTERN.match(line)
    return (None, title_match.group(1)) if title_match else (None, None)


def _flush_section(
    sections: dict[str, str], section_name: str | None, lines: list[str]
) -> None:
    """Persist accumulated section body lines into the sections mapping."""
    if section_name is not None:
        sections[section_name] = "\n".join(lines).strip()


def split_sections(card_text: str) -> tuple[str | None, dict[str, str]]:
    """Split on `#` and `##` headings that are outside code fences."""
    title: str | None = None
    sections: dict[str, str] = {}
    current_section: str | None = None
    current_lines: list[str] = []
    inside_fence = False

    for line in card_text.splitlines():
        if FENCE_PATTERN.match(line):
            inside_fence = not inside_fence
        section_name, heading_title = _match_heading(line, inside_fence)
        if section_name is not None:
            _flush_section(sections, current_section, current_lines)
            current_section = section_name
            current_lines = []
        elif heading_title is not None and title is None and current_section is None:
            title = heading_title
        elif current_section is not None:
            current_lines.append(line)

    _flush_section(sections, current_section, current_lines)
    return title, sections


def strip_html_comments(text: str) -> str:
    """Remove `<!--...-->` HTML comments in strictly linear time using `str.find()`."""
    if "<!--" not in text or "-->" not in text:
        return text
    parts: list[str] = []
    cursor = 0
    while True:
        start = text.find("<!--", cursor)
        if start == -1:
            parts.append(text[cursor:])
            break
        end = text.find("-->", start + 4)
        if end == -1:
            parts.append(text[cursor:])
            break
        parts.append(text[cursor:start])
        cursor = end + 3
    return "".join(parts)


def parse_user_story(text: str) -> dict[str, str] | None:
    """Parse an 'As a ..., I want ..., so that ...' user story in linear time."""
    normalized = " ".join(strip_html_comments(text).split())
    if not _AS_PREFIX_RE.match(normalized):
        return None
    iw_parts = _I_WANT_SPLIT_RE.split(normalized[3:], maxsplit=1)
    if len(iw_parts) != 2:
        return None
    role = iw_parts[0].removesuffix(",").strip()
    if not _ROLE_PREFIX_RE.match(role):
        return None
    st_parts = _SO_THAT_SPLIT_RE.split(iw_parts[1], maxsplit=1)
    if len(st_parts) != 2:
        return None
    capability = st_parts[0].removesuffix(",").strip()
    value = st_parts[1].removesuffix(".").strip()
    if not capability or not value:
        return None
    return {"role": role, "capability": capability, "value": value}


def parse_reuse(text: str) -> dict[str, str | None]:
    """Read the `Decision:`, `Alternatives checked:`, `Approved by:` lines.

    A field's value continues on following lines until the next field.
    """
    fields: dict[str, str | None] = {
        "decision": None,
        "alternatives_checked": None,
        "approved_by": None,
    }
    matches = list(REUSE_FIELD_PATTERN.finditer(strip_html_comments(text)))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else None
        continuation = match.string[match.end():end]
        value = " ".join((match.group(2) + " " + continuation).split())
        key = match.group(1).lower().replace(" ", "_")
        fields[key] = value or None
    return fields


def validate_reuse(reuse: dict[str, str | None]) -> list[str]:
    """Validate Reuse and cost decision, alternatives checked, and paid approver."""
    errors: list[str] = []
    decision = reuse["decision"]
    if decision is None:
        errors.append(
            "Reuse and cost: missing 'Decision:' "
            f"(one of {', '.join(REUSE_DECISIONS)})"
        )
    elif decision not in REUSE_DECISIONS:
        errors.append(
            f"Reuse and cost: Decision '{decision}' is not one of "
            f"{', '.join(REUSE_DECISIONS)}"
        )
    if reuse["alternatives_checked"] is None:
        errors.append(
            "Reuse and cost: missing 'Alternatives checked:' "
            "(existing code and open-source options considered, with cost)"
        )
    if decision == PAID_DECISION and reuse["approved_by"] is None:
        errors.append(
            "Reuse and cost: a paid option needs 'Approved by:' naming the human "
            "who approved the cost"
        )
    return errors


def _extract_gherkin_lines(acceptance_text: str) -> list[str]:
    """Collect stripped lines from all ```gherkin fenced blocks."""
    lines: list[str] = []
    for block in GHERKIN_BLOCK_PATTERN.findall(acceptance_text):
        lines.extend(raw.strip() for raw in block.splitlines())
    return lines


def _is_ignored_gherkin_line(line: str) -> bool:
    """Return True for comments, blank lines, tables, and Feature/Examples headers."""
    return (
        not line
        or line.startswith(("#", "|"))
        or line.startswith(("Feature:", "Examples:"))
    )


def _start_gherkin_scenario(state: dict[str, Any], name: str) -> None:
    """Begin parsing a new scenario and attach accumulated tags."""
    scenario = {
        "name": name.strip(),
        "tags": list(state["pending_tags"]),
        "given": [],
        "when": [],
        "then": [],
    }
    state["scenarios"].append(scenario)
    state["current"] = scenario
    state["current_steps"] = "scenario"
    state["pending_tags"] = []
    state["highest_rank"] = -1
    state["previous_keyword"] = None


def _record_gherkin_step(state: dict[str, Any], line: str) -> None:
    """Parse a Given/When/Then/And/But line and record ordering violations."""
    step_match = STEP_PATTERN.match(line)
    if not step_match or state["current_steps"] is None:
        return
    keyword, step_text = step_match.groups()
    if keyword in CONTINUATION_KEYWORDS:
        keyword = state["previous_keyword"] or "Given"
    state["previous_keyword"] = keyword

    if state["current_steps"] == "background":
        state["background"].append(step_text)
        return

    rank = STEP_RANK[keyword]
    if rank < state["highest_rank"]:
        problem = (
            "Given after When or Then" if keyword == "Given" else "When after Then"
        )
        state["step_order_problems"].setdefault(state["current"]["name"], []).append(
            problem
        )
    state["highest_rank"] = max(state["highest_rank"], rank)
    state["current"][keyword.lower()].append(step_text)


def parse_gherkin(
    acceptance_text: str,
) -> tuple[list[dict[str, Any]], list[str], dict[str, list[str]]]:
    """Parse scenarios from ```gherkin blocks.

    Returns (scenarios, background_given_steps, step_order_problems), where
    step_order_problems maps a scenario name to its ordering errors.
    """
    state: dict[str, Any] = {
        "scenarios": [],
        "background": [],
        "step_order_problems": {},
        "pending_tags": [],
        "current": None,
        "current_steps": None,
        "highest_rank": -1,
        "previous_keyword": None,
    }

    for line in _extract_gherkin_lines(acceptance_text):
        if _is_ignored_gherkin_line(line):
            continue
        if line.startswith("@"):
            state["pending_tags"].extend(line.split())
            continue
        if line.startswith("Background:"):
            state["current"] = None
            state["current_steps"] = "background"
            state["highest_rank"] = -1
            state["previous_keyword"] = None
            continue
        scenario_match = SCENARIO_PATTERN.match(line)
        if scenario_match:
            _start_gherkin_scenario(state, scenario_match.group(1))
            continue
        _record_gherkin_step(state, line)

    return state["scenarios"], state["background"], state["step_order_problems"]


def parse_traceability(text: str) -> tuple[list[dict[str, str]], list[str]]:
    """Return (rows, errors) for the first Markdown table in the section."""
    table_lines = [line.strip() for line in text.splitlines() if line.strip().startswith("|")]
    expected_header = " | ".join(TRACEABILITY_HEADER)
    if not table_lines:
        return [], [f"Traceability: no table found; expected header '{expected_header}'"]

    header = split_table_row(table_lines[0])
    if tuple(header) != TRACEABILITY_HEADER:
        return [], [f"Traceability: header must be '{expected_header}'"]

    rows: list[dict[str, str]] = []
    errors: list[str] = []
    for line in table_lines[1:]:
        cells = split_table_row(line)
        if all(SEPARATOR_CELL_PATTERN.match(cell) for cell in cells if cell):
            continue
        if len(cells) != len(TRACEABILITY_HEADER):
            errors.append(f"Traceability: row has {len(cells)} cells, expected 3: {line}")
            continue
        criterion, test_location, result = cells
        rows.append({"criterion": criterion, "test": test_location, "result": result})
    return rows, errors


def split_table_row(line: str) -> list[str]:
    """Split a Markdown table row into stripped cell values."""
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def validate_sections(sections: dict[str, str]) -> list[str]:
    """Check required card sections for presence, non-emptiness, and placeholders."""
    errors: list[str] = []
    for name in REQUIRED_CARD_SECTIONS:
        if name not in sections:
            errors.append(f"missing section '{name}'")
            continue
        visible_text = strip_html_comments(sections[name]).strip()
        if not visible_text:
            errors.append(f"section '{name}' is empty")
            continue
        prose = CODE_PATTERN.sub("", visible_text)
        placeholder = PLACEHOLDER_PATTERN.search(prose)
        if placeholder:
            errors.append(
                f"section '{name}' contains placeholder '{placeholder.group(0)}'"
            )

    commands = sections.get("Verification commands", "")
    if commands and not CODE_PATTERN.search(commands):
        errors.append("Verification commands: no command in a code span or block")
    return errors


def _validate_single_scenario(
    scenario: dict[str, Any],
    has_background: bool,
    seen_names: set[str],
    order_problems: list[str],
) -> list[str]:
    """Validate structure, step ordering, and observable Then steps for one scenario."""
    errors: list[str] = []
    name = scenario["name"]
    prefix = f"scenario '{name}'"
    if name in seen_names:
        errors.append(f"{prefix}: duplicate scenario name")
    seen_names.add(name)

    if not scenario["given"] and not has_background:
        errors.append(f"{prefix} has no Given")
    when_count = len(scenario["when"])
    if when_count != 1:
        errors.append(f"{prefix} has {when_count} When steps; expected exactly 1")
    if not scenario["then"]:
        errors.append(f"{prefix} has no Then")

    errors.extend(f"{prefix}: step out of order ({problem})" for problem in order_problems)
    errors.extend(
        f"{prefix}: Then '{then_step}' describes an implementation "
        "detail instead of an observable result"
        for then_step in scenario["then"]
        if IMPLEMENTATION_DETAIL_PATTERN.search(then_step)
    )
    return errors


def validate_scenarios(
    model: dict[str, Any], step_order_problems: dict[str, list[str]]
) -> list[str]:
    """Validate all Gherkin scenarios and require at least one @failure tag."""
    scenarios = model["scenarios"]
    if not scenarios:
        return ["Acceptance criteria: no Gherkin scenarios found in a ```gherkin block"]

    errors: list[str] = []
    seen_names: set[str] = set()
    has_background = bool(model["background"])
    for scenario in scenarios:
        errors.extend(
            _validate_single_scenario(
                scenario,
                has_background,
                seen_names,
                step_order_problems.get(scenario["name"], []),
            )
        )

    if not any(FAILURE_TAG in scenario["tags"] for scenario in scenarios):
        errors.append(f"Acceptance criteria: no scenario tagged {FAILURE_TAG}")
    return errors


def validate_traceability(model: dict[str, Any], stage: str) -> list[str]:
    """Validate scenario-to-test traceability rows for the requested stage."""
    rows, errors = parse_traceability(model["sections"].get("Traceability", ""))
    if "Traceability" not in model["sections"]:
        return []

    scenario_names = {scenario["name"] for scenario in model["scenarios"]}
    traced_names = {row["criterion"] for row in rows}

    for name in sorted(scenario_names - traced_names):
        errors.append(f"scenario '{name}' has no traceability row")
    for row in rows:
        prefix = f"traceability row '{row['criterion']}'"
        if row["criterion"] not in scenario_names:
            errors.append(f"{prefix}: unknown scenario '{row['criterion']}'")
        if not row["test"]:
            errors.append(f"{prefix} has no test location")
        if row["result"] not in RESULT_VALUES:
            errors.append(
                f"{prefix}: result '{row['result']}' is not one of "
                f"{', '.join(RESULT_VALUES)}"
            )
        elif stage == "review" and row["result"] != PASSED_RESULT:
            errors.append(f"{prefix}: result is {row['result']}, not Passed")
    return errors


def build_argument_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for card validation."""
    parser = argparse.ArgumentParser(
        description="Validate implementation cards for the Ready or Review stage."
    )
    parser.add_argument("cards", nargs="+", type=Path, help="Markdown card files")
    parser.add_argument("--stage", choices=STAGES, default="ready")
    parser.add_argument(
        "--json", action="store_true", help="print the parsed card model and errors"
    )
    return parser


def _print_card_reports(reports: list[dict[str, Any]], stage: str, as_json: bool) -> None:
    if as_json:
        print(json.dumps(reports, ensure_ascii=False, indent=2))
        return
    for report in reports:
        if not report["errors"]:
            print(f"OK: {report['path']} is valid for stage '{stage}'")
            continue
        for error in report["errors"]:
            print(f"ERROR: {report['path']}: {error}")


def main(arguments: Sequence[str]) -> int:
    """CLI entrypoint for validating one or more implementation cards."""
    options = build_argument_parser().parse_args(list(arguments))
    card_id = options.cards[0].stem if len(options.cards) == 1 else None
    with telemetry.span("card.validate", card_id=card_id) as sp:
        reports = [
            {
                "path": str(card_path),
                "card": parse_card(text := card_path.read_text(encoding="utf-8")),
                "errors": validate_card(text, stage=options.stage),
            }
            for card_path in options.cards
        ]
        _print_card_reports(reports, options.stage, options.json)
        all_errors = [err for report in reports for err in report["errors"]]
        if all_errors:
            sp.fail("infra", error_type="CardValidationError", message=all_errors[0])
            return 1
        return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
