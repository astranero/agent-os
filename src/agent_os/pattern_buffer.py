#!/usr/bin/env python3
"""Deterministic pattern-buffer and transcript correction-mining CLI for Agent OS.

Manages a human-readable Markdown table of recurring antipatterns and agent
mistakes (default: `<repo>/.agents/pattern-buffer.md`; pass `--global` for
`~/.gemini/config/pattern-buffer.md`). Zero third-party dependencies.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys

VALID_SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: idx for idx, name in enumerate(VALID_SEVERITIES)}
MAX_EXAMPLES = 5
HEADER_LINE = (
    "| ID | Status | Severity | Count | Pattern | Examples | Constraint | Last Seen |"
)
SEPARATOR_LINE = "| :--- | :--- | :--- | ---: | :--- | :--- | :--- | :--- |"

_USER_REQUEST_OPEN = "<USER_REQUEST>"
_USER_REQUEST_CLOSE = "</USER_REQUEST>"
_META_TAG_NAMES = ("ADDITIONAL_METADATA", "USER_SETTINGS_CHANGE", "SYSTEM_MESSAGE")
CORRECTION_RE = re.compile(
    r"\b("
    r"don't|do not|stop doing|never do|why did you|you forgot|"
    r"instead of|not what i|wrong|still broken|again you|"
    r"always run|should have|don't skip|älä|väärin"
    r")\b",
    re.IGNORECASE,
)


@dataclass
class BufferEntry:
    """Single row stored in a pattern-buffer Markdown table."""

    entry_id: str
    status: str
    severity: str
    count: int
    pattern: str
    examples: list[str]
    constraint: str
    last_seen: str


def _sanitize_cell(value: str) -> str:
    """Keep Markdown table cells single-line and pipe-safe."""
    cleaned = " ".join(value.replace("|", "/").split())
    return cleaned or "-"


def _sanitize_example(value: str) -> str:
    """Sanitize an example reference so semicolons do not split on re-parse."""
    return _sanitize_cell(value.replace(";", ","))


def _slugify(text: str) -> str:
    """Build a stable lowercase kebab-case ID from pattern text."""
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug[:48] or "pattern"


def _today_utc() -> str:
    """Return current UTC date as YYYY-MM-DD."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _detect_repo_root(cwd: Path) -> Path:
    """Return git repo root if inside one, otherwise `cwd`."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return Path(proc.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    return cwd


def resolve_buffer_path(
    file_arg: str | None,
    use_global: bool,
    cwd: Path | None = None,
) -> Path:
    """Resolve target `pattern-buffer.md` path cleanly."""
    if file_arg:
        return Path(file_arg).expanduser().resolve()
    if use_global:
        return Path.home() / ".gemini" / "config" / "pattern-buffer.md"
    root = _detect_repo_root(cwd or Path.cwd())
    return root / ".agents" / "pattern-buffer.md"


def _parse_examples(raw_examples: str) -> list[str]:
    """Split a Markdown Examples cell into non-empty items."""
    if raw_examples == "-":
        return []
    return [ex.strip() for ex in raw_examples.split(";") if ex.strip() and ex.strip() != "-"]


def _parse_row(raw_line: str) -> BufferEntry | None:
    """Parse one Markdown table row into a `BufferEntry`, or None if not a data row."""
    line = raw_line.strip()
    if not line.startswith("|") or line == HEADER_LINE or line.startswith("| :---"):
        return None
    cells = [cell.strip() for cell in line.strip("|").split("|")]
    if len(cells) < 8:
        return None
    try:
        count = int(cells[3])
    except ValueError:
        return None

    sev = cells[2].lower()
    return BufferEntry(
        entry_id=cells[0],
        status=cells[1].lower(),
        severity=sev if sev in SEVERITY_RANK else "medium",
        count=max(1, count),
        pattern=cells[4],
        examples=_parse_examples(cells[5]),
        constraint="" if cells[6] == "-" else cells[6],
        last_seen=cells[7],
    )


def parse_buffer(path: Path) -> list[BufferEntry]:
    """Parse Markdown table rows from an existing `pattern-buffer.md`."""
    if not path.exists():
        return []
    entries: list[BufferEntry] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        entry = _parse_row(raw_line)
        if entry is not None:
            entries.append(entry)
    return entries


def _split_existing_sections(path: Path) -> tuple[list[str], list[str]]:
    """Preserve custom prose both above and below the Markdown table if the file exists."""
    if not path.exists():
        return (
            [
                "# Pattern Buffer",
                "",
                "Log recurring antipatterns and agent mistakes here before mass-patching.",
                "Promote entries once `Count >= 2` (or `Severity` is `high`/`critical`) up the",
                "Constraint Ladder (`Types/Schema -> Linter/AST -> Script/Hook -> Test -> Prose`).",
                "",
            ],
            [],
        )
    lines = path.read_text(encoding="utf-8").splitlines()
    for idx, line in enumerate(lines):
        if line.strip() == HEADER_LINE:
            end = idx + 1
            while end < len(lines) and (not lines[end].strip() or lines[end].strip().startswith("|")):
                if not lines[end].strip():
                    break
                end += 1
            return lines[:idx], lines[end:]
    return [*lines, ""], []


def write_buffer(path: Path, entries: list[BufferEntry]) -> None:
    """Serialize entries back into a clean Markdown table while preserving preamble and postamble."""
    preamble, postamble = _split_existing_sections(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [*preamble, HEADER_LINE, SEPARATOR_LINE]
    for entry in entries:
        examples_cell = "; ".join(entry.examples[:MAX_EXAMPLES]) if entry.examples else "-"
        constraint_cell = _sanitize_cell(entry.constraint) if entry.constraint else "-"
        lines.append(
            f"| {_sanitize_cell(entry.entry_id)} | {_sanitize_cell(entry.status)} "
            f"| {_sanitize_cell(entry.severity)} | {entry.count} "
            f"| {_sanitize_cell(entry.pattern)} | {_sanitize_cell(examples_cell)} "
            f"| {constraint_cell} | {_sanitize_cell(entry.last_seen)} |"
        )
    if postamble:
        lines.extend(postamble)
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def _find_entry(entries: list[BufferEntry], entry_id: str) -> BufferEntry | None:
    """Look up a `BufferEntry` by exact ID."""
    for entry in entries:
        if entry.entry_id == entry_id:
            return entry
    return None


def _target_args(args: argparse.Namespace) -> tuple[str | None, bool]:
    """Combine pre- and post-subcommand `--file` / `--global` flags."""
    file_arg = getattr(args, "sub_file", None) or getattr(args, "root_file", None)
    use_global = bool(
        getattr(args, "root_global_store", False)
        or getattr(args, "sub_global_store", False)
    )
    return file_arg, use_global


def cmd_add(args: argparse.Namespace) -> int:
    """Log a new recurring pattern or increment an existing matching entry."""
    file_arg, use_global = _target_args(args)
    path = resolve_buffer_path(file_arg, use_global)
    entries = parse_buffer(path)
    entry_id = _slugify(args.id or args.pattern)
    severity = args.severity.lower()
    example = _sanitize_example(args.example) if args.example else ""
    today = _today_utc()

    existing = _find_entry(entries, entry_id)
    if existing is not None:
        existing.count += 1
        if existing.status == "resolved":
            existing.constraint = ""
        existing.status = "open"
        if SEVERITY_RANK[severity] > SEVERITY_RANK[existing.severity]:
            existing.severity = severity
        if example and example != "-" and example not in existing.examples:
            existing.examples = (existing.examples + [example])[-MAX_EXAMPLES:]
        existing.last_seen = today
        target = existing
        action = "updated"
    else:
        target = BufferEntry(
            entry_id=entry_id,
            status="open",
            severity=severity,
            count=1,
            pattern=_sanitize_cell(args.pattern),
            examples=[example] if example and example != "-" else [],
            constraint="",
            last_seen=today,
        )
        entries.append(target)
        action = "added"

    write_buffer(path, entries)
    print(f"[{action}] {target.entry_id} (count={target.count}, severity={target.severity}) -> {path}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    """List buffered patterns filtered by status."""
    file_arg, use_global = _target_args(args)
    path = resolve_buffer_path(file_arg, use_global)
    entries = parse_buffer(path)
    filtered = [e for e in entries if args.status == "all" or e.status == args.status]
    if not filtered:
        print(f"No {args.status} entries in {path}")
        return 0
    for entry in filtered:
        suffix = f" -> {entry.constraint}" if entry.constraint else ""
        print(
            f"- [{entry.status}][{entry.severity}][x{entry.count}] "
            f"{entry.entry_id}: {entry.pattern}{suffix}"
        )
    return 0


def cmd_clusters(args: argparse.Namespace) -> int:
    """Print open clusters ready for Constraint Ladder promotion."""
    file_arg, use_global = _target_args(args)
    path = resolve_buffer_path(file_arg, use_global)
    entries = [e for e in parse_buffer(path) if e.status == "open"]
    ready = [
        e for e in entries
        if e.count >= args.threshold or e.severity in ("high", "critical")
    ]
    ready.sort(key=lambda e: (SEVERITY_RANK[e.severity], e.count), reverse=True)
    if not ready:
        print(
            f"No open clusters ready for promotion in {path} "
            f"(open={len(entries)}, threshold={args.threshold})."
        )
        return 0
    print(f"Ready for Constraint Ladder promotion ({len(ready)} of {len(entries)} open) in {path}:")
    for entry in ready:
        ex_text = f" | examples: {', '.join(entry.examples)}" if entry.examples else ""
        print(f"- [{entry.severity.upper()}][x{entry.count}] {entry.entry_id}: {entry.pattern}{ex_text}")
    return 0


def cmd_resolve(args: argparse.Namespace) -> int:
    """Mark a buffered pattern resolved and record its permanent guardrail."""
    file_arg, use_global = _target_args(args)
    path = resolve_buffer_path(file_arg, use_global)
    entries = parse_buffer(path)
    entry = _find_entry(entries, _slugify(args.id)) or _find_entry(entries, args.id)
    if entry is None:
        print(f"Entry not found: {args.id} in {path}", file=sys.stderr)
        return 1
    entry.status = "resolved"
    entry.constraint = _sanitize_cell(args.constraint)
    entry.last_seen = _today_utc()
    write_buffer(path, entries)
    print(f"[resolved] {entry.entry_id} -> {entry.constraint} ({path})")
    return 0


def _strip_tag_pair(text: str, open_tag: str, close_tag: str) -> str:
    """Remove matched `<TAG>...</TAG>` spans in strictly linear time using `str.find()`."""
    if open_tag not in text or close_tag not in text:
        return text
    parts: list[str] = []
    cursor = 0
    while True:
        start = text.find(open_tag, cursor)
        if start == -1:
            parts.append(text[cursor:])
            break
        end = text.find(close_tag, start + len(open_tag))
        if end == -1:
            parts.append(text[cursor:])
            break
        parts.append(text[cursor:start])
        cursor = end + len(close_tag)
    return "".join(parts)


def extract_user_request_text(content: str) -> str:
    """Extract real user prompt text, excluding Antigravity metadata tags, in linear time."""
    start = content.find(_USER_REQUEST_OPEN)
    if start != -1:
        body_start = start + len(_USER_REQUEST_OPEN)
        end = content.find(_USER_REQUEST_CLOSE, body_start)
        if end != -1:
            return " ".join(content[body_start:end].split())
    cleaned = content
    for tag in _META_TAG_NAMES:
        cleaned = _strip_tag_pair(cleaned, f"<{tag}>", f"</{tag}>")
    return " ".join(cleaned.split())


def _extract_correction_hit(raw_line: str, conv_id: str) -> tuple[str, str] | None:
    """Return `(conv_id, preview)` if a JSONL transcript line is a user correction."""
    if not raw_line.strip():
        return None
    try:
        step = json.loads(raw_line)
    except json.JSONDecodeError:
        return None
    if not isinstance(step, dict) or step.get("type") != "USER_INPUT":
        return None
    text = step.get("content")
    if not isinstance(text, str):
        return None
    compact = extract_user_request_text(text)
    if not (8 <= len(compact) <= 600) or not CORRECTION_RE.search(compact):
        return None
    preview = compact[:140] + ("..." if len(compact) > 140 else "")
    return (conv_id, preview)


def _scan_transcript_file(transcript_path: Path) -> list[tuple[str, str]]:
    """Extract candidate user correction messages from one `transcript.jsonl`."""
    conv_id = transcript_path.parent.parent.parent.name
    try:
        raw_lines = transcript_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    hits: list[tuple[str, str]] = []
    for raw in raw_lines:
        hit = _extract_correction_hit(raw, conv_id)
        if hit is not None:
            hits.append(hit)
    return hits


def _safe_mtime(path: Path) -> float:
    """Return file mtime or `0.0` if the file disappeared mid-scan."""
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


_DETERMINISTIC_CONSTRAINT_RE = re.compile(
    r"\b(?:repo-guard(?:/|\b)|linter|ast|type[s]?/schema|hook|script/hook|test|mypy|ruff|semgrep|opengrep)\b",
    re.IGNORECASE,
)


def _is_stale_entry(entry: BufferEntry, cutoff: datetime) -> bool:
    """Return True if an open count==1 entry has not been seen since `cutoff`."""
    if entry.status != "open" or entry.count > 1:
        return False
    try:
        seen = datetime.strptime(entry.last_seen.strip(), "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return seen < cutoff


def _load_repo_guard_noisy_rules(repo_root: Path) -> list[dict[str, object]]:
    """Read noisy/probation/demoted rules from `.repo-guard/rule-governance.json` when present."""
    gov_path = repo_root / ".repo-guard" / "rule-governance.json"
    if not gov_path.is_file():
        return []
    try:
        data = json.loads(gov_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return []
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, dict):
        return []
    return [
        {"rule_id": rid, **meta}
        for rid, meta in sorted(rules.items())
        if isinstance(meta, dict) and meta.get("status") in ("probation", "demoted", "tune_required")
    ]


def _is_superseded_prose(entry: BufferEntry) -> bool:
    """Return True if a non-retired entry already has a deterministic automated constraint."""
    return bool(entry.status != "retired" and entry.constraint and _DETERMINISTIC_CONSTRAINT_RE.search(entry.constraint))


def _build_audit_fp_report(
    path: Path,
    stale: list[BufferEntry],
    superseded: list[BufferEntry],
    noisy_rules: list[dict[str, object]],
    *,
    retired_applied: bool,
) -> dict[str, object]:
    """Build structured JSON report for `agent-os patterns audit-fp`."""
    return {
        "buffer_path": str(path),
        "retired_applied": retired_applied,
        "stale_entries": [{"id": e.entry_id, "last_seen": e.last_seen, "pattern": e.pattern} for e in stale],
        "superseded_prose": [{"id": e.entry_id, "constraint": e.constraint, "pattern": e.pattern} for e in superseded],
        "noisy_rules": noisy_rules,
    }


def cmd_audit_fp(args: argparse.Namespace) -> int:
    """Audit pattern buffer for stale entries, superseded prose, and noisy repo-guard rules."""
    file_arg, use_global = _target_args(args)
    path = resolve_buffer_path(file_arg, use_global)
    entries = parse_buffer(path)
    repo_root = Path(args.repo).expanduser().resolve() if args.repo else _detect_repo_root(Path.cwd())
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, int(args.stale_days)))

    stale = [e for e in entries if _is_stale_entry(e, cutoff)]
    superseded = [e for e in entries if _is_superseded_prose(e)]
    if args.retire and superseded:
        for entry in superseded:
            entry.status = "retired"
        write_buffer(path, entries)

    noisy_rules = _load_repo_guard_noisy_rules(repo_root)
    report = _build_audit_fp_report(
        path, stale, superseded, noisy_rules, retired_applied=bool(args.retire and superseded),
    )
    if args.as_json:
        print(json.dumps(report, indent=2))
        return 0
    print(
        f"Tricorder audit: {len(stale)} stale entry(ies), "
        f"{len(superseded)} superseded prose rule(s), {len(noisy_rules)} noisy repo-guard rule(s)."
    )
    return 0


def cmd_mine_transcripts(args: argparse.Namespace) -> int:
    """Scan recent local Antigravity transcripts for candidate user corrections."""
    brain_dir = (
        Path(args.brain_dir).expanduser().resolve()
        if args.brain_dir
        else Path.home() / ".gemini" / "antigravity" / "brain"
    )
    paths = sorted(
        brain_dir.glob("*/.system_generated/logs/transcript.jsonl"),
        key=_safe_mtime,
        reverse=True,
    )[: args.limit]
    if not paths:
        print(f"No transcripts found under {brain_dir}")
        return 0

    all_hits: list[tuple[str, str]] = []
    for path in paths:
        all_hits.extend(_scan_transcript_file(path))
        if len(all_hits) >= args.max_hits:
            break

    trimmed = all_hits[: args.max_hits]
    if not trimmed:
        print(f"Scanned {len(paths)} recent transcript(s); no correction candidates found.")
        return 0
    print(f"Found {len(trimmed)} correction candidate(s) across {len(paths)} recent transcript(s):")
    for conv_id, preview in trimmed:
        print(f"- [{conv_id[:8]}] {preview}")
    return 0


def _add_target_options(
    parser: argparse.ArgumentParser,
    global_dest: str,
    file_dest: str,
) -> None:
    """Attach `--global` and `--file` target flags to a parser."""
    parser.add_argument(
        "--global",
        dest=global_dest,
        action="store_true",
        default=False,
        help="Use ~/.gemini/config/pattern-buffer.md instead of repo-local .agents/pattern-buffer.md.",
    )
    parser.add_argument(
        "--file",
        dest=file_dest,
        default=None,
        help="Explicit path to a pattern-buffer.md file.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser with target flags supported globally or per-subcommand."""
    sub_target = argparse.ArgumentParser(add_help=False)
    _add_target_options(sub_target, "sub_global_store", "sub_file")

    parser = argparse.ArgumentParser(
        prog="agent-os patterns",
        description="Manage buffered recurring patterns and mine transcript corrections.",
    )
    _add_target_options(parser, "root_global_store", "root_file")
    sub = parser.add_subparsers(dest="command", required=True)

    p_add = sub.add_parser("add", parents=[sub_target], help="Log or increment a recurring pattern.")
    p_add.add_argument("--pattern", required=True, help="Concise description of the recurring failure/smell.")
    p_add.add_argument("--id", default=None, help="Optional stable kebab-case ID.")
    p_add.add_argument("--severity", choices=VALID_SEVERITIES, default="medium")
    p_add.add_argument("--example", default="", help="Optional file:line or short evidence ref.")
    p_add.set_defaults(func=cmd_add)

    p_list = sub.add_parser("list", parents=[sub_target], help="List buffered patterns.")
    p_list.add_argument("--status", choices=("open", "resolved", "retired", "all"), default="open")
    p_list.set_defaults(func=cmd_list)

    p_clusters = sub.add_parser("clusters", parents=[sub_target], help="Show open patterns ready for promotion.")
    p_clusters.add_argument("--threshold", type=int, default=2)
    p_clusters.set_defaults(func=cmd_clusters)

    p_resolve = sub.add_parser("resolve", parents=[sub_target], help="Mark a pattern resolved with its constraint.")
    p_resolve.add_argument("id", help="Pattern ID to resolve.")
    p_resolve.add_argument("--constraint", required=True, help="Tier + location of enforced guardrail.")
    p_resolve.set_defaults(func=cmd_resolve)

    p_mine = sub.add_parser("mine-transcripts", help="Scan recent transcripts for user correction candidates.")
    p_mine.add_argument("--limit", type=int, default=15, help="Max recent transcripts to inspect.")
    p_mine.add_argument("--max-hits", type=int, default=30, help="Max candidate lines to output.")
    p_mine.add_argument("--brain-dir", default=None, help="Override Antigravity brain directory.")
    p_mine.set_defaults(func=cmd_mine_transcripts)

    p_audit = sub.add_parser("audit-fp", parents=[sub_target], help="Audit stale/superseded prose and noisy repo-guard rules.")
    p_audit.add_argument("--repo", default=None, help="Repository root containing `.repo-guard/rule-governance.json`.")
    p_audit.add_argument("--stale-days", type=int, default=90, help="Age threshold for count=1 open entries.")
    p_audit.add_argument("--retire", action="store_true", help="Mark superseded prose patterns as retired.")
    p_audit.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON report.")
    p_audit.set_defaults(func=cmd_audit_fp)

    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os patterns`."""
    parser = build_parser()
    args = parser.parse_args(list(arguments) if arguments is not None else None)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
