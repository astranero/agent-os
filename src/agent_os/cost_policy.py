#!/usr/bin/env python3
"""Cost-lever policy enforcement, gate-digest builder, and cache-prefix assembler (C1)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from agent_os import resources, telemetry, yaml_fast

POLICY_REL_PATH = ".ai/policies/cost-levers.yaml"
CACHE_BREAKPOINT = "--- [CACHE BREAKPOINT] ---"
STATIC_ORDER = ("tools", "global_rules", "contract_and_readme", "service_files")
DYNAMIC_ORDER = ("card", "progress", "failure_digest")
MAX_ITEM_CHARS = 200

ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|\([A-Za-z0-9])")
FAIL_TEST_RE = re.compile(r"^(?:FAILED|ERROR)\s+(\S+)|^(?:FAIL|ERROR):\s+(.+)$|^\s*[✕×]\s+(.+)$")
ASSERT_RE = re.compile(r"^(?:E\s+)?(?:AssertionError|ValueError|TypeError|KeyError|RuntimeError|assert\s+|Expected\b).*")
STACK_FRAME_RE = re.compile(r'^\s*(?:File "[^"]+", line \d+, in \S+|at\s+\S+\s+\([^)]+:\d+:\d+\))')
RULE_ID_RE = re.compile(
    r"\b(?:CWE-\d+|(?:RG|SEC|ARCH|QUAL|TEST|CONT)-\d+|OWASP-[A-Z0-9:_-]+|Rule\s+\d+|"
    r"[BCEFGNPSW]\d{3,4}|(?:PL[CERW]|RUF|SIM|ARG|TRY|ERA)\d{3,4}|betterleaks/[a-z0-9-]+)\b"
)


class CostPolicyError(ValueError):
    """Raised when a cost-lever configuration violates policy mode or registry rules."""


class PrefixInstabilityError(CostPolicyError):
    """Raised when static prompt prefixes diverge across retries or parallel workers."""


@dataclass(frozen=True)
class GateDigest:
    """Structured failure digest that always retains the pointer to the full raw log."""

    gate_name: str
    full_log_path: str
    failing_tests: tuple[str, ...]
    assertion_messages: tuple[str, ...]
    top_stack_frames: tuple[str, ...]
    violated_rules: tuple[str, ...]
    summary_text: str
    truncated: bool
    raw_line_count: int


@dataclass(frozen=True)
class AssembledPrompt:
    """Deterministically ordered static-first prompt with SHA-256 prefix hash."""

    prompt: str
    static_prefix: str
    dynamic_suffix: str
    prefix_hash: str
    breakpoint_marker: str
    static_bytes: int
    dynamic_bytes: int


def load_cost_policy(policy_path: Path | None = None, *, repo_root: Path | None = None) -> dict[str, Any]:
    """Load and validate `.ai/policies/cost-levers.yaml` from path, repo, or bundled data."""
    source = Path(policy_path) if policy_path is not None else ((Path(repo_root) / POLICY_REL_PATH) if repo_root is not None else None)
    raw = source.read_text(encoding="utf-8") if source is not None and source.is_file() else resources.read_bundled_text(POLICY_REL_PATH)
    data = yaml_fast.load_single(raw)
    if not isinstance(data, dict) or not isinstance(data.get("levers"), dict):
        raise CostPolicyError("invalid cost-levers.yaml: missing 'levers' mapping")
    mode = str(data.get("mode") or "strict").strip().lower()
    if mode not in ("strict", "experiment"):
        raise CostPolicyError(f"invalid cost-levers.yaml mode: '{mode}'")
    for name, spec in data["levers"].items():
        if not isinstance(spec, Mapping) or spec.get("tier") not in (0, 1, 2, "rejected"):
            raise CostPolicyError(f"invalid lever entry '{name}' in cost-levers.yaml")
    return data


def default_active_levers(policy: Mapping[str, Any] | None = None) -> tuple[str, ...]:
    """Return sorted Tier 0 and Tier 1 levers enabled by default in strict mode."""
    cfg = policy if policy is not None else load_cost_policy()
    return tuple(
        sorted(
            name for name, spec in cfg["levers"].items()
            if isinstance(spec, Mapping) and spec.get("tier") in (0, 1) and bool(spec.get("enabled_by_default"))
        )
    )


def _check_requested_levers(
    levers: tuple[str, ...], registry: Mapping[str, Any], active_mode: str
) -> tuple[str, str] | None:
    unknown = [name for name in levers if name not in registry]
    if unknown:
        return "UnknownCostLever", f"unknown cost lever(s): {', '.join(unknown)}"
    rejected = [name for name in levers if registry[name].get("tier") == "rejected"]
    if rejected:
        return "RejectedCostLever", f"rejected cost lever(s) are never permitted: {', '.join(rejected)}"
    tier2 = [name for name in levers if registry[name].get("tier") == 2]
    if active_mode == "strict" and tier2:
        return "Tier2LeverRefused", f"strict mode refuses Tier 2 lever(s): {', '.join(tier2)}"
    return None


def validate_levers(
    requested_levers: Iterable[str],
    *,
    policy: Mapping[str, Any] | None = None,
    mode: str | None = None,
    card_id: str | None = None,
    attempt: int | None = None,
) -> tuple[str, ...]:
    """Validate requested cost levers against policy mode, emitting a telemetry span."""
    cfg = policy if policy is not None else load_cost_policy()
    active_mode = (mode or str(cfg.get("mode") or "strict")).strip().lower()
    if active_mode not in ("strict", "experiment"):
        raise CostPolicyError(f"unsupported cost policy mode '{active_mode}'")
    canonical = tuple(sorted({str(item).strip() for item in requested_levers if str(item).strip()}))
    with telemetry.span("cost_policy.validate", card_id=card_id, attempt=attempt, levers=list(canonical)) as sp:
        sp.set("agent_os.cost_mode", active_mode)
        violation = _check_requested_levers(canonical, cfg["levers"], active_mode)
        if violation is not None:
            err_type, reason = violation
            sp.set("agent_os.refusal_reason", reason)
            sp.fail("boundary", error_type=err_type, message=reason)
            raise CostPolicyError(reason)
        return canonical


def _cap_item(text: str, limit: int) -> str:
    clean = " ".join(text.strip().split())
    if len(clean) <= limit:
        return clean
    return clean[: max(1, limit - 3)].rstrip() + "..."


def _dedupe(items: Iterable[str], limit: int, item_chars: int = MAX_ITEM_CHARS) -> tuple[str, ...]:
    seen: list[str] = []
    for item in items:
        clean = _cap_item(item, item_chars)
        if clean and clean not in seen:
            seen.append(clean)
            if len(seen) >= limit:
                break
    return tuple(seen)


def _parse_json_finding_item(item: Any, rules: list[str], msgs: list[str]) -> None:
    if not isinstance(item, dict):
        return
    rule = item.get("rule_id") or item.get("rule") or item.get("code")
    if rule:
        rules.append(str(rule))
    if item.get("message"):
        loc = f"{item.get('file', '')}:{item.get('line', '')}".strip(":")
        msgs.append(f"{loc} {item['message']}".strip())


def _extract_json_findings(raw_output: str) -> tuple[list[str], list[str]]:
    text = raw_output.strip()
    if not text.startswith("{"):
        return [], []
    parsed: Any = None
    with contextlib.suppress(json.JSONDecodeError):
        parsed = json.loads(text)
    if not isinstance(parsed, dict):
        return [], []
    findings = next((parsed[k] for k in ("findings", "issues", "violations") if isinstance(parsed.get(k), list)), None)
    if findings is None:
        return [], []
    rules, msgs = [], []
    for item in findings[:20]:
        _parse_json_finding_item(item, rules, msgs)
    return rules, msgs


def _extract_log_signals(
    raw_output: str, item_chars: int = MAX_ITEM_CHARS
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    tests, assertions, frames, rules = [], [], [], []
    json_rules, json_msgs = _extract_json_findings(raw_output)
    rules.extend(json_rules)
    assertions.extend(json_msgs)
    for line in raw_output.splitlines():
        s = line.strip()
        if not s:
            continue
        if (m := FAIL_TEST_RE.match(line)) is not None:
            tests.append(next(g for g in m.groups() if g))
        if ASSERT_RE.match(s):
            assertions.append(s)
        if STACK_FRAME_RE.match(line):
            frames.append(s)
        rules.extend(RULE_ID_RE.findall(s))
    return (
        _dedupe(tests, 12, item_chars),
        _dedupe(assertions, 10, item_chars),
        _dedupe(frames, 8, item_chars),
        _dedupe(rules, 12, item_chars),
    )


def _render_digest_body(
    tests: tuple[str, ...], assertions: tuple[str, ...], frames: tuple[str, ...],
    rules: tuple[str, ...], raw_output: str, item_chars: int = MAX_ITEM_CHARS,
) -> str:
    sections: list[str] = []
    for title, items in (
        ("Failing tests", tests),
        ("Assertions / errors", assertions),
        ("Top stack frames", frames),
        ("Violated rules", rules),
    ):
        if items:
            sections.append(f"{title}:\n" + "\n".join(f"- {item}" for item in items))
    if not sections:
        tail = [_cap_item(ln, item_chars) for ln in raw_output.splitlines() if ln.strip()][-6:]
        sections.append("Tail output:\n" + ("\n".join(f"- {ln}" for ln in tail) if tail else "- (empty output)"))
    return "\n\n".join(sections)


def build_gate_digest(gate_name: str, log_path: str | Path, raw_output: str, max_chars: int = 2400) -> GateDigest:
    """Build a size-bounded structured gate digest that ALWAYS retains `full_log_path`."""
    resolved_log = str(log_path).strip()
    if not resolved_log:
        raise ValueError("log_path must be a non-empty path string")
    if isinstance(max_chars, bool) or int(max_chars) <= 0:
        raise ValueError("max_chars must be a positive integer")
    cleaned = ANSI_RE.sub("", raw_output or "")
    item_chars = min(MAX_ITEM_CHARS, max(60, int(max_chars) // 4))
    tests, assertions, frames, rules = _extract_log_signals(cleaned, item_chars=item_chars)
    header = f"### Gate Digest: {gate_name.strip() or 'gate'}\n"
    footer = f"\nFull log: {resolved_log}"
    body = _render_digest_body(tests, assertions, frames, rules, cleaned, item_chars=item_chars)
    budget = max(0, int(max_chars) - len(header) - len(footer))
    truncated = len(body) > budget
    if truncated:
        marker = "\n... [truncated; inspect full log]"
        body = (body[: max(0, budget - len(marker))].rstrip() + marker) if budget > len(marker) else ""
    summary = f"{header}{body}{footer}" if body else f"{header.rstrip()}{footer}"
    return GateDigest(
        gate_name=gate_name, full_log_path=resolved_log, failing_tests=tests, assertion_messages=assertions,
        top_stack_frames=frames, violated_rules=rules, summary_text=summary,
        truncated=truncated, raw_line_count=len(cleaned.splitlines()),
    )


def _format_mapping(key: str, value: Mapping[Any, Any]) -> str:
    blocks: list[str] = []
    for sub_key, sub_val in sorted(value.items(), key=lambda kv: str(kv[0])):
        if key == "tools" and not isinstance(sub_val, str):
            body = json.dumps(sub_val, sort_keys=True, separators=(",", ":"))
        else:
            body = _format_value(str(sub_key), sub_val)
        if body:
            blocks.append(f"### {sub_key}\n{body}")
    return "\n\n".join(blocks)


def _render_seq_item(item: Any) -> str:
    if isinstance(item, tuple) and len(item) == 2:
        body = _format_value(str(item[0]), item[1])
        return f"### {item[0]}\n{body}" if body else ""
    if isinstance(item, Mapping):
        return json.dumps(item, sort_keys=True, separators=(",", ":"))
    return str(item).replace("\r\n", "\n").replace("\r", "\n").strip()


def _seq_sort_key(item: Any) -> tuple[int, str, str]:
    if isinstance(item, tuple) and item:
        return (0, str(item[0]), _render_seq_item(item))
    if isinstance(item, Mapping):
        canon = json.dumps(item, sort_keys=True, separators=(",", ":"))
        return (1, str(item.get("name", "")), canon)
    return (2, str(item), "")


def _format_sequence(key: str, value: Sequence[Any]) -> str:
    items = sorted(value, key=_seq_sort_key) if key in ("tools", "service_files") else list(value)
    rendered = [_render_seq_item(it) for it in items]
    non_empty = [r.replace("\r\n", "\n").replace("\r", "\n").strip() for r in rendered if r and r.strip()]
    sep = "\n\n" if all(isinstance(it, tuple) and len(it) == 2 for it in items) and items else "\n"
    return sep.join(non_empty)


def _format_value(key: str, value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, GateDigest):
        return value.summary_text
    if isinstance(value, Mapping):
        return _format_mapping(key, value)
    if isinstance(value, (set, frozenset)):
        return _format_sequence("tools", list(value))
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return _format_sequence(key, value)
    return str(value).replace("\r\n", "\n").replace("\r", "\n").strip()


def _normalize_static_map(static_sections: Mapping[str, Any]) -> dict[str, Any]:
    normalized = dict(static_sections)
    if "contract_and_readme" not in normalized and ("contract" in normalized or "readme" in normalized):
        parts: list[str] = []
        for key in ("contract", "readme"):
            if key in normalized:
                val = normalized.pop(key)
                rendered = _format_value(key, val)
                if rendered:
                    parts.append(rendered)
        if parts:
            normalized["contract_and_readme"] = "\n\n".join(parts)
    return normalized


def _normalize_dynamic_map(dynamic_sections: Mapping[str, Any]) -> dict[str, Any]:
    normalized = dict(dynamic_sections)
    if "progress" not in normalized and "progress_md" in normalized:
        normalized["progress"] = normalized.pop("progress_md")
    return normalized


def _render_ordered_sections(sections: Mapping[str, Any], order: tuple[str, ...]) -> str:
    ordered_keys = [*[k for k in order if k in sections], *sorted(k for k in sections if k not in order)]
    blocks = []
    for key in ordered_keys:
        body = _format_value(key, sections[key])
        if body:
            blocks.append(f"## {key}\n{body}")
    return "\n\n".join(blocks)


def assemble_prompt(
    static_sections: Mapping[str, Any],
    dynamic_sections: Mapping[str, Any],
    *,
    expected_prefix_hash: str | None = None,
    card_id: str | None = None,
    attempt: int | None = None,
) -> AssembledPrompt:
    """Assemble prompt in static-first cache order and compute SHA-256 `prefix_hash`."""
    static_prefix = _render_ordered_sections(_normalize_static_map(static_sections), STATIC_ORDER)
    dynamic_suffix = _render_ordered_sections(_normalize_dynamic_map(dynamic_sections), DYNAMIC_ORDER)
    static_raw = static_prefix.encode("utf-8")
    prefix_hash = hashlib.sha256(static_raw).hexdigest()
    prompt = "\n\n".join(part for part in (static_prefix, CACHE_BREAKPOINT, dynamic_suffix) if part)
    result = AssembledPrompt(
        prompt=prompt, static_prefix=static_prefix, dynamic_suffix=dynamic_suffix,
        prefix_hash=prefix_hash, breakpoint_marker=CACHE_BREAKPOINT,
        static_bytes=len(static_raw), dynamic_bytes=len(dynamic_suffix.encode("utf-8")),
    )
    with telemetry.span("prompt_assembly", card_id=card_id, attempt=attempt) as sp:
        sp.update({
            "agent_os.prefix_hash": prefix_hash,
            "agent_os.static_bytes": result.static_bytes,
            "agent_os.dynamic_bytes": result.dynamic_bytes,
            "agent_os.cache_stable": (prefix_hash == expected_prefix_hash) if expected_prefix_hash else None,
        })
    return result


def assert_prefix_stable(h1: str | AssembledPrompt, h2: str | AssembledPrompt, *, context: str = "") -> str:
    """Verify two prompt prefixes are byte-identical (by SHA-256 hash), raising on drift."""
    hash1 = h1.prefix_hash if isinstance(h1, AssembledPrompt) else str(h1).strip()
    hash2 = h2.prefix_hash if isinstance(h2, AssembledPrompt) else str(h2).strip()
    if not hash1 or not hash2:
        raise PrefixInstabilityError("prefix hash cannot be empty")
    if hash1 != hash2:
        suffix = f" ({context})" if context else ""
        raise PrefixInstabilityError(f"static prompt prefix drifted{suffix}: {hash1[:12]} != {hash2[:12]}")
    return hash1
