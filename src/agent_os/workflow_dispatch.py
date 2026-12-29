"""Subcommand dispatcher for Agent OS card, PR, review-packet, coordinator, and watchdog CLIs."""

from __future__ import annotations

from collections.abc import Callable

from agent_os import (
    check_pull_request,
    coordinator,
    generate_review_packet,
    pattern_buffer,
    validate_card,
    watchdog,
)


def _run_card(rest: list[str]) -> int:
    """Support both `agent-os card validate <file>` and `agent-os card <file>`."""
    forwarded = rest[1:] if rest and rest[0] == "validate" else rest
    return int(validate_card.main(forwarded))


WORKFLOW_HANDLERS: dict[str, Callable[[list[str]], int]] = {
    "card": _run_card,
    "pr": check_pull_request.main,
    "packet": generate_review_packet.main,
    "patterns": pattern_buffer.main,
    "watchdog": watchdog.main,
    "claim": lambda rest: coordinator.main(["claim", *rest]),
    "worktree": lambda rest: coordinator.main(["worktree", *rest]),
    "status": lambda rest: coordinator.main(["status", *rest]),
    "attempt": lambda rest: coordinator.main(["attempt", *rest]),
    "complete": lambda rest: coordinator.main(["complete", *rest]),
    "heartbeat": lambda rest: coordinator.main(["heartbeat", *rest]),
    "abort": lambda rest: coordinator.main(["abort", *rest]),
}
