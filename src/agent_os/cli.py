#!/usr/bin/env python3
"""Unified Agent OS command-line interface.

Commands:
    init      Initialize a fresh Agent OS project directory (thin default, --vendor-tools opt-in)
    adopt     Non-destructively adopt Agent OS in an existing repository
    ci        Generate polyglot, private-repo-safe GitHub Actions and Dependabot workflows
    setup     Install global or repo rules, skills, and hooks across harnesses
    doctor    Verify self-containment, fail-closed hooks, duplicates, and security
    profile   Apply or export a declarative non-secret machine profile
    compile   Compile `.ai/` into AGENTS.md, .agents/, .github/, and .cursor/
    verify    Run paved-road tests, JUnit XML, governance, diff audit, and receipt
    audit     Audit agent instruction surfaces and SKILL.md compliance
    card      Validate implementation cards (`card validate <file>` or `card <file>`)
    pr        Run pull-request and linked-card quality gate
    packet    Generate a review packet with DORA flow and verification receipt
    patterns  Buffer recurring antipatterns, cluster root causes & audit FP rules
    hook      Run lifecycle hook runtime (`pre-tool`, `post-tool`, `pre-invocation`, `stop`)
    airlock   Run harnesses inside kernel capability sandbox with brokered secrets & IFC
    jittest   Run ACH diff-scoped mutation gate, shortcut detector & trajectory audit
    attest    Emit offline-verifiable DSSE / in-toto v1 / SLSA v1.2 Verification Receipt
    verify-receipt  Verify a signed DSSE / in-toto / SLSA v1.2 receipt offline
    claim     Claim a Ready card under role-permissions and optional git worktree
    attempt   Record a hypothesis attempt against an active card (3-strike cap)
    complete  Complete an active card run with a verified receipt
    heartbeat Record a liveness heartbeat for an active card run
    abort     Abort an active or paused card run and release ownership
    worktree  Create, list, or safely clean isolated git worktrees
    watchdog  Evaluate run liveness and emit Kill-and-Recover escalation packets
    status    Inspect active and historical coordinator runs
    queue     Add, list, or run local-disk off-peak jobs near quota window reset
    telemetry Inspect step-level trace waterfalls, failure funnels, and OTLP exports
    catalog   Validate, query, and inspect contract-first service catalogs
    service   Scaffold and manage contract-first services
    build     Plan, run, resume, integrate, and report contract-first service builds
    bench     Run paired benchmarks and human verifier calibration
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from agent_os import __version__

CLI_VERSION = __version__

SUBCOMMAND_HELP: dict[str, str] = {
    "init": "Initialize a fresh Agent OS project directory (thin default, --vendor-tools opt-in)",
    "adopt": "Non-destructively adopt Agent OS in an existing repository",
    "ci": "Generate polyglot, private-repo-safe GitHub Actions and Dependabot workflows",
    "setup": "Configure global or repo Agent OS rules, skills, and hooks across harnesses",
    "doctor": "Diagnose wheel self-containment, active fail-closed hooks, and duplicates",
    "profile": "Apply or export a declarative non-secret machine profile manifest",
    "compile": "Compile `.ai/` governance into provider artifacts",
    "verify": "Run paved-road verification harness and emit Verification Receipt",
    "audit": "Run offline OWASP ASI01-ASI10 agent-surface and SKILL.md audit",
    "card": "Validate implementation card readiness or review state",
    "pr": "Run pull-request linked-card, description, and small-batch gate",
    "packet": "Generate deterministic review packet with flow metrics and receipt",
    "patterns": "Buffer recurring antipatterns, cluster root causes, and mine transcript corrections",
    "hook": "Execute lifecycle hook event (pre-tool/post-tool/pre-invocation/stop)",
    "airlock": "Run harnesses inside kernel capability sandbox with brokered secrets and session IFC",
    "jittest": "Run ACH diff-scoped mutation gate, shortcut detector, and trajectory cheat audit",
    "attest": "Emit signed offline-verifiable DSSE / in-toto / SLSA v1.2 Verification Receipt",
    "verify-receipt": "Verify a signed DSSE / in-toto / SLSA v1.2 Verification Receipt offline",
    "claim": "Claim a Ready card for a permitted role with optional worktree",
    "attempt": "Record a hypothesis attempt on an active card (3-strike cap)",
    "complete": "Complete an active card run with a Verification Receipt",
    "heartbeat": "Record a liveness heartbeat on an active card run",
    "abort": "Abort an active, escalated, or paused card run",
    "worktree": "Create, list, or cleanly remove isolated git worktrees",
    "watchdog": "Classify active run health and emit escalation packets",
    "status": "Show tracked coordinator run ledgers",
    "queue": "Add, list, or run off-peak jobs when spare quota is near reset",
    "telemetry": "Inspect step-level trace waterfalls, failure funnels, and OTLP exports",
    "catalog": "Validate, query, and inspect contract-first service catalogs",
    "service": "Scaffold and manage contract-first services",
    "build": "Plan, run, resume, integrate, and report contract-first service builds",
    "bench": "Run paired benchmarks and human verifier calibration",
}


def _run_bootstrap(mode: str, rest: list[str]) -> int:
    """Parse `init`/`adopt` positional directory syntax and invoke `bootstrap_project`."""
    parser = argparse.ArgumentParser(prog=f"agent-os {mode}", description=SUBCOMMAND_HELP[mode])
    parser.add_argument("target", type=Path, help="target project directory")
    parser.add_argument("--owner", default=None, help="GitHub @handle for CODEOWNERS")
    parser.add_argument("--name", default=None, help="project display name")
    parser.add_argument("--repository", default=None, help="GitHub owner/repo identifier")
    parser.add_argument("--source-root", type=Path, default=None)
    parser.add_argument("--force", action="store_true", help="overwrite existing files")
    parser.add_argument("--vendor-tools", action="store_true", help="vendor Python tools/*.py and requirements*.txt")
    opts = parser.parse_args(rest)

    forwarded = ["--target", str(opts.target)]
    if opts.source_root is not None:
        forwarded.extend(["--source-root", str(opts.source_root)])
    if opts.owner:
        forwarded.extend(["--owner", opts.owner])
    if opts.name:
        forwarded.extend(["--name", opts.name])
    if opts.repository:
        forwarded.extend(["--repository", opts.repository])
    if mode == "adopt":
        forwarded.append("--adopt")
    if opts.force:
        forwarded.append("--force")
    if opts.vendor_tools:
        forwarded.append("--vendor-tools")
    from agent_os import bootstrap_project

    return int(bootstrap_project.main(forwarded))


def _dispatch_ci(rest: list[str]) -> int:
    from agent_os import ci_workflows
    return int(ci_workflows.main(rest))


def _dispatch_setup(rest: list[str]) -> int:
    from agent_os import setup_cli
    return int(setup_cli.main(rest))


def _dispatch_doctor(rest: list[str]) -> int:
    from agent_os import doctor
    return int(doctor.main(rest))


def _dispatch_profile(rest: list[str]) -> int:
    from agent_os import profile
    return int(profile.main(rest))


def _dispatch_compile(rest: list[str]) -> int:
    from agent_os import compile_providers
    return int(compile_providers.main(rest))


def _dispatch_verify(rest: list[str]) -> int:
    from agent_os import verify_harness
    return int(verify_harness.main(rest))


def _dispatch_audit(rest: list[str]) -> int:
    from agent_os import audit_agent_surface
    return int(audit_agent_surface.main(rest))


def _dispatch_hook(rest: list[str]) -> int:
    from agent_os import hook_runtime
    return int(hook_runtime.main(rest))


def _dispatch_airlock(rest: list[str]) -> int:
    from agent_os import airlock_cli
    return int(airlock_cli.main(rest))


def _dispatch_jittest(rest: list[str]) -> int:
    from agent_os import jittest_gate
    return int(jittest_gate.main(rest))


def _dispatch_attest(rest: list[str]) -> int:
    from agent_os import attestation_receipt
    return int(attestation_receipt.main_attest(rest))


def _dispatch_verify_receipt(rest: list[str]) -> int:
    from agent_os import attestation_receipt
    return int(attestation_receipt.main_verify_receipt(rest))


def _dispatch_telemetry(rest: list[str]) -> int:
    from agent_os import telemetry_cli
    return int(telemetry_cli.main(rest))


def _dispatch_catalog(rest: list[str]) -> int:
    from agent_os import catalog_query
    return int(catalog_query.main(rest))


def _dispatch_service(rest: list[str]) -> int:
    from agent_os import service_scaffold
    return int(service_scaffold.main(rest))


def _dispatch_queue(rest: list[str]) -> int:
    from agent_os import offpeak_queue
    return int(offpeak_queue.main(rest))


def _dispatch_build(rest: list[str]) -> int:
    from agent_os import service_build
    return int(service_build.main(rest))


def _dispatch_bench(rest: list[str]) -> int:
    from agent_os import bench
    return int(bench.main(rest))


def _dispatch_workflow(command: str) -> Callable[[list[str]], int]:
    """Lazily load workflow handlers only when a workflow subcommand is invoked."""
    def _runner(rest: list[str]) -> int:
        from agent_os import workflow_dispatch
        return int(workflow_dispatch.WORKFLOW_HANDLERS[command](rest))

    return _runner


DIRECT_HANDLERS: dict[str, Callable[[list[str]], int]] = {
    "ci": _dispatch_ci,
    "setup": _dispatch_setup,
    "doctor": _dispatch_doctor,
    "profile": _dispatch_profile,
    "compile": _dispatch_compile,
    "verify": _dispatch_verify,
    "audit": _dispatch_audit,
    "hook": _dispatch_hook,
    "airlock": _dispatch_airlock,
    "jittest": _dispatch_jittest,
    "attest": _dispatch_attest,
    "verify-receipt": _dispatch_verify_receipt,
    "telemetry": _dispatch_telemetry,
    "catalog": _dispatch_catalog,
    "service": _dispatch_service,
    "queue": _dispatch_queue,
    "build": _dispatch_build,
    "bench": _dispatch_bench,
    "card": _dispatch_workflow("card"),
    "pr": _dispatch_workflow("pr"),
    "packet": _dispatch_workflow("packet"),
    "patterns": _dispatch_workflow("patterns"),
    "watchdog": _dispatch_workflow("watchdog"),
    "claim": _dispatch_workflow("claim"),
    "attempt": _dispatch_workflow("attempt"),
    "complete": _dispatch_workflow("complete"),
    "heartbeat": _dispatch_workflow("heartbeat"),
    "abort": _dispatch_workflow("abort"),
    "worktree": _dispatch_workflow("worktree"),
    "status": _dispatch_workflow("status"),
}


def format_top_help() -> str:
    """Render concise top-level CLI usage listing all subcommands."""
    lines = [
        "usage: agent-os [--version] <command> [args...]",
        "",
        "Agent OS governance, provider compilation, security audit, and verification CLI.",
        "",
        "commands:",
    ]
    for name, desc in SUBCOMMAND_HELP.items():
        lines.append(f"  {name:<10} {desc}")
    lines.append("")
    lines.append("Run `agent-os <command> --help` for command-specific options.")
    return "\n".join(lines)


def main(arguments: Sequence[str] | None = None) -> int:
    """Dispatch unified `agent-os` CLI invocations to the appropriate package module."""
    sys.dont_write_bytecode = True
    args = list(sys.argv[1:] if arguments is None else arguments)
    if not args or args[0] in ("-h", "--help"):
        print(format_top_help())
        return 0
    if args[0] in ("-V", "--version"):
        print(f"agent-os {CLI_VERSION}")
        return 0

    command, rest = args[0], args[1:]
    if command in ("init", "adopt"):
        return _run_bootstrap(command, rest)
    handler = DIRECT_HANDLERS.get(command)
    if handler is None:
        print(f"ERROR: unknown command '{command}'\n\n{format_top_help()}", file=sys.stderr)
        return 2
    return int(handler(rest))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
