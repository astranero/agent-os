#!/usr/bin/env python3
"""CLI subcommands for `agent-os build` (`plan|next|record|status|run|integrate|report|emit-workflow`)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import yaml

from agent_os import (
    coordinator,
    parallel_scheduler,
    paths,
    quota_scheduler,
    run_ledger,
    service_build,
    service_build_runner,
    service_catalog,
    service_integrate,
    telemetry_analytics,
)


def _add_common_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--root", type=Path, default=None)
    sub.add_argument("--cards-dir", type=Path, default=None)
    sub.add_argument("--json", action="store_true", dest="as_json")


def _add_exec_subparsers(cmds: Any) -> None:
    for name, hlp in (
        ("plan", "Plan card DAG and context-fit gate"),
        ("next", "Resume active/paused card or run next ready card"),
        ("run", "Execute ready cards in parallel (or --parallel 1)"),
    ):
        p = cmds.add_parser(name, help=hlp)
        _add_common_args(p)
        p.add_argument("--base-branch", default=None)
        p.add_argument("--parallel", type=int, default=parallel_scheduler.DEFAULT_MAX_PARALLEL)
        p.add_argument("--cost-mode", choices=("strict", "experiment"), default=None)
        p.add_argument("--levers", default=None)


def _add_ops_subparsers(cmds: Any) -> None:
    p_rec = cmds.add_parser("record", help="Record an attempt on an active card")
    p_rec.add_argument("card_id")
    p_rec.add_argument("--hypothesis", required=True)
    p_rec.add_argument("--outcome", choices=("pass", "fail"), required=True)
    p_rec.add_argument("--error", default="")
    p_rec.add_argument("--failure-category", default=None)
    p_rec.add_argument("--root", type=Path, default=None)

    p_st = cmds.add_parser("status", help="Inspect build card ledger statuses")
    p_st.add_argument("--card", dest="card_id", default=None)
    p_st.add_argument("--root", type=Path, default=None)
    p_st.add_argument("--json", action="store_true", dest="as_json")

    p_int = cmds.add_parser("integrate", help="Run Schemathesis + Arazzo + repo-guard integration checks")
    p_int.add_argument("--root", type=Path, default=None)
    p_int.add_argument("--otel-lgtm", action="store_true")
    p_int.add_argument("--compose-file", default=None)
    p_int.add_argument("--health-url", default=None)
    p_int.add_argument("--timeout", type=int, default=300)
    p_int.add_argument("--json", action="store_true", dest="as_json")

    p_rep = cmds.add_parser("report", help="Render calibrated build/context telemetry report")
    p_rep.add_argument("--since", default="30d")
    p_rep.add_argument("--dir", dest="directory", type=Path, default=None)
    p_rep.add_argument("--runs-dir", type=Path, default=None)
    p_rep.add_argument("--root", type=Path, default=None)
    p_rep.add_argument("--json", action="store_true", dest="as_json")

    p_wf = cmds.add_parser("emit-workflow", help="Emit secondary `run_workflow` script")
    _add_common_args(p_wf)
    p_wf.add_argument("--output", type=Path, default=None)
    p_wf.add_argument("--max-tokens", type=int, default=4_000_000)
    p_wf.add_argument("--max-seconds", type=int, default=3600)
    p_wf.add_argument("--max-agents", type=int, default=4)


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for `agent-os build`."""
    parser = argparse.ArgumentParser(prog="agent-os build", description="Contract-first service build loop.")
    cmds = parser.add_subparsers(dest="subcommand", required=True)
    _add_exec_subparsers(cmds)
    _add_ops_subparsers(cmds)
    return parser


def _emit_warnings(warnings: Sequence[str]) -> None:
    for warn in warnings:
        print(f"WARNING: {warn}", file=sys.stderr)


def _cfg_from_args(opts: argparse.Namespace) -> service_build.BuildConfig:
    raw_lev = getattr(opts, "levers", None)
    levers = tuple(s.strip() for s in raw_lev.split(",") if s.strip()) if raw_lev else None
    par = int(getattr(opts, "parallel", parallel_scheduler.DEFAULT_MAX_PARALLEL))
    if par < 1:
        raise ValueError(f"--parallel must be a positive integer, got {par}")
    return service_build.BuildConfig(
        cards_dir=getattr(opts, "cards_dir", None),
        base_branch=getattr(opts, "base_branch", None),
        max_parallel=par,
        parallel_one=(par == 1),
        cost_mode=getattr(opts, "cost_mode", None),
        requested_levers=levers,
    )


def _cmd_plan(opts: argparse.Namespace, root: Path, _runner: Any) -> int:
    plan = service_build.build_plan(root, opts.cards_dir, config=_cfg_from_args(opts))
    _emit_warnings(plan.warnings)
    fit_tag = f", fit={plan.fit_report.status}" if plan.fit_report is not None else ""
    text = f"Plan: {len(plan.schedule.cards)} card(s), {len(plan.schedule.waves)} wave(s){fit_tag}"
    print(json.dumps(plan.to_dict(), indent=2) if opts.as_json else text)
    return 0 if (plan.fit_report is None or plan.fit_report.passed) else 1


def _cmd_next(opts: argparse.Namespace, root: Path, runner: Any) -> int:
    _emit_warnings(service_build_runner.check_disabled_mcp_warning())
    out = service_build.run_next(root, opts.cards_dir, runner=runner, config=_cfg_from_args(opts))
    payload = out.to_dict() if out else {"status": "idle"}
    print(json.dumps(payload, indent=2) if opts.as_json else f"Next: {payload['status']}")
    return 0 if (out is None or out.status in ("completed", "quota_pause")) else 1


def _cmd_run(opts: argparse.Namespace, root: Path, runner: Any) -> int:
    res = service_build.run_build(root, opts.cards_dir, runner=runner, config=_cfg_from_args(opts))
    _emit_warnings(res.warnings)
    msg = f"Build {res.status}: completed={len(res.completed)} paused={len(res.paused)} escalated={len(res.escalated)}"
    print(json.dumps(res.to_dict(), indent=2) if opts.as_json else msg)
    return 0 if res.status in ("completed", "quota_pause") else 1


def _cmd_record(opts: argparse.Namespace, root: Path, _runner: Any) -> int:
    metrics = run_ledger.AttemptTelemetry(failure_category=opts.failure_category) if opts.failure_category else None
    run = coordinator.record_attempt(root, opts.card_id, opts.hypothesis, opts.outcome, opts.error, metrics=metrics)
    print(f"OK: recorded attempt #{len(run['attempts'])} ({opts.outcome}) for '{run['card_id']}'")
    return 0


def _cmd_status(opts: argparse.Namespace, root: Path, _runner: Any) -> int:
    runs = coordinator.get_status(root, opts.card_id)
    text = "\n".join(f"{r['card_id']} status={r['status']}" for r in runs) or "No tracked runs."
    print(json.dumps(runs, indent=2) if opts.as_json else text)
    return 0


def _cmd_integrate(opts: argparse.Namespace, root: Path, _runner: Any) -> int:
    rec = service_integrate.run_integration(
        root, otel_lgtm=opts.otel_lgtm, timeout_s=opts.timeout,
        compose_file=opts.compose_file, health_url=opts.health_url,
    )
    print(json.dumps(rec.to_dict(), indent=2) if opts.as_json else f"Integrate: {rec.status} ({rec.topology})")
    return 0 if rec.status != "FAIL" else 1


def _cmd_report(opts: argparse.Namespace, root: Path, _runner: Any) -> int:
    rep = telemetry_analytics.build_calibration_report(
        since=opts.since, telemetry_dir=opts.directory, runs_dir=opts.runs_dir, policy_root=root,
    )
    print(json.dumps(rep, indent=2) if opts.as_json else telemetry_analytics.render_calibration_report(rep))
    return 0


def _cmd_emit_workflow(opts: argparse.Namespace, root: Path, _runner: Any) -> int:
    if opts.max_agents < 1 or opts.max_tokens < 1 or opts.max_seconds < 1:
        raise ValueError("--max-agents, --max-tokens, and --max-seconds must be positive integers")
    plan = service_build.build_plan(root, opts.cards_dir, config=service_build.BuildConfig(cards_dir=opts.cards_dir, max_parallel=opts.max_agents))
    pol = quota_scheduler.load_routing_policy(repo_root=root)
    c_route = quota_scheduler.route_model("service-coder", attempt=1, policy=pol)
    v_route = quota_scheduler.route_model("service-verifier", coder_family=c_route.family, policy=pol)
    script = service_build_runner.emit_run_workflow_script(
        plan.schedule, max_tokens=opts.max_tokens, max_seconds=opts.max_seconds,
        max_agents=opts.max_agents, coder_model=c_route.model, verifier_model=v_route.model,
    )
    if opts.output:
        opts.output.write_text(script, encoding="utf-8")
        print(f"OK: wrote workflow script to {opts.output}")
    else:
        print(script, end="")
    return 0


_HANDLERS: dict[str, Callable[[argparse.Namespace, Path, Any], int]] = {
    "plan": _cmd_plan,
    "next": _cmd_next,
    "run": _cmd_run,
    "record": _cmd_record,
    "status": _cmd_status,
    "integrate": _cmd_integrate,
    "report": _cmd_report,
    "emit-workflow": _cmd_emit_workflow,
}


def main(argv: Sequence[str] | None = None, *, runner: service_build_runner.BuildRunner | None = None) -> int:
    """CLI entrypoint for `agent-os build plan|next|record|status|run|integrate|report|emit-workflow`."""
    opts = build_parser().parse_args(list(argv) if argv is not None else None)
    root = paths.resolve_project_root(opts.root)
    try:
        return _HANDLERS[opts.subcommand](opts, root, runner)
    except (OSError, ValueError, RuntimeError, yaml.YAMLError, service_catalog.CatalogError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
