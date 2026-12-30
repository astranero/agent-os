#!/usr/bin/env python3
"""CLI subcommands for `agent-os build` (`plan|next|record|status|run|integrate|report|emit-workflow`)."""

from __future__ import annotations

import argparse
import json
import shlex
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
        p.add_argument("--runner", choices=("auto", "agy", "claude"), default="auto")
        p.add_argument("--unsafe-no-sandbox", action="store_true")
        p.add_argument("--allow-unfit", action="store_true")
        p.add_argument("--allow-single-family", action="store_true", help="Allow single-family quota and same-family distinct-tier verifier when opposite family is exhausted")
        p.add_argument("--force-reclaim", action="store_true")
        p.add_argument("--max-wall-seconds", type=int, default=None)
        p.add_argument("--max-tokens", type=int, default=None)
        p.add_argument("--max-budget-usd", type=float, default=None)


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
    p_int.add_argument("--inprocess-cmd", default=None, help="Shell-split command to start a monolith/service in-process")
    p_int.add_argument("--service-url", action="append", default=None, dest="service_urls", help="Per-service URL mapping `service=url` (repeatable)")
    p_int.add_argument("--auth-header-env", default=None, help="Env var holding `Header: Value` for Schemathesis auth")
    p_int.add_argument("--state-reset-cmd", default=None, help="Shell-split command to reset DB/state between Arazzo and Schemathesis")
    p_int.add_argument("--allow-unverified", action="store_true", help="Exit 0 when integration status is UNVERIFIED")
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


def _opt_positive_int(val: int | None, flag: str) -> int | None:
    if val is not None and val < 1:
        raise ValueError(f"{flag} must be a positive integer, got {val}")
    return val


def _cfg_from_args(opts: argparse.Namespace) -> service_build.BuildConfig:
    raw_lev = getattr(opts, "levers", None)
    levers = tuple(s.strip() for s in raw_lev.split(",") if s.strip()) if raw_lev else None
    par = int(getattr(opts, "parallel", parallel_scheduler.DEFAULT_MAX_PARALLEL))
    if par < 1:
        raise ValueError(f"--parallel must be a positive integer, got {par}")
    max_wall = _opt_positive_int(getattr(opts, "max_wall_seconds", None), "--max-wall-seconds")
    max_toks = _opt_positive_int(getattr(opts, "max_tokens", None), "--max-tokens")
    max_usd = getattr(opts, "max_budget_usd", None)
    if max_usd is not None and max_usd <= 0:
        raise ValueError(f"--max-budget-usd must be positive, got {max_usd}")
    return service_build.BuildConfig(
        cards_dir=getattr(opts, "cards_dir", None),
        base_branch=getattr(opts, "base_branch", None),
        max_parallel=par,
        parallel_one=(par == 1),
        cost_mode=getattr(opts, "cost_mode", None),
        requested_levers=levers,
        runner=str(getattr(opts, "runner", "auto") or "auto"),
        unsafe_no_sandbox=bool(getattr(opts, "unsafe_no_sandbox", False)),
        allow_unfit=bool(getattr(opts, "allow_unfit", False)),
        allow_single_family_quota=bool(getattr(opts, "allow_single_family", False)),
        allow_same_family_verifier=bool(getattr(opts, "allow_single_family", False)),
        force_reclaim=bool(getattr(opts, "force_reclaim", False)),
        max_wall_seconds=max_wall,
        max_tokens=max_toks,
        max_budget_usd=max_usd,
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


def _parse_service_urls(raw: Sequence[str] | None) -> dict[str, str] | None:
    if not raw:
        return None
    mapping: dict[str, str] = {}
    for entry in raw:
        name, sep, url = str(entry).partition("=")
        if not sep or not name.strip() or not url.strip():
            raise ValueError(f"--service-url expects `service=url`, got {entry!r}")
        mapping[name.strip()] = url.strip()
    return mapping


def _cmd_integrate(opts: argparse.Namespace, root: Path, _runner: Any) -> int:
    inproc = shlex.split(opts.inprocess_cmd) if getattr(opts, "inprocess_cmd", None) else None
    reset_cmd = shlex.split(opts.state_reset_cmd) if getattr(opts, "state_reset_cmd", None) else None
    svc_urls = _parse_service_urls(getattr(opts, "service_urls", None))
    i_opts = service_integrate.IntegrationOptions(
        inprocess_cmd=inproc, health_url=opts.health_url, service_urls=svc_urls,
        compose_file=opts.compose_file, auth_header_env=getattr(opts, "auth_header_env", None),
        state_reset_cmd=reset_cmd,
    )
    rec = service_integrate.run_integration(root, otel_lgtm=opts.otel_lgtm, timeout_s=opts.timeout, options=i_opts)
    print(json.dumps(rec.to_dict(), indent=2) if opts.as_json else f"Integrate: {rec.status} ({rec.topology})")
    if rec.status == "PASS" or (rec.status == "UNVERIFIED" and getattr(opts, "allow_unverified", False)):
        return 0
    return 1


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
