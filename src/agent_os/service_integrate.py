"""Contract-first service integration runner for `agent-os build integrate` (slice A12)."""

from __future__ import annotations

import contextvars
import http.client
import json
import math
import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from agent_os import repo_guard_gates, service_catalog, service_integrate_spec as spec, telemetry

OTEL_LGTM_IMAGE = spec.OTEL_LGTM_IMAGE
OTEL_LGTM_OVERLAY = spec.OTEL_LGTM_OVERLAY
PINNED_SCHEMATHESIS = spec.PINNED_SCHEMATHESIS
PINNED_ARAZZO_RUNNER = spec.PINNED_ARAZZO_RUNNER
DEFAULT_SCHEMATHESIS_ARGS = spec.DEFAULT_SCHEMATHESIS_ARGS
COMPOSE_CANDIDATES = spec.COMPOSE_CANDIDATES
IntegrationError = spec.IntegrationError
_compose_urls = spec.compose_urls
_find_compose = spec.find_compose

_UNSUPPORTED_RG_MARKERS = ("unknown command", "unrecognized arguments", "no such option", "invalid choice")


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


@dataclass(frozen=True)
class StageResult:
    name: str
    status: str  # passed | failed | unverified | skipped
    command: tuple[str, ...] = ()
    returncode: int | None = None
    duration_ms: int = 0
    summary: str = ""
    failure_category: str | None = None
    details: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class IntegrationReceipt:
    root: str
    topology: str
    otel_lgtm: bool
    status: str  # PASS | UNVERIFIED | FAIL
    passed: bool
    boot: StageResult
    stages: tuple[StageResult, ...]
    teardown: StageResult
    unverified_surfaces: tuple[str, ...]
    duration_ms: int
    trace_id: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


CommandRunner = Callable[[list[str], Path, dict[str, str], float], CommandResult]
WhichFn = Callable[[str], str | None]
HealthProbeFn = Callable[[str, float], bool]
FeatureDetectFn = Callable[[str, Path], Mapping[str, bool]]


@dataclass(frozen=True)
class IntegrationOptions:
    inprocess_cmd: Sequence[str] | None = None
    health_url: str | None = None
    service_urls: Mapping[str, str] | None = None
    compose_file: Path | str | None = None
    auth_header_env: str | Mapping[str, str] | None = None
    schemathesis_args: Sequence[str] | Mapping[str, Sequence[str]] | None = None
    state_reset_cmd: Sequence[str] | None = None
    runner: CommandRunner | None = None
    which: WhichFn | None = None
    health_probe: HealthProbeFn | None = None
    popen: Callable[..., Any] | None = None
    detect_features: FeatureDetectFn | None = None


@dataclass(frozen=True)
class _CmdOutcome:
    result: CommandResult
    failure_category: str = ""


@dataclass
class _BootState:
    stage: StageResult
    compose_base: tuple[str, ...] = ()
    overlay_dir: tempfile.TemporaryDirectory[str] | None = None
    proc: Any = None


@dataclass(frozen=True)
class _Plan:
    topology: str
    compose_path: Path | None
    st_spec: spec.SpecStage
    ar_spec: spec.SpecStage
    svc_count: int
    protocol_unverified: tuple[str, ...]


@dataclass(frozen=True)
class _ExecCtx:
    root: Path
    timeout_s: float
    otel_lgtm: bool
    runner: CommandRunner
    which: WhichFn
    probe: HealthProbeFn
    popen: Callable[..., Any]
    detect_features: FeatureDetectFn | None = None
    is_default_runner: bool = False


def _ms(start: float) -> int:
    return int((time.monotonic() - start) * 1000)


def _stage_env(otel_lgtm: bool = False) -> dict[str, str]:
    base = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    if otel_lgtm and "OTEL_EXPORTER_OTLP_ENDPOINT" not in base:
        base["OTEL_EXPORTER_OTLP_ENDPOINT"] = "http://127.0.0.1:4318"
    return telemetry.child_env(base)


def _default_runner(cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float) -> CommandResult:
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, env=env, timeout=timeout_s, check=False)
    return CommandResult(proc.returncode, proc.stdout, proc.stderr)


def _probe_once(url: str, sock_timeout: float) -> bool:
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    conn: http.client.HTTPConnection | None = None
    try:
        conn = conn_cls(parsed.hostname, port=parsed.port, timeout=sock_timeout)
        conn.request("GET", target)
        return 200 <= conn.getresponse().status < 300
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        if conn is not None:
            conn.close()


def _default_health_probe(url: str, timeout_s: float) -> bool:
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    eff = max(0.1, float(timeout_s)) if math.isfinite(timeout_s) else 0.5
    deadline = time.monotonic() + eff
    while time.monotonic() < deadline:
        if _probe_once(url, min(2.0, eff)):
            return True
        time.sleep(min(0.2, max(0.01, deadline - time.monotonic())))
    return False


def _invoke(ctx: _ExecCtx, cmd: Sequence[str], fail_cat: str, timeout_s: float | None = None) -> _CmdOutcome:
    try:
        res = ctx.runner(
            list(cmd), ctx.root, _stage_env(ctx.otel_lgtm), ctx.timeout_s if timeout_s is None else timeout_s
        )
    except subprocess.TimeoutExpired as exc:
        return _CmdOutcome(CommandResult(124, "", str(exc)), "timeout")
    except OSError as exc:
        return _CmdOutcome(CommandResult(1, "", str(exc)), "infra")
    return _CmdOutcome(res, "" if res.returncode == 0 else fail_cat)


def _load_plan(ctx: _ExecCtx, opts: IntegrationOptions) -> _Plan:
    try:
        index = service_catalog.build_index(service_catalog.load_catalog(ctx.root))
    except service_catalog.CatalogError as exc:
        raise IntegrationError(str(exc)) from exc
    has_micro = any(s.topology == "microservices" for s in (*index.systems.values(), *index.services.values()))
    topology = "microservices" if has_micro else "modular-monolith"
    compose_path = spec.find_compose(ctx.root, opts.compose_file) if topology == "microservices" else None
    url_map = {**spec.compose_urls(compose_path), **(dict(opts.service_urls) if opts.service_urls else {})}
    fallback = spec.base_url_from_health(opts.health_url)
    st_spec = spec.build_schemathesis_spec(
        ctx.which, index, url_map, fallback,
        auth_header_env=opts.auth_header_env, schemathesis_args=opts.schemathesis_args,
    )
    return _Plan(
        topology, compose_path, st_spec, spec.build_arazzo_spec(ctx.root, ctx.which),
        len(index.services), spec.find_unverified_protocol_apis(index),
    )


def _boot_microservices(ctx: _ExecCtx, compose_path: Path | None, otel_lgtm: bool, state: _BootState) -> None:
    start = time.monotonic()
    with telemetry.span("integrate.compose_up") as sp:
        sp.update({"agent_os.topology": "microservices", "agent_os.otel_lgtm": otel_lgtm})
        docker_bin = ctx.which("docker")
        if not docker_bin or compose_path is None:
            msg = "docker not found on PATH" if not docker_bin else "compose.yaml not found"
            sp.fail("infra", error_type="BootPrerequisiteMissing", message=msg)
            state.stage = StageResult("compose_up", "failed", summary=msg, failure_category="infra")
            return
        base = [docker_bin, "compose", "-f", str(compose_path)]
        if otel_lgtm:
            overlay_dir = tempfile.TemporaryDirectory(prefix="agent-os-lgtm-")
            state.overlay_dir = overlay_dir
            ov = Path(overlay_dir.name) / "otel-lgtm.compose.yaml"
            ov.write_text(yaml.safe_dump(OTEL_LGTM_OVERLAY, sort_keys=False), encoding="utf-8")
            base.extend(["-f", str(ov)])
        state.compose_base = tuple(base)
        up_cmd = (*base, "up", "-d", "--wait")
        out = _invoke(ctx, up_cmd, "infra")
        if out.failure_category:
            msg = out.result.stderr or f"compose up exited {out.result.returncode}"
            sp.fail(out.failure_category, error_type="ComposeUpFailed", message=msg)
            state.stage = StageResult(
                "compose_up", "failed", up_cmd, out.result.returncode, _ms(start), msg, out.failure_category
            )
            return
        state.stage = StageResult("compose_up", "passed", up_cmd, 0, _ms(start), "compose ready")


def _probe_monolith(ctx: _ExecCtx, opts: IntegrationOptions, proc: Any) -> tuple[bool, str, str]:
    assert opts.health_url is not None
    limit = min(ctx.timeout_s, 30.0)
    if opts.health_probe is not None or proc is None:
        ok = ctx.probe(opts.health_url, limit)
        return (True, "", "") if ok else (False, "timeout", f"unhealthy: {opts.health_url}")
    deadline = time.monotonic() + max(0.1, limit)
    while time.monotonic() < deadline:
        if (rc := proc.poll()) is not None:
            return False, "infra", f"in-process command exited early with code {rc}"
        if _probe_once(opts.health_url, min(2.0, max(0.1, deadline - time.monotonic()))):
            return True, "", ""
        time.sleep(min(0.15, max(0.01, deadline - time.monotonic())))
    return False, "timeout", f"unhealthy: {opts.health_url}"


def _spawn_monolith(ctx: _ExecCtx, cmd_t: tuple[str, ...]) -> Any:
    popen_kw: dict[str, Any] = {
        "cwd": str(ctx.root), "env": _stage_env(ctx.otel_lgtm),
        "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
    }
    if os.name != "nt":
        popen_kw["start_new_session"] = True
    return ctx.popen(list(cmd_t), **popen_kw)


def _boot_monolith(ctx: _ExecCtx, opts: IntegrationOptions, state: _BootState) -> None:
    start = time.monotonic()
    with telemetry.span("integrate.compose_up") as sp:
        sp.set("agent_os.topology", "modular-monolith")
        if not opts.inprocess_cmd and not opts.health_url:
            state.stage = StageResult("compose_up", "unverified", summary="no inprocess_cmd or health_url")
            return
        cmd_t = tuple(str(c) for c in opts.inprocess_cmd) if opts.inprocess_cmd else ()
        if opts.inprocess_cmd:
            try:
                state.proc = _spawn_monolith(ctx, cmd_t)
            except OSError as exc:
                sp.fail("infra", error_type=type(exc).__name__, message=str(exc))
                state.stage = StageResult("compose_up", "failed", cmd_t, 1, _ms(start), str(exc), "infra")
                return
        if opts.health_url:
            ok, cat, reason = _probe_monolith(ctx, opts, state.proc)
            if not ok:
                err_t = "ProcessExitedEarly" if cat == "infra" else "HealthProbeTimeout"
                sp.fail(cat, error_type=err_t, message=reason)
                state.stage = StageResult("compose_up", "failed", cmd_t, 1, _ms(start), reason, cat)
                return
        elif state.proc is not None and (rc := state.proc.poll()) not in (None, 0):
            msg = f"in-process command exited early with code {rc}"
            sp.fail("infra", error_type="ProcessExitedEarly", message=msg)
            state.stage = StageResult("compose_up", "failed", cmd_t, int(rc), _ms(start), msg, "infra")
            return
        state.stage = StageResult("compose_up", "passed", cmd_t, 0, _ms(start), "monolith ready")


def _exec_spec_item(
    ctx: _ExecCtx, st: spec.SpecStage, item: tuple[str, tuple[str, ...], dict[str, Any]],
) -> tuple[dict[str, Any], tuple[str, ...], tuple[str, tuple[str, ...], int, str, str] | None, str | None]:
    label, cmd, meta = item
    if uv_reason := meta.get("unverified_reason"):
        return {**meta, "returncode": None, "passed": False}, (), None, str(uv_reason)
    if not cmd:
        return {**meta, "returncode": None, "passed": False}, (), None, st.missing_msg
    safe_cmd = spec.redact_command(cmd)
    out = _invoke(ctx, cmd, "contract_break")
    failed = bool(out.failure_category)
    detail = {**meta, "returncode": out.result.returncode, "passed": not failed}
    if not failed:
        return detail, safe_cmd, None, None
    raw_msg = (out.result.stderr or out.result.stdout or f"exit {out.result.returncode}").strip()
    return detail, safe_cmd, (label, safe_cmd, out.result.returncode, telemetry.redact_secrets(raw_msg)[:300], out.failure_category), None


def _spec_stage_precheck(st: spec.SpecStage, ready: bool) -> tuple[StageResult, list[str]] | None:
    if not st.items:
        return StageResult(st.name, "skipped", summary=st.empty_msg), []
    if not ready:
        msg = f"{st.name}: runtime not started"
        return StageResult(st.name, "unverified", summary=msg), [msg]
    if all(not cmd and not meta.get("unverified_reason") for _, cmd, meta in st.items):
        return StageResult(st.name, "unverified", summary=st.missing_msg), [st.missing_msg]
    return None


def _run_spec_stage(ctx: _ExecCtx, st: spec.SpecStage, ready: bool) -> tuple[StageResult, list[str]]:
    start = time.monotonic()
    with telemetry.span(st.span_name) as sp:
        if (early := _spec_stage_precheck(st, ready)) is not None:
            return early
        details, last_cmd, first_fail, unverified = [], (), None, []
        for item in st.items:
            det, safe_cmd, fail_info, uv = _exec_spec_item(ctx, st, item)
            details.append(det)
            last_cmd = safe_cmd or last_cmd
            if uv:
                unverified.append(uv)
            if fail_info and first_fail is None:
                first_fail = fail_info
        if first_fail is not None:
            label, cmd, rc, msg, cat = first_fail
            sp.fail(cat, error_type=st.fail_type, message=f"{label}: {msg}")
            return StageResult(st.name, "failed", cmd, rc, _ms(start), msg, cat, tuple(details)), unverified
        if unverified:
            return StageResult(st.name, "unverified", last_cmd, None, _ms(start), "; ".join(unverified), details=tuple(details)), unverified
        return StageResult(st.name, "passed", last_cmd, 0, _ms(start), f"{len(st.items)} verified", details=tuple(details)), []


def _run_state_reset(ctx: _ExecCtx, reset_cmd: Sequence[str]) -> StageResult:
    start = time.monotonic()
    cmd_t = tuple(str(c) for c in reset_cmd)
    with telemetry.span("integrate.state_reset") as sp:
        out = _invoke(ctx, cmd_t, "infra")
        if out.failure_category:
            msg = telemetry.redact_secrets((out.result.stderr or out.result.stdout or f"exit {out.result.returncode}").strip())[:300]
            sp.fail(out.failure_category, error_type="StateResetFailed", message=msg)
            return StageResult("state_reset", "failed", spec.redact_command(cmd_t), out.result.returncode, _ms(start), msg, out.failure_category)
        return StageResult("state_reset", "passed", spec.redact_command(cmd_t), 0, _ms(start), "state reset ok")


def _parse_rg_json(stdout: str) -> dict[str, Any] | None:
    text = stdout.strip()
    if not text:
        return {}
    if "{" not in text:
        return None
    try:
        obj = json.loads(text[text.find("{"):])
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


def _rg_payload_failed(parsed: dict[str, Any] | None) -> bool:
    if parsed is None or parsed.get("passed") is False:
        return True
    gate = parsed.get("gate")
    return isinstance(gate, Mapping) and gate.get("passed") is False


def _classify_rg_failure(is_contracts: bool, parsed: Mapping[str, Any] | None) -> str:
    if is_contracts:
        return "contract_break"
    raw_f = parsed.get("findings") if isinstance(parsed, Mapping) else None
    findings = raw_f if isinstance(raw_f, list) else []
    cats = " ".join(str(f.get("category") or "").lower() for f in findings if isinstance(f, dict))
    cat_map = (("contract", "contract_break"), ("boundary", "boundary"), ("tamper", "tampering"), ("test_integrity", "tampering"))
    return next((cat for needle, cat in cat_map if needle in cats), "infra")


def _rg_fail_info(
    is_contracts: bool, cmd: tuple[str, ...], out: _CmdOutcome, parsed: dict[str, Any] | None
) -> tuple[tuple[str, ...], int, str, str]:
    final_cat = "timeout" if out.failure_category == "timeout" else ("infra" if parsed is None else _classify_rg_failure(is_contracts, parsed))
    default_msg = (
        f"repo-guard {cmd[1]} emitted invalid JSON"
        if parsed is None and not out.failure_category
        else f"repo-guard {cmd[1]} failed (exit {out.result.returncode})"
    )
    return cmd, out.result.returncode or 1, (out.result.stderr or default_msg).strip()[:300], final_cat


def _supports_rg_contracts(ctx: _ExecCtx, rg_bin: str) -> bool | None:
    if ctx.detect_features is not None:
        return bool(ctx.detect_features(rg_bin, ctx.root).get("contracts_catalog", False))
    if ctx.is_default_runner:
        feats = repo_guard_gates.detect_repo_guard_features(rg_bin, cwd=ctx.root, timeout_s=min(10, int(ctx.timeout_s)))
        return bool(feats.get("contracts_catalog", False))
    return None


def _is_unsupported_contracts_output(out: _CmdOutcome) -> bool:
    if not out.failure_category:
        return False
    combined = f"{out.result.stdout}\n{out.result.stderr}".lower()
    return any(marker in combined for marker in _UNSUPPORTED_RG_MARKERS)


def _run_repo_guard(ctx: _ExecCtx) -> tuple[StageResult, list[str]]:
    start = time.monotonic()
    with telemetry.span("integrate.repo_guard") as sp:
        rg_bin = ctx.which("repo-guard")
        if not rg_bin:
            msg = "repo-guard: repo-guard CLI not installed on PATH"
            return StageResult("repo_guard", "unverified", summary=msg), [msg]
        unverified: list[str] = []
        cmds: list[tuple[bool, tuple[str, ...]]] = [(False, (rg_bin, "check", ".", "--no-sca", "--format", "json"))]
        if _supports_rg_contracts(ctx, rg_bin) is False:
            unverified.append("repo-guard: installed repo-guard does not support 'contracts --catalog'")
        else:
            cmds.append((True, (rg_bin, "contracts", ".", "--catalog", "--json")))
        details, first_fail = [], None
        for is_contracts, cmd in cmds:
            out = _invoke(ctx, cmd, "contract_break" if is_contracts else "infra")
            if is_contracts and _is_unsupported_contracts_output(out):
                unverified.append("repo-guard: installed repo-guard does not support 'contracts --catalog'")
                continue
            parsed = _parse_rg_json(out.result.stdout)
            failed = bool(out.failure_category) or _rg_payload_failed(parsed)
            details.append({"command": cmd[1], "returncode": out.result.returncode, "passed": not failed})
            if failed and first_fail is None:
                first_fail = _rg_fail_info(is_contracts, cmd, out, parsed)
        if first_fail is not None:
            cmd, rc, msg, final_cat = first_fail
            sp.fail(final_cat, error_type="RepoGuardFailed", message=msg)
            return StageResult("repo_guard", "failed", cmd, rc, _ms(start), msg, final_cat, tuple(details)), unverified
        ok = StageResult("repo_guard", "passed", cmds[0][1], 0, _ms(start), "repo-guard passed", details=tuple(details))
        return ok, unverified


def _teardown(ctx: _ExecCtx, topology: str, boot_state: _BootState) -> StageResult:
    start = time.monotonic()
    with telemetry.span("integrate.teardown") as sp:
        sp.set("agent_os.topology", topology)
        if topology == "microservices":
            if not boot_state.compose_base:
                return StageResult("teardown", "skipped", summary="compose was not started")
            cmd = (*boot_state.compose_base, "down", "--remove-orphans")
            out = _invoke(ctx, cmd, "infra", timeout_s=min(ctx.timeout_s, 60.0))
            if out.failure_category:
                msg = out.result.stderr or f"compose down exited {out.result.returncode}"
                sp.fail(out.failure_category, error_type="ComposeDownFailed", message=msg)
                return StageResult("teardown", "failed", cmd, out.result.returncode, _ms(start), msg, out.failure_category)
            return StageResult("teardown", "passed", cmd, 0, _ms(start), "compose stack removed")
        stopped = spec.terminate_process_tree(boot_state.proc)
        msg = "in-process server stopped" if stopped else "no local process to stop"
        return StageResult("teardown", "passed", duration_ms=_ms(start), summary=msg)


def _resolve_options(options: IntegrationOptions | None, overrides: Mapping[str, Any]) -> IntegrationOptions:
    base = options or IntegrationOptions()
    if not overrides:
        return base
    valid = {f.name for f in fields(IntegrationOptions)}
    unknown = sorted(set(overrides) - valid)
    if unknown:
        raise TypeError(f"run_integration() got unexpected keyword argument(s): {', '.join(unknown)}")
    return replace(base, **overrides)


def _run_ordered_conformance(
    ctx: _ExecCtx, plan: _Plan, ready: bool, reset_cmd: Sequence[str]
) -> tuple[list[StageResult], list[str]]:
    ar_stage, ar_uv = _run_spec_stage(ctx, plan.ar_spec, ready)
    reset_stage = _run_state_reset(ctx, reset_cmd)
    if reset_stage.status == "failed":
        st_stage = StageResult("schemathesis", "skipped", summary="skipped because state_reset failed")
        return [ar_stage, reset_stage, st_stage], ar_uv
    st_stage, st_uv = _run_spec_stage(ctx, plan.st_spec, ready)
    return [ar_stage, reset_stage, st_stage], [*ar_uv, *st_uv]


def _run_concurrent_stages(
    ctx: _ExecCtx, plan: _Plan, ready: bool, max_workers: int, reset_cmd: Sequence[str] | None
) -> tuple[list[StageResult], list[str]]:
    use_reset = bool(reset_cmd) and ready and bool(plan.ar_spec.items) and bool(plan.st_spec.items)
    if use_reset and reset_cmd is not None:
        with ThreadPoolExecutor(max_workers=max(1, min(max_workers, 2))) as pool:
            f_conf = pool.submit(contextvars.copy_context().run, lambda: _run_ordered_conformance(ctx, plan, ready, reset_cmd))
            f_rg = pool.submit(contextvars.copy_context().run, lambda: _run_repo_guard(ctx))
            conf_stages, conf_uv = f_conf.result()
            rg_stage, rg_uv = f_rg.result()
            return [*conf_stages, rg_stage], [*conf_uv, *rg_uv]
    fns = (
        lambda: _run_spec_stage(ctx, plan.st_spec, ready),
        lambda: _run_spec_stage(ctx, plan.ar_spec, ready),
        lambda: _run_repo_guard(ctx),
    )
    stages, unverified = [], []
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        for fut in [pool.submit(contextvars.copy_context().run, fn) for fn in fns]:
            st, uv = fut.result()
            stages.append(st)
            unverified.extend(uv)
    return stages, unverified


def _build_receipt(
    root: Path, meta: tuple[str, bool, float], results: tuple[StageResult, list[StageResult], StageResult],
    unverified: list[str], root_sp: telemetry.Span,
) -> IntegrationReceipt:
    topology, otel_lgtm, start = meta
    boot, stages, teardown = results
    failed = [r for r in (boot, *stages, teardown) if r.status == "failed"]
    status = "FAIL" if failed else ("UNVERIFIED" if unverified else "PASS")
    if failed:
        root_sp.fail(failed[0].failure_category or "infra", error_type="IntegrationFailed", message=failed[0].summary)
    root_sp.set("agent_os.unverified_count", len(unverified))
    return IntegrationReceipt(
        str(root), topology, otel_lgtm, status, status == "PASS", boot,
        tuple(stages), teardown, tuple(unverified), _ms(start), root_sp.trace_id,
    )


def _validate_run_args(timeout_s: int | float, max_workers: int | None) -> tuple[float, int]:
    if isinstance(timeout_s, bool) or not math.isfinite(float(timeout_s)) or float(timeout_s) <= 0:
        raise IntegrationError("timeout_s must be a positive number")
    if max_workers is not None and (isinstance(max_workers, bool) or max_workers < 1):
        raise IntegrationError("max_workers must be >= 1")
    return float(timeout_s), (3 if max_workers is None else int(max_workers))


def run_integration(
    root: Path | str,
    *,
    otel_lgtm: bool = False,
    timeout_s: int = 300,
    max_workers: int | None = None,
    options: IntegrationOptions | None = None,
    **overrides: Any,
) -> IntegrationReceipt:
    """Boot service topology, run Schemathesis + Arazzo + repo-guard concurrently, and tear down."""
    start = time.monotonic()
    eff_timeout, workers = _validate_run_args(timeout_s, max_workers)
    opts = _resolve_options(options, overrides)
    ctx = _ExecCtx(
        Path(root).resolve(), eff_timeout, otel_lgtm, opts.runner or _default_runner,
        opts.which or shutil.which, opts.health_probe or _default_health_probe, opts.popen or subprocess.Popen,
        detect_features=opts.detect_features, is_default_runner=(opts.runner is None),
    )
    with telemetry.span("integrate") as root_sp:
        plan = _load_plan(ctx, opts)
        root_sp.update({"agent_os.topology": plan.topology, "agent_os.otel_lgtm": otel_lgtm, "agent_os.services_count": plan.svc_count})
        boot_state, unverified, stages = _BootState(StageResult("compose_up", "skipped")), list(plan.protocol_unverified), []
        try:
            if plan.topology == "microservices":
                _boot_microservices(ctx, plan.compose_path, otel_lgtm, boot_state)
            else:
                _boot_monolith(ctx, opts, boot_state)
            if boot_state.stage.status == "unverified":
                unverified.append(f"runtime: {boot_state.stage.summary}")
            if boot_state.stage.status != "failed":
                stages, uv = _run_concurrent_stages(ctx, plan, boot_state.stage.status == "passed", workers, opts.state_reset_cmd)
                unverified.extend(uv)
        finally:
            teardown = _teardown(ctx, plan.topology, boot_state)
            if boot_state.overlay_dir is not None:
                boot_state.overlay_dir.cleanup()
        return _build_receipt(
            ctx.root, (plan.topology, otel_lgtm, start), (boot_state.stage, stages, teardown), unverified, root_sp
        )
