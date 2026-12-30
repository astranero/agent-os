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

from agent_os import _yaml_fast, paths, service_catalog, telemetry

OTEL_LGTM_OVERLAY = {
    "services": {
        "otel-lgtm": {"image": "grafana/docker-otel-lgtm:latest", "ports": ["3000:3000", "4317:4317", "4318:4318"]}
    }
}
COMPOSE_CANDIDATES = ("compose.yaml", "compose.yml", "docker-compose.yml")


class IntegrationError(RuntimeError):
    """Raised when integration prerequisites cannot be loaded or validated."""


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


@dataclass(frozen=True)
class IntegrationOptions:
    inprocess_cmd: Sequence[str] | None = None
    health_url: str | None = None
    service_urls: Mapping[str, str] | None = None
    compose_file: Path | str | None = None
    runner: CommandRunner | None = None
    which: WhichFn | None = None
    health_probe: HealthProbeFn | None = None
    popen: Callable[..., Any] | None = None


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
class _SpecStage:
    name: str
    span_name: str
    items: tuple[tuple[str, tuple[str, ...], dict[str, Any]], ...]
    empty_msg: str
    missing_msg: str
    fail_type: str


@dataclass(frozen=True)
class _ExecCtx:
    root: Path
    timeout_s: float
    otel_lgtm: bool
    runner: CommandRunner
    which: WhichFn
    probe: HealthProbeFn
    popen: Callable[..., Any]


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


def _valid_port(raw: str) -> str:
    head = raw.strip().split("-", 1)[0]
    return head if head.isdigit() and 1 <= int(head) <= 65535 else ""


def _parse_port_entry(entry: Any) -> str:
    if isinstance(entry, dict):
        return _valid_port(str(entry.get("published", "")))
    text = str(entry).strip().split("/", 1)[0]
    return _valid_port(text.rsplit(":", 2)[-2]) if ":" in text else ""


def _first_host_port(cfg: Any) -> str:
    ports = cfg.get("ports") if isinstance(cfg, dict) else None
    return next((p for e in ports if (p := _parse_port_entry(e))), "") if isinstance(ports, list) else ""


def _base_url_from_health(health_url: str | None) -> str:
    p = urlsplit(health_url or "")
    return f"{p.scheme}://{p.netloc}" if p.scheme in ("http", "https") and p.netloc else "http://127.0.0.1:8000"


def _compose_urls(compose_path: Path | None) -> dict[str, str]:
    if compose_path is None or not compose_path.is_file():
        return {}
    try:
        data = _yaml_fast.load_single(compose_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    svcs = data.get("services") if isinstance(data, dict) else None
    if not isinstance(svcs, dict):
        return {}
    return {str(k): f"http://127.0.0.1:{p}" for k, v in svcs.items() if (p := _first_host_port(v))}


def _arazzo_cmd(which: WhichFn, flow: Path) -> tuple[str, ...]:
    for tool, args in (
        ("arazzo-cli", ("run", str(flow))), ("respect", (str(flow), "--coverage")),
        ("redocly", ("respect", str(flow), "--coverage")), ("uvx", ("arazzo-runner", "run", str(flow))),
    ):
        if (binary := which(tool)):
            return (binary, *args)
    return ()


def _build_schemathesis_spec(
    ctx: _ExecCtx, index: service_catalog.CatalogIndex, url_map: Mapping[str, str], fallback: str
) -> _SpecStage:
    prefix = (b,) if (b := ctx.which("schemathesis")) else ((u, "schemathesis") if (u := ctx.which("uvx")) else ())
    items = []
    for name, api in sorted(index.apis.items()):
        if api.api_type.lower() == "openapi" and api.definition_path is not None:
            svc = api.provider or name
            url = url_map.get(svc) or url_map.get(name) or fallback
            cmd = (*prefix, "run", str(api.definition_path), "--url", url) if prefix else ()
            items.append((svc, cmd, {"service": svc, "api": name}))
    return _SpecStage(
        "schemathesis", "integrate.schemathesis", tuple(items),
        "no OpenAPI contracts", "schemathesis: schemathesis/uvx not on PATH", "SchemathesisFailed",
    )


def _build_arazzo_spec(ctx: _ExecCtx) -> _SpecStage:
    flows_dir = ctx.root / "flows"
    flows = sorted({*flows_dir.glob("*.arazzo.yaml"), *flows_dir.glob("*.arazzo.yml")}) if flows_dir.is_dir() else []
    for flow in flows:
        if not paths.is_within_root(flow, ctx.root):
            raise IntegrationError(f"Arazzo flow escapes repository root: {flow}")
    items = tuple((f.name, _arazzo_cmd(ctx.which, f), {"flow": f.name}) for f in flows)
    return _SpecStage(
        "arazzo", "integrate.arazzo", items,
        "no flows/*.arazzo.yaml files", "arazzo: no Arazzo 1.1.0 CLI runner on PATH", "ArazzoFailed",
    )


def _find_compose(root: Path, explicit: Path | str | None) -> Path | None:
    if explicit is not None:
        raw = Path(explicit)
        if not raw.is_absolute():
            candidate = (root / raw).resolve()
            if not paths.is_within_root(candidate, root):
                raise IntegrationError(f"compose_file escapes repository root: {explicit}")
            return candidate if candidate.is_file() else None
        resolved = raw.resolve()
        return resolved if resolved.is_file() else None
    for name in COMPOSE_CANDIDATES:
        candidate = (root / name).resolve()
        if candidate.is_file() and paths.is_within_root(candidate, root):
            return candidate
    return None


def _load_plan(ctx: _ExecCtx, opts: IntegrationOptions) -> tuple[str, Path | None, _SpecStage, _SpecStage, int]:
    try:
        index = service_catalog.build_index(service_catalog.load_catalog(ctx.root))
    except service_catalog.CatalogError as exc:
        raise IntegrationError(str(exc)) from exc
    has_micro = any(s.topology == "microservices" for s in (*index.systems.values(), *index.services.values()))
    topology = "microservices" if has_micro else "modular-monolith"
    compose_path = _find_compose(ctx.root, opts.compose_file) if topology == "microservices" else None
    url_map = {**_compose_urls(compose_path), **(dict(opts.service_urls) if opts.service_urls else {})}
    fallback = _base_url_from_health(opts.health_url)
    st_spec = _build_schemathesis_spec(ctx, index, url_map, fallback)
    return topology, compose_path, st_spec, _build_arazzo_spec(ctx), len(index.services)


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
                state.proc = ctx.popen(
                    list(cmd_t), cwd=str(ctx.root), env=_stage_env(ctx.otel_lgtm),
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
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


def _run_spec_stage(ctx: _ExecCtx, spec: _SpecStage, ready: bool) -> tuple[StageResult, list[str]]:
    start = time.monotonic()
    with telemetry.span(spec.span_name) as sp:
        if not spec.items:
            return StageResult(spec.name, "skipped", summary=spec.empty_msg), []
        if not ready or not spec.items[0][1]:
            msg = f"{spec.name}: runtime not started" if not ready else spec.missing_msg
            return StageResult(spec.name, "unverified", summary=msg), [msg]
        details, last_cmd, first_fail = [], (), None
        for label, cmd, meta in spec.items:
            last_cmd = cmd
            out = _invoke(ctx, cmd, "contract_break")
            failed = bool(out.failure_category)
            details.append({**meta, "returncode": out.result.returncode, "passed": not failed})
            if failed and first_fail is None:
                msg = (out.result.stderr or out.result.stdout or f"exit {out.result.returncode}").strip()[:300]
                first_fail = (label, cmd, out.result.returncode, msg, out.failure_category)
        if first_fail is not None:
            label, cmd, rc, msg, cat = first_fail
            sp.fail(cat, error_type=spec.fail_type, message=f"{label}: {msg}")
            return StageResult(spec.name, "failed", cmd, rc, _ms(start), msg, cat, tuple(details)), []
        ok = StageResult(
            spec.name, "passed", last_cmd, 0, _ms(start), f"{len(spec.items)} verified", details=tuple(details)
        )
        return ok, []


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
    cat_map = (
        ("contract", "contract_break"), ("boundary", "boundary"),
        ("tamper", "tampering"), ("test_integrity", "tampering"),
    )
    return next((cat for needle, cat in cat_map if needle in cats), "infra")


def _rg_fail_info(
    is_contracts: bool, cmd: tuple[str, ...], out: _CmdOutcome, parsed: dict[str, Any] | None
) -> tuple[tuple[str, ...], int, str, str]:
    if out.failure_category == "timeout":
        final_cat = "timeout"
    else:
        final_cat = "infra" if parsed is None else _classify_rg_failure(is_contracts, parsed)
    default_msg = (
        f"repo-guard {cmd[1]} emitted invalid JSON"
        if parsed is None and not out.failure_category
        else f"repo-guard {cmd[1]} failed (exit {out.result.returncode})"
    )
    return cmd, out.result.returncode or 1, (out.result.stderr or default_msg).strip()[:300], final_cat


def _run_repo_guard(ctx: _ExecCtx) -> tuple[StageResult, list[str]]:
    start = time.monotonic()
    with telemetry.span("integrate.repo_guard") as sp:
        rg_bin = ctx.which("repo-guard")
        if not rg_bin:
            msg = "repo-guard: repo-guard CLI not installed on PATH"
            return StageResult("repo_guard", "unverified", summary=msg), [msg]
        cmds = (
            (False, (rg_bin, "check", ".", "--no-sca", "--format", "json")),
            (True, (rg_bin, "contracts", ".", "--catalog", "--json")),
        )
        details, first_fail = [], None
        for is_contracts, cmd in cmds:
            out = _invoke(ctx, cmd, "contract_break" if is_contracts else "infra")
            parsed = _parse_rg_json(out.result.stdout)
            failed = bool(out.failure_category) or _rg_payload_failed(parsed)
            details.append({"command": cmd[1], "returncode": out.result.returncode, "passed": not failed})
            if failed and first_fail is None:
                first_fail = _rg_fail_info(is_contracts, cmd, out, parsed)
        if first_fail is not None:
            cmd, rc, msg, final_cat = first_fail
            sp.fail(final_cat, error_type="RepoGuardFailed", message=msg)
            return StageResult("repo_guard", "failed", cmd, rc, _ms(start), msg, final_cat, tuple(details)), []
        ok = StageResult("repo_guard", "passed", cmds[0][1], 0, _ms(start), "repo-guard passed", details=tuple(details))
        return ok, []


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
                return StageResult(
                    "teardown", "failed", cmd, out.result.returncode, _ms(start), msg, out.failure_category
                )
            return StageResult("teardown", "passed", cmd, 0, _ms(start), "compose stack removed")
        proc = boot_state.proc
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            return StageResult("teardown", "passed", duration_ms=_ms(start), summary="in-process server stopped")
        return StageResult("teardown", "passed", duration_ms=_ms(start), summary="no local process to stop")


def _resolve_options(options: IntegrationOptions | None, overrides: Mapping[str, Any]) -> IntegrationOptions:
    base = options or IntegrationOptions()
    if not overrides:
        return base
    valid = {f.name for f in fields(IntegrationOptions)}
    unknown = sorted(set(overrides) - valid)
    if unknown:
        raise TypeError(f"run_integration() got unexpected keyword argument(s): {', '.join(unknown)}")
    return replace(base, **overrides)


def _run_concurrent_stages(
    ctx: _ExecCtx, st_spec: _SpecStage, ar_spec: _SpecStage, ready: bool, max_workers: int
) -> tuple[list[StageResult], list[str]]:
    fns = (
        lambda: _run_spec_stage(ctx, st_spec, ready),
        lambda: _run_spec_stage(ctx, ar_spec, ready),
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
    )
    with telemetry.span("integrate") as root_sp:
        topology, compose_path, st_spec, ar_spec, svc_count = _load_plan(ctx, opts)
        root_sp.update(
            {"agent_os.topology": topology, "agent_os.otel_lgtm": otel_lgtm, "agent_os.services_count": svc_count}
        )
        boot_state, unverified, stages = _BootState(StageResult("compose_up", "skipped")), [], []
        try:
            if topology == "microservices":
                _boot_microservices(ctx, compose_path, otel_lgtm, boot_state)
            else:
                _boot_monolith(ctx, opts, boot_state)
            if boot_state.stage.status == "unverified":
                unverified.append(f"runtime: {boot_state.stage.summary}")
            if boot_state.stage.status != "failed":
                stages, uv = _run_concurrent_stages(
                    ctx, st_spec, ar_spec, boot_state.stage.status == "passed", workers
                )
                unverified.extend(uv)
        finally:
            teardown = _teardown(ctx, topology, boot_state)
            if boot_state.overlay_dir is not None:
                boot_state.overlay_dir.cleanup()
        return _build_receipt(
            ctx.root, (topology, otel_lgtm, start), (boot_state.stage, stages, teardown), unverified, root_sp
        )
