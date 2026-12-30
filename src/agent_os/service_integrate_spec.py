"""Spec builders, compose safety, redaction, and process-group teardown for `service_integrate`."""

from __future__ import annotations

import os
import signal
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from agent_os import paths, service_catalog, telemetry, yaml_fast

OTEL_LGTM_IMAGE = "grafana/docker-otel-lgtm:0.44.0"
OTEL_LGTM_OVERLAY = {
    "services": {
        "otel-lgtm": {"image": OTEL_LGTM_IMAGE, "ports": ["3000:3000", "4317:4317", "4318:4318"]}
    }
}
PINNED_SCHEMATHESIS = "schemathesis==4.36.5"
PINNED_ARAZZO_RUNNER = "arazzo-runner==0.9.6"
DEFAULT_SCHEMATHESIS_ARGS: tuple[str, ...] = ("--max-examples", "50", "--workers", "2")
COMPOSE_CANDIDATES: tuple[str, ...] = ("compose.yaml", "compose.yml", "docker-compose.yml")
UNVERIFIED_API_TYPES = frozenset({"asyncapi", "grpc", "protobuf"})

WhichFn = Callable[[str], str | None]


class IntegrationError(RuntimeError):
    """Raised when integration prerequisites cannot be loaded or validated."""


@dataclass(frozen=True)
class SpecStage:
    """Prepared commands and metadata for one conformance stage."""

    name: str
    span_name: str
    items: tuple[tuple[str, tuple[str, ...], dict[str, Any]], ...]
    empty_msg: str
    missing_msg: str
    fail_type: str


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


def base_url_from_health(health_url: str | None) -> str:
    """Extract `scheme://host:port` base URL from a health endpoint URL."""
    p = urlsplit(health_url or "")
    return f"{p.scheme}://{p.netloc}" if p.scheme in ("http", "https") and p.netloc else "http://127.0.0.1:8000"


def compose_urls(compose_path: Path | None) -> dict[str, str]:
    """Parse localhost service URLs from a Compose YAML file's published ports."""
    if compose_path is None or not compose_path.is_file():
        return {}
    try:
        data = yaml_fast.load_single(compose_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    svcs = data.get("services") if isinstance(data, dict) else None
    if not isinstance(svcs, dict):
        return {}
    return {str(k): f"http://127.0.0.1:{p}" for k, v in svcs.items() if (p := _first_host_port(v))}


def find_compose(root: Path, explicit: Path | str | None) -> Path | None:
    """Resolve Compose file inside `root`, rejecting relative or absolute path escapes."""
    if explicit is not None:
        raw = Path(explicit)
        candidate = raw.resolve() if raw.is_absolute() else (root / raw).resolve()
        if not paths.is_within_root(candidate, root):
            raise IntegrationError(f"compose_file escapes repository root: {explicit}")
        return candidate if candidate.is_file() else None
    for name in COMPOSE_CANDIDATES:
        candidate = (root / name).resolve()
        if candidate.is_file() and paths.is_within_root(candidate, root):
            return candidate
    return None


def _resolve_auth_env_name(
    index: service_catalog.CatalogIndex,
    svc: str,
    api_name: str,
    auth_header_env: str | Mapping[str, str] | None,
) -> str:
    if isinstance(auth_header_env, str):
        return auth_header_env.strip()
    if isinstance(auth_header_env, Mapping):
        raw = auth_header_env.get(svc) or auth_header_env.get(api_name) or auth_header_env.get("*")
        if raw:
            return str(raw).strip()
    svc_rec = index.services.get(svc)
    if svc_rec is not None:
        ann = svc_rec.entity.annotations
        if ann.get("agent-os.dev/auth-header-env"):
            return str(ann["agent-os.dev/auth-header-env"]).strip()
    return ""


def _auth_header_args(env_name: str) -> tuple[str, ...]:
    if not env_name:
        return ()
    val = os.environ.get(env_name, "").strip()
    if not val:
        return ()
    header = val if ":" in val else f"Authorization: Bearer {val}"
    return ("-H", header)


def _extra_schemathesis_args(
    svc: str, api_name: str, custom_args: Sequence[str] | Mapping[str, Sequence[str]] | None
) -> tuple[str, ...]:
    if custom_args is None:
        return DEFAULT_SCHEMATHESIS_ARGS
    if isinstance(custom_args, Mapping):
        chosen = custom_args.get(svc) or custom_args.get(api_name) or custom_args.get("*")
        return tuple(str(a) for a in chosen) if chosen is not None else DEFAULT_SCHEMATHESIS_ARGS
    return tuple(str(a) for a in custom_args)


def redact_command(cmd: Sequence[str]) -> tuple[str, ...]:
    """Redact `-H`/`--header` values and known secret tokens from recorded commands."""
    out: list[str] = []
    redact_next = False
    for tok in cmd:
        if redact_next:
            hdr_name = tok.split(":", 1)[0].strip() if ":" in tok else "Authorization"
            out.append(f"{hdr_name}: [REDACTED]")
            redact_next = False
            continue
        if tok in ("-H", "--header"):
            out.append(tok)
            redact_next = True
            continue
        out.append(telemetry.redact_secrets(tok))
    return tuple(out)


def build_schemathesis_spec(
    which: WhichFn,
    index: service_catalog.CatalogIndex,
    url_map: Mapping[str, str],
    fallback: str,
    *,
    auth_header_env: str | Mapping[str, str] | None = None,
    schemathesis_args: Sequence[str] | Mapping[str, Sequence[str]] | None = None,
) -> SpecStage:
    """Build pinned Schemathesis commands for all OpenAPI APIs in `index`."""
    prefix = (b,) if (b := which("schemathesis")) else ((u, PINNED_SCHEMATHESIS) if (u := which("uvx")) else ())
    items: list[tuple[str, tuple[str, ...], dict[str, Any]]] = []
    for name, api in sorted(index.apis.items()):
        if api.api_type.lower() == "openapi" and api.definition_path is not None:
            svc = api.provider or name
            url = url_map.get(svc) or url_map.get(name) or fallback
            extra = _extra_schemathesis_args(svc, name, schemathesis_args)
            auth = _auth_header_args(_resolve_auth_env_name(index, svc, name, auth_header_env))
            cmd = (*prefix, "run", str(api.definition_path), "--url", url, *extra, *auth) if prefix else ()
            items.append((svc, cmd, {"service": svc, "api": name}))
    return SpecStage(
        "schemathesis", "integrate.schemathesis", tuple(items),
        "no OpenAPI contracts", "schemathesis: schemathesis/uvx not on PATH", "SchemathesisFailed",
    )


def _extract_arazzo_workflow_ids(flow: Path) -> tuple[list[str], str | None]:
    """Parse `workflows[].workflowId` entries from an Arazzo YAML specification."""
    try:
        data = yaml.safe_load(flow.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return [], f"{flow.name}: failed to parse Arazzo YAML ({exc})"
    wfs = data.get("workflows") if isinstance(data, dict) else None
    if not isinstance(wfs, list) or not wfs:
        return [], f"{flow.name}: no workflows declared in Arazzo spec"
    ids = [
        wf_id for wf in wfs
        if isinstance(wf, dict) and (wf_id := str(wf.get("workflowId") or "").strip())
    ]
    if not ids:
        return [], f"{flow.name}: no workflowId declared in workflows[]"
    return ids, None


def _resolve_arazzo_runner(which: WhichFn) -> tuple[str, tuple[str, ...]]:
    for kind, tool, extra in (
        ("arazzo-runner", "arazzo-runner", ()),
        ("arazzo-cli", "arazzo-cli", ("run",)),
        ("respect", "respect", ()),
        ("redocly", "redocly", ("respect",)),
        ("arazzo-runner", "uvx", (PINNED_ARAZZO_RUNNER,)),
    ):
        if binary := which(tool):
            return kind, (binary, *extra)
    return "", ()


def _arazzo_flow_items(
    flow: Path, kind: str, prefix: tuple[str, ...],
) -> list[tuple[str, tuple[str, ...], dict[str, Any]]]:
    if not kind:
        return [(flow.name, (), {"flow": flow.name})]
    if kind == "arazzo-runner":
        wf_ids, err = _extract_arazzo_workflow_ids(flow)
        if err or not wf_ids:
            return [(flow.name, (), {"flow": flow.name, "unverified_reason": f"arazzo: {err}"})]
        return [
            (
                f"{flow.name}:{wf_id}",
                (*prefix, "execute-workflow", "--workflow-id", wf_id, str(flow)),
                {"flow": flow.name, "workflow_id": wf_id},
            )
            for wf_id in wf_ids
        ]
    if kind in ("respect", "redocly"):
        return [(flow.name, (*prefix, str(flow), "--coverage"), {"flow": flow.name})]
    return [(flow.name, (*prefix, str(flow)), {"flow": flow.name})]


def build_arazzo_spec(root: Path, which: WhichFn) -> SpecStage:
    """Build pinned Arazzo flow runner commands for `flows/*.arazzo.y*ml`."""
    flows_dir = root / "flows"
    flows = sorted({*flows_dir.glob("*.arazzo.yaml"), *flows_dir.glob("*.arazzo.yml")}) if flows_dir.is_dir() else []
    for flow in flows:
        if not paths.is_within_root(flow, root):
            raise IntegrationError(f"Arazzo flow escapes repository root: {flow}")
    kind, prefix = _resolve_arazzo_runner(which)
    items = tuple(item for f in flows for item in _arazzo_flow_items(f, kind, prefix))
    return SpecStage(
        "arazzo", "integrate.arazzo", items,
        "no flows/*.arazzo.yaml files", "arazzo: no Arazzo 1.1.0 CLI runner on PATH", "ArazzoFailed",
    )


def find_unverified_protocol_apis(index: service_catalog.CatalogIndex) -> tuple[str, ...]:
    """Return explicit unverified-surface notices for every `asyncapi` and `grpc` API."""
    notices: list[str] = []
    for name, api in sorted(index.apis.items()):
        api_type = api.api_type.strip().lower()
        if api_type in UNVERIFIED_API_TYPES:
            provider = api.provider or "unknown"
            notices.append(f"{api_type} API '{name}' (provider={provider}): live conformance check not implemented")
    return tuple(notices)


def _signal_pgid(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def terminate_process_tree(proc: Any) -> bool:
    """Terminate a spawned subprocess and its full process group on POSIX; return True if stopped."""
    if proc is None or proc.poll() is not None:
        return False
    pid = getattr(proc, "pid", None)
    use_pg = os.name != "nt" and hasattr(os, "killpg") and isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
    pgid: int | None = None
    if use_pg:
        try:
            cand = os.getpgid(pid)
            if cand != os.getpgrp():
                pgid = cand
        except (ProcessLookupError, OSError):
            pgid = None
    if pgid is not None:
        _signal_pgid(pgid, signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _signal_pgid(pgid, signal.SIGKILL)
            proc.wait(timeout=5)
        _signal_pgid(pgid, signal.SIGKILL)
        return True
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    return True
