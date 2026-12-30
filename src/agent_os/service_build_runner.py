#!/usr/bin/env python3
"""Headless `agy --no-server -p` build runner adapter and `run_workflow` emitter (A11/S1)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol

from agent_os import (
    airlock_sandbox,
    parallel_scheduler,
    paths,
    run_ledger,
    service_build_claude,
    telemetry,
    telemetry_ingest,
)

ClaudeHeadlessRunner = service_build_claude.ClaudeHeadlessRunner
build_claude_command = service_build_claude.build_claude_command

_SAFE_CONV_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

DEFAULT_CODER_PERMISSIONS: tuple[str, ...] = (
    "read_file(*)",
    "command(pytest)",
    "command(python3)",
    "command(node)",
    "command(npm)",
    "command(npx)",
    "command(vitest)",
    "command(git)",
    "command(repo-guard)",
    "command(agent-os)",
)
DEFAULT_VERIFIER_PERMISSIONS: tuple[str, ...] = service_build_claude.DEFAULT_VERIFIER_ALLOW
DEFAULT_MCP_CONFIG_PATH = Path.home() / ".gemini" / "config" / "mcp_config.json"
DEFAULT_BRAIN_DIR = Path.home() / ".gemini" / "antigravity" / "brain"
DEFAULT_CONVERSATIONS_DIR = Path.home() / ".gemini" / "antigravity" / "conversations"

CODER_RETURN_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "ServiceCoderReturn",
    "type": "object",
    "additionalProperties": False,
    "required": ["status", "diff_stat", "tests", "receipt", "needs_human", "summary"],
    "properties": {
        "status": {"type": "string", "enum": ["done", "needs_human", "failed"]},
        "card_id": {"type": "string", "maxLength": 120},
        "diff_stat": {"type": "string", "maxLength": 1000},
        "tests": {"type": "array", "maxItems": 20, "items": {"type": ["string", "object"]}},
        "tests_run": {"type": "array", "maxItems": 20, "items": {"type": ["string", "object"]}},
        "files_changed": {"type": "array", "maxItems": 30, "items": {"type": "string", "maxLength": 240}},
        "receipt": {"type": "string", "maxLength": 1200},
        "needs_human": {"type": "boolean"},
        "progress_note": {"type": "string", "maxLength": 300},
        "blockers": {"type": "array", "maxItems": 10, "items": {"type": "string", "maxLength": 240}},
        "summary": {"type": "string", "maxLength": 800},
    },
}

VERIFIER_RETURN_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "ServiceVerifierReturn",
    "type": "object",
    "additionalProperties": False,
    "required": ["verdict", "issues", "tampering_checked", "summary"],
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "REJECT"]},
        "card_id": {"type": "string", "maxLength": 120},
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "issues": {"type": "array", "maxItems": 20, "items": {"type": ["string", "object"]}},
        "findings": {"type": "array", "maxItems": 20, "items": {"type": "object"}},
        "tampering_checked": {"type": "boolean"},
        "test_tampering_detected": {"type": "boolean"},
        "unverified_surfaces": {"type": "array", "maxItems": 15, "items": {"type": "string", "maxLength": 240}},
        "summary": {"type": "string", "maxLength": 800},
    },
}

SubprocessRunner = Callable[[list[str], Path, dict[str, str], float], subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class CommandOptions:
    """Optional overrides for `build_coder_command` and `build_verifier_command`."""

    agent: str | None = None
    timeout_s: int | None = None
    mode: str | None = None
    permissions_allow: tuple[str, ...] = DEFAULT_CODER_PERMISSIONS
    agy_bin: str = "agy"
    worktree: Path | None = None
    service: str | None = None
    gate_log_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class RunnerRequest:
    """Parameters for one headless `service-coder` or `service-verifier` invocation."""

    role: str
    agent_name: str
    model: str
    model_family: str
    prompt: str
    cwd: Path
    log_path: Path
    timeout_s: int = 600
    attempt: int = 1
    card_id: str | None = None
    service: str | None = None
    levers: tuple[str, ...] = ()
    env_extra: Mapping[str, str] = field(default_factory=dict)
    permissions_allow: tuple[str, ...] = DEFAULT_CODER_PERMISSIONS
    schema_path: Path | None = None
    gate_log_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class RunnerResponse:
    """Normalized outcome of one coder or verifier invocation."""

    ok: bool
    returncode: int
    structured_output: dict[str, Any] | None = None
    raw_stdout: str = ""
    raw_stderr: str = ""
    conversation_id: str | None = None
    transcript_path: str | None = None
    usage: dict[str, Any] = field(default_factory=dict)
    duration_ms: int = 0
    timed_out: bool = False
    error: str = ""
    unverified_surfaces: tuple[str, ...] = ()


class BuildRunner(Protocol):
    """Protocol implemented by headless CLI runners and deterministic test mocks."""

    def run_coder(self, req: RunnerRequest) -> RunnerResponse: ...

    def run_verifier(self, req: RunnerRequest) -> RunnerResponse: ...


def write_return_schemas(target_dir: Path | str | None = None) -> tuple[Path, Path]:
    """Write `coder-return.schema.json` and `verifier-return.schema.json` atomically."""
    base = Path(target_dir).expanduser().resolve() if target_dir is not None else (run_ledger.state_dir() / "schemas")
    coder_path = base / "coder-return.schema.json"
    verifier_path = base / "verifier-return.schema.json"
    run_ledger.atomic_write_json(coder_path, CODER_RETURN_SCHEMA)
    run_ledger.atomic_write_json(verifier_path, VERIFIER_RETURN_SCHEMA)
    return coder_path, verifier_path


def _base_agy_cmd(
    agy_bin: str, prompt: str, *, agent: str, model: str, mode: str, output_fmt: str,
) -> list[str]:
    return [agy_bin, "--no-server", "-p", prompt, "--agent", agent, "--model", model, "--mode", mode, "--output-format", output_fmt]


def build_coder_command(
    prompt: str,
    *,
    model: str,
    schema_path: Path | str,
    log_path: Path | str,
    options: CommandOptions | None = None,
) -> list[str]:
    """Build exact Spike S1 headless `agy --no-server -p` command for `service-coder`."""
    opts = options or CommandOptions()
    settings = json.dumps({"permissions": {"allow": list(opts.permissions_allow)}}, separators=(",", ":"))
    cmd = _base_agy_cmd(
        opts.agy_bin, prompt, agent=opts.agent or "service-coder", model=model,
        mode=opts.mode or "auto", output_fmt="stream-json",
    )
    timeout_s = max(1, int(opts.timeout_s if opts.timeout_s is not None else 600))
    return [*cmd, "--json-schema", str(schema_path), "--print-timeout", f"{timeout_s}s", "--log-file", str(log_path), "--settings", settings]


def build_verifier_command(
    prompt: str,
    *,
    model: str,
    schema_path: Path | str,
    log_path: Path | str,
    options: CommandOptions | None = None,
) -> list[str]:
    """Build exact Spike S1 headless `agy --no-server -p` command for read-only `service-verifier`."""
    opts = options or CommandOptions()
    cmd = _base_agy_cmd(
        opts.agy_bin, prompt, agent=opts.agent or "service-verifier", model=model,
        mode=opts.mode or "accept-edits", output_fmt="json",
    )
    timeout_s = max(1, int(opts.timeout_s if opts.timeout_s is not None else 300))
    perms = service_build_claude.build_verifier_permissions(opts.worktree, opts.service, opts.gate_log_paths)
    settings = json.dumps({"permissions": perms}, separators=(",", ":"))
    return [*cmd, "--json-schema", str(schema_path), "--print-timeout", f"{timeout_s}s", "--log-file", str(log_path), "--settings", settings]


def build_runner_env(
    role: str,
    *,
    base_env: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct sanitized child env preserving real `HOME`, `AGENT_OS_ROLE`, and `TRACEPARENT`."""
    raw = dict(os.environ if base_env is None else base_env)
    merged = airlock_sandbox.sanitize_environment(raw)[0]
    merged["AGENT_OS_ROLE"] = role
    merged["PYTHONDONTWRITEBYTECODE"] = "1"
    for key, value in (extra_env or {}).items():
        if key != "HOME":
            merged[str(key)] = str(value)
    return telemetry.child_env(merged)


def _is_disabled_stdio_server(cfg: Any) -> bool:
    if not isinstance(cfg, Mapping) or cfg.get("disabled") is not True:
        return False
    is_stdio = bool(cfg.get("command")) or str(cfg.get("type") or "").lower() == "stdio"
    return is_stdio and not (cfg.get("serverUrl") or cfg.get("url"))


def _load_mcp_servers(path: Path) -> Mapping[str, Any]:
    if not path.is_file():
        return {}
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}
    servers = parsed.get("mcpServers") if isinstance(parsed, dict) else None
    return servers if isinstance(servers, Mapping) else {}


def check_disabled_mcp_warning(mcp_config_path: Path | str | None = None) -> list[str]:
    """Warn if `~/.gemini/config/mcp_config.json` has `"disabled": true` stdio MCP servers (S1 Finding #3)."""
    path = Path(mcp_config_path).expanduser() if mcp_config_path is not None else DEFAULT_MCP_CONFIG_PATH
    offending = [str(name) for name, cfg in sorted(_load_mcp_servers(path).items()) if _is_disabled_stdio_server(cfg)]
    if not offending:
        return []
    return [
        f"mcp_config.json ({path}) has disabled stdio MCP server(s) [{', '.join(offending)}]; "
        "agy 1.6.5 ignores `disabled: true` for stdio servers — ensure build agents declare `inheritMcp: false`."
    ]


def _opt_int(val: Any) -> int | None:
    return val if (isinstance(val, int) and not isinstance(val, bool) and val >= 0) else None


def _normalize_usage(raw_usage: Any, *, request_model: str, response_model: str | None = None) -> dict[str, Any]:
    """Normalize token usage without inventing absent fields; context = input + cache_read (S1 Finding #6)."""
    src = raw_usage if isinstance(raw_usage, Mapping) else {}
    in_tok = _opt_int(src.get("input_tokens"))
    cache_r = _opt_int(src.get("cache_read_tokens", src.get("cache_read_input_tokens")))
    ctx = ((in_tok or 0) + (cache_r or 0)) if (in_tok is not None or cache_r is not None) else None
    init_ctx, peak_ctx = _opt_int(src.get("initial_context_tokens")), _opt_int(src.get("peak_context_tokens"))
    raw_resp = src.get("response_model")
    return {
        "input_tokens": in_tok,
        "cache_read_tokens": cache_r,
        "cache_write_tokens": _opt_int(src.get("cache_write_tokens", src.get("cache_write_input_tokens"))),
        "output_tokens": _opt_int(src.get("output_tokens")),
        "reasoning_output_tokens": _opt_int(src.get("reasoning_output_tokens")),
        "initial_context_tokens": init_ctx if init_ctx is not None else ctx,
        "peak_context_tokens": peak_ctx if peak_ctx is not None else ctx,
        "request_model": request_model,
        "response_model": response_model or (str(raw_resp).strip() if raw_resp else None),
    }


def _try_json_dict(text: str) -> dict[str, Any] | None:
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


def _decode_embedded_dicts(text: str) -> list[dict[str, Any]]:
    decoder = json.JSONDecoder()
    found: list[dict[str, Any]] = []
    pos = 0
    while (idx := text.find("{", pos)) != -1:
        try:
            obj, end = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            pos = idx + 1
            continue
        if isinstance(obj, dict):
            found.append(obj)
        pos = max(idx + 1, end)
    return found


def _extract_json_objects(stdout: str, *, stream: bool) -> list[dict[str, Any]]:
    text = (stdout or "").strip()
    if not text:
        return []
    if stream:
        return [obj for ln in text.splitlines() if ln.strip().startswith("{") and (obj := _try_json_dict(ln.strip()))]
    if (whole := _try_json_dict(text)) is not None:
        return [whole]
    return _decode_embedded_dicts(text)


def _nonempty_str(val: Any) -> str | None:
    return val.strip() if isinstance(val, str) and val.strip() else None


def _unwrap_event_frames(obj: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    frames: list[Mapping[str, Any]] = [obj]
    for key in ("init", "result"):
        nested = obj.get(key)
        if isinstance(nested, Mapping):
            frames.append(nested)
    return frames


def _extract_structured_from_frame(frame: Mapping[str, Any]) -> dict[str, Any] | None:
    raw = frame.get("structured_output")
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str) and (parsed := _try_json_dict(raw)) is not None:
        return parsed
    resp_text = frame.get("response")
    if isinstance(resp_text, str) and (parsed := _try_json_dict(resp_text.strip())) is not None:
        if any(k in parsed for k in ("verdict", "needs_human", "diff_stat", "status")):
            return parsed
    if any(k in frame for k in ("verdict", "needs_human", "diff_stat")):
        return dict(frame)
    return None


def _parse_agy_output(
    stdout: str, *, stream: bool, request_model: str
) -> tuple[dict[str, Any] | None, str | None, str | None, dict[str, Any]]:
    structured: dict[str, Any] | None = None
    conv_id: str | None = None
    transcript_path: str | None = None
    raw_usage: Mapping[str, Any] | None = None
    resp_model: str | None = None
    for obj in _extract_json_objects(stdout, stream=stream):
        for frame in _unwrap_event_frames(obj):
            conv_id = _nonempty_str(frame.get("conversation_id") or frame.get("session_id")) or conv_id
            transcript_path = _nonempty_str(frame.get("transcript_path")) or transcript_path
            resp_model = _nonempty_str(frame.get("model")) or resp_model
            if isinstance(frame.get("usage"), Mapping):
                raw_usage = frame["usage"]
            if (cand := _extract_structured_from_frame(frame)) is not None:
                structured = cand
    return structured, conv_id, transcript_path, _normalize_usage(raw_usage, request_model=request_model, response_model=resp_model)


def is_valid_structured(structured: dict[str, Any] | None, *, is_coder: bool) -> bool:
    """Validate minimum structured return fields for coder or verifier responses."""
    if not isinstance(structured, dict) or not structured:
        return False
    if is_coder:
        return str(structured.get("status") or "").lower() in ("done", "needs_human", "failed") and "summary" in structured
    return str(structured.get("verdict") or "").upper() in ("PASS", "REJECT") and "summary" in structured


_is_valid_structured = is_valid_structured


def _allowed_transcript_roots(conversations_dir: Path | str | None) -> list[Path]:
    roots: list[Path] = []
    if conversations_dir is not None:
        roots.append(Path(conversations_dir).expanduser().resolve())
    roots.append(DEFAULT_BRAIN_DIR.expanduser().resolve())
    roots.append(DEFAULT_CONVERSATIONS_DIR.expanduser().resolve())
    return roots


def _resolve_transcript_candidate(response: RunnerResponse, conversations_dir: Path | str | None) -> Path | None:
    allowed_roots = _allowed_transcript_roots(conversations_dir)
    if response.transcript_path:
        resolved = Path(response.transcript_path).expanduser().resolve()
        return resolved if any(paths.is_within_root(resolved, root) for root in allowed_roots) else None
    cid = response.conversation_id
    if not isinstance(cid, str) or "\n" in cid or ".." in cid or not _SAFE_CONV_ID_RE.fullmatch(cid):
        return None
    pairs: list[tuple[Path, Path]] = []
    if conversations_dir is not None:
        base = Path(conversations_dir).expanduser().resolve()
        pairs.extend([(base, base / cid / "transcript_full.jsonl"), (base, base / cid / ".system_generated" / "logs" / "transcript_full.jsonl")])
    else:
        brain_base, conv_base = DEFAULT_BRAIN_DIR.expanduser().resolve(), DEFAULT_CONVERSATIONS_DIR.expanduser().resolve()
        pairs.extend([
            (brain_base, brain_base / cid / ".system_generated" / "logs" / "transcript_full.jsonl"),
            (conv_base, conv_base / cid / "transcript_full.jsonl"),
        ])
    safe_candidates = [cand.resolve() for base, cand in pairs if paths.is_within_root(cand, base)]
    return next((c for c in safe_candidates if c.is_file()), None)


def ingest_attempt_transcript(
    response: RunnerResponse,
    *,
    trace_id: str | None = None,
    parent_span_id: str = "",
    run_attrs: Mapping[str, Any] | None = None,
    conversations_dir: Path | str | None = None,
    telemetry_dir: Path | str | None = None,
) -> dict[str, Any] | None:
    """Ingest Antigravity `transcript_full.jsonl` into `chat` spans when returned by a run (fail-open)."""
    candidate = _resolve_transcript_candidate(response, conversations_dir)
    if candidate is None or not candidate.is_file():
        return None
    try:
        return telemetry_ingest.ingest_transcript(
            candidate, trace_id=trace_id, parent_span_id=parent_span_id, run_attrs=run_attrs,
            directory=Path(telemetry_dir) if telemetry_dir is not None else None,
        )
    except Exception:  # noqa: BLE001 - telemetry ingestion always fails open
        return None


def _default_subprocess(
    cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float
) -> subprocess.CompletedProcess[str]:
    return service_build_claude.run_subprocess_with_pg_cleanup(cmd, cwd, env, timeout_s)


class AgyHeadlessRunner:
    """Spike S1 headless `(b) agy --no-server -p` implementation of `BuildRunner`."""

    def __init__(
        self,
        *,
        agy_bin: str = "agy",
        schema_dir: Path | str | None = None,
        conversations_dir: Path | str | None = None,
        telemetry_dir: Path | str | None = None,
        unsafe_no_sandbox: bool = False,
        subprocess_runner: SubprocessRunner | None = None,
    ) -> None:
        self.agy_bin = agy_bin
        self.schema_dir = Path(schema_dir).expanduser().resolve() if schema_dir is not None else None
        self.conversations_dir = Path(conversations_dir).expanduser() if conversations_dir is not None else None
        self.telemetry_dir = Path(telemetry_dir).expanduser() if telemetry_dir is not None else None
        self.unsafe_no_sandbox = bool(unsafe_no_sandbox)
        self._subproc = subprocess_runner or _default_subprocess

    def _build_cmd(self, req: RunnerRequest, *, is_coder: bool) -> list[str]:
        coder_schema, verifier_schema = write_return_schemas(self.schema_dir)
        schema_path = req.schema_path or (coder_schema if is_coder else verifier_schema)
        opts = CommandOptions(
            agent=req.agent_name, timeout_s=req.timeout_s,
            permissions_allow=req.permissions_allow, agy_bin=self.agy_bin,
            worktree=Path(req.cwd), service=req.service, gate_log_paths=req.gate_log_paths,
        )
        builder = build_coder_command if is_coder else build_verifier_command
        return builder(req.prompt, model=req.model, schema_path=schema_path, log_path=req.log_path, options=opts)

    def _exec_cmd(
        self, cmd: list[str], req: RunnerRequest, env: dict[str, str], *, is_coder: bool,
    ) -> tuple[subprocess.CompletedProcess[str], tuple[str, ...]]:
        timeout = float(max(1, req.timeout_s)) + 30.0
        if self._subproc is not _default_subprocess:
            unv = ("Agy runner executed unsandboxed (--unsafe-no-sandbox)",) if self.unsafe_no_sandbox else ()
            return self._subproc(cmd, Path(req.cwd), env, timeout), unv
        return service_build_claude.execute_sandboxed_runner_proc(
            cmd, Path(req.cwd), env, timeout, label="Agy runner",
            service=req.service, log_path=req.log_path, is_coder=is_coder,
            gate_log_paths=req.gate_log_paths, unsafe_no_sandbox=self.unsafe_no_sandbox,
        )

    def _run(self, req: RunnerRequest, *, is_coder: bool) -> RunnerResponse:
        req.log_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = self._build_cmd(req, is_coder=is_coder)
        env = build_runner_env(req.role, extra_env=req.env_extra)
        start = time.monotonic()
        unverified: tuple[str, ...] = ()
        try:
            proc, unverified = self._exec_cmd(cmd, req, env, is_coder=is_coder)
        except subprocess.TimeoutExpired as exc:
            ms = int((time.monotonic() - start) * 1000)
            return RunnerResponse(False, 124, raw_stderr=str(exc), duration_ms=ms, timed_out=True, error=f"timeout after {req.timeout_s}s", unverified_surfaces=unverified)
        except OSError as exc:
            return RunnerResponse(False, 1, raw_stderr=str(exc), duration_ms=int((time.monotonic() - start) * 1000), error=str(exc), unverified_surfaces=unverified)
        structured, conv_id, tpath, usage = _parse_agy_output(proc.stdout, stream=is_coder, request_model=req.model)
        valid_out = is_valid_structured(structured, is_coder=is_coder)
        ok = proc.returncode == 0 and valid_out
        err_msg = "" if ok else (proc.stderr.strip() or ("invalid structured_output" if structured is not None else "missing structured_output"))
        resp = RunnerResponse(
            ok=ok, returncode=proc.returncode, structured_output=structured if valid_out else None, raw_stdout=proc.stdout,
            raw_stderr=proc.stderr, conversation_id=conv_id, transcript_path=tpath, usage=usage,
            duration_ms=int((time.monotonic() - start) * 1000), error=err_msg, unverified_surfaces=unverified,
        )
        resolved_tr = _resolve_transcript_candidate(resp, self.conversations_dir)
        if resolved_tr is not None and not resp.transcript_path:
            resp = replace(resp, transcript_path=str(resolved_tr))
        run_attrs: dict[str, Any] = {"card_id": req.card_id, "service": req.service, "role": req.role, "attempt": req.attempt}
        if req.levers:
            run_attrs["levers"] = list(req.levers)
        ingested = ingest_attempt_transcript(resp, run_attrs=run_attrs, conversations_dir=self.conversations_dir, telemetry_dir=self.telemetry_dir)
        if isinstance(ingested, Mapping):
            if ingested.get("initial_context_tokens") is not None:
                usage["initial_context_tokens"] = ingested["initial_context_tokens"]
            if ingested.get("peak_context_tokens") is not None:
                usage["peak_context_tokens"] = ingested["peak_context_tokens"]
        return resp

    def run_coder(self, req: RunnerRequest) -> RunnerResponse:
        """Execute a fresh `service-coder` turn inside `req.cwd`."""
        return self._run(req, is_coder=True)

    def run_verifier(self, req: RunnerRequest) -> RunnerResponse:
        """Execute a transcript-isolated read-only `service-verifier` turn."""
        return self._run(req, is_coder=False)


def resolve_runner(
    choice: str = "auto",
    *,
    unsafe_no_sandbox: bool = False,
    max_turns: int = 25,
    max_budget_usd: float | None = None,
) -> BuildRunner:
    """Resolve headless runner (`auto` -> `agy` if present else `claude`, or explicit `agy`/`claude`)."""
    norm = (choice or "auto").strip().lower()
    if norm not in ("auto", "agy", "claude"):
        raise ValueError(f"unsupported runner '{choice}' (expected auto, agy, or claude)")
    if norm == "claude" or (norm == "auto" and not shutil.which("agy") and shutil.which("claude")):
        return ClaudeHeadlessRunner(
            max_turns=max_turns,
            max_budget_usd=float(max_budget_usd if max_budget_usd is not None else 2.0),
            unsafe_no_sandbox=unsafe_no_sandbox,
        )
    return AgyHeadlessRunner(unsafe_no_sandbox=unsafe_no_sandbox)


def emit_run_workflow_script(
    plan: parallel_scheduler.SchedulePlan | Sequence[parallel_scheduler.CardSpec],
    *,
    max_tokens: int = 4_000_000,
    max_seconds: int = 3600,
    max_agents: int = 4,
    coder_model: str = "gemini-4-neon-medium",
    verifier_model: str = "claude-sonnet-5-5-medium",
) -> str:
    """Emit secondary `(a) run_workflow` Python script with `with_budget` and `needs_human` stops."""
    sched = plan if isinstance(plan, parallel_scheduler.SchedulePlan) else parallel_scheduler.plan_schedule(plan, max_parallel=max(1, int(max_agents)))
    waves = [list(w) for w in sched.waves]
    card_meta = {cid: {"service": c.service or "", "path": c.card_path or ""} for cid, c in sched.cards.items()}
    return "\n".join([
        '"""Generated Agent OS `run_workflow` script (secondary adapter to headless `agy -p`)."""',
        "",
        f"WAVES = {waves!r}",
        f"CARDS = {card_meta!r}",
        f"CODER_SCHEMA = {CODER_RETURN_SCHEMA!r}",
        f"VERIFIER_SCHEMA = {VERIFIER_RETURN_SCHEMA!r}",
        "",
        "def run_service_build():",
        f"    with with_budget(max_tokens={int(max_tokens)}, max_seconds={int(max_seconds)}, max_agents={int(max_agents)}):",
        "        for wave in WAVES:",
        "            for card_id in wave:",
        "                meta = CARDS[card_id]",
        '                coder = agent("service-coder", model=' + repr(coder_model) + ",",
        '                              prompt=f"Implement card {card_id} ({meta[\'path\']}) for service {meta[\'service\']}.",',
        "                              json_schema=CODER_SCHEMA)",
        '                if coder.get("needs_human") or coder.get("status") == "needs_human":',
        '                    return {"status": "needs_human", "card_id": card_id, "summary": coder.get("summary", "")}',
        '                verdict = agent("service-verifier", model=' + repr(verifier_model) + ",",
        '                                prompt=f"Verify card {card_id} diff and raw gate logs (read-only).",',
        "                                json_schema=VERIFIER_SCHEMA)",
        '                if verdict.get("verdict") != "PASS":',
        '                    return {"status": "needs_human", "card_id": card_id, "issues": verdict.get("issues", [])}',
        '        return {"status": "completed", "cards": list(CARDS)}',
        "",
        'if __name__ == "__main__":',
        "    run_service_build()",
        "",
    ])
