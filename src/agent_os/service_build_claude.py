#!/usr/bin/env python3
"""Scoped verifier permissions, process-group timeout cleanup, and `claude -p` runner adapter."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from agent_os import airlock_sandbox, service_build_sandbox, telemetry

DEFAULT_VERIFIER_ALLOW: tuple[str, ...] = (
    "read_file(services/**)",
    "read_file(contracts/**)",
    "read_file(catalog-info.yaml)",
    "read_file(.ai/**)",
    "read_file(src/**)",
    "read_file(tests/**)",
)
DEFAULT_VERIFIER_DENY: tuple[str, ...] = (
    "read_file(**/*_coder*.log)",
    "read_file(**/transcript*.jsonl)",
    "read_file(**/holdout/**)",
    "read_file(**/.local/state/agent-os/holdout/**)",
)
_CLAUDE_VERIFIER_DISALLOWED = "Bash,Write,Edit,MultiEdit,NotebookEdit"


def is_safe_verifier_log(path_str: str) -> bool:
    """Return True if a gate log path is safe for `service-verifier` (never coder logs or holdouts)."""
    low = str(path_str or "").replace("\\", "/").lower()
    if not low or "holdout" in low or "transcript" in low or "_coder" in low:
        return False
    return True


def build_verifier_permissions(
    worktree: Path | None = None,
    service: str | None = None,
    gate_log_paths: Sequence[str] = (),
) -> dict[str, list[str]]:
    """Build scoped `read_file` allow/deny rules excluding coder transcripts and holdouts."""
    allow: list[str] = []
    if worktree is not None:
        wt = Path(worktree).expanduser().resolve().as_posix()
        if service:
            allow.extend([
                f"read_file({wt}/services/{service}/**)",
                f"read_file({wt}/contracts/**)",
                f"read_file({wt}/catalog-info.yaml)",
                f"read_file({wt}/.ai/**)",
                f"read_file(services/{service}/**)",
                "read_file(contracts/**)",
                "read_file(catalog-info.yaml)",
            ])
        else:
            allow.extend([
                f"read_file({wt}/src/**)",
                f"read_file({wt}/tests/**)",
                f"read_file({wt}/contracts/**)",
                f"read_file({wt}/.ai/**)",
                *DEFAULT_VERIFIER_ALLOW,
            ])
    else:
        allow.extend(DEFAULT_VERIFIER_ALLOW)
    for raw_log in gate_log_paths:
        if is_safe_verifier_log(raw_log):
            resolved = Path(raw_log).expanduser().resolve().as_posix()
            entry = f"read_file({resolved})"
            if entry not in allow:
                allow.append(entry)
    return {"allow": allow, "deny": list(DEFAULT_VERIFIER_DENY)}


def run_subprocess_with_pg_cleanup(
    cmd: list[str], cwd: Path, env: dict[str, str], timeout_s: float,
) -> subprocess.CompletedProcess[str]:
    """Execute `cmd` in a dedicated session and kill the entire process group on timeout."""
    proc = subprocess.Popen(
        cmd, cwd=str(cwd), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        service_build_sandbox.terminate_process_tree(proc)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                pipe.close()
        raise
    return subprocess.CompletedProcess(cmd, int(proc.returncode or 0), stdout, stderr)


def build_runner_deny_reads(
    cwd: Path, service: str | None, log_path: Path, *, is_coder: bool,
) -> tuple[Path, ...]:
    """Compute kernel read-denial paths (holdout, runs, sibling services, and coder logs for verifier)."""
    extra: list[Path] = []
    if not is_coder:
        for cand_dir in (log_path.parent, log_path.parent.parent):
            if cand_dir.is_dir():
                extra.extend(sorted(cand_dir.glob("attempt*_coder*.log")))
    return service_build_sandbox.build_default_deny_reads(cwd, service, extra=extra)


def build_runner_deny_writes(cwd: Path, *, is_coder: bool) -> tuple[Path, ...]:
    """Compute kernel write-denial paths protecting CLI settings, plugins, hooks, and worktree `.git`."""
    home = Path.home()
    paths_out: list[Path] = [
        home / ".claude" / "settings.json",
        home / ".claude" / "settings.local.json",
        home / ".gemini" / "config" / "plugins",
        home / ".gemini" / "config" / "mcp_config.json",
        home / ".agent-os" / "hooks",
    ]
    if is_coder:
        paths_out.append(Path(cwd).resolve() / ".git")
    return tuple(paths_out)


def _rewrite_log_file_arg(cmd: Sequence[str], log_path: Path, scratch_log: Path) -> list[str]:
    out = list(cmd)
    resolved_log = log_path.expanduser().resolve()
    resolved_parent = resolved_log.parent
    for idx, tok in enumerate(out[:-1]):
        if tok == "--log-file":
            cand = Path(out[idx + 1]).expanduser().resolve()
            if cand == resolved_log or cand.parent == resolved_parent:
                out[idx + 1] = str(scratch_log)
    return out


def _persist_runner_log(log_path: Path, scratch_log: Path, proc: subprocess.CompletedProcess[str]) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if scratch_log.is_file() and scratch_log.stat().st_size > 0:
        shutil.copyfile(scratch_log, log_path)
    elif proc.stdout or proc.stderr:
        log_path.write_text((proc.stdout or "") + "\n" + (proc.stderr or ""), encoding="utf-8")


def execute_sandboxed_runner_proc(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout_s: float,
    *,
    label: str,
    service: str | None,
    log_path: Path,
    is_coder: bool,
    gate_log_paths: Sequence[str] = (),
    unsafe_no_sandbox: bool = False,
    preserve_env_keys: Sequence[str] = (),
) -> tuple[subprocess.CompletedProcess[str], tuple[str, ...]]:
    """Run a headless agent CLI inside Airlock kernel sandbox with parent-side log capture."""
    deny_reads = build_runner_deny_reads(cwd, service, log_path, is_coder=is_coder)
    deny_writes = build_runner_deny_writes(cwd, is_coder=is_coder)
    allow_reads = tuple(Path(p) for p in gate_log_paths if is_safe_verifier_log(p)) if not is_coder else ()
    with tempfile.TemporaryDirectory(prefix="agent-os-rlog-") as rlog_tmp:
        scratch_dir = Path(rlog_tmp).resolve()
        scratch_log = scratch_dir / log_path.name
        eff_in_cmd = _rewrite_log_file_arg(cmd, log_path, scratch_log)
        allow_writes = (scratch_dir, Path.home() / ".gemini", Path.home() / ".claude")
        with service_build_sandbox.sandboxed_command(
            eff_in_cmd, workspace=cwd, env=env, label=label, no_network=False,
            unsafe_no_sandbox=unsafe_no_sandbox, extra_deny_reads=deny_reads,
            extra_allow_reads=allow_reads, extra_allow_writes=allow_writes,
            extra_deny_writes=deny_writes, readonly_workspace=(not is_coder),
            preserve_env_keys=preserve_env_keys,
        ) as (eff_cmd, clean_env, surf):
            proc = run_subprocess_with_pg_cleanup(eff_cmd, cwd, clean_env, timeout_s)
        _persist_runner_log(log_path, scratch_log, proc)
    return proc, ((surf,) if surf else ())


def build_claude_command(
    prompt: str,
    *,
    model: str,
    schema: Mapping[str, Any],
    is_coder: bool,
    max_turns: int = 25,
    max_budget_usd: float = 2.0,
    claude_bin: str = "claude",
) -> list[str]:
    """Build headless `claude -p --bare --strict-mcp-config` command for coder or read-only verifier."""
    schema_str = json.dumps(schema, separators=(",", ":"))
    cmd = [
        claude_bin, "-p", prompt,
        "--bare",
        "--strict-mcp-config",
        "--output-format", "json",
        "--json-schema", schema_str,
        "--max-turns", str(max(1, int(max_turns))),
        "--max-budget-usd", f"{float(max_budget_usd):g}",
    ]
    if model:
        cmd.extend(["--model", model])
    if not is_coder:
        cmd.extend(["--allowedTools", "Read", "--disallowedTools", _CLAUDE_VERIFIER_DISALLOWED])
    return cmd


def build_claude_env(
    role: str,
    *,
    base_env: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build sanitized env for `claude -p --bare` with MCP disabled and telemetry enabled."""
    src = dict(os.environ if base_env is None else base_env)
    api_key = src.get("ANTHROPIC_API_KEY", "")
    clean = airlock_sandbox.sanitize_environment(src)[0]
    if api_key:
        clean["ANTHROPIC_API_KEY"] = api_key
    clean["AGENT_OS_ROLE"] = role
    clean["PYTHONDONTWRITEBYTECODE"] = "1"
    clean["ENABLE_CLAUDEAI_MCP_SERVERS"] = "false"
    clean["CLAUDE_CODE_ENABLE_TELEMETRY"] = "1"
    for key, val in (extra_env or {}).items():
        if key != "HOME":
            clean[str(key)] = str(val)
    return telemetry.child_env(clean)


def _opt_nonneg_int(val: Any) -> int | None:
    return val if (isinstance(val, int) and not isinstance(val, bool) and val >= 0) else None


def _try_parse_json_str(val: Any) -> dict[str, Any] | None:
    if isinstance(val, dict):
        return dict(val)
    if not isinstance(val, str):
        return None
    try:
        parsed = json.loads(val.strip())
    except json.JSONDecodeError:
        return None
    return dict(parsed) if isinstance(parsed, dict) else None


def _extract_claude_usage(obj: Mapping[str, Any], request_model: str) -> dict[str, Any]:
    raw_u = obj.get("usage") if isinstance(obj.get("usage"), Mapping) else {}
    in_tok = _opt_nonneg_int(raw_u.get("input_tokens"))
    cache_r = _opt_nonneg_int(raw_u.get("cache_read_input_tokens", raw_u.get("cache_read_tokens")))
    cache_w = _opt_nonneg_int(raw_u.get("cache_creation_input_tokens", raw_u.get("cache_write_tokens")))
    ctx = ((in_tok or 0) + (cache_r or 0)) if (in_tok is not None or cache_r is not None) else None
    usage: dict[str, Any] = {
        "input_tokens": in_tok, "cache_read_tokens": cache_r, "cache_write_tokens": cache_w,
        "output_tokens": _opt_nonneg_int(raw_u.get("output_tokens")),
        "initial_context_tokens": ctx, "peak_context_tokens": ctx,
        "request_model": request_model, "response_model": str(obj.get("model") or "").strip() or None,
    }
    cost = obj.get("total_cost_usd", obj.get("cost_usd"))
    if isinstance(cost, (int, float)) and not isinstance(cost, bool):
        usage["cost_usd"] = float(cost)
    return usage


def parse_claude_json_output(
    stdout: str, *, request_model: str,
) -> tuple[dict[str, Any] | None, str | None, dict[str, Any]]:
    """Parse `claude -p --output-format json` payload into `(structured_output, session_id, usage)`."""
    obj = service_build_sandbox.parse_json_blob(stdout)
    if obj is None:
        return None, None, {"request_model": request_model}
    structured = _try_parse_json_str(obj.get("structured_output")) or _try_parse_json_str(obj.get("result"))
    sess = str(obj.get("session_id") or "").strip() or None
    return structured, sess, _extract_claude_usage(obj, request_model)


class ClaudeHeadlessRunner:
    """Headless `claude -p --bare --strict-mcp-config` implementation of `BuildRunner`."""

    def __init__(
        self,
        *,
        claude_bin: str = "claude",
        max_turns: int = 25,
        max_budget_usd: float = 2.0,
        unsafe_no_sandbox: bool = False,
        subprocess_runner: Callable[[list[str], Path, dict[str, str], float], subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.claude_bin = claude_bin
        self.max_turns = max(1, int(max_turns))
        self.max_budget_usd = float(max_budget_usd)
        self.unsafe_no_sandbox = bool(unsafe_no_sandbox)
        self._subproc = subprocess_runner

    def _exec_proc(
        self, cmd: list[str], req: Any, env: dict[str, str], *, is_coder: bool,
    ) -> tuple[subprocess.CompletedProcess[str], tuple[str, ...]]:
        timeout = float(max(1, req.timeout_s)) + 30.0
        if self._subproc is not None:
            unv = ("Claude runner executed unsandboxed (--unsafe-no-sandbox)",) if self.unsafe_no_sandbox else ()
            return self._subproc(cmd, Path(req.cwd), env, timeout), unv
        return execute_sandboxed_runner_proc(
            cmd, Path(req.cwd), env, timeout, label="Claude runner",
            service=req.service, log_path=req.log_path, is_coder=is_coder,
            gate_log_paths=getattr(req, "gate_log_paths", ()),
            unsafe_no_sandbox=self.unsafe_no_sandbox,
            preserve_env_keys=("ANTHROPIC_API_KEY",),
        )

    def _run(self, req: Any, *, is_coder: bool) -> Any:
        from agent_os import service_build_runner as runner_mod

        req.log_path.parent.mkdir(parents=True, exist_ok=True)
        schema = runner_mod.CODER_RETURN_SCHEMA if is_coder else runner_mod.VERIFIER_RETURN_SCHEMA
        cmd = build_claude_command(
            req.prompt, model=req.model, schema=schema, is_coder=is_coder,
            max_turns=self.max_turns, max_budget_usd=self.max_budget_usd, claude_bin=self.claude_bin,
        )
        env = build_claude_env(req.role, extra_env=req.env_extra)
        start, unverified = time.monotonic(), ()
        try:
            proc, unverified = self._exec_proc(cmd, req, env, is_coder=is_coder)
        except subprocess.TimeoutExpired as exc:
            return runner_mod.RunnerResponse(False, 124, raw_stderr=str(exc), duration_ms=int((time.monotonic() - start) * 1000), timed_out=True, error=f"timeout after {req.timeout_s}s", unverified_surfaces=unverified)
        except OSError as exc:
            return runner_mod.RunnerResponse(False, 1, raw_stderr=str(exc), duration_ms=int((time.monotonic() - start) * 1000), error=str(exc), unverified_surfaces=unverified)
        req.log_path.write_text((proc.stdout or "") + "\n" + (proc.stderr or ""), encoding="utf-8")
        structured, sess_id, usage = parse_claude_json_output(proc.stdout, request_model=req.model)
        valid_out = runner_mod.is_valid_structured(structured, is_coder=is_coder)
        ok = proc.returncode == 0 and valid_out
        err_msg = "" if ok else (proc.stderr.strip() or ("invalid structured_output" if structured is not None else "missing structured_output"))
        return runner_mod.RunnerResponse(
            ok=ok, returncode=proc.returncode, structured_output=structured if valid_out else None,
            raw_stdout=proc.stdout, raw_stderr=proc.stderr, conversation_id=sess_id,
            usage=usage, duration_ms=int((time.monotonic() - start) * 1000),
            error=err_msg, unverified_surfaces=unverified,
        )

    def run_coder(self, req: Any) -> Any:
        """Execute a fresh `service-coder` turn via `claude -p --bare`."""
        return self._run(req, is_coder=True)

    def run_verifier(self, req: Any) -> Any:
        """Execute a read-only `service-verifier` turn via `claude -p --bare`."""
        return self._run(req, is_coder=False)


def resolve_runner(
    choice: str = "auto",
    *,
    unsafe_no_sandbox: bool = False,
    max_turns: int = 25,
    max_budget_usd: float | None = None,
) -> Any:
    """Resolve headless runner (`auto` -> `agy` if present else `claude`, or explicit `agy`/`claude`)."""
    from agent_os import service_build_runner as runner_mod

    norm = (choice or "auto").strip().lower()
    if norm not in ("auto", "agy", "claude"):
        raise ValueError(f"unsupported runner '{choice}' (expected auto, agy, or claude)")
    if norm == "claude" or (norm == "auto" and not shutil.which("agy") and shutil.which("claude")):
        return ClaudeHeadlessRunner(
            max_turns=max_turns,
            max_budget_usd=float(max_budget_usd if max_budget_usd is not None else 2.0),
            unsafe_no_sandbox=unsafe_no_sandbox,
        )
    return runner_mod.AgyHeadlessRunner(unsafe_no_sandbox=unsafe_no_sandbox)
