#!/usr/bin/env python3
"""Kernel capability sandboxing & environment secret stripping for Agent OS Airlock.

Enforces irrevocable OS-level containment outside the agent's address space:
  - macOS: native `/usr/bin/sandbox-exec` (Seatbelt SBPL) blocking reads of host
    credential stores (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, Keychains, etc.),
    denying writes outside the workspace and session scratch dir, and optional
    network lockdown.
  - Linux: prefers `nono` (explicitly denying per-user systemd/D-Bus Unix sockets
    per CVE-2026-47128) with `bwrap` (bubblewrap) fallback.
  - Environment sanitization: strips `*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`
    variables from child memory and replaces allowlisted credentials with opaque
    session placeholders bound to `credential_broker`.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

SENSITIVE_ENV_RE = re.compile(
    r"(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|PRIVATE|API_KEY)",
    re.IGNORECASE,
)
SAFE_ENV_EXACT = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TMPDIR",
    "PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED", "VIRTUAL_ENV", "PWD",
})
DEFAULT_DENY_HOME_RELS: tuple[str, ...] = (
    ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".npmrc", ".pypirc",
    ".netrc", "Library/Keychains",
)
DEFAULT_DENY_ABS_PATHS: tuple[str, ...] = ("/etc/shadow", "/etc/master.passwd")
LINUX_DENY_UNIX_SOCKETS: tuple[str, ...] = (
    "/run/user/*/bus",
    "/run/dbus/system_bus_socket",
    "/var/run/docker.sock",
)


class AirlockUnavailableError(RuntimeError):
    """Raised when no kernel sandbox backend is available and fallback is disabled."""


@dataclass(frozen=True)
class SecretBinding:
    """Maps an opaque placeholder inside the sandbox to a real secret in broker memory."""

    env_name: str
    placeholder: str
    real_value: str
    allowed_hosts: tuple[str, ...]


@dataclass(frozen=True)
class SandboxOptions:
    """Configuration for one sandboxed command execution."""

    workspace: Path
    tmp_dir: Path
    backend: str = "auto"
    no_network: bool = False
    broker_port: int | None = None
    extra_deny_reads: tuple[Path, ...] = ()
    allow_unsafe_fallback: bool = False


def resolve_backend(requested: str = "auto") -> str | None:
    """Select an available OS kernel sandbox backend (`seatbelt`, `nono`, or `bwrap`)."""
    choice = requested.strip().lower()
    if choice == "seatbelt":
        return "seatbelt" if (sys.platform == "darwin" and shutil.which("sandbox-exec")) else None
    if choice == "nono":
        return "nono" if shutil.which("nono") else None
    if choice == "bwrap":
        return "bwrap" if shutil.which("bwrap") else None
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        return "seatbelt"
    if shutil.which("nono"):
        return "nono"
    if shutil.which("bwrap"):
        return "bwrap"
    return None


def _is_safe_env_key(key: str) -> bool:
    return key in SAFE_ENV_EXACT or key.startswith(("LC_", "AGENT_OS_", "XDG_"))


def sanitize_environment(
    env: Mapping[str, str],
    *,
    secret_allowlist: Mapping[str, Sequence[str]] | None = None,
) -> tuple[dict[str, str], dict[str, SecretBinding]]:
    """Strip host secrets from `env` and issue opaque placeholders for allowlisted secrets."""
    allow = secret_allowlist or {}
    clean: dict[str, str] = {}
    bindings: dict[str, SecretBinding] = {}
    for key, val in env.items():
        if key in allow and val:
            ph = f"__AIRLOCK_SECRET_{key}_{secrets.token_hex(6)}__"
            hosts = tuple(h.strip().lower() for h in allow[key] if h.strip())
            clean[key] = ph
            bindings[ph] = SecretBinding(env_name=key, placeholder=ph, real_value=val, allowed_hosts=hosts)
            continue
        if not _is_safe_env_key(key) and SENSITIVE_ENV_RE.search(key):
            continue
        clean[key] = val
    return clean, bindings


def _sbpl_quote(path: Path | str) -> str:
    return str(path).replace("\\", "\\\\").replace('"', '\\"')


def _path_variants(paths: Sequence[Path | str]) -> list[str]:
    out: list[str] = []
    for raw in paths:
        p = Path(raw).expanduser()
        for cand in (str(p), str(p.resolve())):
            if cand not in out:
                out.append(cand)
    return out


def render_seatbelt_profile(
    workspace: Path,
    tmp_dir: Path,
    *,
    extra_deny_reads: Sequence[Path | str] = (),
    no_network: bool = False,
    broker_port: int | None = None,
) -> str:
    """Generate a strict macOS Seatbelt SBPL capability profile."""
    home = Path.home()
    deny_paths: list[Path | str] = [
        *(home / rel for rel in DEFAULT_DENY_HOME_RELS),
        *DEFAULT_DENY_ABS_PATHS,
        *extra_deny_reads,
    ]
    lines = [
        "(version 1)",
        "(allow default)",
        ";; Deny host credential and secret-store reads",
    ]
    for pstr in _path_variants(deny_paths):
        lines.append(f'(deny file-read* (subpath "{_sbpl_quote(pstr)}"))')

    lines.append(";; Deny all filesystem writes outside workspace, session tmp, and standard devices")
    lines.append("(deny file-write*)")
    for wpath in _path_variants((workspace, tmp_dir)):
        lines.append(f'(allow file-write* (subpath "{_sbpl_quote(wpath)}"))')
    for dev in ("/dev/null", "/dev/tty", "/dev/dtracehelper", "/dev/stdout", "/dev/stderr"):
        lines.append(f'(allow file-write* (literal "{dev}"))')

    if no_network:
        lines.append(";; Block outbound network egress")
        lines.append("(deny network-outbound)")
        if broker_port is not None:
            lines.append(f'(allow network-outbound (remote ip "localhost:{int(broker_port)}"))')
    return "\n".join(lines) + "\n"


def _build_nono_cmd(command: Sequence[str], opts: SandboxOptions) -> list[str]:
    home = Path.home()
    cmd = ["nono", "run", "--allow-write", str(opts.workspace.resolve()), "--allow-write", str(opts.tmp_dir.resolve())]
    for rel in DEFAULT_DENY_HOME_RELS:
        cmd.extend(["--deny-read", str(home / rel)])
    for sock in LINUX_DENY_UNIX_SOCKETS:
        cmd.extend(["--deny-unix-socket", sock])
    if opts.no_network:
        cmd.append("--no-network")
    return [*cmd, "--", *command]


def _build_bwrap_cmd(command: Sequence[str], opts: SandboxOptions) -> list[str]:
    home = Path.home()
    ws = str(opts.workspace.resolve())
    td = str(opts.tmp_dir.resolve())
    cmd = ["bwrap", "--ro-bind", "/", "/", "--bind", ws, ws, "--bind", td, td, "--dev", "/dev", "--proc", "/proc"]
    for rel in (".ssh", ".aws", ".gnupg", ".kube"):
        target = home / rel
        if target.exists():
            cmd.extend(["--tmpfs", str(target)])
    if opts.no_network:
        cmd.append("--unshare-net")
    return [*cmd, "--", *command]


def build_sandbox_command(
    command: Sequence[str],
    *,
    workspace: Path,
    tmp_dir: Path,
    backend: str = "auto",
    profile_path: Path | None = None,
    no_network: bool = False,
) -> list[str]:
    """Construct list-form argv wrapping `command` inside the selected OS kernel sandbox."""
    opts = SandboxOptions(workspace=workspace, tmp_dir=tmp_dir, backend=backend, no_network=no_network)
    if backend == "seatbelt":
        exe = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
        if profile_path is None:
            raise ValueError("seatbelt backend requires a written profile_path")
        return [exe, "-f", str(profile_path), *command]
    if backend == "nono":
        return _build_nono_cmd(command, opts)
    if backend == "bwrap":
        return _build_bwrap_cmd(command, opts)
    raise AirlockUnavailableError(f"Unsupported or unavailable sandbox backend: {backend}")


def run_in_sandbox(
    command: Sequence[str],
    *,
    workspace: Path,
    tmp_dir: Path,
    env: Mapping[str, str] | None = None,
    **options: object,
) -> subprocess.CompletedProcess[str]:
    """Execute `command` inside a kernel sandbox with sanitized environment and fail-closed defaults."""
    req_backend = str(options.get("backend") or "auto")
    no_network = bool(options.get("no_network", False))
    broker_port = options.get("broker_port")
    extra_deny = tuple(options.get("extra_deny_reads") or ())  # type: ignore[arg-type]
    allow_unsafe = bool(options.get("allow_unsafe_fallback", False))
    secret_allowlist = options.get("secret_allowlist")  # type: ignore[arg-type]
    timeout = float(options.get("timeout") or 120.0)

    backend = resolve_backend(req_backend)
    if backend is None:
        if not allow_unsafe:
            raise AirlockUnavailableError(
                f"No kernel sandbox backend available for requested='{req_backend}'. Refusing unsandboxed execution."
            )
        clean_env, _ = sanitize_environment(env if env is not None else os.environ, secret_allowlist=secret_allowlist)
        return subprocess.run(list(command), cwd=str(workspace), env=clean_env, capture_output=True, text=True, timeout=timeout)

    tmp_dir.mkdir(parents=True, exist_ok=True)
    clean_env, _ = sanitize_environment(env if env is not None else os.environ, secret_allowlist=secret_allowlist)
    clean_env["TMPDIR"] = str(tmp_dir.resolve())

    profile_file: Path | None = None
    try:
        if backend == "seatbelt":
            sbpl = render_seatbelt_profile(
                workspace, tmp_dir,
                extra_deny_reads=extra_deny,
                no_network=no_network,
                broker_port=int(broker_port) if broker_port is not None else None,
            )
            fd, raw_path = tempfile.mkstemp(prefix="airlock-", suffix=".sb", dir="/tmp")
            os.close(fd)
            profile_file = Path(raw_path)
            profile_file.write_text(sbpl, encoding="utf-8")
        argv = build_sandbox_command(
            command, workspace=workspace, tmp_dir=tmp_dir, backend=backend,
            profile_path=profile_file, no_network=no_network,
        )
        return subprocess.run(argv, cwd=str(workspace), env=clean_env, capture_output=True, text=True, timeout=timeout)
    finally:
        if profile_file is not None and profile_file.exists():
            profile_file.unlink()
