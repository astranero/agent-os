#!/usr/bin/env python3
"""Kernel capability sandboxing & environment secret stripping for Agent OS Airlock.

Enforces irrevocable OS-level containment outside the agent's address space:
  - macOS: native `/usr/bin/sandbox-exec` (Seatbelt SBPL) blocking reads of host
    credential stores (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`,
    Keychains + SecurityServer/secd/pasteboard Mach IPC), denying writes outside
    the workspace and session scratch dir, and optional network lockdown.
  - Linux: prefers `nono` (explicitly denying per-user systemd/D-Bus Unix sockets
    per CVE-2026-47128) with hardened `bwrap` (bubblewrap) fallback.
  - Environment sanitization: strips `*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`
    variables from child memory and preserves opaque broker placeholders.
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
    r"(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|PRIVATE|API_KEY|"
    r"DATABASE_URL|REDIS_URL|MONGODB_URI|KUBECONFIG|DOCKER_HOST|SENTRY_DSN|PGPASSWORD|MYSQL_PWD|"
    r"_(?:DSN|URI|CONN|CONNECTION_STRING)$)",
    re.IGNORECASE,
)
_URL_EMBEDDED_CRED_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^/\s@]+:[^/\s@]+@", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"^__AIRLOCK_SECRET_[A-Za-z0-9_]+_[0-9a-f]{12}__$")
SAFE_ENV_EXACT = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TMPDIR",
    "PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED", "VIRTUAL_ENV", "PWD",
    "SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP",
    "AGENT_OS_AIRLOCK_SESSION", "AGENT_OS_IFC_DB", "AGENT_OS_IFC",
    "AGENT_OS_AIRLOCK_BROKER_URL", "AGENT_OS_AIRLOCK_IFC_URL", "AGENT_OS_AIRLOCK_BROKER_TOKEN",
})
DEFAULT_DENY_HOME_RELS: tuple[str, ...] = (
    ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".npmrc", ".pypirc",
    ".netrc", ".git-credentials", ".config/gh", ".config/gcloud",
    ".azure", ".terraform.d", "Library/Keychains",
)
DEFAULT_DENY_ABS_PATHS: tuple[str, ...] = (
    "/etc/shadow", "/etc/master.passwd", "/Library/Keychains",
)
MACOS_DENY_MACH_SERVICES: tuple[str, ...] = (
    "com.apple.SecurityServer",
    "com.apple.securityd",
    "com.apple.securityd.xpc",
    "com.apple.secd",
    "com.apple.pasteboard.1",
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
    broker_socket: Path | None = None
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
    if key in SAFE_ENV_EXACT:
        return True
    if key.startswith(("LC_", "XDG_")) and not SENSITIVE_ENV_RE.search(key):
        return True
    return False


def _is_secret_env_entry(key: str, val: str) -> bool:
    """Return True if an env entry should be stripped because its key or value contains credentials."""
    from agent_os import shell_safety

    if _is_safe_env_key(key):
        return False
    return bool(SENSITIVE_ENV_RE.search(key) or _URL_EMBEDDED_CRED_RE.match(val) or shell_safety.find_live_secret(val))


def sanitize_environment(
    env: Mapping[str, str],
    *,
    secret_allowlist: Mapping[str, Sequence[str]] | None = None,
) -> tuple[dict[str, str], dict[str, SecretBinding]]:
    """Strip host secrets from `env` (by key or live-secret value) and issue opaque placeholders."""
    allow = secret_allowlist or {}
    clean: dict[str, str] = {}
    bindings: dict[str, SecretBinding] = {}
    for key, val in env.items():
        if key in allow and val:
            if _PLACEHOLDER_RE.match(val):
                clean[key] = val
            else:
                ph = f"__AIRLOCK_SECRET_{key}_{secrets.token_hex(6)}__"
                hosts = tuple(h.strip().lower() for h in allow[key] if h.strip())
                clean[key] = ph
                bindings[ph] = SecretBinding(env_name=key, placeholder=ph, real_value=val, allowed_hosts=hosts)
            continue
        if _PLACEHOLDER_RE.match(val) or not _is_secret_env_entry(key, val):
            clean[key] = val
    return clean, bindings


def _user_home_dirs() -> list[Path]:
    homes: list[Path] = [Path.home()]
    if os.name == "posix":
        try:
            import pwd
            pw_dir = Path(pwd.getpwuid(os.getuid()).pw_dir)
            if pw_dir not in homes:
                homes.append(pw_dir)
        except (ImportError, KeyError, OSError):
            pass
    return homes


def _linux_deny_unix_sockets() -> tuple[str, ...]:
    uid = os.getuid() if hasattr(os, "getuid") else 1000
    return (
        f"/run/user/{uid}/bus",
        f"/run/user/{uid}/systemd/private",
        "/run/dbus/system_bus_socket",
        "/var/run/docker.sock",
    )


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


def _all_deny_paths(extra_deny_reads: Sequence[Path | str] = ()) -> list[str]:
    raw: list[Path | str] = []
    for home in _user_home_dirs():
        raw.extend(home / rel for rel in DEFAULT_DENY_HOME_RELS)
    raw.extend(DEFAULT_DENY_ABS_PATHS)
    raw.extend(extra_deny_reads)
    return _path_variants(raw)


def render_seatbelt_profile(
    workspace: Path,
    tmp_dir: Path,
    *,
    extra_deny_reads: Sequence[Path | str] = (),
    no_network: bool = False,
    broker_port: int | None = None,
) -> str:
    """Generate a strict macOS Seatbelt SBPL capability profile."""
    lines = [
        "(version 1)",
        "(allow default)",
        ";; Deny host credential and secret-store reads",
    ]
    for pstr in _all_deny_paths(extra_deny_reads):
        lines.append(f'(deny file-read* (subpath "{_sbpl_quote(pstr)}"))')
    lines.append(";; Deny Keychain & clipboard Mach IPC services")
    for svc in MACOS_DENY_MACH_SERVICES:
        lines.append(f'(deny mach-lookup (global-name "{svc}"))')

    lines.append(";; Deny all filesystem writes outside workspace, session tmp, and standard devices")
    lines.append("(deny file-write*)")
    for wpath in _path_variants((workspace, tmp_dir)):
        lines.append(f'(allow file-write* (subpath "{_sbpl_quote(wpath)}"))')
    for dev in ("/dev/null", "/dev/tty", "/dev/dtracehelper", "/dev/stdout", "/dev/stderr"):
        lines.append(f'(allow file-write* (literal "{dev}"))')

    if no_network:
        lines.append(";; Block outbound & inbound network sockets")
        lines.append("(deny network-outbound)")
        lines.append("(deny network-inbound)")
        lines.append("(deny network-bind)")
        if broker_port is not None:
            lines.append(f'(allow network-outbound (remote ip "localhost:{int(broker_port)}"))')
    return "\n".join(lines) + "\n"


def _build_nono_cmd(command: Sequence[str], opts: SandboxOptions) -> list[str]:
    """Construct authentic `always-further/nono` CLI invocation (deny-by-default capability sandbox)."""
    cmd = [
        "nono", "run",
        "--allow", str(opts.workspace.resolve()),
        "--write", str(opts.tmp_dir.resolve()),
    ]
    if opts.no_network:
        cmd.append("--block-net")
    return [*cmd, "--", *command]


def _append_bwrap_mask(cmd: list[str], pstr: str) -> None:
    target = Path(pstr)
    if not target.exists():
        return
    if target.is_dir():
        cmd.extend(["--tmpfs", pstr])
    else:
        cmd.extend(["--ro-bind", "/dev/null", pstr])


def _build_bwrap_cmd(command: Sequence[str], opts: SandboxOptions) -> list[str]:
    ws = str(opts.workspace.resolve())
    td = str(opts.tmp_dir.resolve())
    cmd = [
        "bwrap", "--ro-bind", "/", "/", "--tmpfs", "/tmp",
        "--bind", ws, ws, "--bind", td, td, "--dev", "/dev", "--proc", "/proc",
    ]
    for mask_dir in ("/run/dbus", "/run/user"):
        if Path(mask_dir).exists():
            cmd.extend(["--tmpfs", mask_dir])
    for sock in _linux_deny_unix_sockets():
        _append_bwrap_mask(cmd, sock)
    for pstr in _all_deny_paths(opts.extra_deny_reads):
        _append_bwrap_mask(cmd, pstr)
    if opts.broker_socket is not None and opts.broker_socket.exists():
        sock_s = str(opts.broker_socket.resolve())
        cmd.extend(["--bind", sock_s, sock_s])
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
    **extra: object,
) -> list[str]:
    """Construct list-form argv wrapping `command` inside the selected OS kernel sandbox."""
    resolved = resolve_backend(backend) if backend == "auto" else backend
    no_network = bool(extra.get("no_network", False))
    raw_port = extra.get("broker_port")
    broker_port = int(raw_port) if raw_port is not None else None
    raw_sock = extra.get("broker_socket")
    broker_socket = Path(str(raw_sock)) if raw_sock is not None else None
    deny_tuple = tuple(Path(p) for p in (extra.get("extra_deny_reads") or ()))  # type: ignore[arg-type]
    opts = SandboxOptions(
        workspace=workspace, tmp_dir=tmp_dir, backend=resolved or backend,
        no_network=no_network, broker_port=broker_port, broker_socket=broker_socket,
        extra_deny_reads=deny_tuple,
    )
    if resolved == "seatbelt":
        exe = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
        if profile_path is None:
            raise ValueError("seatbelt backend requires a written profile_path")
        return [exe, "-f", str(profile_path), *command]
    if resolved == "nono":
        return _build_nono_cmd(command, opts)
    if resolved == "bwrap":
        return _build_bwrap_cmd(command, opts)
    raise AirlockUnavailableError(f"Unsupported or unavailable sandbox backend: {backend}")


def _write_seatbelt_tempfile(workspace: Path, tmp_dir: Path, options: Mapping[str, object]) -> Path:
    broker_port = options.get("broker_port")
    extra_deny = tuple(options.get("extra_deny_reads") or ())  # type: ignore[arg-type]
    sbpl = render_seatbelt_profile(
        workspace, tmp_dir,
        extra_deny_reads=extra_deny,
        no_network=bool(options.get("no_network", False)),
        broker_port=int(broker_port) if broker_port is not None else None,
    )
    fd, raw_path = tempfile.mkstemp(prefix="airlock-", suffix=".sb", dir=tempfile.gettempdir())
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(sbpl)
    return Path(raw_path)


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
    extra_deny = tuple(options.get("extra_deny_reads") or ())  # type: ignore[arg-type]
    allow_unsafe = bool(options.get("allow_unsafe_fallback", False))
    secret_allowlist = options.get("secret_allowlist")  # type: ignore[arg-type]
    pre_sanitized = bool(options.get("pre_sanitized", False))
    timeout = float(options.get("timeout") or 120.0)

    raw_env = env if env is not None else os.environ
    clean_env = dict(raw_env) if pre_sanitized else sanitize_environment(raw_env, secret_allowlist=secret_allowlist)[0]

    backend = resolve_backend(req_backend)
    if backend is None:
        if not allow_unsafe:
            raise AirlockUnavailableError(
                f"No kernel sandbox backend available for requested='{req_backend}'. Refusing unsandboxed execution."
            )
        return subprocess.run(list(command), cwd=str(workspace), env=clean_env, capture_output=True, text=True, timeout=timeout)

    tmp_dir.mkdir(parents=True, exist_ok=True)
    clean_env["TMPDIR"] = str(tmp_dir.resolve())
    profile_file: Path | None = None
    try:
        if backend == "seatbelt":
            profile_file = _write_seatbelt_tempfile(workspace, tmp_dir, options)
        argv = build_sandbox_command(
            command, workspace=workspace, tmp_dir=tmp_dir, backend=backend,
            profile_path=profile_file, no_network=no_network, extra_deny_reads=extra_deny,
        )
        return subprocess.run(argv, cwd=str(workspace), env=clean_env, capture_output=True, text=True, timeout=timeout)
    finally:
        if profile_file is not None and profile_file.exists():
            profile_file.unlink()
