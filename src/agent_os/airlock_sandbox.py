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

import contextlib
import os
import re
import secrets
import shutil
import stat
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
    ".local/state/agent-os/holdout", ".local/state/agent-os/runs",
)
MIN_NONO_VERSION: tuple[int, int, int] = (0, 55, 0)
_SEMVER_RE = re.compile(r"\b(\d+)\.(\d+)\.(\d+)\b")
_BWRAP_PROBE_CACHE: dict[str, bool] = {}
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
    extra_allow_reads: tuple[Path, ...] = ()
    extra_allow_writes: tuple[Path, ...] = ()
    extra_deny_writes: tuple[Path, ...] = ()
    readonly_workspace: bool = False
    allow_loopback: bool = False
    allow_unsafe_fallback: bool = False


def probe_nono_version(binary: str = "nono") -> tuple[int, int, int] | None:
    """Return installed `nono` `(major, minor, patch)` version, or None when unparseable/missing."""
    try:
        proc = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=5.0, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    match = _SEMVER_RE.search(f"{proc.stdout}\n{proc.stderr}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3))) if match else None


def is_nono_supported(binary: str | None = None) -> bool:
    """Return True iff `nono >= 0.55.0` (CVE-2026-47128 safe) is installed."""
    exe = binary or shutil.which("nono")
    if not exe:
        return False
    ver = probe_nono_version(exe)
    return ver is not None and ver >= MIN_NONO_VERSION


def reset_sandbox_probe_cache() -> None:
    """Clear cached kernel-sandbox runtime probes (primarily for tests)."""
    _BWRAP_PROBE_CACHE.clear()


def probe_bwrap_usable(binary: str = "bwrap") -> bool:
    """Return True iff `bwrap` can create user/mount/net namespaces on this kernel."""
    cached = _BWRAP_PROBE_CACHE.get(binary)
    if cached is not None:
        return cached
    true_bin = "/bin/true" if Path("/bin/true").exists() else ("/usr/bin/true" if Path("/usr/bin/true").exists() else "true")
    argv = [
        binary, "--ro-bind", "/", "/", "--tmpfs", "/tmp",
        "--dev", "/dev", "--proc", "/proc", "--unshare-net", "--", true_bin,
    ]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=5.0, check=False)
        ok = proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        ok = False
    _BWRAP_PROBE_CACHE[binary] = ok
    return ok


def is_bwrap_supported(binary: str | None = None) -> bool:
    """Return True iff `bwrap` is installed AND permitted to create user/mount/net namespaces."""
    exe = binary or shutil.which("bwrap")
    return bool(exe) and probe_bwrap_usable(exe)


def resolve_backend(requested: str = "auto") -> str | None:
    """Select an available OS kernel sandbox backend (`seatbelt`, `nono >= 0.55`, or usable `bwrap`)."""
    choice = requested.strip().lower()
    if choice == "seatbelt":
        return "seatbelt" if (sys.platform == "darwin" and shutil.which("sandbox-exec")) else None
    if choice == "nono":
        return "nono" if is_nono_supported() else None
    if choice == "bwrap":
        return "bwrap" if is_bwrap_supported() else None
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        return "seatbelt"
    if is_nono_supported():
        return "nono"
    if is_bwrap_supported():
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
    extra_allow_reads: Sequence[Path | str] = (),
    extra_allow_writes: Sequence[Path | str] = (),
    extra_deny_writes: Sequence[Path | str] = (),
    readonly_workspace: bool = False,
    no_network: bool = False,
    allow_loopback: bool = False,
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
    for apath in _path_variants(extra_allow_reads):
        lines.append(f'(allow file-read* (subpath "{_sbpl_quote(apath)}"))')
    lines.append(";; Deny Keychain & clipboard Mach IPC services")
    for svc in MACOS_DENY_MACH_SERVICES:
        lines.append(f'(deny mach-lookup (global-name "{svc}"))')

    lines.append(";; Deny all filesystem writes outside workspace, session tmp, and standard devices")
    lines.append("(deny file-write*)")
    write_roots: tuple[Path | str, ...] = (tmp_dir, *extra_allow_writes) if readonly_workspace else (workspace, tmp_dir, *extra_allow_writes)
    for wpath in _path_variants(write_roots):
        lines.append(f'(allow file-write* (subpath "{_sbpl_quote(wpath)}"))')
    for dev in ("/dev/null", "/dev/tty", "/dev/ptmx", "/dev/dtracehelper", "/dev/stdout", "/dev/stderr"):
        lines.append(f'(allow file-write* (literal "{dev}"))')
    lines.append('(allow file-write* (regex #"^/dev/ttys[0-9]+$"))')
    for dwpath in _path_variants(extra_deny_writes):
        lines.append(f'(deny file-write* (subpath "{_sbpl_quote(dwpath)}"))')

    if no_network:
        lines.append(";; Block outbound & inbound network sockets")
        lines.append("(deny network-outbound)")
        lines.append("(deny network-inbound)")
        lines.append("(deny network-bind)")
        if allow_loopback:
            lines.append(";; Permit localhost-only loopback for isolated service unit/holdout tests")
            lines.append('(allow network-bind (local ip "localhost:*"))')
            lines.append('(allow network-inbound (local ip "localhost:*"))')
            lines.append('(allow network-outbound (remote ip "localhost:*"))')
        elif broker_port is not None:
            lines.append(f'(allow network-outbound (remote ip "localhost:{int(broker_port)}"))')
    return "\n".join(lines) + "\n"


def _workspace_denied_subpaths(ws: Path, extra_deny_reads: Sequence[Path]) -> list[Path]:
    denied: list[Path] = []
    for raw in extra_deny_reads:
        cand = Path(raw).expanduser().resolve()
        if cand != ws and cand.is_relative_to(ws) and cand not in denied:
            denied.append(cand)
    return denied


def _is_denied_path(path: Path, denied: Sequence[Path]) -> bool:
    return any(path == d or path.is_relative_to(d) for d in denied)


def _expand_nono_allows(cur: Path, denied: Sequence[Path], depth: int = 0) -> list[Path]:
    if not any(d == cur or d.is_relative_to(cur) for d in denied):
        return [cur]
    if _is_denied_path(cur, denied) or not cur.is_dir() or depth >= 6:
        return []
    allowed: list[Path] = []
    for child in sorted(cur.iterdir()):
        resolved = child.resolve()
        if not _is_denied_path(resolved, denied):
            allowed.extend(_expand_nono_allows(resolved, denied, depth + 1))
    return allowed


def _nono_workspace_args(ws: Path, opts: SandboxOptions) -> list[str]:
    denied = _workspace_denied_subpaths(ws, opts.extra_deny_reads)
    deny_w = [] if opts.readonly_workspace else _workspace_denied_subpaths(ws, opts.extra_deny_writes)
    excl = list(dict.fromkeys((*denied, *deny_w)))
    allow_roots = _expand_nono_allows(ws, excl) if excl else [ws]
    ws_flag = "--read" if opts.readonly_workspace else "--allow"
    args = [tok for root in allow_roots for tok in (ws_flag, str(root))]
    for ro_sub in deny_w:
        if not _is_denied_path(ro_sub, denied):
            args.extend(["--read", str(ro_sub)])
    return args


def _build_nono_cmd(command: Sequence[str], opts: SandboxOptions) -> list[str]:
    """Construct authentic `always-further/nono` (>= 0.55.0) CLI invocation."""
    exe = shutil.which("nono")
    if exe and not is_nono_supported(exe):
        raise AirlockUnavailableError(
            "Installed `nono` is below 0.55.0 (vulnerable to CVE-2026-47128); upgrade `nono` or use `bwrap`."
        )
    cmd = ["nono", "run", *_nono_workspace_args(opts.workspace.resolve(), opts), "--write", str(opts.tmp_dir.resolve())]
    for flag, paths_in in (("--write", opts.extra_allow_writes), ("--read", opts.extra_allow_reads)):
        for p in paths_in:
            cmd.extend([flag, str(Path(p).expanduser().resolve())])
    if opts.no_network:
        cmd.append("--block-net")
    return [*cmd, "--", *command]


def _append_bwrap_mask(cmd: list[str], pstr: str, seen: set[str], masked_dirs: list[Path]) -> None:
    try:
        target = Path(pstr)
        if not target.exists():
            return
        resolved = target.resolve()
        rstr = str(resolved)
        if rstr in seen:
            return
        st = resolved.stat()
    except OSError:
        return
    if stat.S_ISDIR(st.st_mode):
        seen.add(rstr)
        masked_dirs.append(resolved)
        cmd.extend(["--tmpfs", rstr])
    elif stat.S_ISREG(st.st_mode) and os.access(resolved, os.R_OK):
        seen.add(rstr)
        cmd.extend(["--ro-bind", "/dev/null", rstr])


def _bwrap_workspace_binds(ws_path: Path, td_path: Path, *, readonly_workspace: bool) -> list[str]:
    if readonly_workspace:
        binds = ["--bind", str(td_path), str(td_path)]
        tmp_root = Path("/tmp").resolve()
        if ws_path == td_path or ws_path.is_relative_to(td_path) or ws_path.is_relative_to(tmp_root):
            binds.extend(["--ro-bind", str(ws_path), str(ws_path)])
        return binds
    if ws_path == td_path or ws_path.is_relative_to(td_path):
        return ["--bind", str(td_path), str(td_path)]
    if td_path.is_relative_to(ws_path):
        return ["--bind", str(ws_path), str(ws_path)]
    return ["--bind", str(ws_path), str(ws_path), "--bind", str(td_path), str(td_path)]


def _is_hidden_by_tmpfs(target: Path, exposed_roots: Sequence[Path], masked_roots: Sequence[Path]) -> bool:
    try:
        resolved = target.resolve()
    except OSError:
        resolved = target
    if not any(resolved == m or resolved.is_relative_to(m) for m in masked_roots):
        return False
    return not any(resolved == r or resolved.is_relative_to(r) for r in exposed_roots)


def _maybe_bind_resolv_conf(cmd: list[str]) -> None:
    resolv = Path("/etc/resolv.conf")
    if not resolv.is_symlink():
        return
    with contextlib.suppress(OSError):
        r_target = resolv.resolve()
        if r_target.is_relative_to(Path("/run")) and r_target.is_file() and os.access(r_target, os.R_OK):
            cmd.extend(["--ro-bind", str(r_target), str(r_target)])


def _append_bwrap_denies(
    cmd: list[str], extra_deny_reads: Sequence[Path], exposed: Sequence[Path], *, no_network: bool,
) -> list[Path]:
    masked_roots: list[Path] = [Path("/tmp")]
    step_masked_dirs: list[Path] = []
    if Path("/run").exists():
        cmd.extend(["--tmpfs", "/run"])
        masked_roots.append(Path("/run"))
        step_masked_dirs.append(Path("/run"))
        if not no_network:
            _maybe_bind_resolv_conf(cmd)
    seen: set[str] = set()
    for pstr in (*_linux_deny_unix_sockets(), *_all_deny_paths(extra_deny_reads)):
        if not _is_hidden_by_tmpfs(Path(pstr), exposed, masked_roots):
            _append_bwrap_mask(cmd, pstr, seen, step_masked_dirs)
            if step_masked_dirs and step_masked_dirs[-1] not in masked_roots:
                masked_roots.append(step_masked_dirs[-1])
    return step_masked_dirs


def _append_bwrap_allows(cmd: list[str], flag: str, paths_in: Sequence[Path]) -> None:
    for item in paths_in:
        if item.exists():
            cmd.extend([flag, str(item), str(item)])


def _is_post_mount_read(item: Path, deny_dirs: Sequence[Path], deny_exact: set[Path]) -> bool:
    if any(d != item and d.is_relative_to(item) for d in deny_exact):
        return False
    return any(item != d and item.is_relative_to(d) for d in deny_dirs)


def _partition_allow_reads(
    allow_reads: Sequence[Path], deny_strs: Sequence[str],
) -> tuple[list[Path], list[Path]]:
    resolved_denies = [Path(p).resolve() for p in deny_strs]
    deny_exact = set(resolved_denies)
    deny_dirs = [p for p in resolved_denies if p.is_dir()]
    pre: list[Path] = []
    post: list[Path] = []
    for item in allow_reads:
        if item not in deny_exact:
            (post if _is_post_mount_read(item, deny_dirs, deny_exact) else pre).append(item)
    return pre, post


def _build_bwrap_cmd(command: Sequence[str], opts: SandboxOptions) -> list[str]:
    ws_path, td_path = opts.workspace.resolve(), opts.tmp_dir.resolve()
    cmd = [
        "bwrap", "--ro-bind", "/", "/", "--tmpfs", "/tmp",
        *_bwrap_workspace_binds(ws_path, td_path, readonly_workspace=opts.readonly_workspace),
        "--dev", "/dev", "--proc", "/proc", "--chdir", str(ws_path),
    ]
    allow_reads = [Path(r).expanduser().resolve() for r in opts.extra_allow_reads]
    allow_writes = [Path(w).expanduser().resolve() for w in opts.extra_allow_writes]
    deny_writes = [Path(w).expanduser().resolve() for w in opts.extra_deny_writes]
    pre_reads, post_reads = _partition_allow_reads(allow_reads, _all_deny_paths(opts.extra_deny_reads))
    _append_bwrap_allows(cmd, "--bind", allow_writes)
    _append_bwrap_allows(cmd, "--ro-bind", pre_reads)
    _append_bwrap_denies(cmd, opts.extra_deny_reads, (ws_path, td_path, *pre_reads, *allow_writes), no_network=opts.no_network)
    _append_bwrap_allows(cmd, "--ro-bind", post_reads)
    _append_bwrap_allows(cmd, "--ro-bind", deny_writes)
    if opts.broker_socket is not None and opts.broker_socket.exists():
        sock_s = str(opts.broker_socket.resolve())
        cmd.extend(["--bind", sock_s, sock_s])
    if opts.no_network:
        cmd.append("--unshare-net")
    return [*cmd, "--", *command]


def _path_tuple(raw: object) -> tuple[Path, ...]:
    return tuple(Path(p) for p in (raw or ()))  # type: ignore[arg-type]


def _sandbox_opts_from_extra(workspace: Path, tmp_dir: Path, backend: str, extra: Mapping[str, object]) -> SandboxOptions:
    raw_port = extra.get("broker_port")
    raw_sock = extra.get("broker_socket")
    return SandboxOptions(
        workspace=workspace,
        tmp_dir=tmp_dir,
        backend=backend,
        no_network=bool(extra.get("no_network", False)),
        broker_port=int(raw_port) if raw_port is not None else None,
        broker_socket=Path(str(raw_sock)) if raw_sock is not None else None,
        extra_deny_reads=_path_tuple(extra.get("extra_deny_reads")),
        extra_allow_reads=_path_tuple(extra.get("extra_allow_reads")),
        extra_allow_writes=_path_tuple(extra.get("extra_allow_writes")),
        extra_deny_writes=_path_tuple(extra.get("extra_deny_writes")),
        readonly_workspace=bool(extra.get("readonly_workspace", False)),
        allow_loopback=bool(extra.get("allow_loopback", False)),
    )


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
    opts = _sandbox_opts_from_extra(workspace, tmp_dir, resolved or backend, extra)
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
    sbpl = render_seatbelt_profile(
        workspace, tmp_dir,
        extra_deny_reads=_path_tuple(options.get("extra_deny_reads")),
        extra_allow_reads=_path_tuple(options.get("extra_allow_reads")),
        extra_allow_writes=_path_tuple(options.get("extra_allow_writes")),
        extra_deny_writes=_path_tuple(options.get("extra_deny_writes")),
        readonly_workspace=bool(options.get("readonly_workspace", False)),
        no_network=bool(options.get("no_network", False)),
        allow_loopback=bool(options.get("allow_loopback", False)),
        broker_port=int(broker_port) if broker_port is not None else None,
    )
    fd, raw_path = tempfile.mkstemp(prefix="airlock-", suffix=".sb", dir=tempfile.gettempdir())
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(sbpl)
    return Path(raw_path)


def _select_run_backend(
    req_backend: str, workspace: Path, extra_deny: tuple[Path, ...], extra_deny_writes: tuple[Path, ...] = (),
) -> str | None:
    backend = resolve_backend(req_backend)
    needs_bwrap = bool(_workspace_denied_subpaths(workspace.resolve(), extra_deny) or extra_deny_writes)
    if req_backend == "auto" and backend == "nono" and needs_bwrap and is_bwrap_supported():
        return "bwrap"
    return backend


def _clean_run_env(env: Mapping[str, str] | None, options: Mapping[str, object]) -> dict[str, str]:
    raw_env = env if env is not None else os.environ
    if bool(options.get("pre_sanitized", False)):
        return dict(raw_env)
    return sanitize_environment(raw_env, secret_allowlist=options.get("secret_allowlist"))[0]  # type: ignore[arg-type]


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
    extra_deny = _path_tuple(options.get("extra_deny_reads"))
    extra_deny_w = _path_tuple(options.get("extra_deny_writes"))
    timeout = float(options.get("timeout") or 120.0)
    clean_env = _clean_run_env(env, options)
    backend = _select_run_backend(req_backend, workspace, extra_deny, extra_deny_w)
    if backend is None:
        if not bool(options.get("allow_unsafe_fallback", False)):
            raise AirlockUnavailableError(
                f"No kernel sandbox backend available for requested='{req_backend}'. Refusing unsandboxed execution."
            )
        return subprocess.run(list(command), cwd=str(workspace), env=clean_env, capture_output=True, text=True, timeout=timeout)

    tmp_dir.mkdir(parents=True, exist_ok=True)
    clean_env["TMPDIR"] = str(tmp_dir.resolve())
    profile_file = _write_seatbelt_tempfile(workspace, tmp_dir, options) if backend == "seatbelt" else None
    try:
        argv = build_sandbox_command(
            command, workspace=workspace, tmp_dir=tmp_dir, backend=backend,
            profile_path=profile_file, no_network=bool(options.get("no_network", False)),
            extra_deny_reads=extra_deny,
            extra_allow_reads=_path_tuple(options.get("extra_allow_reads")),
            extra_allow_writes=_path_tuple(options.get("extra_allow_writes")),
            extra_deny_writes=extra_deny_w,
            readonly_workspace=bool(options.get("readonly_workspace", False)),
        )
        return subprocess.run(argv, cwd=str(workspace), env=clean_env, capture_output=True, text=True, timeout=timeout)
    finally:
        if profile_file is not None and profile_file.exists():
            profile_file.unlink()
