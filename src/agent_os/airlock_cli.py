#!/usr/bin/env python3
"""CLI entrypoint for `agent-os airlock` — Kernel Containment, Broker & Session IFC.

Subcommands:
    run         Execute a command/harness inside an OS kernel sandbox with stripped env,
                optional localhost credential broker, and session-scoped IFC tracking.
    profile     Render the auditable macOS Seatbelt SBPL capability profile.
    status      Inspect active Session IFC taint legs and workspace provenance.
    declassify  Record an explicit time-bounded human declassification approval.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from agent_os import airlock_sandbox, credential_broker, ifc_store

_SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _airlock_tmp_root() -> Path:
    return Path(tempfile.gettempdir()) / "agent-os-airlock-tmp"


def _validate_session_id(raw: str) -> str | None:
    if not raw or ".." in raw or "/" in raw or "\\" in raw or not _SAFE_SESSION_RE.match(raw):
        return None
    return raw


def _parse_secret_specs(specs: Sequence[str]) -> dict[str, tuple[str, ...]]:
    """Parse `--secret-env NAME=host1,host2` entries into an allowlist mapping."""
    out: dict[str, tuple[str, ...]] = {}
    for raw in specs:
        if "=" not in raw:
            continue
        name, raw_hosts = raw.split("=", 1)
        hosts = tuple(h.strip().lower() for h in raw_hosts.split(",") if h.strip())
        if name.strip() and hosts:
            out[name.strip()] = hosts
    return out


def _cmd_profile(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).expanduser().resolve()
    tmp_dir = _airlock_tmp_root() / "preview"
    print(airlock_sandbox.render_seatbelt_profile(ws, tmp_dir, no_network=args.no_network), end="")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).expanduser().resolve()
    session_id = args.session_id or os.environ.get("AGENT_OS_AIRLOCK_SESSION", "default")
    info = ifc_store.inspect_session(session_id, ws, db_path=args.ifc_db)
    if args.as_json:
        print(json.dumps(info, indent=2))
        return 0
    legs = [
        name for name, on in (
            ("private_data", info["has_private_data"]),
            ("untrusted_input", info["has_untrusted_input"]),
            ("external_egress", info["has_external_egress"]),
        )
        if on
    ]
    print(f"Airlock session '{session_id}' (ws={info['workspace_hash']}): legs={legs or ['none']} declassified={info['declassified']}")
    return 0


def _cmd_declassify(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).expanduser().resolve()
    ifc_store.grant_declassification(
        args.session_id, ws, reason=args.reason, approved_by=args.approved_by,
        ttl_seconds=args.ttl, db_path=args.ifc_db,
    )
    print(f"Granted {args.ttl}s declassification for session '{args.session_id}': {args.reason}")
    return 0


def _exec_airlock_child(
    cmd: list[str],
    ws: Path,
    tmp_dir: Path,
    child_env: dict[str, str],
    args: argparse.Namespace,
    *,
    broker_port: int | None,
) -> int:
    try:
        proc = airlock_sandbox.run_in_sandbox(
            cmd, workspace=ws, tmp_dir=tmp_dir, env=child_env,
            backend=args.backend, no_network=args.no_network,
            broker_port=broker_port, allow_unsafe_fallback=args.unsafe_no_sandbox,
            pre_sanitized=True,
        )
    except airlock_sandbox.AirlockUnavailableError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return int(proc.returncode)


def _cmd_run(args: argparse.Namespace) -> int:
    cmd = list(args.command or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("ERROR: missing command to execute after `--`", file=sys.stderr)
        return 2

    ws = Path(args.workspace).expanduser().resolve()
    raw_sid = args.session_id or f"airlock-{secrets.token_hex(6)}"
    session_id = _validate_session_id(raw_sid)
    if session_id is None:
        print(f"ERROR: invalid --session-id '{raw_sid}' (must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$ without '..')", file=sys.stderr)
        return 2
    tmp_root = _airlock_tmp_root().resolve()
    tmp_dir = (tmp_root / session_id).resolve()
    if not tmp_dir.is_relative_to(tmp_root):
        print("ERROR: resolved session scratch path escapes airlock tmp root", file=sys.stderr)
        return 2
    ifc_db = ifc_store.resolve_ifc_db_path(args.ifc_db)
    allowlist = _parse_secret_specs(args.secret_env or ())
    clean_env, bindings = airlock_sandbox.sanitize_environment(os.environ, secret_allowlist=allowlist)
    clean_env["AGENT_OS_AIRLOCK_SESSION"] = session_id
    clean_env["AGENT_OS_IFC_DB"] = str(ifc_db)
    clean_env["AGENT_OS_IFC"] = "1"

    if bindings:
        with credential_broker.CredentialBroker(bindings) as broker:
            clean_env["AGENT_OS_AIRLOCK_BROKER_URL"] = f"http://127.0.0.1:{broker.port}/proxy"
            clean_env["AGENT_OS_AIRLOCK_BROKER_TOKEN"] = broker.token
            return _exec_airlock_child(cmd, ws, tmp_dir, clean_env, args, broker_port=broker.port)
    return _exec_airlock_child(cmd, ws, tmp_dir, clean_env, args, broker_port=None)


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for `agent-os airlock`."""
    parser = argparse.ArgumentParser(prog="agent-os airlock", description="Kernel capability sandbox & session IFC airlock.")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_run = sub.add_parser("run", help="Run a command or coding harness inside the kernel sandbox.")
    p_run.add_argument("--workspace", default=".", help="Writable workspace directory (default: .)")
    p_run.add_argument("--backend", choices=("auto", "seatbelt", "nono", "bwrap"), default="auto")
    p_run.add_argument("--no-network", action="store_true", help="Block outbound network egress")
    p_run.add_argument("--secret-env", action="append", default=[], help="Allowlisted secret binding NAME=host1,host2")
    p_run.add_argument("--session-id", default="", help="Explicit IFC session identifier")
    p_run.add_argument("--ifc-db", type=Path, default=None, help="Override out-of-context IFC SQLite DB path")
    p_run.add_argument("--unsafe-no-sandbox", action="store_true", help="Allow running without kernel sandbox (not recommended)")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute after `--`")
    p_run.set_defaults(func=_cmd_run)

    p_prof = sub.add_parser("profile", help="Print the generated macOS Seatbelt SBPL profile.")
    p_prof.add_argument("--workspace", default=".")
    p_prof.add_argument("--no-network", action="store_true")
    p_prof.set_defaults(func=_cmd_profile)

    p_st = sub.add_parser("status", help="Inspect session IFC taint legs and workspace provenance.")
    p_st.add_argument("--workspace", default=".")
    p_st.add_argument("--session-id", default="")
    p_st.add_argument("--ifc-db", type=Path, default=None)
    p_st.add_argument("--json", dest="as_json", action="store_true")
    p_st.set_defaults(func=_cmd_status)

    p_dec = sub.add_parser("declassify", help="Grant explicit time-bounded human declassification.")
    p_dec.add_argument("--workspace", default=".")
    p_dec.add_argument("--session-id", required=True)
    p_dec.add_argument("--reason", required=True)
    p_dec.add_argument("--approved-by", default="human")
    p_dec.add_argument("--ttl", type=int, default=300)
    p_dec.add_argument("--ifc-db", type=Path, default=None)
    p_dec.set_defaults(func=_cmd_declassify)

    return parser


_SUBCOMMAND_DISPATCH = {
    "run": _cmd_run,
    "profile": _cmd_profile,
    "status": _cmd_status,
    "declassify": _cmd_declassify,
}


def main(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os airlock`."""
    parsed = build_parser().parse_args(list(arguments) if arguments is not None else None)
    handler = _SUBCOMMAND_DISPATCH[str(parsed.subcommand)]
    return int(handler(parsed))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
