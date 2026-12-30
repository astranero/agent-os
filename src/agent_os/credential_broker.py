#!/usr/bin/env python3
"""Localhost-only 256-bit authenticated Credential Broker for Agent OS Airlock.

Runs strictly outside the sandboxed child process on `127.0.0.1:<ephemeral_port>`:
  - Requires a per-session 256-bit bearer token (`X-Airlock-Token`) checked via `hmac.compare_digest`.
  - Enforces HTTPS-only (unless explicitly opted in), blocks userinfo `@` host spoofing,
    blocks 3xx redirects, strips caller-supplied `Host`/hop-by-hop headers, blocks SSRF to
    loopback/link-local/private/reserved IPv4 & IPv6 targets, and requires destination host
    allowlisting on EVERY `/proxy` call.
  - Substitutes opaque placeholders (`__AIRLOCK_SECRET_*__`) strictly for allowlisted hosts
    and scrubs echoed real secret values from upstream responses.
"""

from __future__ import annotations

import contextlib
import hmac
import http.client
import http.server
import ipaddress
import json
import secrets
import socket
import ssl
import threading
import urllib.parse
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from agent_os.airlock_sandbox import SecretBinding

TransportFn = Callable[[str, str, dict[str, str], bytes], tuple[int, dict[str, str], bytes]]
MAX_BROKER_BODY = 4 * 1024 * 1024
REDACTION_MARKER = "[REDACTED:AIRLOCK_SECRET]"
_STRIPPED_HEADERS = frozenset({
    "host", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "content-length",
})


class BrokerPolicyError(PermissionError):
    """Raised when an outbound request violates URL scheme, SSRF, redirect, or host-allowlist policy."""


def _is_strictly_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True iff `ip_obj` is globally routable and not private/loopback/link-local/reserved/multicast."""
    if getattr(ip_obj, "ipv4_mapped", None) is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(
        ip_obj.is_global
        and not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    )


def _assert_public_host(host: str, port: int) -> str:
    """Resolve `host`, reject any non-public IP, and return the first validated IP for pinned connection."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise BrokerPolicyError(f"DNS resolution failed for host '{host}': {exc}") from exc
    if not infos:
        raise BrokerPolicyError(f"DNS resolution returned no addresses for host '{host}'")
    first_ip = ""
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(raw_ip)
        if not _is_strictly_public_ip(ip_obj):
            raise BrokerPolicyError(f"Blocked SSRF to non-public address '{ip_obj}' for host '{host}'")
        if not first_ip:
            first_ip = raw_ip
    return first_ip


def _open_pinned_connection(scheme: str, host: str, port: int, pinned_ip: str) -> http.client.HTTPConnection:
    """Connect directly to `pinned_ip` (preventing DNS rebinding) while preserving TLS SNI for `host`."""
    conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=15.0)
    raw_sock = socket.create_connection((pinned_ip, port), timeout=15.0)
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        conn.sock = ctx.wrap_socket(raw_sock, server_hostname=host)
    else:
        conn.sock = raw_sock
    return conn


def _parse_transport_target(url: str) -> tuple[str, str, int, str, str]:
    """Validate transport URL and return `(scheme, host, port, target_path, host_header)`."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise BrokerPolicyError("Unsupported outbound URL scheme")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise BrokerPolicyError("URL userinfo is forbidden in credential broker")
    host = parsed.hostname.lower()
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port or default_port
    target = f"{parsed.path or '/'}?{parsed.query}" if parsed.query else (parsed.path or "/")
    host_hdr = host if port == default_port else f"{host}:{port}"
    return parsed.scheme, host, port, target, host_hdr


def _default_http_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a DNS-pinned outbound HTTPS/HTTP request blocking SSRF and 3xx redirects."""
    scheme, host, port, target, host_hdr = _parse_transport_target(url)
    pinned_ip = _assert_public_host(host, port)
    req_headers = {**headers, "Host": host_hdr}
    conn = _open_pinned_connection(scheme, host, port, pinned_ip)
    try:
        conn.request(method.upper(), target, body=body or None, headers=req_headers)
        resp = conn.getresponse()
        status = int(resp.status)
        if 300 <= status < 400:
            raise BrokerPolicyError(f"Blocked outbound HTTP {status} redirect inside credential broker")
        raw = resp.read(MAX_BROKER_BODY + 1)[:MAX_BROKER_BODY]
        return status, dict(resp.getheaders()), raw
    finally:
        conn.close()


def _substitute_placeholders(
    text: str,
    host: str,
    bindings: Mapping[str, SecretBinding],
) -> str:
    """Swap placeholders in `text` for `host`, raising `BrokerPolicyError` on unauthorized hosts."""
    out = text
    for placeholder, binding in bindings.items():
        if placeholder not in out:
            continue
        if host not in binding.allowed_hosts:
            raise BrokerPolicyError(
                f"Blocked credential exfiltration: placeholder '{binding.env_name}' "
                f"is not authorized for host '{host}'"
            )
        out = out.replace(placeholder, binding.real_value)
    return out


def _scrub_secrets(text: str, bindings: Mapping[str, SecretBinding]) -> tuple[str, int]:
    """Scrub real secret values from response text before returning to the sandbox."""
    out, hits = text, 0
    for binding in bindings.values():
        if binding.real_value and binding.real_value in out:
            hits += out.count(binding.real_value)
            out = out.replace(binding.real_value, REDACTION_MARKER)
    return out, hits


def _validate_target_url(
    raw_url: str, bindings: Mapping[str, SecretBinding], *, allow_http: bool = False,
) -> tuple[urllib.parse.ParseResult, str]:
    parsed = urllib.parse.urlparse(raw_url)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme not in allowed_schemes or not parsed.hostname:
        raise BrokerPolicyError(f"Disallowed or invalid outbound URL scheme '{parsed.scheme}'")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise BrokerPolicyError("URL userinfo '@' is forbidden in credential broker")
    if any(ph in parsed.netloc for ph in bindings):
        raise BrokerPolicyError("Secret placeholders are forbidden inside URL host/netloc")
    host = parsed.hostname.lower()
    all_hosts = {h for b in bindings.values() for h in b.allowed_hosts}
    if host not in all_hosts:
        raise BrokerPolicyError(f"Destination host '{host}' is not allowlisted by any active broker binding")
    return parsed, host


def _prepare_outbound_request(
    payload: dict[str, Any],
    bindings: Mapping[str, SecretBinding],
    *,
    allow_http: bool = False,
) -> tuple[str, str, dict[str, str], bytes]:
    """Validate URL, enforce global host allowlist, strip Host headers, and swap placeholders."""
    method = str(payload.get("method") or "GET").upper()
    raw_url = str(payload.get("url") or "").strip()
    parsed, host = _validate_target_url(raw_url, bindings, allow_http=allow_http)

    safe_path = _substitute_placeholders(parsed.path, host, bindings)
    safe_query = _substitute_placeholders(parsed.query, host, bindings)
    url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, safe_path, parsed.params, safe_query, ""))

    raw_headers = payload.get("headers") if isinstance(payload.get("headers"), dict) else {}
    headers: dict[str, str] = {}
    for k, v in raw_headers.items():
        hk = str(k).strip()
        if hk.lower() in _STRIPPED_HEADERS:
            continue
        headers[hk] = _substitute_placeholders(str(v), host, bindings)
    body_text = _substitute_placeholders(str(payload.get("body") or ""), host, bindings)
    return method, url, headers, body_text.encode("utf-8")


class _BrokerRequestHandler(http.server.BaseHTTPRequestHandler):
    """Top-level HTTP handler bound to a `CredentialBroker` instance on `server.broker`."""

    def log_message(self, _fmt: str, *_args: object) -> None:
        """Suppress default stderr HTTP request logging."""
        return

    def _write_json(self, code: int, obj: dict[str, Any]) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_dict(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length") or "0"
        length: int | None = None
        with contextlib.suppress(ValueError):
            length = int(raw_len)
        if length is None or length < 0 or length > MAX_BROKER_BODY:
            return None
        payload: Any = None
        with contextlib.suppress(ValueError, UnicodeDecodeError):
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        return payload if isinstance(payload, dict) else None

    def do_POST(self) -> None:
        """Authenticate and dispatch `/proxy` or `/ifc/evaluate` JSON requests."""
        broker: CredentialBroker = self.server.broker  # type: ignore[attr-defined]
        if self.path not in ("/proxy", "/ifc/evaluate"):
            self._write_json(404, {"error": "not found"})
            return
        provided = str(self.headers.get("X-Airlock-Token") or "")
        if not hmac.compare_digest(provided, broker.token):
            broker.stats["blocked"] += 1
            self._write_json(401, {"error": "missing or invalid X-Airlock-Token"})
            return
        payload = self._read_json_dict()
        if payload is None:
            self._write_json(400, {"error": "invalid JSON object payload or Content-Length"})
            return
        try:
            code, out = (
                broker.handle_ifc_payload(payload)
                if self.path == "/ifc/evaluate"
                else broker.handle_proxy_payload(payload)
            )
        except BrokerPolicyError as exc:
            broker.stats["blocked"] += 1
            self._write_json(403, {"error": str(exc)})
            return
        except TimeoutError as exc:
            self._write_json(504, {"error": f"Upstream timeout: {exc}"})
            return
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            self._write_json(502, {"error": f"Upstream transport error: {exc}"})
            return
        self._write_json(code, out)


class _BrokerHTTPServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer carrying a reference to its owning `CredentialBroker`."""

    def __init__(self, server_address: tuple[str, int], broker: CredentialBroker) -> None:
        self.broker = broker
        super().__init__(server_address, _BrokerRequestHandler)


class CredentialBroker:
    """Thread-backed localhost HTTP broker enforcing 256-bit token auth, secret injection & host-side IFC."""

    def __init__(
        self,
        bindings: Mapping[str, SecretBinding],
        *,
        transport: TransportFn | None = None,
        allow_http: bool = False,
        ifc_db: Path | None = None,
    ) -> None:
        self.bindings = dict(bindings)
        self.allow_http = allow_http
        self.ifc_db = ifc_db
        self.token = secrets.token_hex(32)
        self._transport = transport or _default_http_transport
        self.stats: dict[str, int] = {"allowed": 0, "blocked": 0, "redacted": 0, "ifc_checks": 0}
        self._server: _BrokerHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        """Return the ephemeral localhost TCP port bound by the running broker."""
        if self._server is None:
            raise RuntimeError("CredentialBroker is not running")
        return int(self._server.server_address[1])

    def handle_ifc_payload(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Evaluate one prospective IFC check outside the sandbox against host SQLite state."""
        from agent_os import ifc_store

        session_id = str(payload.get("session_id") or "").strip() or "default"
        workspace = str(payload.get("workspace") or "").strip() or "."
        tool_name = str(payload.get("tool_name") or "").strip()
        args = payload.get("args") if isinstance(payload.get("args"), dict) else {}
        decision = ifc_store.evaluate_prospective(session_id, workspace, tool_name, args, db_path=self.ifc_db)
        self.stats["ifc_checks"] += 1
        return 200, {
            "allowed": decision.allowed,
            "reason": decision.reason,
            "has_private_data": decision.has_private_data,
            "has_untrusted_input": decision.has_untrusted_input,
            "has_external_egress": decision.has_external_egress,
        }

    def handle_proxy_payload(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Process one authenticated `/proxy` request payload and return `(http_status, json_body)`."""
        method, url, headers, body = _prepare_outbound_request(payload, self.bindings, allow_http=self.allow_http)
        status, resp_headers, raw_body = self._transport(method, url, headers, body)
        clean_body, body_hits = _scrub_secrets(raw_body.decode("utf-8", errors="replace"), self.bindings)
        clean_hdrs: dict[str, str] = {}
        hdr_hits = 0
        for hk, hv in resp_headers.items():
            scrubbed, h_cnt = _scrub_secrets(str(hv), self.bindings)
            clean_hdrs[str(hk)] = scrubbed
            hdr_hits += h_cnt
        self.stats["allowed"] += 1
        self.stats["redacted"] += body_hits + hdr_hits
        return status, {"status": status, "headers": clean_hdrs, "body": clean_body}

    def start(self) -> CredentialBroker:
        """Start the localhost-only HTTP credential broker thread."""
        self._server = _BrokerHTTPServer(("127.0.0.1", 0), self)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        """Shut down the broker server and thread cleanly."""
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> CredentialBroker:
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def query_broker_ifc(
    ifc_url: str, token: str, request_payload: Mapping[str, Any], *, timeout: float = 3.0,
) -> tuple[bool, str]:
    """Query the host-side Airlock broker `/ifc/evaluate` endpoint from inside a sandboxed hook."""
    parsed = urllib.parse.urlparse(ifc_url)
    host = parsed.hostname or ""
    if parsed.scheme != "http" or host not in ("127.0.0.1", "localhost"):
        raise BrokerPolicyError("Blocked: Airlock IFC broker URL must target localhost.")
    port = parsed.port or 80
    body = json.dumps(dict(request_payload)).encode("utf-8")
    conn = http.client.HTTPConnection(host, port=port, timeout=timeout)
    try:
        conn.request(
            "POST",
            parsed.path or "/ifc/evaluate",
            body=body,
            headers={"Content-Type": "application/json", "X-Airlock-Token": token},
        )
        resp = conn.getresponse()
        raw = resp.read(MAX_BROKER_BODY)
        if resp.status != 200:
            raise BrokerPolicyError(f"Blocked: Airlock IFC broker returned HTTP {resp.status}.")
        data: Any = None
        with contextlib.suppress(ValueError, UnicodeDecodeError):
            data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise BrokerPolicyError("Blocked: Airlock IFC broker returned invalid JSON payload.")
        return bool(data.get("allowed", False)), str(data.get("reason") or "")
    finally:
        conn.close()
