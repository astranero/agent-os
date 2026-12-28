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

import hmac
import http.server
import ipaddress
import json
import secrets
import socket
import ssl
import threading
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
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


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP 3xx redirects so secrets cannot be bounced to an unallowlisted host."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> Any:
        """Reject any HTTP 3xx redirect attempt."""
        raise BrokerPolicyError("Blocked outbound HTTP redirect inside credential broker")


def _assert_public_host(host: str, port: int) -> None:
    """Resolve `host` and reject loopback, link-local, private, multicast, or reserved IPs."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise BrokerPolicyError(f"DNS resolution failed for host '{host}': {exc}") from exc
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(raw_ip)
        if getattr(ip_obj, "ipv4_mapped", None) is not None:
            ip_obj = ip_obj.ipv4_mapped
        if not ip_obj.is_global:
            raise BrokerPolicyError(f"Blocked SSRF to non-public address '{ip_obj}' for host '{host}'")


def _default_http_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes,
) -> tuple[int, dict[str, str], bytes]:
    """Perform an outbound HTTPS/HTTP request blocking SSRF and 3xx redirects."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise BrokerPolicyError("Unsupported outbound URL scheme")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise BrokerPolicyError("URL userinfo is forbidden in credential broker")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    _assert_public_host(parsed.hostname.lower(), port)

    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener.add_handler(_NoRedirectHandler())
    req = urllib.request.Request(url, data=body or None, headers=headers, method=method.upper())
    with opener.open(req, timeout=15.0) as resp:
        raw = resp.read(MAX_BROKER_BODY + 1)[:MAX_BROKER_BODY]
        return int(resp.status), dict(resp.headers.items()), raw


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
        length = min(int(self.headers.get("Content-Length") or 0), MAX_BROKER_BODY)
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return payload if isinstance(payload, dict) else None

    def do_POST(self) -> None:
        """Authenticate and proxy one `/proxy` JSON request."""
        broker: CredentialBroker = self.server.broker  # type: ignore[attr-defined]
        if self.path != "/proxy":
            self._write_json(404, {"error": "not found"})
            return
        provided = str(self.headers.get("X-Airlock-Token") or "")
        if not hmac.compare_digest(provided, broker.token):
            broker.stats["blocked"] += 1
            self._write_json(401, {"error": "missing or invalid X-Airlock-Token"})
            return
        payload = self._read_json_dict()
        if payload is None:
            self._write_json(400, {"error": "invalid JSON object payload"})
            return
        try:
            code, out = broker.handle_proxy_payload(payload)
        except BrokerPolicyError as exc:
            broker.stats["blocked"] += 1
            self._write_json(403, {"error": str(exc)})
            return
        self._write_json(code, out)


class _BrokerHTTPServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer carrying a reference to its owning `CredentialBroker`."""

    def __init__(self, server_address: tuple[str, int], broker: CredentialBroker) -> None:
        self.broker = broker
        super().__init__(server_address, _BrokerRequestHandler)


class CredentialBroker:
    """Thread-backed localhost HTTP broker enforcing 256-bit token auth & host-bound secret injection."""

    def __init__(
        self,
        bindings: Mapping[str, SecretBinding],
        *,
        transport: TransportFn | None = None,
        allow_http: bool = False,
    ) -> None:
        self.bindings = dict(bindings)
        self.allow_http = allow_http
        self.token = secrets.token_hex(32)
        self._transport = transport or _default_http_transport
        self.stats: dict[str, int] = {"allowed": 0, "blocked": 0, "redacted": 0}
        self._server: _BrokerHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        """Return the ephemeral localhost TCP port bound by the running broker."""
        if self._server is None:
            raise RuntimeError("CredentialBroker is not running")
        return int(self._server.server_address[1])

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
