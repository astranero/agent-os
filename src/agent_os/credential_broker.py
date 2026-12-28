#!/usr/bin/env python3
"""Localhost-only 256-bit authenticated Credential Broker for Agent OS Airlock.

Runs strictly outside the sandboxed child process on `127.0.0.1:<ephemeral_port>`:
  - Requires a per-session 256-bit bearer token (`X-Airlock-Token`) checked via `hmac.compare_digest`.
  - Substitutes opaque placeholders (`__AIRLOCK_SECRET_*__`) with real secret material
    ONLY when the outbound destination host is explicitly allowlisted for that binding.
  - Rejects unauthorized hosts with HTTP 403 (`Blocked credential exfiltration`).
  - Scrubs any echoed real secret values from upstream responses before returning them.
"""

from __future__ import annotations

import hmac
import http.server
import json
import secrets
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


class BrokerPolicyError(PermissionError):
    """Raised when an outbound request violates URL scheme or host-allowlist policy."""


def _default_http_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes,
) -> tuple[int, dict[str, str], bytes]:
    """Perform an outbound HTTPS/HTTP request via an opener restricted strictly to HTTP(S)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise BrokerPolicyError("Unsupported outbound URL scheme")
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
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


def _prepare_outbound_request(
    payload: dict[str, Any],
    bindings: Mapping[str, SecretBinding],
) -> tuple[str, str, dict[str, str], bytes]:
    """Validate URL scheme and substitute placeholders strictly for allowlisted hosts."""
    method = str(payload.get("method") or "GET").upper()
    raw_url = str(payload.get("url") or "").strip()
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise BrokerPolicyError("Invalid or unsupported outbound URL scheme")
    host = parsed.hostname.lower()

    url = _substitute_placeholders(raw_url, host, bindings)
    raw_headers = payload.get("headers") if isinstance(payload.get("headers"), dict) else {}
    headers = {str(k): _substitute_placeholders(str(v), host, bindings) for k, v in raw_headers.items()}
    body_text = _substitute_placeholders(str(payload.get("body") or ""), host, bindings)
    return method, url, headers, body_text.encode("utf-8")


class _BrokerRequestHandler(http.server.BaseHTTPRequestHandler):
    """Top-level HTTP handler bound to a `CredentialBroker` instance on `server.broker`."""

    def log_message(self, _fmt: str, *_args: object) -> None:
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
    ) -> None:
        self.bindings = dict(bindings)
        self.token = secrets.token_hex(32)
        self._transport = transport or _default_http_transport
        self.stats: dict[str, int] = {"allowed": 0, "blocked": 0, "redacted": 0}
        self._server: _BrokerHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("CredentialBroker is not running")
        return int(self._server.server_address[1])

    def handle_proxy_payload(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Process one authenticated `/proxy` request payload and return `(http_status, json_body)`."""
        method, url, headers, body = _prepare_outbound_request(payload, self.bindings)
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
