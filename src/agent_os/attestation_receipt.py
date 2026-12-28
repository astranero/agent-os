#!/usr/bin/env python3
"""Offline-verifiable DSSE / in-toto v1 / SLSA v1.2 Verification Receipts for Agent OS.

Emits canonical in-toto v1 Statements carrying SLSA v1.2 build/verification provenance
wrapped in DSSE PAE envelopes signed via ECDSA P-256 (`openssl`), HMAC-SHA256, or
optional CNCF `witness` CLI delegation, plus starter Rego Merge-Queue policies.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PROVENANCE_V12 = "https://slsa.dev/provenance/v1.2"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
AGENT_OS_BUILD_TYPE = "https://agent-os.dev/attestations/verification-receipt/v1"


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute canonical DSSE Pre-Authentication Encoding (`DSSEv1 ...`)."""
    pt_bytes = payload_type.encode("utf-8")
    return b" ".join((
        b"DSSEv1",
        str(len(pt_bytes)).encode("ascii"),
        pt_bytes,
        str(len(payload)).encode("ascii"),
        payload,
    ))


def _canonical_json(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _git_head_commit(root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(root), capture_output=True, text=True, timeout=5, check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def build_intoto_statement(
    report: dict[str, Any],
    *,
    subject_name: str = "",
    git_commit: str = "",
    jittest: dict[str, Any] | None = None,
    airlock_session: str = "",
) -> dict[str, Any]:
    """Wrap an Agent OS verification report into an in-toto v1 / SLSA v1.2 Statement."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report_bytes = _canonical_json(report)
    report_sha = hashlib.sha256(report_bytes).hexdigest()
    subj_name = subject_name or Path(str(report.get("root") or "workspace")).name
    digest: dict[str, str] = {"sha256": report_sha}
    if git_commit:
        digest["gitCommit"] = git_commit
    return {
        "_type": INTOTO_STATEMENT_TYPE,
        "subject": [{"name": subj_name, "digest": digest}],
        "predicateType": SLSA_PROVENANCE_V12,
        "predicate": {
            "buildDefinition": {
                "buildType": AGENT_OS_BUILD_TYPE,
                "externalParameters": {
                    "repository": subj_name,
                    "gitCommit": git_commit,
                    "airlockSession": airlock_session,
                },
                "resolvedDependencies": [],
            },
            "runDetails": {
                "builder": {"id": "https://agent-os.dev/verify-harness/v1"},
                "metadata": {"finishedOn": now, "reportSha256": report_sha},
            },
            "agentOsVerification": {
                "overall_status": str(report.get("overall_status") or "FAIL"),
                "checks": report.get("checks") or [],
                "tests": report.get("tests") or {},
                "diff_audit": report.get("diff_audit") or {},
                "jittest": jittest,
                "unverified_surface": report.get("unverified_surface") or [],
            },
        },
    }


def generate_ecdsa_keypair(out_dir: Path | str) -> tuple[Path, Path]:
    """Generate a local ECDSA P-256 private/public PEM keypair using system `openssl`."""
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("`openssl` binary is required for ECDSA P-256 key generation")
    dest = Path(out_dir).expanduser().resolve()
    dest.mkdir(parents=True, exist_ok=True)
    priv = dest / "agent-os-receipt-private.pem"
    pub = dest / "agent-os-receipt-public.pem"
    fd = os.open(str(priv), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)
    subprocess.run([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)], check=True, capture_output=True)
    os.chmod(priv, 0o600)
    subprocess.run([openssl, "ec", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    return priv, pub


def sign_dsse_ecdsa(statement: dict[str, Any], private_key_path: Path | str, *, keyid: str = "ecdsa-p256") -> dict[str, Any]:
    """Sign an in-toto Statement into a DSSE envelope using ECDSA P-256 SHA-256."""
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("`openssl` binary is required for ECDSA DSSE signing")
    payload = _canonical_json(statement)
    pae = dsse_pae(DSSE_PAYLOAD_TYPE, payload)
    with tempfile.TemporaryDirectory(prefix="ao-dsse-") as tmp:
        pae_path = Path(tmp) / "pae.bin"
        sig_path = Path(tmp) / "sig.bin"
        pae_path.write_bytes(pae)
        subprocess.run(
            [openssl, "dgst", "-sha256", "-sign", str(Path(private_key_path).resolve()), "-out", str(sig_path), str(pae_path)],
            check=True, capture_output=True,
        )
        sig_b64 = base64.b64encode(sig_path.read_bytes()).decode("ascii")
    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": keyid, "alg": "ecdsa-p256-sha256", "sig": sig_b64}],
    }


def sign_dsse_hmac(statement: dict[str, Any], secret: str, *, keyid: str = "hmac-sha256") -> dict[str, Any]:
    """Sign an in-toto Statement into a DSSE envelope using HMAC-SHA256 over canonical PAE."""
    if not secret or not secret.strip():
        raise ValueError("HMAC signing secret must be non-empty")
    payload = _canonical_json(statement)
    pae = dsse_pae(DSSE_PAYLOAD_TYPE, payload)
    mac = hmac.new(secret.encode("utf-8"), pae, hashlib.sha256).digest()
    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": keyid, "alg": "hmac-sha256", "sig": base64.b64encode(mac).decode("ascii")}],
    }


def _verify_ecdsa_sig(pae: bytes, sig_bytes: bytes, public_key_path: Path) -> bool:
    openssl = shutil.which("openssl")
    if not openssl or not public_key_path.is_file():
        return False
    with tempfile.TemporaryDirectory(prefix="ao-dsse-ver-") as tmp:
        pae_path, sig_path = Path(tmp) / "pae.bin", Path(tmp) / "sig.bin"
        pae_path.write_bytes(pae)
        sig_path.write_bytes(sig_bytes)
        proc = subprocess.run(
            [openssl, "dgst", "-sha256", "-verify", str(public_key_path.resolve()), "-signature", str(sig_path), str(pae_path)],
            capture_output=True, text=True, check=False,
        )
        return proc.returncode == 0


def _verify_single_signature(
    pae: bytes, sig_entry: dict[str, Any], public_key_path: Path | None, hmac_secret: str | None,
) -> dict[str, Any]:
    try:
        sig_bytes = base64.b64decode(str(sig_entry.get("sig") or ""), validate=True)
    except ValueError:
        return {"ok": False, "alg": "invalid_base64"}
    alg = str(sig_entry.get("alg") or "")
    if public_key_path is not None:
        if alg != "ecdsa-p256-sha256":
            return {"ok": False, "alg": alg or "missing_alg"}
        return {"ok": _verify_ecdsa_sig(pae, sig_bytes, public_key_path), "alg": "ecdsa-p256-sha256"}
    if hmac_secret:
        if alg != "hmac-sha256":
            return {"ok": False, "alg": alg or "missing_alg"}
        expected = hmac.new(hmac_secret.encode("utf-8"), pae, hashlib.sha256).digest()
        return {"ok": hmac.compare_digest(sig_bytes, expected), "alg": "hmac-sha256"}
    return {"ok": False, "alg": alg or "no_verifier_key"}


def _check_subject_binding(
    statement: dict[str, Any], expected_subject: str, expected_commit: str,
) -> str | None:
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or not subjects or not isinstance(subjects[0], dict):
        return "Missing or invalid in-toto subject list"
    subj = subjects[0]
    digest = subj.get("digest") if isinstance(subj.get("digest"), dict) else {}
    if expected_subject and str(subj.get("name") or "") != expected_subject:
        return f"Receipt subject '{subj.get('name')}' does not match expected '{expected_subject}'"
    if expected_commit and str(digest.get("gitCommit") or "") != expected_commit:
        return f"Receipt gitCommit '{digest.get('gitCommit')}' does not match expected '{expected_commit}'"
    return None


def _evaluate_receipt_policy(
    statement: dict[str, Any], *, expected_subject: str = "", expected_commit: str = "",
) -> dict[str, Any]:
    if statement.get("_type") != INTOTO_STATEMENT_TYPE:
        return {"ok": False, "overall": "UNKNOWN", "reason": "Invalid in-toto statement _type"}
    if statement.get("predicateType") != SLSA_PROVENANCE_V12:
        return {"ok": False, "overall": "UNKNOWN", "reason": "Unexpected SLSA predicateType"}
    subj_err = _check_subject_binding(statement, expected_subject, expected_commit)
    if subj_err:
        return {"ok": False, "overall": "FAIL", "reason": subj_err}
    ver_block = (statement.get("predicate") or {}).get("agentOsVerification") or {}
    overall = str(ver_block.get("overall_status") or "FAIL")
    hazards = list(((ver_block.get("diff_audit") or {}).get("hazards")) or [])
    jit = ver_block.get("jittest")
    if overall != "PASS":
        return {"ok": False, "overall": overall, "reason": f"Verification receipt overall_status is {overall} (expected PASS)"}
    if hazards:
        return {"ok": False, "overall": overall, "reason": f"Receipt contains {len(hazards)} blocking diff hazard(s)"}
    if isinstance(jit, dict) and not bool(jit.get("passed", False)):
        return {"ok": False, "overall": overall, "reason": "Receipt embedded JiTTest mutation gate failed"}
    return {"ok": True, "overall": overall, "reason": "ok"}


def _decode_envelope_payload(envelope: dict[str, Any]) -> dict[str, Any] | None:
    ptype = str(envelope.get("payloadType") or "")
    raw_b64 = str(envelope.get("payload") or "")
    if ptype != DSSE_PAYLOAD_TYPE or not raw_b64:
        return None
    try:
        payload = base64.b64decode(raw_b64, validate=True)
        stmt = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return {"ptype": ptype, "payload": payload, "stmt": stmt} if isinstance(stmt, dict) else None


def verify_dsse_receipt(
    envelope: dict[str, Any],
    *,
    public_key_path: Path | str | None = None,
    hmac_secret: str | None = None,
    enforce_policy: bool = True,
    expected_subject: str = "",
    expected_commit: str = "",
) -> dict[str, Any]:
    """Offline-verify a DSSE in-toto/SLSA v1.2 Verification Receipt envelope."""
    decoded = _decode_envelope_payload(envelope)
    if decoded is None:
        return {"verified": False, "crypto_verified": False, "algorithm": "", "overall_status": "INVALID", "reason": "Malformed DSSE envelope"}
    sigs = envelope.get("signatures") if isinstance(envelope.get("signatures"), list) else []
    pae = dsse_pae(decoded["ptype"], decoded["payload"])
    pub_path = Path(public_key_path) if public_key_path is not None else None
    eff_hmac = None if pub_path is not None else (hmac_secret if hmac_secret else None)
    crypto_ok, used_alg = False, ""
    for entry in sigs:
        if isinstance(entry, dict):
            chk = _verify_single_signature(pae, entry, pub_path, eff_hmac)
            used_alg = str(chk["alg"])
            if chk["ok"]:
                crypto_ok = True
                break
    pol = _evaluate_receipt_policy(decoded["stmt"], expected_subject=expected_subject, expected_commit=expected_commit)
    if not crypto_ok:
        return {"verified": False, "crypto_verified": False, "algorithm": used_alg, "overall_status": pol["overall"], "reason": "DSSE signature verification failed"}
    verified = bool(pol["ok"]) if enforce_policy else True
    return {
        "verified": verified,
        "crypto_verified": True,
        "policy_passed": bool(pol["ok"]),
        "algorithm": used_alg,
        "overall_status": pol["overall"],
        "witness_available": bool(shutil.which("witness")),
        "reason": "ok" if verified else str(pol["reason"]),
        "statement": decoded["stmt"],
    }


def render_starter_rego_policy() -> str:
    """Return a starter OPA v1.0+ / Witness Rego policy for receipt-backed Merge Queues."""
    return (
        "package agent_os.receipt\n\n"
        "import rego.v1\n\n"
        "default allow := false\n\n"
        "jittest_ok if { not input.predicate.agentOsVerification.jittest }\n"
        "jittest_ok if { input.predicate.agentOsVerification.jittest.passed == true }\n\n"
        "allow if {\n"
        f'    input._type == "{INTOTO_STATEMENT_TYPE}"\n'
        f'    input.predicateType == "{SLSA_PROVENANCE_V12}"\n'
        '    input.subject[0].digest.gitCommit != ""\n'
        '    input.predicate.agentOsVerification.overall_status == "PASS"\n'
        "    count(input.predicate.agentOsVerification.diff_audit.hazards) == 0\n"
        "    jittest_ok\n"
        "}\n"
    )


def _sign_attestation_envelope(stmt: dict[str, Any], key_path: Path | None) -> dict[str, Any]:
    if key_path is not None:
        if not key_path.is_file():
            raise FileNotFoundError(f"Signing key file not found: {key_path}")
        return sign_dsse_ecdsa(stmt, key_path)
    hmac_key = os.environ.get("AGENT_OS_RECEIPT_KEY", "")
    if hmac_key:
        return sign_dsse_hmac(stmt, hmac_key)
    raise RuntimeError("Provide `--key <private.pem>` or set `AGENT_OS_RECEIPT_KEY` to sign receipt")


def _cmd_attest(opts: argparse.Namespace) -> int:
    from agent_os import jittest_gate, verify_harness

    root = opts.root.resolve()
    if opts.generate_key is not None:
        priv, pub = generate_ecdsa_keypair(opts.generate_key)
        print(json.dumps({"private_key": str(priv), "public_key": str(pub)}, indent=2))
        return 0
    if opts.emit_rego is not None:
        opts.emit_rego.parent.mkdir(parents=True, exist_ok=True)
        opts.emit_rego.write_text(render_starter_rego_policy(), encoding="utf-8")
    report = verify_harness.build_verification_report(root, no_repo_guard=opts.no_repo_guard)
    jit = jittest_gate.run_jittest_gate(root) if opts.jittest else None
    stmt = build_intoto_statement(
        report,
        subject_name=root.name,
        git_commit=_git_head_commit(root),
        jittest=jit,
        airlock_session=os.environ.get("AGENT_OS_AIRLOCK_SESSION", ""),
    )
    try:
        envelope = _sign_attestation_envelope(stmt, opts.key)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if opts.output is not None:
        opts.output.parent.mkdir(parents=True, exist_ok=True)
        opts.output.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    if opts.as_json:
        print(json.dumps(envelope, indent=2))
    else:
        print(f"Signed DSSE SLSA v1.2 receipt ({report['overall_status']}) -> {opts.output or 'stdout'}")
    jit_ok = True if jit is None else bool(jit.get("passed"))
    return 0 if (report["overall_status"] == "PASS" and jit_ok) else 1


def main_attest(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os attest`."""
    p = argparse.ArgumentParser(prog="agent-os attest", description="Emit signed DSSE/in-toto/SLSA v1.2 Verification Receipt")
    p.add_argument("--root", type=Path, default=Path("."))
    p.add_argument("--output", "-o", type=Path, default=None)
    p.add_argument("--key", type=Path, default=None, help="ECDSA P-256 private key PEM path")
    p.add_argument("--generate-key", type=Path, default=None, help="Generate ECDSA keypair into DIR")
    p.add_argument("--emit-rego", type=Path, default=None, help="Write starter Rego Merge-Queue policy")
    p.add_argument("--jittest", action="store_true", help="Include ACH JiTTest mutation gate result")
    p.add_argument("--no-repo-guard", action="store_true")
    p.add_argument("--json", action="store_true", dest="as_json")
    return _cmd_attest(p.parse_args(list(arguments) if arguments is not None else None))


def main_verify_receipt(arguments: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-os verify-receipt`."""
    p = argparse.ArgumentParser(prog="agent-os verify-receipt", description="Offline-verify a DSSE SLSA v1.2 receipt")
    p.add_argument("receipt", type=Path, help="Path to DSSE envelope JSON")
    p.add_argument("--public-key", type=Path, default=None, help="ECDSA P-256 public key PEM path")
    p.add_argument("--expected-subject", default="", help="Require receipt subject name to match")
    p.add_argument("--expected-commit", default="", help="Require receipt gitCommit digest to match")
    p.add_argument("--json", action="store_true", dest="as_json")
    opts = p.parse_args(list(arguments) if arguments is not None else None)
    env_hmac = None if opts.public_key is not None else (os.environ.get("AGENT_OS_RECEIPT_KEY") or None)
    if opts.public_key is None and not env_hmac:
        print("ERROR: provide --public-key <pub.pem> or set AGENT_OS_RECEIPT_KEY", file=sys.stderr)
        return 2
    try:
        envelope = json.loads(opts.receipt.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed to read receipt '{opts.receipt}': {exc}", file=sys.stderr)
        return 2
    if not isinstance(envelope, dict):
        print("ERROR: receipt JSON must be an object", file=sys.stderr)
        return 2
    res = verify_dsse_receipt(
        envelope,
        public_key_path=opts.public_key,
        hmac_secret=env_hmac,
        expected_subject=opts.expected_subject,
        expected_commit=opts.expected_commit,
    )
    if opts.as_json:
        print(json.dumps({k: v for k, v in res.items() if k != "statement"}, indent=2))
    else:
        print(f"Receipt verification: {'VERIFIED' if res['verified'] else 'FAILED'} ({res['reason']})")
    return 0 if res["verified"] else 1
