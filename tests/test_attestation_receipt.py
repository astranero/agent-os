#!/usr/bin/env python3
"""Behavioral tests for Phase 4A: Offline-Verifiable DSSE / in-toto / SLSA v1.2 Verification Receipts."""
from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


class TestAttestationReceipt(unittest.TestCase):
    """Verify DSSE PAE signing, in-toto v1 / SLSA v1.2 statements, tamper rejection & Rego policy."""

    def test_dsse_pae_canonical_format(self) -> None:
        from agent_os import attestation_receipt as ar

        pae = ar.dsse_pae("application/vnd.in-toto+json", b'{"ok":true}')
        self.assertEqual(pae, b'DSSEv1 28 application/vnd.in-toto+json 11 {"ok":true}')

    def test_ecdsa_p256_sign_verify_and_tamper_rejection(self) -> None:
        from agent_os import attestation_receipt as ar

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            priv, pub = ar.generate_ecdsa_keypair(root / "keys")
            self.assertTrue(priv.is_file() and pub.is_file())

            report = {
                "root": root.as_posix(),
                "overall_status": "PASS",
                "checks": [{"name": "unittest", "status": "PASS", "duration_ms": 12, "summary": "ok"}],
                "tests": {"total": 10, "passed": 10, "failed": 0, "errors": 0, "skipped": 0},
                "diff_audit": {"available": True, "hazards": [], "net_loc": 20, "code_files_changed": 1},
                "unverified_surface": ["Remote CI"],
            }
            stmt = ar.build_intoto_statement(report, subject_name="demo-repo", git_commit="abc1234")
            self.assertEqual(stmt["_type"], "https://in-toto.io/Statement/v1")
            self.assertEqual(stmt["predicateType"], "https://slsa.dev/provenance/v1.2")

            env = ar.sign_dsse_ecdsa(stmt, priv, keyid="local-dev-p256")
            self.assertEqual(env["payloadType"], "application/vnd.in-toto+json")
            self.assertEqual(len(env["signatures"]), 1)

            ver = ar.verify_dsse_receipt(env, public_key_path=pub)
            self.assertTrue(ver["verified"], f"Expected valid ECDSA DSSE verification: {ver}")
            self.assertEqual(ver["overall_status"], "PASS")
            self.assertEqual(ver["algorithm"], "ecdsa-p256-sha256")

            # Tampering with payload MUST fail cryptographic verification
            tampered = dict(env)
            raw_stmt = json.loads(base64.b64decode(env["payload"]).decode("utf-8"))
            raw_stmt["predicate"]["agentOsVerification"]["overall_status"] = "FAIL"
            tampered["payload"] = base64.b64encode(json.dumps(raw_stmt).encode("utf-8")).decode("ascii")
            bad = ar.verify_dsse_receipt(tampered, public_key_path=pub)
            self.assertFalse(bad["verified"])
            self.assertIn("signature", bad["reason"].lower())

    def test_hmac_receipt_sign_verify_and_policy_gate_rejects_failed_report(self) -> None:
        from agent_os import attestation_receipt as ar

        failing_report = {
            "root": "/tmp/demo",
            "overall_status": "FAIL",
            "checks": [{"name": "unittest", "status": "FAIL", "duration_ms": 5, "summary": "1 failed"}],
            "tests": {"total": 2, "passed": 1, "failed": 1, "errors": 0, "skipped": 0},
            "diff_audit": {"available": True, "hazards": ["assert True detected"], "net_loc": 5, "code_files_changed": 1},
            "unverified_surface": [],
        }
        stmt = ar.build_intoto_statement(failing_report, subject_name="demo", git_commit="deadbeef")
        secret = "test-ci-signing-key-not-a-prod-secret"
        env = ar.sign_dsse_hmac(stmt, secret, keyid="ci-hmac")

        # Crypto valid, but policy gate MUST reject because overall_status == FAIL
        ver = ar.verify_dsse_receipt(env, hmac_secret=secret, enforce_policy=True)
        self.assertTrue(ver["crypto_verified"])
        self.assertFalse(ver["verified"])
        self.assertIn("FAIL", ver["reason"])

        # Wrong secret MUST fail crypto_verified
        wrong = ar.verify_dsse_receipt(env, hmac_secret="wrong-key", enforce_policy=True)
        self.assertFalse(wrong["crypto_verified"])
        self.assertFalse(wrong["verified"])

    def test_starter_rego_policy_contains_slsa_v12_and_pass_checks(self) -> None:
        from agent_os import attestation_receipt as ar

        rego = ar.render_starter_rego_policy()
        self.assertIn("package agent_os.receipt", rego)
        self.assertIn("https://slsa.dev/provenance/v1.2", rego)
        self.assertIn("overall_status", rego)


if __name__ == "__main__":
    unittest.main()
