#!/usr/bin/env python3
"""Tests for Slice 1D: Agent OS `patterns audit-fp` Tricorder pruning and prose retirement."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from agent_os import pattern_buffer


class TestPatternBufferAuditFp(unittest.TestCase):
    """Verify `agent-os patterns audit-fp` surfaces noisy rules, stale entries, and retires superseded prose."""

    def test_audit_fp_reports_stale_superseded_and_repo_guard_noisy_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            buf_path = repo / ".agents" / "pattern-buffer.md"
            buf_path.parent.mkdir(parents=True)
            entries = [
                pattern_buffer.BufferEntry(
                    entry_id="stale-nit", status="open", severity="low", count=1,
                    pattern="Old one-off formatting nit", examples=[], constraint="", last_seen="2025-01-01",
                ),
                pattern_buffer.BufferEntry(
                    entry_id="shell-true", status="resolved", severity="high", count=3,
                    pattern="Avoid subprocess shell=True", examples=["app.py:4"],
                    constraint="Linter/AST: repo-guard/security/shell-true", last_seen="2026-12-01",
                ),
                pattern_buffer.BufferEntry(
                    entry_id="active-pattern", status="open", severity="medium", count=2,
                    pattern="Check pagination bounds", examples=[], constraint="", last_seen="2026-12-20",
                ),
            ]
            pattern_buffer.write_buffer(buf_path, entries)

            gov_path = repo / ".repo-guard" / "rule-governance.json"
            gov_path.parent.mkdir(parents=True)
            gov_path.write_text(json.dumps({
                "version": 1,
                "rules": {
                    "repo-guard/quality/style-nit": {
                        "status": "demoted", "effective_fp_rate": 0.25, "dismissed": 3, "total_seen": 12,
                    },
                },
            }), encoding="utf-8")

            out = io.StringIO()
            with redirect_stdout(out):
                rc = pattern_buffer.main([
                    "audit-fp", "--file", str(buf_path), "--repo", str(repo), "--stale-days", "90", "--json",
                ])
            self.assertEqual(rc, 0)
            rep = json.loads(out.getvalue())
            self.assertEqual([e["id"] for e in rep["stale_entries"]], ["stale-nit"])
            self.assertEqual([e["id"] for e in rep["superseded_prose"]], ["shell-true"])
            self.assertEqual(len(rep["noisy_rules"]), 1)
            self.assertEqual(rep["noisy_rules"][0]["rule_id"], "repo-guard/quality/style-nit")

            # Passing --retire transitions superseded prose entries to `retired`.
            out2 = io.StringIO()
            with redirect_stdout(out2):
                rc2 = pattern_buffer.main([
                    "audit-fp", "--file", str(buf_path), "--repo", str(repo), "--retire", "--json",
                ])
            self.assertEqual(rc2, 0)
            updated = {e.entry_id: e for e in pattern_buffer.parse_buffer(buf_path)}
            self.assertEqual(updated["shell-true"].status, "retired")
            self.assertEqual(updated["active-pattern"].status, "open")


if __name__ == "__main__":
    unittest.main()
