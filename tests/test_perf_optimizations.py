"""Behavioral & edge-case tests for performance optimizations across agent-os."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import (  # noqa: E402
    _telemetry_index,
    _yaml_fast,
    catalog_extract,
    catalog_query,
    context_fit,
    repo_guard_gates,
    service_build_prep,
    telemetry,
    telemetry_cli,
    telemetry_ingest,
)


def _make_multi_service_repo(root: Path, count: int = 4) -> None:
    (root / "shared").mkdir(parents=True, exist_ok=True)
    (root / "shared" / "types.yaml").write_text(
        "components:\n  schemas:\n    Item:\n      type: object\n      required: [id]\n"
        "      properties:\n        id: {type: string}\n        name: {type: string}\n",
        encoding="utf-8",
    )
    targets = "\n".join(f"    - ./services/svc-{i}/catalog-info.yaml" for i in range(count))
    (root / "catalog-info.yaml").write_text(
        "apiVersion: backstage.io/v1alpha1\nkind: System\nmetadata:\n  name: demo\nspec:\n  owner: team\n---\n"
        f"apiVersion: backstage.io/v1alpha1\nkind: Location\nmetadata:\n  name: locs\nspec:\n  targets:\n{targets}\n",
        encoding="utf-8",
    )
    for i in range(count):
        sdir = root / "services" / f"svc-{i}"
        (sdir / "contracts").mkdir(parents=True, exist_ok=True)
        (sdir / "src").mkdir(parents=True, exist_ok=True)
        consumes = f"  consumesApis: [api-{i - 1}]\n" if i > 0 else ""
        (sdir / "catalog-info.yaml").write_text(
            f"apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata:\n  name: svc-{i}\n"
            f"spec:\n  type: service\n  lifecycle: production\n  owner: team\n  system: demo\n"
            f"  providesApis: [api-{i}]\n{consumes}---\n"
            f"apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata:\n  name: api-{i}\n"
            f"spec:\n  type: openapi\n  lifecycle: production\n  owner: team\n  system: demo\n"
            f"  definition:\n    $text: ./contracts/openapi.yaml\n",
            encoding="utf-8",
        )
        (sdir / "contracts" / "openapi.yaml").write_text(
            f"openapi: 3.1.0\ninfo:\n  title: svc-{i}\n  version: 1.0.0\npaths:\n"
            f"  /items/{i}:\n    get:\n      operationId: getItem{i}\n      summary: Fetch item {i}\n"
            "      responses:\n        '200':\n          description: ok\n          content:\n"
            "            application/json:\n              schema:\n"
            "                $ref: '../../../shared/types.yaml#/components/schemas/Item'\n",
            encoding="utf-8",
        )
        (sdir / "README.md").write_text(f"# svc-{i}\nHandles item {i}.\n", encoding="utf-8")
        (sdir / "src" / "app.py").write_text(f"def handle_{i}():\n    return {i}\n", encoding="utf-8")


def _make_otlp_line(trace_id: str, span_id: str, name: str, start_ns: int, card_id: str = "") -> str:
    attrs = [{"key": "agent_os.card_id", "value": {"stringValue": card_id}}] if card_id else []
    payload = {
        "resourceSpans": [{
            "resource": {"attributes": []},
            "scopeSpans": [{
                "scope": {"name": "agent_os"},
                "spans": [{
                    "traceId": trace_id,
                    "spanId": span_id,
                    "name": name,
                    "startTimeUnixNano": str(start_ns),
                    "endTimeUnixNano": str(start_ns + 1_000_000),
                    "attributes": attrs,
                    "status": {"code": 1},
                }],
            }],
        }]
    }
    return json.dumps(payload) + "\n"


class TestYamlFast(unittest.TestCase):
    def test_single_and_multi_doc_parity_and_errors(self) -> None:
        raw = "a: 1\nb:\n  - x\n  - y\n"
        self.assertEqual(_yaml_fast.load_single(raw), yaml.safe_load(raw))
        self.assertIsNone(_yaml_fast.load_single(""))
        multi = "kind: A\n---\nkind: B\n"
        self.assertEqual(_yaml_fast.load_all(multi), list(yaml.safe_load_all(multi)))
        with self.assertRaises(yaml.YAMLError):
            _yaml_fast.load_single("bad: [unclosed")

    def test_compose_and_load_preserves_doc_and_line_marks(self) -> None:
        text = "openapi: 3.1.0\ninfo:\n  title: Demo\npaths:\n  /ping:\n    get:\n      operationId: ping\n"
        doc, node = _yaml_fast.compose_and_load(text)
        self.assertEqual(doc, yaml.safe_load(text))
        ref_node = yaml.compose(text)
        self.assertIsNotNone(node)
        self.assertIsNotNone(ref_node)
        assert isinstance(node, yaml.MappingNode) and isinstance(ref_node, yaml.MappingNode)
        got_lines = {k.value: k.start_mark.line for k, _ in node.value}
        ref_lines = {k.value: k.start_mark.line for k, _ in ref_node.value}
        self.assertEqual(got_lines, ref_lines)
        self.assertEqual(_yaml_fast.compose_and_load("   \n# comment\n"), (None, None))

    def test_load_file_cached_invalidates_on_same_size_rewrite(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-yaml-") as tmp:
            fp = Path(tmp) / "doc.yaml"
            fp.write_text("value: alpha\n", encoding="utf-8")
            self.assertEqual(_yaml_fast.load_file_cached(fp), {"value": "alpha"})
            fp.write_text("value: bravo\n", encoding="utf-8")
            self.assertEqual(_yaml_fast.load_file_cached(fp), {"value": "bravo"})


class TestScopedQueryAndContextFit(unittest.TestCase):
    def test_scoped_query_matches_full_extraction_exactly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-scope-") as tmp:
            root = Path(tmp)
            _make_multi_service_repo(root, count=4)
            pack_scoped = catalog_query.query_catalog(root, "fetch item 2", service="svc-2")
            full_idx = catalog_extract.extract_search_index(root)
            pack_full = catalog_query.query_catalog(full_idx, "fetch item 2", service="svc-2")
            self.assertEqual(pack_scoped.to_dict(), pack_full.to_dict())
            self.assertGreater(len(pack_scoped.operations), 0)

    def test_scoped_query_unknown_service_reports_gap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-unk-") as tmp:
            root = Path(tmp)
            _make_multi_service_repo(root, count=2)
            pack = catalog_query.query_catalog(root, "fetch item", service="does-not-exist")
            self.assertTrue(any("does-not-exist" in g for g in pack.gaps))

    def test_context_fit_prunes_bloat_handles_cycles_and_utf8_tokens(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-fit-") as tmp:
            root = Path(tmp)
            _make_multi_service_repo(root, count=1)
            sdir = root / "services" / "svc-0"
            (sdir / "node_modules" / "pkg").mkdir(parents=True)
            (sdir / "node_modules" / "pkg" / "huge.js").write_text("x" * 200_000, encoding="utf-8")
            (sdir / ".venv" / "lib").mkdir(parents=True)
            (sdir / ".venv" / "lib" / "huge.py").write_text("y" * 200_000, encoding="utf-8")
            os.symlink(sdir / "src", sdir / "src" / "loop_dir")
            utf8_file = sdir / "src" / "i18n.py"
            utf8_text = "# ääkköset 🚀\nMSG = 'päivää'\n"
            utf8_file.write_text(utf8_text, encoding="utf-8")
            expected_tokens = context_fit.count_tokens(utf8_text, path=utf8_file, prefer_bpe=False)
            self.assertEqual(context_fit.count_file_tokens(utf8_file, prefer_bpe=False), expected_tokens)
            ascii_file = sdir / "src" / "ascii_mod.py"
            ascii_text = "def hello(name: str) -> str:\n    return f'hi {name}'\n"
            ascii_file.write_text(ascii_text, encoding="utf-8")
            self.assertEqual(
                context_fit.count_file_tokens(ascii_file, prefer_bpe=False),
                context_fit.count_tokens(ascii_text, path=ascii_file, prefer_bpe=False),
            )
            report = context_fit.evaluate_catalog_fit(root)
            self.assertEqual(len(report.services), 1)
            self.assertLess(report.services[0].service_tokens, 5_000)


class TestTelemetryIndexAndIngest(unittest.TestCase):
    def test_incremental_append_rewrite_delete_and_partial_line(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-tel-") as tmp, tempfile.TemporaryDirectory(prefix="aos-cache-") as cache_dir:
            tel_dir = Path(tmp)
            t1, t2 = "a" * 32, "b" * 32
            f1 = tel_dir / "spans-20260101.jsonl"
            f2 = tel_dir / "spans-20260102.jsonl"
            f1.write_text(_make_otlp_line(t1, "1" * 16, "s1", 1000) + _make_otlp_line(t1, "2" * 16, "s2", 2000), encoding="utf-8")
            f2.write_text(_make_otlp_line(t2, "3" * 16, "s3", 3000, card_id="C1"), encoding="utf-8")
            with mock.patch.dict(os.environ, {"AGENT_OS_CACHE_DIR": cache_dir}):
                tid, spans_t1 = telemetry.find_trace_spans_fast(tel_dir, t1)
                self.assertEqual(tid, t1)
                self.assertEqual([s["name"] for s in spans_t1], ["s1", "s2"])
                # Append partial trailing JSON line (no newline yet) — must be skipped safely
                partial = _make_otlp_line(t1, "4" * 16, "s4", 4000)
                with f1.open("a", encoding="utf-8") as fh:
                    fh.write(partial[:20])
                self.assertEqual([s["name"] for s in telemetry.find_trace_spans_fast(tel_dir, t1)[1]], ["s1", "s2"])
                # Complete the trailing line — index must pick it up incrementally
                with f1.open("a", encoding="utf-8") as fh:
                    fh.write(partial[20:])
                self.assertEqual([s["name"] for s in telemetry.find_trace_spans_fast(tel_dir, t1)[1]], ["s1", "s2", "s4"])
                # Rewrite f1 in-place with different content — index detects rewrite
                f1.write_text(_make_otlp_line(t1, "9" * 16, "rewritten", 5000), encoding="utf-8")
                self.assertEqual([s["name"] for s in telemetry.find_trace_spans_fast(tel_dir, t1)[1]], ["rewritten"])
                # Delete f2 — index prunes deleted spans
                f2.unlink()
                self.assertEqual(telemetry.find_trace_spans_fast(tel_dir, t2), (None, []))
                # Verify telemetry_dir has no index sidecar files inside it
                self.assertEqual(sorted(p.name for p in tel_dir.iterdir()), ["spans-20260101.jsonl"])

    def test_no_index_env_and_readonly_dir_and_since_ns(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-tel-ro-") as tmp, tempfile.TemporaryDirectory(prefix="aos-cache-") as cache_dir:
            tel_dir = Path(tmp)
            t1 = "c" * 32
            (tel_dir / "spans-20260101.jsonl").write_text(
                _make_otlp_line(t1, "1" * 16, "old", 1_000) + _make_otlp_line(t1, "2" * 16, "new", 9_000),
                encoding="utf-8",
            )
            tel_dir.chmod(stat.S_IRUSR | stat.S_IXUSR)
            try:
                with mock.patch.dict(os.environ, {"AGENT_OS_CACHE_DIR": cache_dir}):
                    all_spans = telemetry.find_trace_spans_fast(tel_dir, t1)[1]
                    self.assertEqual([s["name"] for s in all_spans], ["old", "new"])
                    recent = telemetry.read_spans(tel_dir, since_ns=5_000)
                    self.assertEqual([s["name"] for s in recent], ["new"])
                with mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_NO_INDEX": "1"}):
                    self.assertFalse(_telemetry_index.index_enabled())
                    self.assertIsNone(_telemetry_index.read_spans_indexed(tel_dir, telemetry._parse_flat_line))
                    fallback = telemetry.find_trace_spans_fast(tel_dir, t1)[1]
                    self.assertEqual([s["name"] for s in fallback], ["old", "new"])
            finally:
                tel_dir.chmod(stat.S_IRWXU)

    def test_ingest_skips_noise_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-ing-") as tmp, tempfile.TemporaryDirectory(prefix="aos-cache-") as cache_dir:
            root = Path(tmp)
            tel_dir = root / "tel"
            tel_dir.mkdir()
            tr = root / "transcript.jsonl"
            noise = json.dumps({"type": "OTHER", "payload": {"x": 1}}) + "\n"
            planner = json.dumps({
                "type": "PLANNER_RESPONSE",
                "metadata": {"createdAt": "2026-01-01T00:00:00Z", "model": "gemini-3-pro"},
                "plannerResponse": {"messageId": "m-1", "usage": {"inputTokens": 100, "outputTokens": 50}},
            }) + "\n"
            tr.write_text(noise * 20 + planner, encoding="utf-8")
            with mock.patch.dict(os.environ, {"AGENT_OS_CACHE_DIR": cache_dir}):
                first = telemetry_ingest.ingest_transcript(tr, directory=tel_dir, trace_id="d" * 32, parent_span_id="e" * 16)
                second = telemetry_ingest.ingest_transcript(tr, directory=tel_dir, trace_id="d" * 32, parent_span_id="e" * 16)
                self.assertEqual(first["ingested"], 1)
                self.assertEqual(second["ingested"], 0)
                self.assertEqual(second["skipped"], 1)

    def test_same_size_rewrite_after_512b_invalidates_index(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-tel-rw-") as tmp, tempfile.TemporaryDirectory(prefix="aos-cache-") as cache_dir:
            tel_dir = Path(tmp)
            f1 = tel_dir / "spans-20260101.jsonl"
            line1 = _make_otlp_line("a" * 32, "1" * 16, "pad_" + ("x" * 600), 1000)
            line2_a = _make_otlp_line("a" * 32, "2" * 16, "span_alpha", 2000)
            line2_b = _make_otlp_line("a" * 32, "2" * 16, "span_bravo", 2000)
            self.assertEqual(len(line2_a), len(line2_b))
            self.assertGreater(len(line1), 512)
            f1.write_text(line1 + line2_a, encoding="utf-8")
            with mock.patch.dict(os.environ, {"AGENT_OS_CACHE_DIR": cache_dir}):
                self.assertEqual([s["name"] for s in telemetry.read_spans(tel_dir)][1], "span_alpha")
                time.sleep(0.02)
                f1.write_text(line1 + line2_b, encoding="utf-8")
                self.assertEqual([s["name"] for s in telemetry.read_spans(tel_dir)][1], "span_bravo")

    def test_trace_tie_break_prefix_index_and_since_ns_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-tel-par-") as tmp, tempfile.TemporaryDirectory(prefix="aos-cache-") as cache_dir:
            tel_dir = Path(tmp)
            t1, t2 = "a" * 32, "b" * 32
            f1_lines = "".join(_make_otlp_line(t1, f"{i:016x}", f"s{i}", 1000 + i, card_id="CARD-1") for i in range(5))
            f1_lines += _make_otlp_line(t1, f"{5:016x}", "s5", 5000, card_id="CARD-1")
            (tel_dir / "spans-20260101.jsonl").write_text(f1_lines, encoding="utf-8")
            (tel_dir / "spans-20260102.jsonl").write_text(
                _make_otlp_line(t2, "f" * 16, "s_later_file", 5000, card_id="CARD-1"), encoding="utf-8",
            )
            now_ns = time.time_ns()
            (tel_dir / "spans-20200101.jsonl").write_text(
                _make_otlp_line("c" * 32, "e" * 16, "recent_in_old_file", now_ns), encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"AGENT_OS_CACHE_DIR": cache_dir}):
                tid_idx, _ = telemetry.find_trace_spans_fast(tel_dir, "CARD-1")
                recent_idx = telemetry.read_spans(tel_dir, since_ns=now_ns - 3600 * 10**9)
                # Verify prefix lookup uses idx_spans_trace_low B-tree range scan (not SCAN spans)
                conn = _telemetry_index._open_db(tel_dir)
                self.assertIsNotNone(conn)
                assert conn is not None
                try:
                    upper = _telemetry_index._prefix_upper_bound("aaaa")
                    expected_sql = (
                        "SELECT trace_id FROM spans WHERE LOWER(trace_id) >= ? AND LOWER(trace_id) < ? "
                        "ORDER BY start_ns DESC, filename DESC, seq DESC LIMIT 1"
                    )
                    self.assertEqual(_telemetry_index._SQL_PREFIX_RANGE, expected_sql)
                    plan = str(
                        conn.execute(
                            "EXPLAIN QUERY PLAN "
                            "SELECT trace_id FROM spans WHERE LOWER(trace_id) >= ? AND LOWER(trace_id) < ? "
                            "ORDER BY start_ns DESC, filename DESC, seq DESC LIMIT 1",
                            ("aaaa", upper),
                        ).fetchall()
                    )
                    self.assertIn("idx_spans_trace_low", plan)
                finally:
                    conn.close()
                with mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_NO_INDEX": "1"}):
                    tid_fb, _ = telemetry.find_trace_spans_fast(tel_dir, "CARD-1")
                    recent_fb = telemetry.read_spans(tel_dir, since_ns=now_ns - 3600 * 10**9)
                self.assertEqual(tid_idx, t2)
                self.assertEqual(tid_idx, tid_fb)
                self.assertEqual([s["name"] for s in recent_idx], ["recent_in_old_file"])
                self.assertEqual([s["name"] for s in recent_idx], [s["name"] for s in recent_fb])

    def test_cmd_trace_respects_read_spans_mock(self) -> None:
        fake_span = {
            "trace_id": "f" * 32, "span_id": "1" * 16, "parent_span_id": "",
            "name": "mocked", "start_ns": 1000, "end_ns": 2000, "duration_ms": 0.001,
            "status": "ok", "status_message": "", "attributes": {},
        }
        with mock.patch.object(telemetry, "read_spans", return_value=[fake_span]):
            tid, rows = telemetry.find_trace_spans_fast(None, "latest")
            self.assertEqual(tid, "f" * 32)
            self.assertEqual(len(rows), 1)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = telemetry_cli.main(["trace", "latest", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["spans"][0]["name"], "mocked")


class TestBatchSnapshotAndGateCaching(unittest.TestCase):
    def test_read_service_files_snapshot_uses_batch_and_truncates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-snap-") as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "a@b.c"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "A"], cwd=root, check=True)
            sdir = root / "services" / "svc-a"
            sdir.mkdir(parents=True)
            (sdir / "small.py").write_text("x = 1\n", encoding="utf-8")
            (sdir / "big.py").write_text("a" * 20_000, encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)
            snap = dict(service_build_prep.read_service_files_snapshot(root, "svc-a", "HEAD"))
            self.assertEqual(snap["services/svc-a/small.py"], "x = 1\n")
            self.assertEqual(len(snap["services/svc-a/big.py"]), 16_000)

    def test_probe_feature_respects_mock_and_concurrent_extra_gates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aos-rg-") as tmp:
            root = Path(tmp)
            (root / "catalog-info.yaml").write_text("apiVersion: backstage.io/v1alpha1\nkind: System\nmetadata:\n  name: s\n", encoding="utf-8")
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], cwd: Path, timeout_s: int) -> tuple[int, str, str, int, bool]:
                calls.append(cmd)
                if "--help" in cmd:
                    return 0, "--catalog --base", "", 1, False
                if "contracts" in cmd:
                    return 0, json.dumps({"passed": True, "findings": [], "apis": [], "summary": {}}), "", 1, False
                return 0, json.dumps({"passed": True, "findings": [], "summary": {}}), "", 1, False

            report: dict[str, object] = {"status": "passed", "findings": []}
            with mock.patch.object(repo_guard_gates, "_run_cmd", side_effect=fake_run):
                repo_guard_gates.attach_extra_gates(
                    "/usr/bin/env", root, report, "HEAD", 10, lambda r: str(r.get("status")),
                )
            self.assertIn("contract_drift", report)
            self.assertIn("test_tampering", report)
            self.assertTrue(any("contracts" in c for c in calls))
            self.assertTrue(any("test-tampering" in c for c in calls))

    def test_feature_cache_key_resolves_bare_binary_names(self) -> None:
        key = repo_guard_gates._feature_cache_key("python3", "contracts_catalog")
        self.assertIsNotNone(key)
        assert key is not None
        self.assertEqual(key[3], "contracts_catalog")


if __name__ == "__main__":
    unittest.main()
