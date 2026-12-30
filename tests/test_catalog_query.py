"""Behavioral tests for `agent_os.catalog_extract` and `agent_os.catalog_query` (slice A3)."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import textwrap
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import catalog_extract as ce, catalog_query as cq, cli, context_fit as cf, service_catalog as sc, telemetry, verify_harness  # noqa: E402

ROOT_CAT = (
    "apiVersion: backstage.io/v1alpha1\nkind: System\n"
    "metadata: {name: shop, annotations: {agent-os.dev/topology: microservices}}\nspec: {owner: platform}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: Location\nmetadata: {name: services}\n"
    "spec: {type: file, targets: [./services/*/catalog-info.yaml]}\n"
)
SVC_ALPHA_CAT = (
    "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: accounts, description: Owns accounts.}\n"
    "spec: {type: service, lifecycle: production, owner: team-a, system: shop, providesApis: [accounts-http, accounts-grpc], consumesApis: []}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: accounts-http}\n"
    "spec: {type: openapi, lifecycle: production, owner: team-a, system: shop, definition: {$text: ./contracts/openapi.yaml}}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: accounts-grpc}\n"
    "spec: {type: grpc, lifecycle: production, owner: team-a, system: shop, definition: {$text: ./contracts/accounts.proto}}\n"
)
SVC_BETA_CAT = (
    "apiVersion: backstage.io/v1alpha1\nkind: Component\n"
    "metadata: {name: billing, description: Issues invoices., annotations: {agent-os.dev/base-url-env: ACCOUNTS_BASE_URL}}\n"
    "spec: {type: service, lifecycle: production, owner: team-b, system: shop, providesApis: [billing-events], consumesApis: [accounts-http]}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: billing-events}\n"
    "spec: {type: asyncapi, lifecycle: production, owner: team-b, system: shop, definition: {$text: ./contracts/asyncapi.yaml}}\n"
)
SVC_ALPHA_OPENAPI = (
    "openapi: 3.1.0\ninfo: {title: Accounts API, version: 1.0.0}\npaths:\n  /accounts/{id}:\n    get:\n"
    "      operationId: getAccount\n      summary: Fetch one customer account by ID.\n"
    "      responses:\n        '200':\n          content:\n            application/json:\n              schema: {$ref: '#/components/schemas/Account'}\n"
    "components:\n  schemas:\n    Account:\n      type: object\n      required: [id, email]\n"
    "      properties:\n        id: {type: string}\n        email: {type: string}\n        tier: {type: string}\n"
)
SVC_ALPHA_PROTO = 'syntax = "proto3";\nservice AccountLookup {\n  rpc GetAccount (AccountRequest) returns (AccountReply);\n}\nmessage AccountRequest {\n  string id = 1;\n}\n'
SVC_BETA_ASYNCAPI = (
    "asyncapi: 3.0.0\ninfo: {title: Billing Events, version: 1.0.0}\nchannels:\n  invoicePaid:\n"
    "    address: billing.invoice.paid\n    messages:\n      paid: {$ref: '#/components/messages/InvoicePaid'}\n"
    "operations:\n  publishInvoicePaid:\n    action: send\n    channel: {$ref: '#/channels/invoicePaid'}\n"
    "    summary: Emit when an invoice settles.\ncomponents:\n  messages:\n    InvoicePaid:\n"
    "      payload:\n        type: object\n        required: [invoice_id, amount_cents]\n"
    "        properties:\n          invoice_id: {type: string}\n          amount_cents: {type: integer}\n"
)


def make_readme(purpose: str, owns: str, run_cmd: str) -> str:
    return (
        f"# Service\n\n## Purpose\n{purpose}\n\n## Owns data\n{owns}\n\n## Provides\nContracts.\n\n"
        f"## Consumes\nAPIs.\n\n## Invariants\nIdempotent.\n\n## Failure modes\n503 on timeout.\n\n"
        f"## Run/Test\n```bash\n{run_cmd}\n```\n"
    )


class CatalogContractExtractTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self._write("catalog-info.yaml", ROOT_CAT)
        self._write("services/accounts/catalog-info.yaml", SVC_ALPHA_CAT)
        self._write("services/accounts/contracts/openapi.yaml", SVC_ALPHA_OPENAPI)
        self._write("services/accounts/contracts/accounts.proto", SVC_ALPHA_PROTO)
        self._write("services/accounts/README.md", make_readme("Manage accounts.", "Postgres accounts.", "pytest services/accounts/tests"))
        self._write("services/billing/catalog-info.yaml", SVC_BETA_CAT)
        self._write("services/billing/contracts/asyncapi.yaml", SVC_BETA_ASYNCAPI)
        self._write("services/billing/README.md", make_readme("Manage billing.", "Postgres invoices.", "pytest services/billing/tests"))

    def _write(self, rel: str, content: str) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(content), encoding="utf-8")
        return p

    def test_parses_openapi_asyncapi_and_proto_with_line_numbers_and_malformed_gaps(self) -> None:
        idx = sc.build_index(self.root)
        http_ops, http_schemas, _, http_gaps = ce.parse_api_contract(idx.apis["accounts-http"], self.root)
        self.assertEqual((http_gaps, len(http_ops), http_ops[0].operation_id, http_ops[0].line), ([], 1, "getAccount", 5))
        self.assertEqual((http_ops[0].response_schemas, http_schemas[0].required), (("Account",), ("id", "email")))

        rpc_ops, rpc_schemas, _, rpc_gaps = ce.parse_api_contract(idx.apis["accounts-grpc"], self.root)
        self.assertEqual((rpc_gaps, rpc_ops[0].operation_id, rpc_ops[0].line, rpc_schemas[0].name), ([], "AccountLookup.GetAccount", 3, "AccountRequest"))

        _, ev_schemas, events, ev_gaps = ce.parse_api_contract(idx.apis["billing-events"], self.root)
        self.assertEqual((ev_gaps, events[0].name, events[0].address, ev_schemas[0].name), ([], "invoicePaid", "billing.invoice.paid", "InvoicePaid"))

        self._write("services/accounts/contracts/openapi.yaml", "openapi: [\nbroken")
        _, _, _, bad_gaps = ce.parse_api_contract(sc.build_index(self.root).apis["accounts-http"], self.root)
        self.assertTrue(any("accounts-http" in g for g in bad_gaps))

    def test_extract_search_index_collects_readme_clients_adrs_and_excludes_bloat(self) -> None:
        self._write("services/billing/clients/accounts_client.py", "# client\n")
        self._write("services/billing/node_modules/fake_client/index.js", "// ignored\n")
        self._write("services/billing/dist/client_bundle.js", "// ignored\n")
        self._write("services/billing/uv.lock", "# ignored\n")
        self._write(".ai/architecture/adr/001-billing-accounts.md", "# ADR-001 Billing Boundary\n\n- Status: accepted\n")
        idx = ce.extract_search_index(self.root)
        self.assertEqual(len(idx.operations), 2)
        self.assertEqual(len(idx.events), 1)
        self.assertEqual(len(idx.schemas), 3)
        billing = idx.service_details["billing"]
        self.assertEqual(billing.client_paths, ("services/billing/clients/accounts_client.py",))
        self.assertIn("Postgres invoices", billing.owns_data)
        self.assertEqual(billing.verify_commands, ("pytest services/billing/tests",))
        self.assertEqual(billing.missing_sections, ())
        self.assertEqual((len(idx.adrs), idx.adrs[0].path, idx.adrs[0].status), (1, ".ai/architecture/adr/001-billing-accounts.md", "accepted"))

    def test_parses_asyncapi_2x_external_ref_complex_proto_and_readme_fences(self) -> None:
        self._write(
            "services/billing/contracts/asyncapi.yaml",
            "asyncapi: 2.6.0\ninfo: {title: Billing Events, version: 1.0.0}\nchannels:\n  billing/settled:\n"
            "    publish:\n      summary: Invoice settled event.\n      message: {$ref: '#/components/messages/Settled'}\n"
            "components:\n  messages:\n    Settled:\n      payload: {$ref: '#/components/schemas/SettledPayload'}\n"
            "  schemas:\n    SettledPayload:\n      type: object\n      required: [invoice_id]\n"
            "      properties:\n        invoice_id: {type: string}\n        loyalty_tier: {type: string}\n",
        )
        self._write("services/accounts/contracts/schemas/account.yaml", "type: object\nrequired: [id, loyalty_tier]\nproperties:\n  id: {type: string}\n  loyalty_tier: {type: string}\n")
        self._write(
            "services/accounts/contracts/openapi.yaml",
            "openapi: 3.1.0\ninfo: {title: Accounts, version: 1.0.0}\npaths:\n  /a:\n    get: {operationId: getA, responses: {'200': {content: {application/json: {schema: {$ref: './schemas/account.yaml'}}}}}}\n"
            "components:\n  schemas:\n    Account:\n      $ref: './schemas/account.yaml'\n",
        )
        self._write(
            "services/accounts/contracts/accounts.proto",
            'syntax = "proto3";\n/* service Ghost { rpc Fake (A) returns (B); } */\n'
            "service AccountLookup {\n  rpc GetAccount (\n    AccountRequest\n  ) returns (\n    AccountReply\n  );\n}\n"
            "message Outer {\n  string id = 1;\n  message Inner {\n    string code = 1;\n  }\n  Inner detail = 2;\n  option deprecated = true;\n}\n",
        )
        self._write(
            "services/accounts/README.md",
            "# accounts\n\n## Purpose\n<!-- note -->\nManage accounts.\n\n## Owns data\nPostgres.\n\n"
            "## Provides\n````markdown\n```\n## Fake Heading\n````\n\n## Consumes\nNone.\n\n"
            "## Invariants\nStrict.\n\n## Failure modes\n503.\n\n## Run/Test\nRun tests via:\n```bash\npytest services/accounts/tests\n```\n",
        )
        idx = ce.extract_search_index(self.root)
        self.assertEqual((idx.events[0].summary, idx.events[0].messages), ("Invoice settled event.", ("Settled",)))
        by_schema = {(s.api_name, s.name): s for s in idx.schemas}
        self.assertEqual(by_schema[("billing-events", "Settled")].required, ("invoice_id",))
        self.assertEqual(by_schema[("accounts-http", "Account")].required, ("id", "loyalty_tier"))
        self.assertEqual(by_schema[("accounts-grpc", "Outer")].properties, ("detail", "id"))
        self.assertEqual(by_schema[("accounts-grpc", "Outer.Inner")].properties, ("code",))
        self.assertIn("AccountLookup.GetAccount", [o.operation_id for o in idx.operations])
        self.assertNotIn("Ghost.Fake", [o.operation_id for o in idx.operations])
        det = idx.service_details["accounts"]
        self.assertEqual((det.purpose, det.verify_commands, det.missing_sections), ("Manage accounts.", ("pytest services/accounts/tests",), ()))
        self.assertIn("accounts", cq.query_catalog(self.root, "loyalty_tier", prefer_bpe=False).services_in_scope)


class CatalogQueryContextPackTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        for rel, body in (
            ("catalog-info.yaml", ROOT_CAT),
            ("services/accounts/catalog-info.yaml", SVC_ALPHA_CAT),
            ("services/accounts/contracts/openapi.yaml", SVC_ALPHA_OPENAPI),
            ("services/accounts/contracts/accounts.proto", SVC_ALPHA_PROTO),
            ("services/accounts/README.md", make_readme("Manage accounts.", "Postgres accounts.", "pytest services/accounts/tests")),
            ("services/billing/catalog-info.yaml", SVC_BETA_CAT),
            ("services/billing/contracts/asyncapi.yaml", SVC_BETA_ASYNCAPI),
            ("services/billing/README.md", make_readme("Manage billing.", "Postgres invoices.", "pytest services/billing/tests")),
            ("services/billing/clients/accounts_client.py", "# client\n"),
            ("services/billing/uv.lock", "# lockfile must not appear\n"),
            (".ai/architecture/adr/001-billing-accounts.md", "# ADR-001 Billing Boundary\n\n- Status: accepted\n"),
        ):
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(textwrap.dedent(body), encoding="utf-8")

    def test_static_first_context_pack_cache_prefix_stability_and_sections(self) -> None:
        p1 = cq.query_catalog(self.root, "fetch customer account for billing invoice", service="billing", budget=3000, prefer_bpe=False)
        p2 = cq.query_catalog(self.root, "update payment retry handling", service="billing", budget=3000, prefer_bpe=False)
        self.assertIn("--- [CACHE BREAKPOINT] ---", p1.markdown)
        # Static prefix above breakpoint must be byte-identical across tasks on the same scope
        self.assertEqual(
            p1.markdown.split("--- [CACHE BREAKPOINT] ---")[0],
            p2.markdown.split("--- [CACHE BREAKPOINT] ---")[0],
        )
        for heading in (
            "## Services in Scope", "## Operations & Schemas", "## Events",
            "## Wiring", "## Affected Consumers", "## ADRs", "## Verify Commands", "## Gaps",
        ):
            self.assertIn(heading, p1.markdown)
        self.assertIn("getAccount", p1.markdown)
        self.assertIn("services/accounts/contracts/openapi.yaml:5", p1.markdown)
        self.assertIn("ACCOUNTS_BASE_URL", p1.markdown)
        self.assertIn("services/billing/clients/accounts_client.py", p1.markdown)
        self.assertIn("invoicePaid", p1.markdown)
        self.assertNotIn("uv.lock", p1.markdown)
        self.assertLessEqual(p1.tokens_used, 3000)
        # Anchored billing pack includes only billing's provided+consumed APIs (not unconsumed accounts-grpc)
        self.assertEqual([o.api_name for o in p1.operations], ["accounts-http"])
        self.assertEqual(p1.affected_consumers, ())
        # Anchored accounts pack lists billing as an affected consumer without pulling billing-events
        p_acct = cq.query_catalog(self.root, "update account schema", service="accounts", budget=3000, prefer_bpe=False)
        self.assertEqual(p_acct.affected_consumers, ({"service": "billing", "apis": ["accounts-http"], "base_url_env": "ACCOUNTS_BASE_URL"},))
        self.assertEqual(p_acct.events, ())

    def test_budget_truncation_uses_accurate_counter_and_gaps_never_invent(self) -> None:
        tight = cq.query_catalog(self.root, "accounts billing invoice", service="billing", budget=220, prefer_bpe=False)
        self.assertTrue(tight.truncated)
        self.assertGreater(tight.omitted_count, 0)
        self.assertLessEqual(cf.count_tokens(tight.markdown, file_type="markdown", prefer_bpe=False), 220)
        self.assertIn("## Gaps", tight.markdown)

        # Dense BPE counter still strictly respects --budget via line-boundary trimming
        fake_enc = mock.MagicMock()
        fake_enc.encode.side_effect = lambda txt, disallowed_special=(): list(range(max(1, len(txt) // 2)))
        fake_tiktoken = types.ModuleType("tiktoken")
        fake_tiktoken.get_encoding = mock.MagicMock(return_value=fake_enc)  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"tiktoken": fake_tiktoken}):
            cf.clear_encoder_cache()
            tight_bpe = cq.query_catalog(self.root, "billing", service="billing", budget=180, prefer_bpe=True)
            self.assertLessEqual(tight_bpe.tokens_used, 180)
            self.assertEqual(tight_bpe.tokens_used, cf.count_tokens(tight_bpe.markdown, file_type="markdown", prefer_bpe=True))
        cf.clear_encoder_cache()

        # Unknown service must not leak parse gaps from unrelated APIs
        (self.root / "services/accounts/contracts/openapi.yaml").write_text("openapi: [\nbroken", encoding="utf-8")
        missing = cq.query_catalog(self.root, "quantum teleportation", service="ghost-svc", budget=3000, prefer_bpe=False)
        self.assertEqual(missing.services_in_scope, ())
        self.assertEqual(len(missing.gaps), 1)
        self.assertTrue("ghost-svc" in missing.gaps[0] and "service-contracts" in missing.gaps[0])
        self.assertIn("service-contracts", missing.markdown)
        (self.root / "services/accounts/contracts/openapi.yaml").write_text(SVC_ALPHA_OPENAPI, encoding="utf-8")

        unmatched = cq.query_catalog(self.root, "zzz_unmatched_feature_xyz", budget=3000, prefer_bpe=False)
        self.assertEqual(unmatched.services_in_scope, ())
        self.assertTrue(any("service-contracts" in g for g in unmatched.gaps))

        # Unresolved consumed API must surface as an explicit Gap
        (self.root / "services/billing/catalog-info.yaml").write_text(
            SVC_BETA_CAT.replace("[accounts-http]", "[accounts-http, payments-missing]"), encoding="utf-8"
        )
        unresolved = cq.query_catalog(self.root, "payments", service="billing", budget=3000, prefer_bpe=False)
        self.assertTrue(any("payments-missing" in g and "service-contracts" in g for g in unresolved.gaps))

    def test_graph_report_lists_systems_services_and_edges(self) -> None:
        graph = cq.build_graph_report(self.root)
        self.assertEqual(graph["edges"], [{"consumer": "billing", "api": "accounts-http", "provider": "accounts"}])
        md = cq.render_graph_markdown(graph)
        self.assertIn("billing --[accounts-http]--> accounts", md)
        self.assertIn("`shop` (microservices)", md)


class CatalogCliAndVerifyHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve() / "repo"
        self.tel_dir = Path(self._tmp.name).resolve() / "_tel"
        env_patch = mock.patch.dict(os.environ, {"AGENT_OS_TELEMETRY_DIR": str(self.tel_dir), "AGENT_OS_TELEMETRY": "1"})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        for rel, body in (
            ("catalog-info.yaml", ROOT_CAT),
            ("services/accounts/catalog-info.yaml", SVC_ALPHA_CAT),
            ("services/accounts/contracts/openapi.yaml", SVC_ALPHA_OPENAPI),
            ("services/accounts/contracts/accounts.proto", SVC_ALPHA_PROTO),
            ("services/accounts/README.md", make_readme("Manage accounts.", "Postgres accounts.", "pytest services/accounts/tests")),
            ("services/billing/catalog-info.yaml", SVC_BETA_CAT),
            ("services/billing/contracts/asyncapi.yaml", SVC_BETA_ASYNCAPI),
            ("services/billing/README.md", make_readme("Manage billing.", "Postgres invoices.", "pytest services/billing/tests")),
        ):
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(textwrap.dedent(body), encoding="utf-8")

    def _run_cli(self, args: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_catalog_cli_validate_query_graph_json_and_telemetry_spans(self) -> None:
        code, out, _ = self._run_cli(["catalog", "validate", "--fit", "--root", str(self.root), "--json"])
        self.assertEqual(code, 0)
        val = json.loads(out)
        self.assertTrue(val["passed"] and val["fit"]["passed"])

        code_q, out_q, _ = self._run_cli(["catalog", "query", "fetch customer account", "--service", "billing", "--budget", "3000", "--root", str(self.root), "--json"])
        self.assertEqual(code_q, 0)
        qdata = json.loads(out_q)
        self.assertIn("billing", qdata["services_in_scope"])
        self.assertIn("--- [CACHE BREAKPOINT] ---", qdata["markdown"])

        code_g, out_g, _ = self._run_cli(["catalog", "graph", "--root", str(self.root), "--json"])
        self.assertEqual(code_g, 0)
        self.assertEqual(len(json.loads(out_g)["edges"]), 1)

        # Fit-red failure exits non-zero and marks catalog.validate with fit_red
        (self.root / "services/billing/src").mkdir(parents=True)
        (self.root / "services/billing/src/bloat.py").write_text("x" * 170_000, encoding="utf-8")
        code_red, out_red, _ = self._run_cli(["catalog", "validate", "--fit", "--root", str(self.root)])
        self.assertEqual(code_red, 1)
        self.assertIn("RED", out_red)

        # Malformed context-budget.yaml fails cleanly with exit code 1 and infra span
        bad_policy = self.root / ".ai/policies/context-budget.yaml"
        bad_policy.parent.mkdir(parents=True)
        bad_policy.write_text("service_tokens:\n  green_max: -1\n", encoding="utf-8")
        code_bad, _, err_bad = self._run_cli(["catalog", "validate", "--fit", "--root", str(self.root)])
        self.assertEqual(code_bad, 1)
        self.assertIn("ERROR:", err_bad)
        bad_policy.unlink()

        spans = telemetry.read_spans(self.tel_dir)
        stages = [s["attributes"]["agent_os.stage"] for s in spans]
        for expected_stage in ("catalog.validate", "gate.context_fit", "catalog.query", "catalog.graph"):
            self.assertIn(expected_stage, stages)
        failed_val = [s for s in spans if s["attributes"]["agent_os.stage"] == "catalog.validate" and s["status"] == "error"]
        self.assertEqual([s["attributes"]["agent_os.failure_category"] for s in failed_val[-2:]], ["fit_red", "infra"])
        for sp in spans:
            self.assertEqual(telemetry.validate_span(sp), [])

    def test_verify_harness_runs_service_catalog_check_automatically(self) -> None:
        rep_ok = verify_harness.build_verification_report(self.root, no_repo_guard=True)
        by_name = {c["name"]: c for c in rep_ok["checks"]}
        self.assertEqual(by_name["service-catalog"]["status"], "PASS")
        self.assertEqual(rep_ok["overall_status"], "PASS")

        # RED service + trailing AMBER service must still classify both gate and verify spans as fit_red
        (self.root / "services/accounts/src").mkdir(parents=True)
        (self.root / "services/accounts/src/bloat.py").write_text("x" * 170_000, encoding="utf-8")
        (self.root / "services/billing/src").mkdir(parents=True)
        (self.root / "services/billing/src/warn.py").write_text("x" * 100_000, encoding="utf-8")
        rep_fail = verify_harness.build_verification_report(self.root, no_repo_guard=True)
        by_name_fail = {c["name"]: c for c in rep_fail["checks"]}
        self.assertEqual((by_name_fail["service-catalog"]["status"], rep_fail["overall_status"]), ("FAIL", "FAIL"))
        self.assertIn("[RED]", by_name_fail["service-catalog"]["summary"])
        verify_spans = [s for s in telemetry.read_spans(self.tel_dir) if s["status"] == "error"]
        self.assertTrue(any(s["attributes"]["agent_os.stage"] == "gate.service-catalog" and s["attributes"]["agent_os.failure_category"] == "fit_red" for s in verify_spans))
        self.assertTrue(any(s["attributes"]["agent_os.stage"] == "verify" and s["attributes"]["agent_os.failure_category"] == "fit_red" for s in verify_spans))


if __name__ == "__main__":
    unittest.main()
