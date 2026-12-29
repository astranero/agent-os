"""Behavioral tests for `agent_os.catalog_extract` and `agent_os.catalog_query` (slice A3)."""

from __future__ import annotations

import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import catalog_extract as ce, service_catalog as sc  # noqa: E402

ROOT_CAT = (
    "apiVersion: backstage.io/v1alpha1\nkind: System\n"
    "metadata: {name: shop, annotations: {agent-os.dev/topology: microservices}}\nspec: {owner: platform}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: Location\nmetadata: {name: services}\n"
    "spec: {type: file, targets: [./services/*/catalog-info.yaml]}\n"
)
ACCOUNTS_CAT = (
    "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: accounts, description: Owns accounts.}\n"
    "spec: {type: service, lifecycle: production, owner: team-a, system: shop, providesApis: [accounts-http, accounts-grpc], consumesApis: []}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: accounts-http}\n"
    "spec: {type: openapi, lifecycle: production, owner: team-a, system: shop, definition: {$text: ./contracts/openapi.yaml}}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: accounts-grpc}\n"
    "spec: {type: grpc, lifecycle: production, owner: team-a, system: shop, definition: {$text: ./contracts/accounts.proto}}\n"
)
BILLING_CAT = (
    "apiVersion: backstage.io/v1alpha1\nkind: Component\n"
    "metadata: {name: billing, description: Issues invoices., annotations: {agent-os.dev/base-url-env: ACCOUNTS_BASE_URL}}\n"
    "spec: {type: service, lifecycle: production, owner: team-b, system: shop, providesApis: [billing-events], consumesApis: [accounts-http]}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: billing-events}\n"
    "spec: {type: asyncapi, lifecycle: production, owner: team-b, system: shop, definition: {$text: ./contracts/asyncapi.yaml}}\n"
)
ACCOUNTS_OPENAPI = (
    "openapi: 3.1.0\ninfo: {title: Accounts API, version: 1.0.0}\npaths:\n  /accounts/{id}:\n    get:\n"
    "      operationId: getAccount\n      summary: Fetch one customer account by ID.\n"
    "      responses:\n        '200':\n          content:\n            application/json:\n              schema: {$ref: '#/components/schemas/Account'}\n"
    "components:\n  schemas:\n    Account:\n      type: object\n      required: [id, email]\n"
    "      properties:\n        id: {type: string}\n        email: {type: string}\n        tier: {type: string}\n"
)
ACCOUNTS_PROTO = 'syntax = "proto3";\nservice AccountLookup {\n  rpc GetAccount (AccountRequest) returns (AccountReply);\n}\nmessage AccountRequest {\n  string id = 1;\n}\n'
BILLING_ASYNCAPI = (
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
        self._write("services/accounts/catalog-info.yaml", ACCOUNTS_CAT)
        self._write("services/accounts/contracts/openapi.yaml", ACCOUNTS_OPENAPI)
        self._write("services/accounts/contracts/accounts.proto", ACCOUNTS_PROTO)
        self._write("services/accounts/README.md", make_readme("Manage accounts.", "Postgres accounts.", "pytest services/accounts/tests"))
        self._write("services/billing/catalog-info.yaml", BILLING_CAT)
        self._write("services/billing/contracts/asyncapi.yaml", BILLING_ASYNCAPI)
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


if __name__ == "__main__":
    unittest.main()
