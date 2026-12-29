"""Behavioral tests for `service_catalog.build_index()` and edge cases (slice A2e)."""

from __future__ import annotations

import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import service_catalog as sc  # noqa: E402

README = "# svc\n\n" + "".join(f"## {s}\n\nDetails.\n\n" for s in sc.README_REQUIRED_SECTIONS)

MULTI_ROOT = """\
apiVersion: backstage.io/v1alpha1
kind: Domain
metadata: {name: commerce}
spec: {owner: team-a}
---
apiVersion: backstage.io/v1alpha1
kind: System
metadata: {name: shop, annotations: {agent-os.dev/topology: microservices}}
spec: {owner: team-a, domain: commerce}
---
apiVersion: backstage.io/v1alpha1
kind: Location
metadata: {name: services}
spec: {type: file, targets: [./services/*/catalog-info.yaml]}
"""

SVC_ACCOUNTS = (
    "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: accounts}\n"
    "spec: {type: service, lifecycle: production, owner: team-a, system: shop,\n"
    "       providesApis: [accounts-http, accounts-http], consumesApis: []}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: accounts-http}\n"
    "spec: {type: openapi, lifecycle: production, owner: team-a, system: shop,\n"
    "       definition: {$text: ./contracts/openapi.yaml}}\n"
)

SVC_BILLING = (
    "apiVersion: backstage.io/v1alpha1\nkind: Component\n"
    "metadata: {name: billing, annotations: {agent-os.dev/base-url-env: ACCOUNTS_BASE_URL}}\n"
    "spec: {type: service, lifecycle: production, owner: team-b, system: shop,\n"
    "       providesApis: [billing-events], consumesApis: ['api:accounts-http']}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: billing-events}\n"
    "spec: {type: asyncapi, lifecycle: production, owner: team-b, system: shop, definition: 'asyncapi: 3.0.0'}\n"
)

SVC_ORDERS = (
    "apiVersion: backstage.io/v1alpha1\nkind: Component\n"
    "metadata: {name: orders, annotations: {agent-os.dev/base-url-env: SHOP_API_URL}}\n"
    "spec: {type: service, lifecycle: experimental, owner: team-c, system: shop,\n"
    "       providesApis: [], consumesApis: [billing-events, 'api:default/accounts-http']}\n"
)


class CatalogIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.write("catalog-info.yaml", MULTI_ROOT)
        for name, text in (("accounts", SVC_ACCOUNTS), ("billing", SVC_BILLING), ("orders", SVC_ORDERS)):
            self.write(f"services/{name}/catalog-info.yaml", text)
            self.write(f"services/{name}/README.md", README)
        self.write("services/accounts/contracts/openapi.yaml", "openapi: 3.1.0\n")

    def write(self, rel: str, text: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
        return path

    def test_build_index_resolves_graph_fan_in_fan_out_and_topologies(self) -> None:
        self.assertEqual(sc.validate_catalog(self.root), [])
        index = sc.build_index(self.root)
        self.assertEqual(index, sc.build_index(sc.load_catalog(self.root / "catalog-info.yaml")))
        self.assertEqual(list(index.domains), ["commerce"])
        self.assertEqual(index.systems["shop"].topology, "microservices")
        self.assertEqual(index.systems["shop"].services, ("accounts", "billing", "orders"))
        self.assertEqual(index.systems["shop"].apis, ("accounts-http", "billing-events"))
        self.assertEqual(index.services["accounts"].consumed_by_services, ("billing", "orders"))
        self.assertEqual(index.services["orders"].depends_on_services, ("accounts", "billing"))
        self.assertEqual(index.services["orders"].consumes_apis, ("accounts-http", "billing-events"))
        self.assertEqual(index.services["billing"].base_url_env, "ACCOUNTS_BASE_URL")
        self.assertEqual(index.apis["accounts-http"].provider, "accounts")
        self.assertEqual(index.apis["accounts-http"].consumers, ("billing", "orders"))
        self.assertEqual(index.apis["accounts-http"].definition_path,
                         self.root / "services/accounts/contracts/openapi.yaml")
        self.assertIsNone(index.apis["billing-events"].definition_path)
        self.assertEqual(index.edges, (
            ("billing", "accounts-http", "accounts"),
            ("orders", "accounts-http", "accounts"),
            ("orders", "billing-events", "billing"),
        ))


if __name__ == "__main__":
    unittest.main()
