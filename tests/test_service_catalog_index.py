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

SVC_ALPHA_YAML = (
    "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: accounts}\n"
    "spec: {type: service, lifecycle: production, owner: team-a, system: shop,\n"
    "       providesApis: [accounts-http, accounts-http], consumesApis: []}\n---\n"
    "apiVersion: backstage.io/v1alpha1\nkind: API\nmetadata: {name: accounts-http}\n"
    "spec: {type: openapi, lifecycle: production, owner: team-a, system: shop,\n"
    "       definition: {$text: ./contracts/openapi.yaml}}\n"
)

SVC_BETA_YAML = (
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
        for name, text in (("accounts", SVC_ALPHA_YAML), ("billing", SVC_BETA_YAML), ("orders", SVC_ORDERS)):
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
        self.assertEqual(index.services["accounts"].depends_on_services, ())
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

    def test_default_topology_standalone_component_and_domain_only_catalog(self) -> None:
        self.write("catalog-info.yaml", """\
            apiVersion: backstage.io/v1alpha1
            kind: System
            metadata: {name: solo}
            spec: {owner: team-a}
            ---
            apiVersion: backstage.io/v1alpha1
            kind: Component
            metadata: {name: app}
            spec: {type: service, lifecycle: experimental, owner: team-a, system: solo}
            ---
            apiVersion: backstage.io/v1alpha1
            kind: Component
            metadata: {name: standalone}
            spec: {type: service, lifecycle: experimental, owner: team-a}
            """)
        self.write("README.md", README)
        index = sc.build_index(self.root)
        self.assertEqual(index.systems["solo"].topology, sc.DEFAULT_TOPOLOGY)
        self.assertEqual(index.services["app"].topology, sc.DEFAULT_TOPOLOGY)
        self.assertEqual(index.services["app"].readme_path, self.root / "README.md")
        self.assertIsNone(index.services["standalone"].system)
        self.assertEqual(index.services["standalone"].topology, sc.DEFAULT_TOPOLOGY)
        self.assertEqual(index.edges, ())
        self.write("catalog-info.yaml", (
            "apiVersion: backstage.io/v1alpha1\nkind: Domain\nmetadata: {name: empty}\nspec: {owner: team-a}\n"
        ))
        empty = sc.build_index(self.root)
        self.assertEqual((list(empty.domains), empty.systems, empty.services, empty.apis, empty.edges),
                         (["empty"], {}, {}, {}, ()))

    def test_unresolved_api_wrong_kind_ref_and_missing_text_are_handled(self) -> None:
        (self.root / "services/accounts/contracts/openapi.yaml").unlink()
        self.write("services/orders/catalog-info.yaml",
                   SVC_ORDERS.replace("billing-events", "component:accounts"))
        issues = sc.validate_catalog(self.root)
        self.assertTrue(any(i.code == "unresolved-ref" and "component:accounts" in i.message for i in issues))
        index = sc.build_index(self.root)
        self.assertIsNone(index.apis["accounts-http"].definition_path)
        self.assertIn("component:accounts", index.services["orders"].consumes_apis)
        self.assertEqual(index.services["orders"].depends_on_services, ("accounts",))

    def test_symlink_escapes_are_blocked_for_readme_text_and_location(self) -> None:
        outside_dir = tempfile.TemporaryDirectory()
        self.addCleanup(outside_dir.cleanup)
        outside_probe = Path(outside_dir.name) / "probe.txt"
        outside_probe.write_text("outside", encoding="utf-8")
        (self.root / "services/billing/README.md").unlink()
        (self.root / "services/billing/README.md").symlink_to(outside_probe)
        (self.root / "services/accounts/contracts/openapi.yaml").unlink()
        (self.root / "services/accounts/contracts/openapi.yaml").symlink_to(outside_probe)
        outside_cat = Path(outside_dir.name) / "outside.yaml"
        outside_cat.write_text(SVC_BETA_YAML, encoding="utf-8")
        (self.root / "services/rogue").mkdir(parents=True, exist_ok=True)
        (self.root / "services/rogue/catalog-info.yaml").symlink_to(outside_cat)
        codes = [i.code for i in sc.validate_catalog(self.root)]
        self.assertGreaterEqual(codes.count("path-outside-root"), 3)
        index = sc.build_index(self.root)
        self.assertIsNone(index.services["billing"].readme_path)
        self.assertIsNone(index.apis["accounts-http"].definition_path)
        with self.assertRaises(sc.CatalogError):
            sc.load_catalog(self.root).definition_path("accounts-http")

    def test_string_lookup_empty_glob_non_dict_yaml_and_trailing_newline(self) -> None:
        catalog = sc.load_catalog(self.root)
        self.assertEqual(catalog.definition_text("billing-events"), "asyncapi: 3.0.0")
        with self.assertRaises(sc.CatalogError):
            catalog.definition_text("does-not-exist")
        self.write("services/orders/catalog-info.yaml", "- not-a-mapping\n")
        self.assertIn("invalid-field", [i.code for i in sc.validate_catalog(self.root)])
        self.write("catalog-info.yaml", MULTI_ROOT.replace("./services/*/catalog-info.yaml", "./none/*/catalog-info.yaml"))
        self.assertIn("location-target-missing", [i.code for i in sc.validate_catalog(self.root)])
        bad_doc = {
            "apiVersion": sc.API_VERSION, "kind": "Component",
            "metadata": {"name": "ok\n", "annotations": {sc.BASE_URL_ENV_ANNOTATION: "GOOD_URL\n"}},
            "spec": {"type": "service", "lifecycle": "x", "owner": "o"},
        }
        self.assertGreaterEqual(len(sc.validate_document(bad_doc)), 2)


class CatalogHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def write(self, rel: str, text: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
        return path

    def test_unreadable_readme_and_text_emit_read_error_and_catalog_error(self) -> None:
        self.write("catalog-info.yaml", SVC_ALPHA_YAML)
        (self.root / "README.md").write_bytes(b"\xff\xfe\x00\x01")
        (self.root / "contracts").mkdir(parents=True, exist_ok=True)
        (self.root / "contracts/openapi.yaml").write_bytes(b"\xff\xfe\x00\x01")
        issues = sc.validate_catalog(self.root)
        read_errors = [i for i in issues if i.code == "read-error"]
        self.assertEqual(len(read_errors), 2, issues)
        catalog = sc.load_catalog(self.root)
        with self.assertRaises(sc.CatalogError):
            catalog.definition_text("accounts-http")

    def test_readme_rejects_multiline_hash_and_fenced_code_headings(self) -> None:
        self.write("catalog-info.yaml", (
            "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: svc}\n"
            "spec: {type: service, lifecycle: experimental, owner: team-a}\n"
        ))
        multiline = "# svc\n\n" + "".join(f"##\n{s}\n\n" for s in sc.README_REQUIRED_SECTIONS)
        self.write("README.md", multiline)
        missing_nl = [i for i in sc.validate_catalog(self.root) if i.code == "readme-section-missing"]
        self.assertEqual(len(missing_nl), len(sc.README_REQUIRED_SECTIONS))

        fenced = (
            "# svc\n\n## Purpose ##\r\nReal.\r\n\r\n"
            "```markdown\n## Owns data\n## Provides\n## Consumes\n```\n"
            "~~~markdown\n## Invariants\n## Failure modes\n## Run/Test\n~~~\n"
        )
        (self.root / "README.md").write_bytes(fenced.encode("utf-8"))
        missing_fenced = [i.message for i in sc.validate_catalog(self.root) if i.code == "readme-section-missing"]
        self.assertEqual(len(missing_fenced), len(sc.README_REQUIRED_SECTIONS) - 1, missing_fenced)
        self.assertFalse(any("Purpose" in msg for msg in missing_fenced))

    def test_cross_namespace_and_empty_namespace_refs_are_rejected(self) -> None:
        self.write("catalog-info.yaml", """\
            apiVersion: backstage.io/v1alpha1
            kind: System
            metadata: {name: shop}
            spec: {owner: team-a}
            ---
            apiVersion: backstage.io/v1alpha1
            kind: Component
            metadata: {name: svc, annotations: {agent-os.dev/base-url-env: FOO_URL}}
            spec:
              type: service
              lifecycle: experimental
              owner: team-a
              system: other-ns/shop
              providesApis: [api-a]
              consumesApis: ['api:/api-a', 'api:other-ns/api-a']
            ---
            apiVersion: backstage.io/v1alpha1
            kind: API
            metadata: {name: api-a}
            spec: {type: openapi, lifecycle: experimental, owner: team-a, system: shop, definition: 'openapi: 3.1.0'}
            """)
        self.write("README.md", README)
        unresolved = [i.message for i in sc.validate_catalog(self.root) if i.code == "unresolved-ref"]
        self.assertEqual(len(unresolved), 3, unresolved)
        index = sc.build_index(self.root)
        self.assertEqual(index.systems["shop"].services, ())
        self.assertEqual(index.apis["api-a"].consumers, ())

    def test_glob_targets_work_when_repo_path_contains_glob_metacharacters(self) -> None:
        bracketed = tempfile.TemporaryDirectory(prefix="repo[1]-")
        self.addCleanup(bracketed.cleanup)
        broot = Path(bracketed.name).resolve()
        (broot / "catalog-info.yaml").write_text(MULTI_ROOT, encoding="utf-8")
        svc = broot / "services/accounts"
        (svc / "contracts").mkdir(parents=True)
        (svc / "catalog-info.yaml").write_text(SVC_ALPHA_YAML, encoding="utf-8")
        (svc / "README.md").write_text(README, encoding="utf-8")
        (svc / "contracts/openapi.yaml").write_text("openapi: 3.1.0\n", encoding="utf-8")
        self.assertEqual(sc.validate_catalog(broot), [])
        self.assertEqual([e.name for e in sc.load_catalog(broot).by_kind("Component")], ["accounts"])

    def test_root_symlink_escape_rejected_whether_passed_as_dir_or_file(self) -> None:
        outer = tempfile.TemporaryDirectory()
        self.addCleanup(outer.cleanup)
        outer_p = Path(outer.name).resolve()
        repo = outer_p / "repo"
        repo.mkdir()
        outside = outer_p / "evil.yaml"
        outside.write_text(
            "apiVersion: backstage.io/v1alpha1\nkind: Domain\nmetadata: {name: evil}\nspec: {owner: o}\n",
            encoding="utf-8",
        )
        (repo / "catalog-info.yaml").symlink_to(outside)
        with self.assertRaises(sc.CatalogError):
            sc.load_catalog(repo)
        with self.assertRaises(sc.CatalogError):
            sc.load_catalog(repo / "catalog-info.yaml")

    def test_double_star_dotdot_glob_escaping_root_is_rejected(self) -> None:
        self.write("catalog-info.yaml", """\
            apiVersion: backstage.io/v1alpha1
            kind: Location
            metadata: {name: escape}
            spec: {targets: ['./services/**/../../nonexistent.yaml']}
            """)
        self.assertIn("path-outside-root", [i.code for i in sc.validate_catalog(self.root)])

    def test_build_index_excludes_undeclared_apis_and_wrong_kind_edges(self) -> None:
        self.write("catalog-info.yaml", """\
            apiVersion: backstage.io/v1alpha1
            kind: Component
            metadata: {name: provider}
            spec: {type: service, lifecycle: experimental, owner: o, providesApis: [ghost, 'component:provider']}
            ---
            apiVersion: backstage.io/v1alpha1
            kind: Component
            metadata: {name: consumer, annotations: {agent-os.dev/base-url-env: X_URL}}
            spec: {type: service, lifecycle: experimental, owner: o, consumesApis: [ghost, 'component:provider']}
            """)
        self.write("README.md", README)
        index = sc.build_index(self.root)
        self.assertEqual(index.apis, {})
        self.assertEqual(index.edges, ())
        self.assertEqual(index.services["consumer"].depends_on_services, ())

    def test_definition_lookup_accepts_api_refs_and_rejects_non_api_entities(self) -> None:
        self.write("catalog-info.yaml", SVC_BETA_YAML)
        self.write("README.md", README)
        catalog = sc.load_catalog(self.root)
        self.assertEqual(catalog.definition_text("api:billing-events"), "asyncapi: 3.0.0")
        self.assertEqual(catalog.definition_text("api:default/billing-events"), "asyncapi: 3.0.0")
        with self.assertRaises(sc.CatalogError):
            catalog.definition_path(catalog.get("Component", "billing"))
        with self.assertRaises(sc.CatalogError):
            catalog.definition_text("component:billing")

    def test_case_colliding_duplicates_and_empty_entity_ref_normalization(self) -> None:
        self.write("catalog-info.yaml", """\
            apiVersion: backstage.io/v1alpha1
            kind: Component
            metadata: {name: Accounts}
            spec: {type: service, lifecycle: experimental, owner: o}
            ---
            apiVersion: backstage.io/v1alpha1
            kind: Component
            metadata: {name: accounts}
            spec: {type: service, lifecycle: experimental, owner: o}
            ---
            apiVersion: backstage.io/v1alpha1
            kind: Component
            metadata: {name: ''}
            spec: {type: service, lifecycle: experimental, owner: o, system: missing}
            """)
        self.write("README.md", README)
        issues = sc.validate_catalog(self.root)
        self.assertTrue(any(i.code == "duplicate-name" for i in issues), issues)
        self.assertFalse(any(i.entity == "" for i in issues), issues)


if __name__ == "__main__":
    unittest.main()
