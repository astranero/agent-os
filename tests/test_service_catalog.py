"""Behavioral tests for `agent_os.service_catalog` (slice A2)."""

from __future__ import annotations

import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import service_catalog as sc  # noqa: E402

try:  # jsonschema is a dev-only dependency; the runtime validator is hand-coded.
    import jsonschema
except ImportError:  # pragma: no cover - reported via skip reason
    jsonschema = None

SCHEMA_PATH = PROJECT_ROOT / ".ai" / "policies" / "service-catalog.schema.json"
README = "# svc\n\n" + "".join(f"## {s}\n\nText.\n\n" for s in sc.README_REQUIRED_SECTIONS)

ROOT_CATALOG = """\
apiVersion: backstage.io/v1alpha1
kind: Domain
metadata: {name: commerce}
spec: {owner: team-a}
---
apiVersion: backstage.io/v1alpha1
kind: System
metadata:
  name: shop
  annotations: {agent-os.dev/topology: modular-monolith}
spec: {owner: team-a, domain: commerce}
---
apiVersion: backstage.io/v1alpha1
kind: Location
metadata: {name: services}
spec:
  type: file
  targets: [./services/*/catalog-info.yaml]
"""

ALPHA_SVC_YAML = """\
apiVersion: backstage.io/v1alpha1
kind: Component
metadata: {name: accounts}
spec: {type: service, lifecycle: experimental, owner: team-a, system: shop,
       providesApis: [accounts-http], consumesApis: []}
---
apiVersion: backstage.io/v1alpha1
kind: API
metadata: {name: accounts-http}
spec:
  type: openapi
  lifecycle: experimental
  owner: team-a
  system: shop
  definition: {$text: ./contracts/openapi.yaml}
"""

BETA_SVC_YAML = """\
apiVersion: backstage.io/v1alpha1
kind: Component
metadata:
  name: billing
  annotations: {agent-os.dev/base-url-env: ACCOUNTS_BASE_URL}
spec: {type: service, lifecycle: experimental, owner: team-b, system: shop,
       providesApis: [], consumesApis: ["api:accounts-http"]}
"""


class CatalogFixture(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.write("catalog-info.yaml", ROOT_CATALOG)
        for svc, text in (("accounts", ALPHA_SVC_YAML), ("billing", BETA_SVC_YAML)):
            self.write(f"services/{svc}/catalog-info.yaml", text)
            self.write(f"services/{svc}/README.md", README)
        self.write("services/accounts/contracts/openapi.yaml", "openapi: 3.1.0\n")

    def write(self, rel: str, text: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
        return path

    def codes(self) -> list[str]:
        return [issue.code for issue in sc.validate_catalog(self.root)]


class LoadCatalogTests(CatalogFixture):
    def test_valid_catalog_loads_every_kind_and_has_no_issues(self) -> None:
        catalog = sc.load_catalog(self.root)
        kinds = sorted({entity.kind for entity in catalog.entities})
        self.assertEqual(kinds, ["API", "Component", "Domain", "Location", "System"])
        self.assertEqual([e.name for e in catalog.by_kind("Component")], ["accounts", "billing"])
        self.assertEqual(sc.validate_catalog(catalog), [])
        self.assertEqual(catalog.get("System", "shop").annotations[sc.TOPOLOGY_ANNOTATION],
                         "modular-monolith")

    def test_entity_records_relative_source_and_service_dir(self) -> None:
        billing = sc.load_catalog(self.root).get("Component", "billing")
        self.assertEqual(billing.source, self.root / "services/billing/catalog-info.yaml")
        self.assertEqual(billing.ref, "component:billing")

    def test_text_definition_resolves_to_contract_file(self) -> None:
        catalog = sc.load_catalog(self.root)
        api = catalog.get("API", "accounts-http")
        self.assertEqual(catalog.definition_path(api),
                         self.root / "services/accounts/contracts/openapi.yaml")
        self.assertEqual(catalog.definition_text(api), "openapi: 3.1.0\n")

    def test_nested_location_and_cycles_are_followed_once(self) -> None:
        self.write("catalog-info.yaml", ROOT_CATALOG + textwrap.dedent("""\
            ---
            apiVersion: backstage.io/v1alpha1
            kind: Location
            metadata: {name: loop}
            spec: {target: ./catalog-info.yaml}
            """))
        catalog = sc.load_catalog(self.root)
        self.assertEqual(len(catalog.by_kind("Component")), 2)
        self.assertEqual(self.codes(), [])

    def test_missing_root_file_raises_catalog_error(self) -> None:
        (self.root / "catalog-info.yaml").unlink()
        with self.assertRaises(sc.CatalogError):
            sc.load_catalog(self.root)

    def test_yaml_error_is_reported_not_raised(self) -> None:
        self.write("services/billing/catalog-info.yaml", "kind: [unclosed\n")
        self.assertIn("yaml-error", self.codes())


class LocationAndTextIssueTests(CatalogFixture):
    def test_missing_location_target_is_reported(self) -> None:
        self.write("catalog-info.yaml", ROOT_CATALOG.replace(
            "targets: [./services/*/catalog-info.yaml]", "target: ./nope/catalog-info.yaml"))
        self.assertIn("location-target-missing", self.codes())

    def test_location_target_escaping_root_is_rejected(self) -> None:
        self.write("catalog-info.yaml", ROOT_CATALOG.replace(
            "./services/*/catalog-info.yaml", "../outside/catalog-info.yaml"))
        self.assertIn("path-outside-root", self.codes())

    def test_missing_text_file_is_reported(self) -> None:
        (self.root / "services/accounts/contracts/openapi.yaml").unlink()
        self.assertIn("text-missing", self.codes())

    def test_text_escaping_root_is_rejected(self) -> None:
        self.write("services/accounts/catalog-info.yaml",
                   ALPHA_SVC_YAML.replace("./contracts/openapi.yaml", "../../../etc/passwd"))
        self.assertIn("path-outside-root", self.codes())


class CrossReferenceIssueTests(CatalogFixture):
    def test_duplicate_names_within_a_kind_are_reported(self) -> None:
        self.write("services/billing/catalog-info.yaml", BETA_SVC_YAML.replace("name: billing", "name: accounts"))
        issues = sc.validate_catalog(self.root)
        dup = [i for i in issues if i.code == "duplicate-name"]
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0].entity, "component:accounts")

    def test_unresolved_consumed_and_provided_apis_are_reported(self) -> None:
        self.write("services/billing/catalog-info.yaml",
                   BETA_SVC_YAML.replace("providesApis: []", "providesApis: [billing-http]")
                   .replace("api:accounts-http", "api:ghost-http"))
        messages = [i.message for i in sc.validate_catalog(self.root) if i.code == "unresolved-ref"]
        self.assertTrue(any("ghost-http" in m for m in messages), messages)
        self.assertTrue(any("billing-http" in m for m in messages), messages)

    def test_unresolved_system_and_domain_are_reported(self) -> None:
        self.write("services/billing/catalog-info.yaml", BETA_SVC_YAML.replace("system: shop", "system: nowhere"))
        self.write("catalog-info.yaml", ROOT_CATALOG.replace("domain: commerce", "domain: lost"))
        messages = [i.message for i in sc.validate_catalog(self.root) if i.code == "unresolved-ref"]
        self.assertEqual(len(messages), 2, messages)

    def test_api_with_two_providers_is_reported(self) -> None:
        self.write("services/billing/catalog-info.yaml",
                   BETA_SVC_YAML.replace("providesApis: []", "providesApis: [accounts-http]"))
        self.assertIn("api-multiple-providers", self.codes())


class ReadmeAndEnvIssueTests(CatalogFixture):
    def test_missing_readme_is_reported(self) -> None:
        (self.root / "services/billing/README.md").unlink()
        self.assertIn("readme-missing", self.codes())

    def test_readme_missing_section_names_the_section(self) -> None:
        self.write("services/billing/README.md", README.replace("## Failure modes", "## Failures"))
        issues = [i for i in sc.validate_catalog(self.root) if i.code == "readme-section-missing"]
        self.assertEqual(len(issues), 1)
        self.assertIn("Failure modes", issues[0].message)

    def test_consumer_without_base_url_env_is_reported(self) -> None:
        self.write("services/billing/catalog-info.yaml", BETA_SVC_YAML.replace(
            "  annotations: {agent-os.dev/base-url-env: ACCOUNTS_BASE_URL}\n", ""))
        self.assertIn("base-url-env-missing", self.codes())

    def test_invalid_base_url_env_name_is_reported(self) -> None:
        self.write("services/billing/catalog-info.yaml", BETA_SVC_YAML.replace("ACCOUNTS_BASE_URL", "accounts-url"))
        self.assertIn("invalid-field", self.codes())

    def test_issue_string_format_is_stable(self) -> None:
        (self.root / "services/billing/README.md").unlink()
        issue = next(i for i in sc.validate_catalog(self.root) if i.code == "readme-missing")
        self.assertEqual(issue.source, "services/billing/catalog-info.yaml")
        self.assertTrue(str(issue).startswith(
            "services/billing/catalog-info.yaml: error [readme-missing] component:billing: "))


VALID_DOCS = [
    {"apiVersion": sc.API_VERSION, "kind": "Domain", "metadata": {"name": "d"}, "spec": {"owner": "o"}},
    {"apiVersion": sc.API_VERSION, "kind": "System", "metadata": {"name": "s", "annotations": {
        sc.TOPOLOGY_ANNOTATION: "microservices"}}, "spec": {"owner": "o", "domain": "d"}},
    {"apiVersion": sc.API_VERSION, "kind": "Component", "metadata": {"name": "c"},
     "spec": {"type": "service", "lifecycle": "x", "owner": "o", "consumesApis": ["a"]}},
    {"apiVersion": sc.API_VERSION, "kind": "API", "metadata": {"name": "a"},
     "spec": {"type": "asyncapi", "lifecycle": "x", "owner": "o", "definition": {"$text": "./c.yaml"}}},
    {"apiVersion": sc.API_VERSION, "kind": "API", "metadata": {"name": "inline"},
     "spec": {"type": "openapi", "lifecycle": "x", "owner": "o", "definition": "openapi: 3.1.0"}},
    {"apiVersion": sc.API_VERSION, "kind": "Location", "metadata": {"name": "l"}, "spec": {"targets": ["./a.yaml"]}},
]


def _mutate(index: int, path: tuple[str, ...], value: object) -> dict:
    doc = json.loads(json.dumps(VALID_DOCS[index]))
    node = doc
    for key in path[:-1]:
        node = node[key]
    if value is _DELETE:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return doc


_DELETE = object()
INVALID_DOCS = [
    _mutate(0, ("apiVersion",), "backstage.io/v2"),
    _mutate(0, ("kind",), "Group"),
    _mutate(0, ("metadata", "name"), "bad name!"),
    _mutate(0, ("metadata", "name"), "x" * 64),
    _mutate(0, ("spec", "owner"), _DELETE),
    _mutate(1, ("metadata", "annotations", sc.TOPOLOGY_ANNOTATION), "serverless"),
    _mutate(2, ("spec", "lifecycle"), _DELETE),
    _mutate(2, ("spec", "consumesApis"), "a"),
    _mutate(2, ("metadata", "annotations"), {sc.BASE_URL_ENV_ANNOTATION: "lower_case"}),
    _mutate(3, ("spec", "type"), "soap"),
    _mutate(3, ("spec", "definition"), {"$text": "./a", "extra": 1}),
    _mutate(3, ("spec", "definition"), _DELETE),
    _mutate(5, ("spec", "targets"), []),
    _mutate(5, ("spec",), {"target": "./a", "targets": ["./b"]}),
    _mutate(5, ("spec",), {"type": "url", "target": "https://x"}),
    _mutate(0, ("spec",), "not-a-mapping"),
    _mutate(0, ("metadata",), _DELETE),
]


class SchemaCrossCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_schema_constants_match_module_constants(self) -> None:
        self.assertEqual(self.schema["properties"]["apiVersion"]["const"], sc.API_VERSION)
        self.assertEqual(tuple(self.schema["properties"]["kind"]["enum"]), sc.SUPPORTED_KINDS)
        self.assertEqual(self.schema["$defs"]["entityName"]["pattern"], sc.NAME_PATTERN.pattern)
        self.assertEqual(self.schema["$defs"]["envVarName"]["pattern"], sc.ENV_VAR_PATTERN.pattern)
        self.assertEqual(tuple(self.schema["$defs"]["apiSpec"]["properties"]["type"]["enum"]),
                         sc.API_TYPES)

    def test_hand_coded_validator_accepts_valid_and_rejects_invalid_documents(self) -> None:
        for doc in VALID_DOCS:
            self.assertEqual(sc.validate_document(doc), [], doc)
        for doc in INVALID_DOCS:
            self.assertNotEqual(sc.validate_document(doc), [], doc)

    def test_jsonschema_agrees_with_hand_coded_validator(self) -> None:
        if jsonschema is None:
            raise unittest.SkipTest("jsonschema not installed: schema cross-check UNVERIFIED")
        validator_cls = jsonschema.validators.validator_for(self.schema)
        validator_cls.check_schema(self.schema)
        validator = validator_cls(self.schema)
        for doc in VALID_DOCS + INVALID_DOCS:
            schema_ok = not list(validator.iter_errors(doc))
            hand_ok = not sc.validate_document(doc)
            self.assertEqual(schema_ok, hand_ok, doc)


if __name__ == "__main__":
    unittest.main()
