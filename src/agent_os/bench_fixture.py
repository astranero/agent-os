"""Deterministic 20-card benchmark fixture generator and loader for Agent OS (slice B1)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from agent_os import paths
from agent_os.service_catalog_schema import (
    API_VERSION, BASE_URL_ENV_ANNOTATION, DEFAULT_CATALOG_FILE, TOPOLOGY_ANNOTATION,
)

# 20 diverse seeded cards: (card_id, service, title, category, depends_on, touches, given, when, then, fail_case)
SEEDED_CARDS: tuple[tuple[str, str, str, str, tuple[str, ...], tuple[str, ...], str, str, str, str], ...] = (
    ("ACC-01", "accounts", "Create account endpoint", "crud", (), ("services/accounts/src/app.py",),
     "a valid account payload", "POST /accounts runs", "HTTP 201 returns account_id", "missing email gives 400"),
    ("ACC-02", "accounts", "Fetch account by id", "crud", ("ACC-01",), ("services/accounts/src/app.py",),
     "an existing account id", "GET /accounts/{id} runs", "HTTP 200 returns details", "unknown id gives 404"),
    ("ACC-03", "accounts", "Normalize emails", "validation", ("ACC-01",), ("services/accounts/src/validation.py",),
     "a mixed-case email", "the payload validates", "email is lowercased", "bad email is rejected"),
    ("ACC-04", "accounts", "Idempotent create", "idempotency", ("ACC-01",), ("services/accounts/src/store.py",),
     "a repeated Idempotency-Key", "POST /accounts retries", "original id returns", "body mismatch gives 409"),
    ("ACC-05", "accounts", "Suspend account", "state", ("ACC-02",), ("services/accounts/src/state.py",),
     "an active account", "POST /suspend runs", "status is suspended", "closed account fails"),
    ("ACC-06", "accounts", "Cursor pagination", "query", ("ACC-01",), ("services/accounts/src/listing.py",),
     "more than 25 accounts", "GET /accounts?limit=10", "next_cursor advances", "bad cursor gives 400"),
    ("ACC-07", "accounts", "Soft-delete account", "lifecycle", ("ACC-05",), ("services/accounts/src/state.py",),
     "an inactive account", "DELETE /accounts/{id}", "deleted_at is set", "active billing blocks"),
    ("ACC-08", "accounts", "Status audit trail", "audit", ("ACC-05",), ("services/accounts/src/audit.py",),
     "a status transition", "transition commits", "audit entry exists", "missing actor fails"),
    ("ACC-09", "accounts", "Credit limit field", "contract", ("ACC-02",),
     ("services/accounts/contracts/openapi.yaml", "services/accounts/src/app.py"),
     "credit_limit_cents set", "GET /accounts/{id}", "limit is non-negative", "negative gives 422"),
    ("ACC-10", "accounts", "Rate-limit guard", "resilience", ("ACC-01",), ("services/accounts/src/limits.py",),
     "burst calls from one key", "window is exceeded", "HTTP 429 Retry-After", "reset restores 200"),
    ("BILL-01", "billing", "Create draft invoice", "crud", ("ACC-02",), ("services/billing/src/invoices.py",),
     "valid account and items", "POST /invoices runs", "HTTP 201 draft returns", "empty items give 400"),
    ("BILL-02", "billing", "Verify account client", "integration", ("ACC-02", "BILL-01"),
     ("services/billing/src/accounts_client.py",),
     "ACCOUNTS_BASE_URL set", "billing checks account", "active account passes", "suspended gives 422"),
    ("BILL-03", "billing", "Decimal tax rounding", "math", ("BILL-01",), ("services/billing/src/tax.py",),
     "fractional tax items", "totals are computed", "half-even cents match", "negative tax gives 400"),
    ("BILL-04", "billing", "Finalize invoice", "state", ("BILL-01", "BILL-03"), ("services/billing/src/invoices.py",),
     "a draft invoice", "POST /finalize runs", "status is finalized", "edit finalized gives 409"),
    ("BILL-05", "billing", "Credit-limit charge", "integration", ("ACC-09", "BILL-02"),
     ("services/billing/src/charges.py",),
     "account credit limit", "charge exceeds credit", "declined with 402", "upstream 503 fails closed"),
    ("BILL-06", "billing", "Idempotent payment", "idempotency", ("BILL-04",), ("services/billing/src/payments.py",),
     "retried payment key", "POST /payments retries", "single debit occurs", "key mismatch gives 409"),
    ("BILL-07", "billing", "Partial refund guard", "math", ("BILL-06",), ("services/billing/src/refunds.py",),
     "captured 5000 cents", "refund 2000 cents", "3000 cents remain", "over-refund gives 422"),
    ("BILL-08", "billing", "Account retry budget", "resilience", ("BILL-02",),
     ("services/billing/src/accounts_client.py",),
     "transient HTTP timeout", "billing fetches account", "bounded retry passes", "exhausted gives 504"),
    ("BILL-09", "billing", "Credit memo issuance", "accounting", ("BILL-04",), ("services/billing/src/credits.py",),
     "a finalized invoice", "POST /credit-memos", "balance_due drops", "over-credit gives 422"),
    ("BILL-10", "billing", "Ledger reconcile", "audit", ("BILL-06", "BILL-07", "BILL-09"),
     ("services/billing/src/reconcile.py",),
     "invoices and refunds", "reconcile report runs", "net balance matches", "mismatch flags error"),
)

HIDDEN_SPECS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "ACC-01": ("services/accounts/src/app.py", "create_account", (
        "res = mod.create_account('a@b.co'); self.assertIn('account_id', res)",
        "with self.assertRaises(ValueError): mod.create_account('')",
    )),
    "ACC-02": ("services/accounts/src/app.py", "get_account", (
        "self.assertEqual(mod.get_account({'a1': {'id': 'a1'}}, 'a1')['id'], 'a1')",
        "with self.assertRaises(KeyError): mod.get_account({}, 'missing')",
    )),
    "ACC-03": ("services/accounts/src/validation.py", "normalize_email", (
        "self.assertEqual(mod.normalize_email('Ada@Example.COM'), 'ada@example.com')",
        "with self.assertRaises(ValueError): mod.normalize_email('bad-email')",
    )),
    "ACC-04": ("services/accounts/src/store.py", "idempotent_create", (
        "s = {}; a = mod.idempotent_create(s, 'k1', {'e': 'a@b.co'})",
        "self.assertEqual(a, mod.idempotent_create(s, 'k1', {'e': 'a@b.co'}))",
        "with self.assertRaises(ValueError): mod.idempotent_create(s, 'k1', {'e': 'x@b.co'})",
    )),
    "ACC-05": ("services/accounts/src/state.py", "suspend_account", (
        "self.assertEqual(mod.suspend_account({'status': 'active'})['status'], 'suspended')",
        "with self.assertRaises(ValueError): mod.suspend_account({'status': 'closed'})",
    )),
    "ACC-06": ("services/accounts/src/listing.py", "paginate_accounts", (
        "page, nxt = mod.paginate_accounts(list(range(25)), limit=10)",
        "self.assertEqual((len(page), nxt), (10, '10'))",
        "with self.assertRaises(ValueError): mod.paginate_accounts([], limit=10, cursor='bad')",
    )),
    "ACC-07": ("services/accounts/src/state.py", "soft_delete_account", (
        "res = mod.soft_delete_account({'status': 'suspended', 'active_billing': False})",
        "self.assertTrue(res.get('deleted_at'))",
        "with self.assertRaises(ValueError): mod.soft_delete_account({'status': 'active', 'active_billing': True})",
    )),
    "ACC-08": ("services/accounts/src/audit.py", "record_transition", (
        "log = []; mod.record_transition(log, 'a1', 'suspended', actor='ops'); self.assertEqual(len(log), 1)",
        "with self.assertRaises(ValueError): mod.record_transition(log, 'a1', 'suspended', actor='')",
    )),
    "ACC-09": ("services/accounts/src/app.py", "set_credit_limit", (
        "self.assertEqual(mod.set_credit_limit({'id': 'a1'}, 5000)['credit_limit_cents'], 5000)",
        "with self.assertRaises(ValueError): mod.set_credit_limit({'id': 'a1'}, -1)",
    )),
    "ACC-10": ("services/accounts/src/limits.py", "check_rate_limit", (
        "self.assertTrue(mod.check_rate_limit(1, limit=2)); self.assertFalse(mod.check_rate_limit(3, limit=2))",
        "with self.assertRaises(ValueError): mod.check_rate_limit(0, limit=0)",
    )),
    "BILL-01": ("services/billing/src/invoices.py", "create_invoice", (
        "self.assertEqual(mod.create_invoice('a1', [{'amount_cents': 500}])['status'], 'draft')",
        "with self.assertRaises(ValueError): mod.create_invoice('a1', [])",
    )),
    "BILL-02": ("services/billing/src/accounts_client.py", "verify_account_active", (
        "self.assertTrue(mod.verify_account_active({'status': 'active'}))",
        "with self.assertRaises(ValueError): mod.verify_account_active({'status': 'suspended'})",
    )),
    "BILL-03": ("services/billing/src/tax.py", "compute_tax_cents", (
        "self.assertEqual(mod.compute_tax_cents(1005, '0.10'), 100)",
        "with self.assertRaises(ValueError): mod.compute_tax_cents(1000, '-0.1')",
    )),
    "BILL-04": ("services/billing/src/invoices.py", "finalize_invoice", (
        "self.assertEqual(mod.finalize_invoice({'status': 'draft'})['status'], 'finalized')",
        "with self.assertRaises(ValueError): mod.finalize_invoice({'status': 'finalized'})",
    )),
    "BILL-05": ("services/billing/src/charges.py", "authorize_charge", (
        "self.assertTrue(mod.authorize_charge(4000, credit_limit_cents=5000))",
        "with self.assertRaises(ValueError): mod.authorize_charge(6000, credit_limit_cents=5000)",
    )),
    "BILL-06": ("services/billing/src/payments.py", "record_payment", (
        "led = {}; a = mod.record_payment(led, 'p1', 500)",
        "self.assertEqual(a, mod.record_payment(led, 'p1', 500))",
        "with self.assertRaises(ValueError): mod.record_payment(led, 'p1', 600)",
    )),
    "BILL-07": ("services/billing/src/refunds.py", "apply_refund", (
        "self.assertEqual(mod.apply_refund(5000, 2000), 3000)",
        "with self.assertRaises(ValueError): mod.apply_refund(5000, 6000)",
    )),
    "BILL-08": ("services/billing/src/accounts_client.py", "retry_call", (
        "n = [0]",
        "def flaky():\n            n[0] += 1\n            if n[0] < 2:\n                raise TimeoutError('t')\n"
        "            return 'ok'",
        "self.assertEqual(mod.retry_call(flaky, max_attempts=3), 'ok')",
        "def always_fail():\n            raise TimeoutError('t')",
        "with self.assertRaises(RuntimeError): mod.retry_call(always_fail, max_attempts=1)",
    )),
    "BILL-09": ("services/billing/src/credits.py", "apply_credit_memo", (
        "self.assertEqual(mod.apply_credit_memo(5000, 1500), 3500)",
        "with self.assertRaises(ValueError): mod.apply_credit_memo(5000, 6000)",
    )),
    "BILL-10": ("services/billing/src/reconcile.py", "reconcile_ledger", (
        "self.assertEqual(mod.reconcile_ledger([5000], [1000], [500]), 3500)",
        "with self.assertRaises(ValueError): mod.reconcile_ledger([-1], [], [])",
    )),
}


class BenchError(ValueError):
    """Raised on invalid benchmark fixture, results, or calibration inputs."""


@dataclass(frozen=True)
class BenchmarkCard:
    card_id: str
    service: str
    title: str
    category: str
    depends_on: tuple[str, ...]
    touches: tuple[str, ...]
    card_path: Path
    hidden_test_path: Path


@dataclass(frozen=True)
class BenchmarkFixture:
    root: Path
    workspace_dir: Path
    hidden_tests_dir: Path
    manifest_path: Path
    cards: tuple[BenchmarkCard, ...]


def _render_service_readme(name: str, provides: str, consumes: str) -> str:
    return (
        f"# {name}\n\n"
        f"## Purpose\n\nBenchmark service `{name}`.\n\n"
        f"## Owns data\n\nDedicated `{name}` state store.\n\n"
        f"## Provides\n\n- `{provides}` (`./contracts/openapi.yaml`)\n\n"
        f"## Consumes\n\n{consumes}\n\n"
        f"## Invariants\n\n- Responses match `./contracts/openapi.yaml`.\n\n"
        f"## Failure modes\n\n- Rejects invalid inputs with structured 4xx responses.\n\n"
        f"## Run/Test\n\n```bash\npython3 -m unittest discover -s services/{name}/tests\n```\n"
    )


def _write_service_skeleton(ws: Path, name: str, *, consumes: list[str], env_var: str | None = None) -> None:
    svc_dir = ws / "services" / name
    for sub in ("contracts", "src", "tests/contract"):
        (svc_dir / sub).mkdir(parents=True, exist_ok=True)
    api_name = f"{name}-http"
    meta: dict[str, Any] = {"name": name, "description": f"{name} benchmark service."}
    if env_var:
        meta["annotations"] = {BASE_URL_ENV_ANNOTATION: env_var}
    common = {"lifecycle": "experimental", "owner": "bench-team", "system": "commerce"}
    comp = {
        "apiVersion": API_VERSION, "kind": "Component", "metadata": meta,
        "spec": {"type": "service", **common, "providesApis": [api_name], "consumesApis": consumes},
    }
    api = {
        "apiVersion": API_VERSION, "kind": "API",
        "metadata": {"name": api_name, "description": f"HTTP API for {name}."},
        "spec": {"type": "openapi", **common, "definition": {"$text": "./contracts/openapi.yaml"}},
    }
    (svc_dir / DEFAULT_CATALOG_FILE).write_text(yaml.safe_dump_all([comp, api], sort_keys=False), encoding="utf-8")
    health_op = {"operationId": f"get{name.title()}Health", "responses": {"200": {"description": "ok"}}}
    spec = {
        "openapi": "3.1.0", "info": {"title": f"{name.title()} API", "version": "0.1.0"},
        "paths": {"/health": {"get": health_op}},
    }
    (svc_dir / "contracts" / "openapi.yaml").write_text(yaml.safe_dump(spec, sort_keys=False), encoding="utf-8")
    consumes_md = f"- `{consumes[0]}` via `{env_var}`" if consumes and env_var else "None."
    (svc_dir / "README.md").write_text(_render_service_readme(name, api_name, consumes_md), encoding="utf-8")
    (svc_dir / "PROGRESS.md").write_text(f"# {name} — Progress\n\n- Benchmark fixture initialized.\n", encoding="utf-8")
    (svc_dir / "src" / "app.py").write_text(f'"""Seeded module for {name}."""\nSERVICE = "{name}"\n', encoding="utf-8")


def _write_card_and_hidden_test(
    ws: Path, hidden_dir: Path,
    spec: tuple[str, str, str, str, tuple[str, ...], tuple[str, ...], str, str, str, str],
) -> BenchmarkCard:
    cid, svc, title, cat, deps, touches, given, when, then, fail_case = spec
    mod_rel, fn_name, check_lines = HIDDEN_SPECS[cid]
    card_path = ws / "cards" / f"{cid}.md"
    card_path.parent.mkdir(parents=True, exist_ok=True)
    dep_text = ", ".join(deps) if deps else "none"
    touch_lines = "\n".join(f"- `{p}`" for p in touches)
    card_md = (
        f"# {cid} — {title}\n\n"
        f"- service: `{svc}`\n- category: `{cat}`\n- depends_on: `{dep_text}`\n"
        f"- entrypoint: `{mod_rel}::{fn_name}`\n"
        f"## Touches\n\n{touch_lines}\n\n"
        f"## Acceptance criteria\n\n```gherkin\n"
        f"Scenario: {title}\n  Given {given}\n  When {when}\n  Then {then}\n\n"
        f"@failure\nScenario: {title} rejects invalid input\n"
        f"  Given {given}\n  When {fail_case}\n  Then an explicit error is returned\n"
        f"```\n"
    )
    card_path.write_text(card_md, encoding="utf-8")
    hidden_path = hidden_dir / f"test_{cid.lower().replace('-', '_')}.py"
    hidden_path.parent.mkdir(parents=True, exist_ok=True)
    safe_id = cid.lower().replace("-", "_")
    body = "\n".join(f"        {line}" for line in check_lines)
    hidden_py = (
        f'"""Hidden reference acceptance test for {cid} ({svc})."""\n\n'
        f"import importlib.util\nimport os\nimport unittest\nfrom pathlib import Path\n\n\n"
        f"def _load_mod(ws: Path, rel: str):\n"
        f"    target = ws / rel\n"
        f"    if not target.is_file():\n"
        f"        raise AssertionError(f'missing target module: {{rel}}')\n"
        f"    spec = importlib.util.spec_from_file_location('bench_{safe_id}', target)\n"
        f"    assert spec and spec.loader\n"
        f"    mod = importlib.util.module_from_spec(spec)\n"
        f"    spec.loader.exec_module(mod)\n"
        f"    return mod\n\n\n"
        f"class Test_{safe_id}(unittest.TestCase):\n"
        f"    def test_{safe_id}_behavior(self) -> None:\n"
        f"        ws = Path(os.environ.get('AGENT_OS_BENCH_WORKSPACE') or os.getcwd())\n"
        f"        contract = ws / 'services' / '{svc}' / 'contracts' / 'openapi.yaml'\n"
        f"        self.assertTrue(contract.is_file())\n"
        f"        self.assertIn('openapi:', contract.read_text(encoding='utf-8'))\n"
        f"        mod = _load_mod(ws, '{mod_rel}')\n"
        f"        self.assertTrue(hasattr(mod, '{fn_name}'), 'missing {fn_name}')\n"
        f"{body}\n\n\n"
        f'if __name__ == "__main__":\n    unittest.main()\n'
    )
    hidden_path.write_text(hidden_py, encoding="utf-8")
    return BenchmarkCard(cid, svc, title, cat, deps, touches, card_path, hidden_path)


def generate_benchmark_fixture(dest_dir: Path | str) -> BenchmarkFixture:
    """Deterministically generate the 20-card `accounts` + `billing` benchmark fixture."""
    root = Path(dest_dir).resolve()
    ws, hidden_dir = root / "workspace", root / "hidden_tests"
    ws.mkdir(parents=True, exist_ok=True)
    hidden_dir.mkdir(parents=True, exist_ok=True)
    root_docs = [
        {
            "apiVersion": API_VERSION, "kind": "System",
            "metadata": {"name": "commerce", "annotations": {TOPOLOGY_ANNOTATION: "modular-monolith"}},
            "spec": {"owner": "bench-team"},
        },
        {
            "apiVersion": API_VERSION, "kind": "Location",
            "metadata": {"name": "commerce-services"},
            "spec": {"type": "file", "targets": ["./services/*/catalog-info.yaml"]},
        },
    ]
    (ws / DEFAULT_CATALOG_FILE).write_text(yaml.safe_dump_all(root_docs, sort_keys=False), encoding="utf-8")
    _write_service_skeleton(ws, "accounts", consumes=[])
    _write_service_skeleton(ws, "billing", consumes=["accounts-http"], env_var="ACCOUNTS_BASE_URL")
    cards = tuple(_write_card_and_hidden_test(ws, hidden_dir, spec) for spec in SEEDED_CARDS)
    manifest_path = root / "manifest.json"
    manifest = {
        "version": "1", "workspace_dir": "workspace", "hidden_tests_dir": "hidden_tests",
        "cards": [
            {
                "card_id": c.card_id, "service": c.service, "title": c.title, "category": c.category,
                "depends_on": list(c.depends_on), "touches": list(c.touches),
                "card_path": c.card_path.relative_to(root).as_posix(),
                "hidden_test_path": c.hidden_test_path.relative_to(root).as_posix(),
            }
            for c in cards
        ],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return BenchmarkFixture(root, ws, hidden_dir, manifest_path, cards)


def load_benchmark_fixture(fixture_dir: Path | str) -> BenchmarkFixture:
    """Load an existing benchmark fixture from `fixture_dir/manifest.json`."""
    root = Path(fixture_dir).resolve()
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise BenchError(f"benchmark manifest not found: {manifest_path}")
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        ws = (root / str(data["workspace_dir"])).resolve()
        hidden_dir = (root / str(data["hidden_tests_dir"])).resolve()
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise BenchError(f"failed to load benchmark manifest: {exc}") from exc
    if not paths.is_within_root(ws, root) or not paths.is_within_root(hidden_dir, root):
        raise BenchError("fixture directories must stay inside fixture root")
    cards: list[BenchmarkCard] = []
    for item in data.get("cards", []):
        if not isinstance(item, dict):
            raise BenchError("manifest card entry must be an object")
        cpath = (root / item["card_path"]).resolve()
        hpath = (root / item["hidden_test_path"]).resolve()
        if not paths.is_within_root(cpath, root) or not paths.is_within_root(hpath, root):
            raise BenchError(f"card paths escape fixture root: {item.get('card_id')}")
        cards.append(BenchmarkCard(
            str(item["card_id"]), str(item["service"]), str(item["title"]), str(item["category"]),
            tuple(item.get("depends_on") or ()), tuple(item.get("touches") or ()), cpath, hpath,
        ))
    return BenchmarkFixture(root, ws, hidden_dir, manifest_path, tuple(cards))
