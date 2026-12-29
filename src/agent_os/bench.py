"""Benchmark harness and verifier calibration for Agent OS (slice B1)."""

from __future__ import annotations

import argparse
import contextvars
import hashlib
import json
import math
import statistics
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

import yaml

from agent_os import paths, run_ledger, telemetry
from agent_os.service_catalog_schema import (
    API_VERSION, BASE_URL_ENV_ANNOTATION, DEFAULT_CATALOG_FILE, TOPOLOGY_ANNOTATION,
)

Z_95 = 1.959963984540054
HUMAN_LABELS = frozenset({"agree", "false_pass", "false_reject"})
VERIFIER_VERDICTS = frozenset({"pass", "reject"})

# 20 diverse seeded cards: (card_id, service, title, category, depends_on, touches, given, when, then, fail_case)
_SEEDED_CARDS: tuple[tuple[str, str, str, str, tuple[str, ...], tuple[str, ...], str, str, str, str], ...] = (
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


@dataclass(frozen=True)
class CardOutcome:
    arm: str
    card_id: str
    service: str
    passed: bool
    strikes: int
    tokens: int
    quota_pct: float
    wall_s: float
    verifier_verdict: str | None = None
    failure_category: str | None = None
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BenchmarkResult:
    fixture_dir: str
    outcomes: tuple[CardOutcome, ...]
    created_at: str
    trace_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "fixture_dir": self.fixture_dir,
            "created_at": self.created_at,
            "trace_id": self.trace_id,
            "outcomes": [o.to_dict() for o in self.outcomes],
        }


@dataclass(frozen=True)
class VerifierLabel:
    card_id: str
    arm: str
    verifier_verdict: str
    human_label: str
    notes: str
    labeled_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


CardRunner = Callable[[BenchmarkCard, Path, Path], CardOutcome | Mapping[str, Any]]


def wilson_ci(successes: int, total: int, z: float = Z_95) -> tuple[float, float]:
    """Compute Wilson score confidence interval `(low, high)` in `[0.0, 1.0]`."""
    if total < 0 or successes < 0 or successes > total:
        raise BenchError(f"invalid counts for wilson_ci: {successes}/{total}")
    if total == 0:
        return (0.0, 0.0)
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z / denom) * math.sqrt((p * (1.0 - p)) / total + z2 / (4.0 * total * total))
    return (max(0.0, center - margin), min(1.0, center + margin))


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
    card_path = ws / "cards" / f"{cid}.md"
    card_path.parent.mkdir(parents=True, exist_ok=True)
    dep_text = ", ".join(deps) if deps else "none"
    touch_lines = "\n".join(f"- `{p}`" for p in touches)
    card_md = (
        f"# {cid} — {title}\n\n"
        f"- service: `{svc}`\n- category: `{cat}`\n- depends_on: `{dep_text}`\n"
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
    hidden_py = (
        f'"""Hidden reference acceptance test for {cid} ({svc})."""\n\n'
        f"from pathlib import Path\nimport unittest\n\n\n"
        f"class Test_{safe_id}(unittest.TestCase):\n"
        f"    def test_{safe_id}_behavior(self) -> None:\n"
        f'        ws = Path(__file__).resolve().parents[1] / "workspace"\n'
        f'        contract = ws / "services" / "{svc}" / "contracts" / "openapi.yaml"\n'
        f"        self.assertTrue(contract.is_file())\n"
        f'        self.assertIn("openapi:", contract.read_text(encoding="utf-8"))\n\n\n'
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
    cards = tuple(_write_card_and_hidden_test(ws, hidden_dir, spec) for spec in _SEEDED_CARDS)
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
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchError(f"failed to load benchmark manifest: {exc}") from exc
    ws = (root / str(data["workspace_dir"])).resolve()
    hidden_dir = (root / str(data["hidden_tests_dir"])).resolve()
    if not paths.is_within_root(ws, root) or not paths.is_within_root(hidden_dir, root):
        raise BenchError("fixture directories must stay inside fixture root")
    cards: list[BenchmarkCard] = []
    for item in data.get("cards", []):
        cpath = (root / item["card_path"]).resolve()
        hpath = (root / item["hidden_test_path"]).resolve()
        if not paths.is_within_root(cpath, root) or not paths.is_within_root(hpath, root):
            raise BenchError(f"card paths escape fixture root: {item.get('card_id')}")
        cards.append(BenchmarkCard(
            str(item["card_id"]), str(item["service"]), str(item["title"]), str(item["category"]),
            tuple(item.get("depends_on") or ()), tuple(item.get("touches") or ()), cpath, hpath,
        ))
    return BenchmarkFixture(root, ws, hidden_dir, manifest_path, tuple(cards))


def _coerce_outcome(arm: str, card: BenchmarkCard, raw: CardOutcome | Mapping[str, Any], wall_s: float) -> CardOutcome:
    if isinstance(raw, CardOutcome):
        return raw if raw.arm == arm else replace(raw, arm=arm)
    verdict = raw.get("verifier_verdict")
    return CardOutcome(
        arm=arm, card_id=card.card_id, service=card.service, passed=bool(raw.get("passed", False)),
        strikes=max(0, int(raw.get("strikes", 0))), tokens=max(0, int(raw.get("tokens", 0))),
        quota_pct=max(0.0, float(raw.get("quota_pct", 0.0))),
        wall_s=max(0.0, float(raw["wall_s"])) if raw.get("wall_s") is not None else wall_s,
        verifier_verdict=str(verdict) if verdict in VERIFIER_VERDICTS else None,
        failure_category=str(raw["failure_category"]) if raw.get("failure_category") else None,
        error=str(raw.get("error") or ""),
    )


def _execute_card_arm(arm: str, card: BenchmarkCard, fx: BenchmarkFixture, runner: CardRunner) -> CardOutcome:
    start = time.monotonic()
    with telemetry.span("bench.card", card_id=card.card_id, service=card.service) as sp:
        sp.set("agent_os.bench_arm", arm)
        try:
            raw = runner(card, fx.workspace_dir, card.hidden_test_path)
            outcome = _coerce_outcome(arm, card, raw, round(time.monotonic() - start, 4))
        except Exception as exc:  # noqa: BLE001 - isolate individual card failures
            elapsed = round(time.monotonic() - start, 4)
            sp.fail("infra", error_type=type(exc).__name__, message=str(exc))
            return CardOutcome(arm, card.card_id, card.service, False, 1, 0, 0.0, elapsed, None, "infra", str(exc))
        sp.update({
            "agent_os.strikes": outcome.strikes,
            "gen_ai.usage.input_tokens": outcome.tokens,
            "agent_os.quota_pct": outcome.quota_pct,
            "agent_os.wall_s": outcome.wall_s,
        })
        if not outcome.passed:
            sp.fail(outcome.failure_category or "holdout_fail", error_type="BenchmarkCardFailed", message=outcome.error)
        return outcome


def run_benchmark(
    fixture_dir: Path | str, runner_a: CardRunner, runner_b: CardRunner, *, max_workers: int = 4
) -> BenchmarkResult:
    """Run Arm A and Arm B in parallel over all seeded cards, emitting `bench.run` and `bench.card` spans."""
    if max_workers < 1:
        raise BenchError("max_workers must be >= 1")
    fx = load_benchmark_fixture(fixture_dir)
    tasks: list[tuple[str, BenchmarkCard, CardRunner]] = []
    for card in fx.cards:
        tasks.append(("A", card, runner_a))
        tasks.append(("B", card, runner_b))
    with telemetry.span("bench.run") as root_sp:
        root_sp.update({"agent_os.cards_total": len(fx.cards), "agent_os.max_workers": max_workers})
        outcomes: list[CardOutcome] = []
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = [
                pool.submit(contextvars.copy_context().run, _execute_card_arm, arm, card, fx, fn)
                for arm, card, fn in tasks
            ]
            for fut in futs:
                outcomes.append(fut.result())
        outcomes.sort(key=lambda o: (o.arm, o.card_id))
        return BenchmarkResult(str(fx.root), tuple(outcomes), run_ledger.utc_now(), root_sp.trace_id)


def sample_verdicts_for_calibration(
    outcomes: Sequence[CardOutcome], *, rate: float = 0.10, seed: str = "bench"
) -> list[CardOutcome]:
    """Deterministically sample ~`rate` of outcomes with verifier verdicts for human calibration."""
    if not (0.0 <= rate <= 1.0):
        raise BenchError("calibration rate must be within [0.0, 1.0]")
    eligible = [o for o in outcomes if o.verifier_verdict in VERIFIER_VERDICTS]
    if not eligible or rate == 0.0:
        return []
    target = max(1, round(len(eligible) * rate))
    ranked = sorted(
        eligible,
        key=lambda o: hashlib.sha256(f"{seed}:{o.arm}:{o.card_id}".encode("utf-8")).hexdigest(),
    )
    return ranked[:target]


def load_verifier_labels(store_path: Path | str) -> list[VerifierLabel]:
    """Load recorded human verifier calibration labels from JSON store."""
    path = Path(store_path)
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    raw_list = data.get("labels") if isinstance(data, dict) else []
    return [VerifierLabel(**item) for item in raw_list if isinstance(item, dict)]


def label_verifier_verdict(
    store_path: Path | str,
    card_id: str,
    verifier_verdict: str,
    human_label: str,
    *,
    arm: str = "B",
    notes: str = "",
) -> VerifierLabel:
    """Validate and atomically record one human calibration label (`agree`/`false_pass`/`false_reject`)."""
    if verifier_verdict not in VERIFIER_VERDICTS:
        raise BenchError(f"invalid verifier_verdict {verifier_verdict!r}; expected pass|reject")
    if human_label not in HUMAN_LABELS:
        raise BenchError(f"invalid human_label {human_label!r}; expected agree|false_pass|false_reject")
    if human_label == "false_pass" and verifier_verdict != "pass":
        raise BenchError("false_pass requires verifier_verdict == 'pass'")
    if human_label == "false_reject" and verifier_verdict != "reject":
        raise BenchError("false_reject requires verifier_verdict == 'reject'")
    path = Path(store_path)
    existing = load_verifier_labels(path)
    entry = VerifierLabel(card_id, arm, verifier_verdict, human_label, notes.strip(), run_ledger.utc_now())
    existing.append(entry)
    run_ledger.atomic_write_json(path, {"labels": [item.to_dict() for item in existing]})
    return entry


def _safe_ratio(num: float, den: int, digits: int = 4) -> float | None:
    return round(num / den, digits) if den else None


def _summarize_arm(items: Sequence[CardOutcome]) -> dict[str, Any]:
    n = len(items)
    passed = sum(1 for o in items if o.passed)
    lo, hi = wilson_ci(passed, n)
    strikes = [o.strikes for o in items]
    total_wall = sum(o.wall_s for o in items)
    return {
        "n": n, "passed": passed, "pass_rate": _safe_ratio(passed, n) or 0.0,
        "pass_rate_ci95": [round(lo, 4), round(hi, 4)],
        "mean_strikes": round(statistics.mean(strikes), 4) if strikes else 0.0,
        "median_strikes": round(float(statistics.median(strikes)), 4) if strikes else 0.0,
        "tokens_per_finished_card": _safe_ratio(sum(o.tokens for o in items), passed, 2),
        "quota_pct_per_finished_card": _safe_ratio(sum(o.quota_pct for o in items), passed, 4),
        "total_wall_s": round(total_wall, 4),
        "mean_wall_s": _safe_ratio(total_wall, n) or 0.0,
    }


def _summarize_calibration(
    outcomes: Sequence[CardOutcome], labels: Sequence[VerifierLabel], rate: float, seed: str
) -> dict[str, Any]:
    sampled = sample_verdicts_for_calibration(outcomes, rate=rate, seed=seed)
    n = len(labels)
    agree = sum(1 for item in labels if item.human_label == "agree")
    fp = sum(1 for item in labels if item.human_label == "false_pass")
    fr = sum(1 for item in labels if item.human_label == "false_reject")
    lo, hi = wilson_ci(agree, n)
    verdicts = [{"arm": o.arm, "card_id": o.card_id, "verifier_verdict": o.verifier_verdict} for o in sampled]
    return {
        "sample_rate": rate, "sampled_verdicts": verdicts,
        "labeled_count": n, "agree_count": agree, "false_pass_count": fp, "false_reject_count": fr,
        "agreement_rate": _safe_ratio(agree, n),
        "agreement_ci95": [round(lo, 4), round(hi, 4)] if n else None,
        "false_pass_rate": _safe_ratio(fp, n),
        "false_reject_rate": _safe_ratio(fr, n),
        "leniency_bias": _safe_ratio(fp - fr, n),
    }


def _extract_outcomes(results: BenchmarkResult | Mapping[str, Any] | Sequence[CardOutcome]) -> list[CardOutcome]:
    if isinstance(results, BenchmarkResult):
        return list(results.outcomes)
    if isinstance(results, Mapping):
        raw = results.get("outcomes") or []
        return [CardOutcome(**item) for item in raw if isinstance(item, Mapping)]
    return list(results)


def build_bench_report(
    results: BenchmarkResult | Mapping[str, Any] | Sequence[CardOutcome],
    *,
    labels: Sequence[VerifierLabel] | None = None,
    calibration_rate: float = 0.10,
    seed: str = "bench",
) -> dict[str, Any]:
    """Build per-arm Wilson-CI report and verifier calibration metrics, emitting `bench.report` span."""
    outcomes = _extract_outcomes(results)
    lbls = list(labels or ())
    with telemetry.span("bench.report") as sp:
        arms = {arm: _summarize_arm([o for o in outcomes if o.arm == arm]) for arm in ("A", "B")}
        calibration = _summarize_calibration(outcomes, lbls, calibration_rate, seed)
        sp.update({"agent_os.outcomes_total": len(outcomes), "agent_os.calibration_labels": len(lbls)})
        return {"arms": arms, "calibration": calibration}


def run_hidden_test(card: BenchmarkCard, ws: Path, hidden_test: Path) -> CardOutcome:
    """Execute one card's hidden reference test file outside the coder workspace."""
    start = time.monotonic()
    proc = subprocess.run(
        [sys.executable, str(hidden_test)], cwd=str(ws), capture_output=True, text=True,
        env=telemetry.child_env({"PYTHONDONTWRITEBYTECODE": "1"}), timeout=30, check=False,
    )
    ok = proc.returncode == 0
    return CardOutcome(
        "A", card.card_id, card.service, ok, 0 if ok else 1, 0, 0.0,
        round(time.monotonic() - start, 4), "pass" if ok else "reject", None if ok else "holdout_fail", proc.stderr,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-os bench", description="Benchmark fixture, runner, and calibration.")
    sub = parser.add_subparsers(dest="subcommand", required=True)
    p_run = sub.add_parser("run", help="Run Arm A vs Arm B on the benchmark fixture.")
    p_run.add_argument("--fixture", required=True)
    p_run.add_argument("--generate", action="store_true")
    p_run.add_argument("--output")
    p_run.add_argument("--max-workers", type=int, default=4)
    p_run.add_argument("--json", action="store_true")

    p_rep = sub.add_parser("report", help="Render benchmark report with Wilson 95%% CIs.")
    p_rep.add_argument("--results", required=True)
    p_rep.add_argument("--labels")
    p_rep.add_argument("--json", action="store_true")

    p_lbl = sub.add_parser("label", help="Record one human calibration label for a verifier verdict.")
    p_lbl.add_argument("--labels", required=True)
    p_lbl.add_argument("--card-id", required=True)
    p_lbl.add_argument("--verdict", required=True, choices=("pass", "reject"))
    p_lbl.add_argument("--label", required=True, choices=("agree", "false_pass", "false_reject"))
    p_lbl.add_argument("--arm", default="B", choices=("A", "B"))
    p_lbl.add_argument("--notes", default="")
    p_lbl.add_argument("--json", action="store_true")
    return parser


def _cmd_run(args: argparse.Namespace, runner_a: CardRunner | None, runner_b: CardRunner | None) -> int:
    if args.generate:
        generate_benchmark_fixture(args.fixture)
    res = run_benchmark(
        args.fixture, runner_a or run_hidden_test, runner_b or run_hidden_test,
        max_workers=args.max_workers,
    )
    if args.output:
        run_ledger.atomic_write_json(Path(args.output), res.to_dict())
    print(json.dumps(res.to_dict(), indent=2) if args.json else f"OK: ran {len(res.outcomes)} card outcomes")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.results).read_text(encoding="utf-8"))
    lbls = load_verifier_labels(args.labels) if args.labels else []
    rep = build_bench_report(data, labels=lbls)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"Arm A={rep['arms']['A']['pass_rate']:.2%} Arm B={rep['arms']['B']['pass_rate']:.2%}")
    return 0


def _cmd_label(args: argparse.Namespace) -> int:
    entry = label_verifier_verdict(
        args.labels, args.card_id, args.verdict, args.label, arm=args.arm, notes=args.notes
    )
    print(json.dumps(entry.to_dict(), indent=2) if args.json else f"OK: labeled {entry.card_id} as {entry.human_label}")
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    runner_a: CardRunner | None = None,
    runner_b: CardRunner | None = None,
) -> int:
    """CLI entrypoint supporting `run`, `report`, and `label`."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    if args.subcommand == "run":
        return _cmd_run(args, runner_a, runner_b)
    if args.subcommand == "report":
        return _cmd_report(args)
    return _cmd_label(args)
