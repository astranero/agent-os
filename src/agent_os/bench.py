"""Benchmark harness and verifier calibration for Agent OS (slice B1)."""

from __future__ import annotations

import argparse
import contextlib
import contextvars
import hashlib
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

from agent_os import run_ledger, telemetry
from agent_os.bench_fixture import (
    BenchError,
    BenchmarkCard,
    BenchmarkFixture,
    generate_benchmark_fixture,
    load_benchmark_fixture,
)

__all__ = [
    "ARMS", "HUMAN_LABELS", "VERIFIER_VERDICTS", "Z_95",
    "BenchError", "BenchmarkCard", "BenchmarkFixture", "BenchmarkResult", "CardOutcome", "VerifierLabel",
    "build_bench_report", "generate_benchmark_fixture", "label_verifier_verdict",
    "load_benchmark_fixture", "load_verifier_labels", "main",
    "run_benchmark", "run_hidden_test", "sample_verdicts_for_calibration", "wilson_ci",
]

Z_95 = 1.959963984540054
HUMAN_LABELS = frozenset({"agree", "false_pass", "false_reject"})
VERIFIER_VERDICTS = frozenset({"pass", "reject"})
ARMS = frozenset({"A", "B"})
_LABEL_LOCK_GUARD = threading.Lock()
_LABEL_LOCKS: dict[str, threading.Lock] = {}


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
    bad_cnt = isinstance(successes, bool) or isinstance(total, bool) or total < 0 or successes < 0 or successes > total
    if bad_cnt or isinstance(z, bool) or not math.isfinite(float(z)) or float(z) <= 0.0:
        raise BenchError(f"invalid arguments for wilson_ci: {successes}/{total} z={z}")
    if total == 0:
        return (0.0, 0.0)
    p = successes / total
    zf = float(z)
    z2 = zf * zf
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (zf / denom) * math.sqrt((p * (1.0 - p)) / total + z2 / (4.0 * total * total))
    return (max(0.0, center - margin), min(1.0, center + margin))


def _finite_nonneg(val: Any, name: str) -> float:
    num = float(val)
    if not math.isfinite(num) or num < 0.0:
        raise BenchError(f"invalid {name}: {val!r}")
    return num


def _coerce_outcome(arm: str, card: BenchmarkCard, raw: CardOutcome | Mapping[str, Any], wall_s: float) -> CardOutcome:
    if isinstance(raw, CardOutcome):
        return raw if raw.arm == arm else replace(raw, arm=arm)
    verdict = raw.get("verifier_verdict")
    quota = _finite_nonneg(raw.get("quota_pct", 0.0), "quota_pct")
    elapsed = _finite_nonneg(raw["wall_s"], "wall_s") if raw.get("wall_s") is not None else wall_s
    return CardOutcome(
        arm=arm, card_id=card.card_id, service=card.service, passed=bool(raw.get("passed", False)),
        strikes=max(0, int(raw.get("strikes", 0))), tokens=max(0, int(raw.get("tokens", 0))),
        quota_pct=quota, wall_s=elapsed,
        verifier_verdict=str(verdict) if verdict in VERIFIER_VERDICTS else None,
        failure_category=str(raw["failure_category"]) if raw.get("failure_category") else None,
        error=str(raw.get("error") or ""),
    )


def _execute_card_arm(arm: str, card: BenchmarkCard, ws: Path, runner: CardRunner) -> CardOutcome:
    start = time.monotonic()
    with telemetry.span("bench.card", card_id=card.card_id, service=card.service) as sp:
        sp.set("agent_os.bench_arm", arm)
        try:
            raw = runner(card, ws, card.hidden_test_path)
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


def _validate_card_dag(cards: Sequence[BenchmarkCard]) -> None:
    by_id = {c.card_id: c for c in cards}
    state: dict[str, int] = {}

    def _visit(cid: str) -> None:
        if state.get(cid) == 2:
            return
        if state.get(cid) == 1:
            raise BenchError(f"dependency cycle involving card '{cid}'")
        state[cid] = 1
        for dep in by_id[cid].depends_on:
            if dep not in by_id:
                raise BenchError(f"card '{cid}' depends on unknown card '{dep}'")
            _visit(dep)
        state[cid] = 2

    for cid in by_id:
        _visit(cid)


def _submit_ready_cards(
    pool: ThreadPoolExecutor,
    pending: dict[str, list[BenchmarkCard]],
    done: dict[str, set[str]],
    busy: dict[str, set[str]],
    ctx_map: dict[str, tuple[Path, CardRunner]],
) -> dict[Future[CardOutcome], tuple[str, BenchmarkCard]]:
    submitted: dict[Future[CardOutcome], tuple[str, BenchmarkCard]] = {}
    for arm in ("A", "B"):
        remaining: list[BenchmarkCard] = []
        ws, fn = ctx_map[arm]
        for card in pending[arm]:
            if all(d in done[arm] for d in card.depends_on) and not (set(card.touches) & busy[arm]):
                busy[arm].update(card.touches)
                fut = pool.submit(contextvars.copy_context().run, _execute_card_arm, arm, card, ws, fn)
                submitted[fut] = (arm, card)
            else:
                remaining.append(card)
        pending[arm] = remaining
    return submitted


def run_benchmark(
    fixture_dir: Path | str, runner_a: CardRunner, runner_b: CardRunner, *, max_workers: int = 4
) -> BenchmarkResult:
    """Run Arm A and Arm B in parallel on isolated workspaces respecting `depends_on` & `touches`."""
    if isinstance(max_workers, bool) or max_workers < 1:
        raise BenchError("max_workers must be >= 1")
    fx = load_benchmark_fixture(fixture_dir)
    _validate_card_dag(fx.cards)
    with telemetry.span("bench.run") as root_sp, tempfile.TemporaryDirectory(prefix="agent-os-bench-") as tmp:
        root_sp.update({"agent_os.cards_total": len(fx.cards), "agent_os.max_workers": max_workers})
        arm_ws = {arm: Path(tmp) / f"arm-{arm}" for arm in ("A", "B")}
        for ws in arm_ws.values():
            shutil.copytree(fx.workspace_dir, ws)
        ctx_map = {"A": (arm_ws["A"], runner_a), "B": (arm_ws["B"], runner_b)}
        pending = {arm: list(fx.cards) for arm in ("A", "B")}
        done: dict[str, set[str]] = {"A": set(), "B": set()}
        busy: dict[str, set[str]] = {"A": set(), "B": set()}
        in_flight: dict[Future[CardOutcome], tuple[str, BenchmarkCard]] = {}
        outcomes: list[CardOutcome] = []
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            while pending["A"] or pending["B"] or in_flight:
                in_flight.update(_submit_ready_cards(pool, pending, done, busy, ctx_map))
                finished, _ = wait(in_flight, return_when=FIRST_COMPLETED)
                for fut in finished:
                    arm, card = in_flight.pop(fut)
                    done[arm].add(card.card_id)
                    busy[arm].difference_update(card.touches)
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


@contextlib.contextmanager
def _label_lock(path: Path) -> Iterator[None]:
    lock_file = path.parent / f".{path.name}.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    with _LABEL_LOCK_GUARD:
        tlock = _LABEL_LOCKS.setdefault(lock_file.resolve().as_posix(), threading.Lock())
    with tlock, open(lock_file, "a+", encoding="utf-8") as handle:
        if _fcntl is not None:
            _fcntl.flock(handle.fileno(), _fcntl.LOCK_EX)
        try:
            yield
        finally:
            if _fcntl is not None:
                _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)


def load_verifier_labels(store_path: Path | str) -> list[VerifierLabel]:
    """Load recorded human verifier calibration labels from JSON store."""
    path = Path(store_path)
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("labels", []), list):
            raise BenchError(f"corrupt verifier labels store: {path}")
        return [VerifierLabel(**item) for item in data.get("labels", []) if isinstance(item, dict)]
    except (OSError, json.JSONDecodeError, TypeError, KeyError) as exc:
        raise BenchError(f"failed to load verifier labels: {exc}") from exc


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
    cid = str(card_id).strip()
    if not cid:
        raise BenchError("card_id must be non-empty")
    if arm not in ARMS:
        raise BenchError(f"invalid arm {arm!r}; expected A|B")
    if verifier_verdict not in VERIFIER_VERDICTS:
        raise BenchError(f"invalid verifier_verdict {verifier_verdict!r}; expected pass|reject")
    if human_label not in HUMAN_LABELS:
        raise BenchError(f"invalid human_label {human_label!r}; expected agree|false_pass|false_reject")
    if (human_label == "false_pass" and verifier_verdict != "pass") or (
        human_label == "false_reject" and verifier_verdict != "reject"
    ):
        raise BenchError(f"{human_label} contradicts verifier_verdict == {verifier_verdict!r}")
    path = Path(store_path)
    with _label_lock(path):
        existing = load_verifier_labels(path)
        entry = VerifierLabel(cid, arm, verifier_verdict, human_label, notes.strip(), run_ledger.utc_now())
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
        raw = results.get("outcomes")
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise BenchError("results 'outcomes' field must be a list")
        try:
            return [CardOutcome(**item) for item in raw if isinstance(item, Mapping)]
        except TypeError as exc:
            raise BenchError(f"malformed outcome entry: {exc}") from exc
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
    env = telemetry.child_env(
        {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "AGENT_OS_BENCH_WORKSPACE": str(ws)}
    )
    try:
        proc = subprocess.run(
            [sys.executable, str(hidden_test)], cwd=str(ws), capture_output=True, text=True,
            env=env, timeout=30, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.monotonic() - start, 4)
        return CardOutcome("A", card.card_id, card.service, False, 1, 0, 0.0, elapsed, "reject", "timeout", str(exc))
    ok = proc.returncode == 0
    return CardOutcome(
        "A", card.card_id, card.service, ok, 0 if ok else 1, 0, 0.0,
        round(time.monotonic() - start, 4), "pass" if ok else "reject", None if ok else "holdout_fail", proc.stderr,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-os bench", description="Benchmark fixture, runner, and calibration.")
    sub = parser.add_subparsers(dest="subcommand", required=True)
    p_run = sub.add_parser("run", help="Run Arm A vs Arm B on the benchmark fixture.")
    p_run.add_argument("--fixture", default=None, help="Fixture dir (default: local state dir, auto-generated)")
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
    fixture = Path(args.fixture) if args.fixture else (run_ledger.state_dir() / "bench-fixture")
    if args.generate or (args.fixture is None and not (fixture / "manifest.json").is_file()):
        generate_benchmark_fixture(fixture)
    res = run_benchmark(
        fixture, runner_a or run_hidden_test, runner_b or run_hidden_test,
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
    try:
        if args.subcommand == "run":
            return _cmd_run(args, runner_a, runner_b)
        if args.subcommand == "report":
            return _cmd_report(args)
        return _cmd_label(args)
    except (BenchError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1
