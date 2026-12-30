"""Context-rot budget policy loader, accurate token counter, and service fit gate (A9).

Counts tokens via file-type-weighted divisors (`3.2` code, `2.8` structured
YAML/JSON/OpenAPI/AsyncAPI/proto, `4.2` Markdown/prose — NEVER `chars/4`) and
auto-uses `tiktoken` (`o200k_base`) when installed.
"""

from __future__ import annotations

import functools
import importlib
import math
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from agent_os import paths, resources, service_catalog, telemetry, yaml_fast

POLICY_REL_PATH = ".ai/policies/context-budget.yaml"
SUPPORTED_COUNTING_METHODS: tuple[str, ...] = ("weighted", "bpe")
CODE_EXTENSIONS = frozenset({
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java",
    ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".cs", ".rb", ".php", ".kt", ".swift", ".sh", ".bash", ".sql",
})
STRUCTURED_EXTENSIONS = frozenset({".json", ".yaml", ".yml", ".proto", ".toml", ".xml", ".graphql", ".gql", ".avsc"})
MARKDOWN_EXTENSIONS = frozenset({".md", ".markdown", ".txt", ".rst", ".adoc"})
EXCLUDED_DIR_NAMES = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox", "dist", "build",
    "target", ".next", ".nuxt", ".turbo", ".cache", "coverage", "htmlcov",
    "vendor", "third_party", ".repo-guard", ".agent-os", ".idea", ".vscode",
})
EXCLUDED_FILE_NAMES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "poetry.lock",
    "Cargo.lock", "Gemfile.lock", "composer.lock", "go.sum", "Pipfile.lock",
    "bun.lock", "bun.lockb", ".DS_Store", "Thumbs.db",
})
BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".tar", ".gz",
    ".tgz", ".whl", ".pyc", ".pyo", ".so", ".dylib", ".dll", ".exe", ".bin", ".wasm",
    ".sqlite", ".db", ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".mov", ".class", ".jar",
})
_ENCODER_CACHE: dict[str, Any] = {}
_SENTINEL_UNAVAILABLE = object()


@dataclass(frozen=True)
class ContextBudgetPolicy:
    """Resolved thresholds and token-counting parameters from `context-budget.yaml`."""

    green_max: int = 25000
    amber_max: int = 50000
    public_surface_default_max: int = 3000
    public_surface_hard_max: int = 5000
    consumes_apis_max: int = 5
    consumed_by_warn: int = 5
    consumed_by_max: int = 8
    system_services_max: int = 15
    counting_method: str = "weighted"
    bpe_encoding: str = "o200k_base"
    divisor_code: float = 3.2
    divisor_structured: float = 2.8
    divisor_markdown: float = 4.2
    calibration_factor: float = 1.0

    def divisor_for(self, file_type: str) -> float:
        """Return character-per-token divisor for `code`, `structured`, or `markdown`."""
        return {"structured": self.divisor_structured, "markdown": self.divisor_markdown}.get(
            file_type, self.divisor_code
        )


def _pos_num(mapping: dict[str, Any], key: str, default: int | float, *, as_int: bool) -> Any:
    val = mapping.get(key, default)
    ok = (isinstance(val, int) if as_int else isinstance(val, (int, float)) and math.isfinite(val))
    if isinstance(val, bool) or not ok or val <= 0:
        kind = "positive integer" if as_int else "positive finite number"
        raise ValueError(f"context-budget policy '{key}' must be a {kind}, got {val!r}")
    return val if as_int else float(val)


def _subdict(mapping: dict[str, Any], key: str) -> dict[str, Any]:
    val = mapping.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ValueError(f"context-budget policy section '{key}' must be a mapping")
    return val


def _parse_policy_mapping(raw: dict[str, Any], base: ContextBudgetPolicy) -> ContextBudgetPolicy:
    svc, pub = _subdict(raw, "service_tokens"), _subdict(raw, "public_surface_tokens")
    fout, fin, sys_cfg = _subdict(raw, "fan_out"), _subdict(raw, "fan_in"), _subdict(raw, "system")
    tok = _subdict(raw, "token_counting")
    divs = _subdict(tok, "divisors")
    raw_method = tok.get("method", base.counting_method)
    counting_method = base.counting_method if raw_method is None else str(raw_method).strip().lower()
    if counting_method not in SUPPORTED_COUNTING_METHODS:
        raise ValueError(f"context-budget policy 'method' must be one of {SUPPORTED_COUNTING_METHODS}, got {raw_method!r}")
    policy = ContextBudgetPolicy(
        green_max=_pos_num(svc, "green_max", base.green_max, as_int=True),
        amber_max=_pos_num(svc, "amber_max", base.amber_max, as_int=True),
        public_surface_default_max=_pos_num(pub, "default_max", base.public_surface_default_max, as_int=True),
        public_surface_hard_max=_pos_num(pub, "hard_max", base.public_surface_hard_max, as_int=True),
        consumes_apis_max=_pos_num(fout, "consumes_apis_max", base.consumes_apis_max, as_int=True),
        consumed_by_warn=_pos_num(fin, "consumed_by_warn", base.consumed_by_warn, as_int=True),
        consumed_by_max=_pos_num(fin, "consumed_by_max", base.consumed_by_max, as_int=True),
        system_services_max=_pos_num(sys_cfg, "services_max", base.system_services_max, as_int=True),
        counting_method=counting_method,
        bpe_encoding=str(tok.get("tokenizer", base.bpe_encoding) or base.bpe_encoding),
        divisor_code=_pos_num(divs, "code", base.divisor_code, as_int=False),
        divisor_structured=_pos_num(divs, "structured", base.divisor_structured, as_int=False),
        divisor_markdown=_pos_num(divs, "markdown", base.divisor_markdown, as_int=False),
        calibration_factor=_pos_num(tok, "calibration_factor", base.calibration_factor, as_int=False),
    )
    if policy.green_max > policy.amber_max or policy.public_surface_default_max > policy.public_surface_hard_max or policy.consumed_by_warn > policy.consumed_by_max:
        raise ValueError("context-budget lower threshold must not exceed upper threshold")
    return policy


def _load_yaml_mapping(text: str, source: str) -> dict[str, Any]:
    try:
        loaded = yaml_fast.load_single(text)
    except yaml.YAMLError as err:
        raise ValueError(f"invalid YAML in {source}: {err}") from err
    if loaded is not None and not isinstance(loaded, dict):
        raise ValueError(f"expected YAML mapping in {source}")
    return loaded or {}


@functools.lru_cache(maxsize=1)
def _load_bundled_policy() -> ContextBudgetPolicy:
    base = ContextBudgetPolicy()
    try:
        return _parse_policy_mapping(
            _load_yaml_mapping(resources.read_bundled_text(POLICY_REL_PATH), f"bundled:{POLICY_REL_PATH}"), base
        )
    except FileNotFoundError:
        return base


def load_budget_policy(root: Path | str | None = None) -> ContextBudgetPolicy:
    """Load context-budget thresholds from `<root>/.ai/policies/context-budget.yaml` or bundled policy."""
    base = _load_bundled_policy()
    if root is None:
        return base
    resolved_root = Path(root).resolve()
    repo_policy = resolved_root / POLICY_REL_PATH
    if (repo_policy.exists() or repo_policy.is_symlink()) and not paths.is_within_root(repo_policy, resolved_root):
        raise ValueError(f"context-budget policy escapes project root: {POLICY_REL_PATH}")
    if not repo_policy.is_file():
        return base
    return _parse_policy_mapping(_load_yaml_mapping(repo_policy.read_text(encoding="utf-8"), str(repo_policy)), base)


def classify_file_type(path: Path | str | None) -> str:
    """Classify a file path into `code`, `structured`, or `markdown` (defaults to `code`)."""
    suffix = Path(path).suffix.lower() if path is not None else ""
    if suffix in STRUCTURED_EXTENSIONS:
        return "structured"
    return "markdown" if suffix in MARKDOWN_EXTENSIONS else "code"


def is_excluded_path(rel_path: Path | str) -> bool:
    """Return True if a path belongs to lockfiles, build artifacts, vendored dirs, or binaries."""
    p = Path(rel_path)
    return any(part in EXCLUDED_DIR_NAMES for part in p.parts) or p.name in EXCLUDED_FILE_NAMES or p.suffix.lower() in BINARY_EXTENSIONS


def clear_encoder_cache() -> None:
    """Clear cached optional `tiktoken` encoder handles (used in tests)."""
    _ENCODER_CACHE.clear()


def _get_bpe_encoder(encoding_name: str) -> Any | None:
    cached = _ENCODER_CACHE.get(encoding_name)
    if cached is not None:
        return None if cached is _SENTINEL_UNAVAILABLE else cached
    try:
        encoder = importlib.import_module("tiktoken").get_encoding(encoding_name)
    except (ImportError, AttributeError, KeyError, RuntimeError, ValueError, OSError):
        _ENCODER_CACHE[encoding_name] = _SENTINEL_UNAVAILABLE
        return None
    _ENCODER_CACHE[encoding_name] = encoder
    return encoder


def _resolve_bpe_encoder(cfg: ContextBudgetPolicy, prefer_bpe: bool) -> Any | None:
    if not prefer_bpe or cfg.counting_method != "bpe":
        return None
    return _get_bpe_encoder(cfg.bpe_encoding)


def resolve_counter_method(
    policy: ContextBudgetPolicy | None = None, *, prefer_bpe: bool = True
) -> tuple[str, str | None, str | None]:
    """Return `(active_method, counting_method_fallback, warning)` honoring `cfg.counting_method`."""
    cfg = policy or ContextBudgetPolicy()
    if cfg.counting_method != "bpe" or not prefer_bpe:
        return "weighted", None, None
    if _get_bpe_encoder(cfg.bpe_encoding) is not None:
        return f"bpe:{cfg.bpe_encoding}", None, None
    warning = (
        f"token_counting.method='bpe' requested ({cfg.bpe_encoding}), "
        "but optional 'tiktoken' is unavailable; falling back to 'weighted'"
    )
    return "weighted", "weighted", warning


def active_counter_method(policy: ContextBudgetPolicy | None = None, *, prefer_bpe: bool = True) -> str:
    """Return the active token-counting method (`bpe:<encoding>` or `weighted`)."""
    return resolve_counter_method(policy, prefer_bpe=prefer_bpe)[0]


def count_tokens(
    text: str, *, path: Path | str | None = None, file_type: str | None = None,
    policy: ContextBudgetPolicy | None = None, prefer_bpe: bool = True,
) -> int:
    """Count tokens using optional `tiktoken` BPE (when `method='bpe'`) or file-type-weighted divisors."""
    if not text:
        return 0
    cfg = policy or ContextBudgetPolicy()
    encoder = _resolve_bpe_encoder(cfg, prefer_bpe)
    if encoder is not None:
        raw = float(len(encoder.encode(text, disallowed_special=())))
    else:
        kind = file_type if file_type in ("code", "structured", "markdown") else classify_file_type(path)
        raw = len(text) / cfg.divisor_for(kind)
    return max(1, math.ceil(raw * cfg.calibration_factor))


def count_file_tokens(path: Path, *, policy: ContextBudgetPolicy | None = None, prefer_bpe: bool = True) -> int:
    """Count tokens in a UTF-8 text file, returning 0 for binary or unreadable files."""
    if path.suffix.lower() in BINARY_EXTENSIONS or not path.is_file():
        return 0
    try:
        raw_bytes = path.read_bytes()
    except OSError:
        return 0
    if not raw_bytes or b"\x00" in raw_bytes[:4096]:
        return 0
    cfg = policy or ContextBudgetPolicy()
    encoder = _resolve_bpe_encoder(cfg, prefer_bpe)
    if encoder is None and raw_bytes.isascii():
        raw = len(raw_bytes) / cfg.divisor_for(classify_file_type(path))
        return max(1, math.ceil(raw * cfg.calibration_factor))
    return count_tokens(raw_bytes.decode("utf-8", errors="replace"), path=path, policy=cfg, prefer_bpe=prefer_bpe)


_STATUS_RANK: dict[str, int] = {"green": 0, "amber": 1, "red": 2}
_STATUS_ICON: dict[str, str] = {"green": "GREEN", "amber": "AMBER", "red": "RED"}


@dataclass(frozen=True)
class FitFinding:
    """One amber warning or red failure produced by the context-fit gate."""

    scope: str
    target: str
    metric: str
    status: str
    actual: int
    limit: int
    message: str


@dataclass(frozen=True)
class ServiceFitResult:
    """Context-fit evaluation for one Component (service)."""

    name: str
    system: str | None
    status: str
    service_tokens: int
    public_surface_tokens: int
    file_count: int
    fan_out: int
    fan_in: int
    findings: tuple[FitFinding, ...]


@dataclass(frozen=True)
class SystemFitResult:
    """Context-fit evaluation for one System."""

    name: str
    status: str
    service_count: int
    services_max: int
    findings: tuple[FitFinding, ...]


@dataclass(frozen=True)
class CatalogFitReport:
    """Full context-fit report across all services and systems in a catalog."""

    root: str
    status: str
    passed: bool
    counter_method: str
    calibration_factor: float
    services: tuple[ServiceFitResult, ...]
    systems: tuple[SystemFitResult, ...]
    findings: tuple[FitFinding, ...]
    counting_method_fallback: str | None = None
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _worst_status(statuses: list[str]) -> str:
    return max(statuses, key=lambda s: _STATUS_RANK.get(s, 0), default="green")


def _resolve_entry_in_root(entry: os.DirEntry[str], resolved_root: Path) -> tuple[Path, Path] | None:
    target = Path(entry.path)
    if not entry.is_symlink():
        return target, target
    resolved = target.resolve()
    return (resolved, target) if resolved.is_relative_to(resolved_root) else None


def _visit_service_entry(
    entry: os.DirEntry[str], resolved_root: Path, seen: dict[Path, Path], visited_dirs: set[Path]
) -> None:
    if entry.name in EXCLUDED_DIR_NAMES:
        return
    if entry.is_dir(follow_symlinks=True):
        pair = _resolve_entry_in_root(entry, resolved_root)
        if pair is not None:
            _walk_service_dir(pair[0], resolved_root, seen, visited_dirs)
        return
    if not entry.is_file(follow_symlinks=True) or entry.name in EXCLUDED_FILE_NAMES:
        return
    pair = _resolve_entry_in_root(entry, resolved_root)
    if pair is not None and pair[1].suffix.lower() not in BINARY_EXTENSIONS:
        seen[pair[0]] = pair[1]


def _walk_service_dir(
    cur_dir: Path, resolved_root: Path, seen: dict[Path, Path], visited_dirs: set[Path]
) -> None:
    if cur_dir in visited_dirs:
        return
    visited_dirs.add(cur_dir)
    try:
        with os.scandir(cur_dir) as it:
            entries = list(it)
    except OSError:
        return
    for entry in entries:
        _visit_service_entry(entry, resolved_root, seen, visited_dirs)


def _collect_service_files(index: service_catalog.CatalogIndex, svc: service_catalog.ServiceRecord) -> dict[Path, Path]:
    seen: dict[Path, Path] = {}
    resolved_root = index.root.resolve()
    base = svc.service_dir.resolve()
    if base.is_dir() and base.is_relative_to(resolved_root):
        _walk_service_dir(base, resolved_root, seen, set())
    for api_name in svc.provides_apis:
        api = index.apis.get(api_name)
        if api and api.definition_path and api.definition_path.is_file():
            resolved = api.definition_path.resolve()
            if resolved.is_relative_to(resolved_root):
                seen[resolved] = api.definition_path
    return seen


def _count_surface_path(
    raw_path: Path | None,
    resolved_root: Path,
    seen_files: set[Path],
    cache: dict[Path, int],
    policy: ContextBudgetPolicy,
    prefer_bpe: bool,
) -> int:
    if not raw_path or not raw_path.is_file():
        return 0
    resolved = raw_path.resolve()
    if not resolved.is_relative_to(resolved_root) or resolved in seen_files:
        return 0
    seen_files.add(resolved)
    if resolved not in cache:
        cache[resolved] = count_file_tokens(raw_path, policy=policy, prefer_bpe=prefer_bpe)
    return cache[resolved]


def _count_public_surface(
    index: service_catalog.CatalogIndex,
    svc: service_catalog.ServiceRecord,
    policy: ContextBudgetPolicy,
    prefer_bpe: bool,
    tok_cache: dict[Path, int] | None = None,
) -> int:
    seen_files: set[Path] = set()
    resolved_root = index.root.resolve()
    cache = tok_cache if tok_cache is not None else {}
    total = _count_surface_path(svc.readme_path, resolved_root, seen_files, cache, policy, prefer_bpe)
    for api_name in svc.provides_apis:
        api = index.apis.get(api_name)
        if api is None:
            continue
        if api.definition_path and api.definition_path.is_file():
            total += _count_surface_path(api.definition_path, resolved_root, seen_files, cache, policy, prefer_bpe)
        elif isinstance(api.entity.spec.get("definition"), str):
            total += count_tokens(api.entity.spec["definition"], file_type="structured", policy=policy, prefer_bpe=prefer_bpe)
    return total


def _band_finding(
    target_ref: tuple[str, str], metric: str, actual: int, bounds: tuple[int | None, int], label: str
) -> FitFinding | None:
    scope, target = target_ref
    warn_max, hard_max = bounds
    if actual > hard_max:
        return FitFinding(scope, target, metric, "red", actual, hard_max, f"{target}: {label} {actual} exceeds hard limit {hard_max}")
    if warn_max is not None and actual > warn_max:
        return FitFinding(scope, target, metric, "amber", actual, warn_max, f"{target}: {label} {actual} exceeds target {warn_max} (max {hard_max})")
    return None


def _count_external_inline_api_tokens(
    index: service_catalog.CatalogIndex,
    svc: service_catalog.ServiceRecord,
    counted_files: set[Path],
    policy: ContextBudgetPolicy,
    prefer_bpe: bool,
) -> int:
    total = 0
    for api_name in svc.provides_apis:
        api = index.apis.get(api_name)
        if api is None or api.definition_path is not None:
            continue
        if api.entity.source.resolve() not in counted_files and isinstance(api.entity.spec.get("definition"), str):
            total += count_tokens(api.entity.spec["definition"], file_type="structured", policy=policy, prefer_bpe=prefer_bpe)
    return total


def evaluate_service_fit(
    index: service_catalog.CatalogIndex, service_name: str, *, policy: ContextBudgetPolicy | None = None, prefer_bpe: bool = True
) -> ServiceFitResult:
    """Evaluate whole-service tokens, public surface, fan-out, and fan-in for one service."""
    if (svc := index.services.get(service_name)) is None:
        raise service_catalog.CatalogError(f"unknown service '{service_name}'")
    cfg = policy or load_budget_policy(index.root)
    files_map = _collect_service_files(index, svc)
    tok_cache: dict[Path, int] = {
        resolved: count_file_tokens(raw_p, policy=cfg, prefer_bpe=prefer_bpe)
        for resolved, raw_p in files_map.items()
    }
    svc_tokens = sum(tok_cache.values())
    svc_tokens += _count_external_inline_api_tokens(index, svc, set(files_map), cfg, prefer_bpe)
    pub_tokens = _count_public_surface(index, svc, cfg, prefer_bpe, tok_cache=tok_cache)
    fan_out, fan_in = len(svc.consumes_apis), len(svc.consumed_by_services)
    ref = ("component", svc.name)
    checks = (
        _band_finding(ref, "service_tokens", svc_tokens, (cfg.green_max, cfg.amber_max), "whole-service tokens"),
        _band_finding(ref, "public_surface_tokens", pub_tokens, (cfg.public_surface_default_max, cfg.public_surface_hard_max), "public-surface tokens"),
        _band_finding(ref, "fan_out", fan_out, (None, cfg.consumes_apis_max), "consumesApis fan-out"),
        _band_finding(ref, "fan_in", fan_in, (cfg.consumed_by_warn, cfg.consumed_by_max), "consumedBy fan-in"),
    )
    findings = tuple(f for f in checks if f is not None)
    return ServiceFitResult(svc.name, svc.system, _worst_status([f.status for f in findings]), svc_tokens, pub_tokens, len(files_map), fan_out, fan_in, findings)


def _evaluate_system_fit(sys_rec: service_catalog.SystemRecord, cfg: ContextBudgetPolicy) -> SystemFitResult:
    finding = _band_finding(("system", sys_rec.name), "system_services", len(sys_rec.services), (None, cfg.system_services_max), "services in system")
    return SystemFitResult(sys_rec.name, finding.status if finding else "green", len(sys_rec.services), cfg.system_services_max, (finding,) if finding else ())


def _primary_fit_service(report: CatalogFitReport, red: list[FitFinding]) -> str | None:
    for finding in red:
        if finding.scope == "component":
            return finding.target
    return report.services[0].name if len(report.services) == 1 else None


def _record_fit_span(sp: telemetry.Span, report: CatalogFitReport) -> None:
    red = [f for f in report.findings if f.status == "red"]
    amber = [f for f in report.findings if f.status == "amber"]
    svc_toks = [s.service_tokens for s in report.services]
    pub_toks = [s.public_surface_tokens for s in report.services]
    sp.update({
        "agent_os.fit.status": report.status, "agent_os.fit.counter_method": report.counter_method,
        "agent_os.fit.service_count": len(report.services), "agent_os.fit.system_count": len(report.systems),
        "agent_os.fit.total_service_tokens": sum(svc_toks),
        "agent_os.fit.max_service_tokens": max(svc_toks, default=0),
        "agent_os.fit.max_public_surface_tokens": max(pub_toks, default=0),
        "agent_os.fit.red_count": len(red), "agent_os.fit.amber_count": len(amber),
    })
    if report.counting_method_fallback is not None:
        sp.set("agent_os.fit.counting_method_fallback", report.counting_method_fallback)
    if (target_svc := _primary_fit_service(report, red)) is not None:
        sp.set("agent_os.service", target_svc)
    if red:
        sp.fail("fit_red", error_type="ContextFitExceeded", message=red[0].message)


def evaluate_catalog_fit(
    target: service_catalog.CatalogIndex | service_catalog.Catalog | Path | str, *,
    policy: ContextBudgetPolicy | None = None, prefer_bpe: bool = True,
) -> CatalogFitReport:
    """Evaluate context-fit budgets across an entire catalog and emit a `gate.context_fit` span."""
    with telemetry.span("gate.context_fit") as sp:
        index = target if isinstance(target, service_catalog.CatalogIndex) else service_catalog.build_index(target)
        cfg = policy or load_budget_policy(index.root)
        counter_method, fallback, warn = resolve_counter_method(cfg, prefer_bpe=prefer_bpe)
        svc_results = tuple(evaluate_service_fit(index, name, policy=cfg, prefer_bpe=prefer_bpe) for name in sorted(index.services))
        sys_results = tuple(_evaluate_system_fit(index.systems[name], cfg) for name in sorted(index.systems))
        findings = tuple(f for item in (*svc_results, *sys_results) for f in item.findings)
        status = _worst_status([*(s.status for s in svc_results), *(s.status for s in sys_results)])
        report = CatalogFitReport(
            index.root.as_posix(), status, status != "red", counter_method, cfg.calibration_factor,
            svc_results, sys_results, findings,
            counting_method_fallback=fallback, warnings=(warn,) if warn else (),
        )
        _record_fit_span(sp, report)
        return report


def render_fit_report(report: CatalogFitReport) -> str:
    """Render a concise terminal summary of context-fit evaluations."""
    lines = [f"Context fit: {_STATUS_ICON.get(report.status, report.status.upper())} (counter={report.counter_method}, services={len(report.services)}, systems={len(report.systems)})"]
    lines.extend(f"  ! [WARN] {w}" for w in report.warnings)
    lines.extend(
        f"  - {s.name} [{_STATUS_ICON[s.status]}]: tokens={s.service_tokens}, public={s.public_surface_tokens}, fan_out={s.fan_out}, fan_in={s.fan_in}"
        for s in report.services
    )
    lines.extend(f"  ! [{_STATUS_ICON[f.status]}] {f.message}" for f in report.findings)
    return "\n".join(lines)
