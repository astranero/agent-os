"""Context-rot budget policy loader, accurate token counter, and service fit gate (A9).

Counts tokens via file-type-weighted divisors (`3.2` code, `2.8` structured
YAML/JSON/OpenAPI/AsyncAPI/proto, `4.2` Markdown/prose — NEVER `chars/4`) and
auto-uses `tiktoken` (`o200k_base`) when installed.
"""

from __future__ import annotations

import importlib
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from agent_os import resources

POLICY_REL_PATH = ".ai/policies/context-budget.yaml"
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
    policy = ContextBudgetPolicy(
        green_max=_pos_num(svc, "green_max", base.green_max, as_int=True),
        amber_max=_pos_num(svc, "amber_max", base.amber_max, as_int=True),
        public_surface_default_max=_pos_num(pub, "default_max", base.public_surface_default_max, as_int=True),
        public_surface_hard_max=_pos_num(pub, "hard_max", base.public_surface_hard_max, as_int=True),
        consumes_apis_max=_pos_num(fout, "consumes_apis_max", base.consumes_apis_max, as_int=True),
        consumed_by_warn=_pos_num(fin, "consumed_by_warn", base.consumed_by_warn, as_int=True),
        consumed_by_max=_pos_num(fin, "consumed_by_max", base.consumed_by_max, as_int=True),
        system_services_max=_pos_num(sys_cfg, "services_max", base.system_services_max, as_int=True),
        counting_method=str(tok.get("method", base.counting_method) or base.counting_method),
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
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as err:
        raise ValueError(f"invalid YAML in {source}: {err}") from err
    if loaded is not None and not isinstance(loaded, dict):
        raise ValueError(f"expected YAML mapping in {source}")
    return loaded or {}


def load_budget_policy(root: Path | str | None = None) -> ContextBudgetPolicy:
    """Load context-budget thresholds from `<root>/.ai/policies/context-budget.yaml` or bundled policy."""
    base = ContextBudgetPolicy()
    try:
        base = _parse_policy_mapping(
            _load_yaml_mapping(resources.read_bundled_text(POLICY_REL_PATH), f"bundled:{POLICY_REL_PATH}"), base
        )
    except FileNotFoundError:
        pass
    if root is None:
        return base
    repo_policy = Path(root).resolve() / POLICY_REL_PATH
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


def active_counter_method(policy: ContextBudgetPolicy | None = None, *, prefer_bpe: bool = True) -> str:
    """Return the active token-counting method (`bpe:<encoding>` or `weighted`)."""
    cfg = policy or ContextBudgetPolicy()
    return f"bpe:{cfg.bpe_encoding}" if (prefer_bpe and _get_bpe_encoder(cfg.bpe_encoding) is not None) else "weighted"


def count_tokens(
    text: str, *, path: Path | str | None = None, file_type: str | None = None,
    policy: ContextBudgetPolicy | None = None, prefer_bpe: bool = True,
) -> int:
    """Count tokens using optional `tiktoken` BPE or file-type-weighted divisors (never `chars/4`)."""
    if not text:
        return 0
    cfg = policy or ContextBudgetPolicy()
    encoder = _get_bpe_encoder(cfg.bpe_encoding) if prefer_bpe else None
    if encoder is not None:
        raw = float(len(encoder.encode(text, disallowed_special=())))
    else:
        kind = file_type if file_type in ("code", "structured", "markdown") else classify_file_type(path)
        raw = len(text) / cfg.divisor_for(kind)
    return max(1, math.ceil(raw * cfg.calibration_factor))


def count_file_tokens(path: Path, *, policy: ContextBudgetPolicy | None = None, prefer_bpe: bool = True) -> int:
    """Count tokens in a UTF-8 text file, returning 0 for binary or unreadable files."""
    if not path.is_file() or path.suffix.lower() in BINARY_EXTENSIONS:
        return 0
    try:
        raw_bytes = path.read_bytes()
    except OSError:
        return 0
    return 0 if b"\x00" in raw_bytes[:4096] else count_tokens(raw_bytes.decode("utf-8", errors="replace"), path=path, policy=policy, prefer_bpe=prefer_bpe)
