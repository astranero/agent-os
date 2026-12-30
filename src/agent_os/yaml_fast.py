"""C-accelerated PyYAML (`CSafeLoader`) helpers and stat-keyed read cache.

Uses `yaml.CSafeLoader` (libyaml C extension, ~8-17x faster than pure-Python
`SafeLoader`) automatically when available, with transparent fallback to
`yaml.SafeLoader`. Preserves identical YAML semantics and `yaml.YAMLError`
exception behavior.
"""

from __future__ import annotations

import hashlib
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

import yaml

_HAS_CLIBYAML = hasattr(yaml, "CSafeLoader")
_CACHE_MAX = 512
_CACHE_LOCK = threading.Lock()
_FILE_CACHE: OrderedDict[tuple[str, bytes], Any] = OrderedDict()


def _make_loader(text: str) -> Any:
    return yaml.CSafeLoader(text) if _HAS_CLIBYAML else yaml.SafeLoader(text)


def load_single(text: str) -> Any:
    """Parse one YAML document using `CSafeLoader` when available."""
    loader = _make_loader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def load_all(text: str) -> list[Any]:
    """Parse all YAML documents in a multi-document stream using `CSafeLoader`."""
    loader = _make_loader(text)
    try:
        docs: list[Any] = []
        while loader.check_data():
            docs.append(loader.get_data())
        return docs
    finally:
        loader.dispose()


def compose_and_load(text: str) -> tuple[Any, yaml.Node | None]:
    """Parse one YAML document in a single pass, returning `(python_obj, root_node)`.

    Avoids parsing the same YAML text twice (once via `safe_load` and once via
    `compose`), cutting contract parse work in half on top of the C loader speedup.
    """
    loader = _make_loader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None, None
        doc = loader.construct_document(node)
        return doc, node
    finally:
        loader.dispose()


def load_file_cached(path: Path) -> Any:
    """Read and parse a YAML file with a content-hashed LRU cache `(path, sha256)`."""
    resolved = path.resolve()
    raw_bytes = resolved.read_bytes()
    key = (str(resolved), hashlib.sha256(raw_bytes).digest())
    with _CACHE_LOCK:
        if key in _FILE_CACHE:
            _FILE_CACHE.move_to_end(key)
            return _FILE_CACHE[key]
    data = load_single(raw_bytes.decode("utf-8"))
    with _CACHE_LOCK:
        _FILE_CACHE[key] = data
        _FILE_CACHE.move_to_end(key)
        while len(_FILE_CACHE) > _CACHE_MAX:
            _FILE_CACHE.popitem(last=False)
    return data


def clear_cache() -> None:
    """Clear the stat-keyed YAML file cache (used in tests)."""
    with _CACHE_LOCK:
        _FILE_CACHE.clear()
