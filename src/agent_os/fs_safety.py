#!/usr/bin/env python3
"""Irreversible filesystem wipe guards (`rm` and `find`) for shell safety hooks.

Blocks catastrophic deletions (`.git` history destruction, recursive wipes of
`.`, `..`, `*`, `/`, `$HOME`, or system top-level directories, and unfiltered
`find ... -delete` / `-exec rm`) while allowing normal targeted cleanups
(`rm -rf dist`, `rm -rf /tmp/build`, `find . -name '*.pyc' -delete`).
"""

from __future__ import annotations

import os
import posixpath
from pathlib import Path

SYSTEM_ROOTS = frozenset({
    "/", "/*", "/.", "/..", "/bin", "/sbin", "/usr", "/etc", "/var",
    "/opt", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/root",
    "/home", "/Users", "/System", "/Library", "/Applications", "/Volumes",
})
WORKSPACE_OR_HOME_WILDCARDS = frozenset({
    ".", "./", "./*", "*", "..", "../", "../*",
    "~", "~/", "~/*", "$HOME", "${HOME}", "$HOME/", "$HOME/*", "${HOME}/*",
    "$PWD", "${PWD}", "$PWD/", "$PWD/*", "${PWD}/*",
})
FIND_INCLUDE_FLAGS = frozenset({
    "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename",
    "-regex", "-iregex", "-empty",
})
FIND_NEGATORS = frozenset({"!", "-not"})


def _normalize_target(raw: str) -> str:
    """Normalize a shell path operand while preserving root `/`, variables, and dotfiles."""
    cleaned = raw.strip().strip("'\"")
    if not cleaned:
        return ""
    if cleaned.startswith("/") and cleaned.rstrip("/") == "":
        return "/"
    if not cleaned.startswith(("$", "~")):
        normed = posixpath.normpath(cleaned.replace("\\", "/"))
        if normed.startswith("//"):
            normed = "/" + normed.lstrip("/")
        if normed == "/":
            return "/"
        cleaned = normed
    stripped = cleaned.rstrip("/")
    while stripped.startswith("./") and len(stripped) > 2:
        stripped = stripped[2:]
    return stripped or "."


def _targets_git_dir(raw: str) -> bool:
    """Return True if a path operand points at `.git` or inside a `.git/` directory."""
    norm = _normalize_target(raw)
    if not norm:
        return False
    parts = [part for part in norm.replace("\\", "/").split("/") if part]
    return ".git" in parts


def _is_catastrophic_root(raw: str) -> bool:
    """Return True if a path operand targets workspace root, home, or a system root."""
    norm = _normalize_target(raw)
    if not norm:
        return False
    if norm in SYSTEM_ROOTS or norm in WORKSPACE_OR_HOME_WILDCARDS:
        return True
    home_str = str(Path.home().resolve()).rstrip("/")
    if norm == home_str or norm == f"{home_str}/*":
        return True
    return norm.endswith("/..") or norm.endswith("/.")


def _parse_rm_args(args: list[str]) -> tuple[bool, list[str]]:
    """Return `(is_recursive, positional_targets)` for an `rm` invocation."""
    recursive = False
    targets: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        idx += 1
        if tok == "--":
            targets.extend(args[idx:])
            break
        if tok == "--recursive":
            recursive = True
        elif tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            if "r" in tok[1:] or "R" in tok[1:]:
                recursive = True
        elif not tok.startswith("-"):
            targets.append(tok)
    return recursive, targets


def check_rm_stage(args: list[str]) -> str | None:
    """Deny `.git` deletion and recursive wipes of workspace, home, or system roots."""
    is_recursive, targets = _parse_rm_args(args)
    for target in targets:
        if _targets_git_dir(target):
            return (
                f"Blocked irreversible command: `rm` targeting `{target}` destroys git history. "
                "Leave `.git` intact or ask the user how to proceed."
            )
        if is_recursive and _is_catastrophic_root(target):
            return (
                f"Blocked irreversible command: recursive `rm` on `{target}` wipes the workspace, "
                "home, or system root. Target a specific build/temp directory (e.g. `dist/`, `/tmp/...`) "
                "or ask the user to confirm."
            )
    return None


def _split_find_paths_and_expr(args: list[str]) -> tuple[list[str], list[str]]:
    """Split `find` arguments into `(root_paths, expression_tokens)`."""
    paths: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in ("-H", "-L", "-P", "-E", "-X", "-d", "-s", "-x"):
            idx += 1
            continue
        if tok.startswith("-") or tok in ("(", ")", "!", ","):
            break
        paths.append(tok)
        idx += 1
    return (paths or ["."]), args[idx:]


def _exec_clause_deletes(expr: list[str], start: int) -> bool:
    """Return True if a `find -exec/-execdir ... ;/+` clause invokes `rm` directly or via wrapper."""
    end = start
    while end < len(expr) and expr[end] not in (";", "+"):
        end += 1
    sub = expr[start:end]
    if any(os.path.basename(a).lower() == "rm" for a in sub):
        return True
    head = os.path.basename(sub[0]).lower() if sub else ""
    return head in ("sh", "bash", "zsh", "dash", "ksh", "env") and any("rm" in a for a in sub[1:])


def _find_deletes_files(expr: list[str]) -> bool:
    """Return True if a `find` expression executes `-delete`, `-exec rm`, or wrapped/shell `rm`."""
    for idx, tok in enumerate(expr):
        if tok == "-delete":
            return True
        if tok in ("-exec", "-execdir") and idx + 1 < len(expr) and _exec_clause_deletes(expr, idx + 1):
            return True
    return False


def _has_positive_include_filter(expr: list[str]) -> bool:
    """Return True if `find` has at least one restrictive non-negated, non-pruned inclusion filter."""
    for idx, tok in enumerate(expr):
        if tok not in FIND_INCLUDE_FLAGS:
            continue
        prev = expr[idx - 1] if idx > 0 else ""
        next_op = expr[idx + 2] if idx + 2 < len(expr) else ""
        val = expr[idx + 1].strip("'\"") if idx + 1 < len(expr) else ""
        if prev not in FIND_NEGATORS and next_op != "-prune" and val not in ("*", ".*", "**"):
            return True
    return False


def _find_targets_git_in_expr(expr: list[str]) -> bool:
    """Return True if a non-pruned positive `find` filter targets `.git`."""
    for idx, tok in enumerate(expr):
        if tok in ("-name", "-iname", "-path", "-ipath") and idx + 1 < len(expr):
            prev = expr[idx - 1] if idx > 0 else ""
            next_op = expr[idx + 2] if idx + 2 < len(expr) else ""
            if prev not in FIND_NEGATORS and next_op != "-prune" and ".git" in expr[idx + 1]:
                return True
    return False


def check_find_stage(args: list[str]) -> str | None:
    """Deny unfiltered `find ... -delete` / `-exec rm` wipes and `.git` deletions."""
    paths, expr = _split_find_paths_and_expr(args)
    if not _find_deletes_files(expr):
        return None
    if any(_targets_git_dir(p) for p in paths) or _find_targets_git_in_expr(expr):
        return (
            "Blocked irreversible command: `find` deleting `.git` destroys repository history. "
            "Ask the user before modifying `.git`."
        )
    if not _has_positive_include_filter(expr):
        for root_path in paths:
            if _is_catastrophic_root(root_path):
                return (
                    f"Blocked irreversible command: unfiltered `find {root_path}` deletion wipes "
                    "the workspace or system root. Add an explicit inclusion filter (e.g. `-name '*.pyc'`) "
                    "or ask the user to confirm."
                )
    return None
