#!/usr/bin/env python3
"""Strict positive read-only shell allowlist for read-only agent roles (`READ_ONLY_ROLES`)."""

from __future__ import annotations

import os
import re
import shlex

_RO_ALLOWED_PURE_BINS = frozenset({
    "cat", "head", "tail", "ls", "dir", "wc", "stat", "file", "pwd",
    "which", "type", "readlink", "realpath", "basename", "dirname", "nl",
    "cut", "tr", "comm", "diff", "cmp", "md5", "md5sum", "shasum",
    "sha256sum", "echo", "printf", "true", "false", "test", "[",
    "grep", "egrep", "fgrep", "ag", "jq",
})
_RO_ALLOWED_GIT = frozenset({
    "status", "diff", "log", "show", "rev-parse", "ls-files", "ls-tree",
    "cat-file", "describe", "shortlog", "blame", "grep", "merge-base",
    "rev-list", "name-rev", "check-ignore", "ls-remote", "count-objects",
})
_RO_GIT_BRANCH_MUTATE = frozenset({
    "-d", "-D", "-m", "-M", "-c", "-C", "-f", "--delete", "--move", "--copy",
    "--force", "--set-upstream-to", "-u", "--unset-upstream", "--edit-description",
})
_RO_ALLOWED_AGENT_OS = frozenset({
    "--version", "-v", "version", "doctor", "audit", "catalog", "telemetry",
    "validate", "verify",
})
_RO_ALLOWED_AGENT_OS_PAIR = frozenset({
    ("build", "plan"), ("build", "status"), ("build", "report"),
    ("airlock", "status"), ("airlock", "profile"),
})
_RO_ALLOWED_REPO_GUARD = frozenset({
    "--version", "-v", "version", "doctor", "check", "contracts",
    "test-tampering", "arch-health", "value-stream", "iac", "hotspots", "query",
})
_RO_CLI_WRITE_FLAGS = frozenset({
    "--receipt", "--json-out", "--junit", "--output", "-o",
    "--save-baseline", "--write-baseline", "--write", "--fix", "--apply", "--in-place",
})
_RO_FIND_MUTATE_FLAGS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls",
})
_RO_FD_MUTATE_FLAGS = frozenset({"-x", "-X", "--exec", "--exec-batch"})
_RO_REDIR_RE = re.compile(r"(?:\d*)(?:>>?|>\||<>|&>>?)\s*(\S*)")
_RO_SED_WRITE_OR_EXEC_RE = re.compile(r"(?:^|[;\s0-9$,/!])(?:[wW]\s*\S|e(?:\s|$|;))")
_SED_ADDR_PRE = frozenset(";\n \t0123456789$,/!{}")
_SED_SUBST_FLAGS = frozenset("0123456789gpIiMm")
_RO_SUBSHELL_RE = re.compile(r"(?:\$\(|`|[<>]\()")
_PREFIX_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")


def _strip_single_quoted(text: str) -> str:
    """Remove single-quoted literal segments (where `$(...)` and backticks are not evaluated)."""
    out: list[str] = []
    in_s = in_d = False
    idx = 0
    while idx < len(text):
        ch = text[idx]
        if not in_s and ch == "\\" and idx + 1 < len(text):
            out.extend((ch, text[idx + 1]))
            idx += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
            out.append(ch)
        elif not in_s:
            out.append(ch)
        idx += 1
    return "".join(out)


def _strip_quoted_strings(text: str) -> str:
    """Remove single- and double-quoted segments so unquoted shell redirections stand out cleanly."""
    out: list[str] = []
    in_s = in_d = False
    idx = 0
    while idx < len(text):
        ch = text[idx]
        if not in_s and ch == "\\" and idx + 1 < len(text):
            idx += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            out.append(ch)
        idx += 1
    return "".join(out)


def _has_file_redirection(command: str) -> bool:
    unquoted = _strip_quoted_strings(command)
    return any(m.group(1).strip() not in ("/dev/null", "&1", "&2") for m in _RO_REDIR_RE.finditer(unquoted))


def _check_ro_git_branch(after: list[str]) -> str | None:
    if any(t in _RO_GIT_BRANCH_MUTATE for t in after) or any(not t.startswith("-") for t in after):
        return "mutating `git branch`"
    return None


def _check_ro_git_sub(sub: str, after: list[str]) -> str | None:
    if sub in _RO_ALLOWED_GIT:
        return None
    if sub == "branch":
        return _check_ro_git_branch(after)
    if sub == "config":
        return None if any(t in ("--get", "--get-all", "--list", "-l", "--show-origin") for t in after) else "mutating `git config`"
    if sub == "worktree":
        return None if (after and after[0] == "list") else "mutating `git worktree`"
    return f"non-read-only `git {sub}`"


def _check_ro_git(rest: list[str]) -> str | None:
    from agent_os.shell_safety_rules import parse_git_subcommand

    if any(t == "--output" or t.startswith("--output=") for t in rest):
        return "mutating `git --output`"
    sub, after = parse_git_subcommand(rest)
    if not sub:
        return None if any(t in ("--version", "-v", "--help", "-h") for t in rest) else "unrecognized `git` invocation"
    return _check_ro_git_sub(sub, after)


def _has_short_flag(rest: list[str], chars: str, *, skip_after: frozenset[str] = frozenset()) -> bool:
    skip_next = False
    for tok in rest:
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            break
        if tok in skip_after:
            skip_next = True
            continue
        if tok.startswith("-") and not tok.startswith("--") and any(c in tok[1:] for c in chars):
            return True
    return False


def _scan_sed_subst_end(expr: str, start: int, delim: str) -> int | None:
    """Return index right after the 2nd unescaped `delim` in a `sed` `s` command, or None."""
    j, n, hits = start, len(expr), 0
    while j < n and hits < 2:
        if expr[j] == "\\":
            j += 2
            continue
        hits += int(expr[j] == delim)
        j += 1
    return j if hits == 2 else None


def _has_sed_subst_write_or_exec(expr: str) -> bool:
    """Linear-time scan for `sed` `s<d>..<d>..<d>[flags][wWe]` write/exec substitutions."""
    i, n = 0, len(expr)
    while i < n - 3:
        if expr[i] == "s" and (i == 0 or expr[i - 1] in _SED_ADDR_PRE) and expr[i + 1] not in " \t\r\n\\":
            end = _scan_sed_subst_end(expr, i + 2, expr[i + 1])
            if end is not None:
                while end < n and expr[end] in _SED_SUBST_FLAGS:
                    end += 1
                if end < n and expr[end] in "wWe":
                    return True
                i = end
                continue
        i += 1
    return False


def _check_ro_sed(rest: list[str]) -> str | None:
    if _has_short_flag(rest, "if", skip_after=frozenset({"-e"})):
        return "mutating `sed` short flag (`-i`/`-f`)"
    for tok in rest:
        if tok in ("-i", "-f", "--file") or tok.startswith(("--in-place", "--file=")):
            return f"mutating `sed` flag `{tok}`"
        if _RO_SED_WRITE_OR_EXEC_RE.search(tok) or _has_sed_subst_write_or_exec(tok):
            return "mutating `sed` write/exec command"
    return None


def _check_ro_sort(rest: list[str]) -> str | None:
    bad = _has_short_flag(rest, "o", skip_after=frozenset({"-t", "-k", "-T"})) or any(
        t == "--output" or t.startswith("--output=") for t in rest
    )
    return "mutating `sort -o`" if bad else None


def _check_ro_tree(rest: list[str]) -> str | None:
    bad = _has_short_flag(rest, "o", skip_after=frozenset({"-L", "-P", "-I"}))
    return "mutating `tree -o`" if bad else None


def _check_ro_uniq(rest: list[str]) -> str | None:
    pos = [t for t in rest if t == "-" or not t.startswith("-")]
    return "mutating `uniq` output file" if len(pos) > 1 else None


def _check_ro_rg(rest: list[str]) -> str | None:
    bad = any(t == "--pre" or t.startswith("--pre=") for t in rest)
    return "command-executing `rg --pre`" if bad else None


def _check_ro_fd(rest: list[str]) -> str | None:
    bad = _has_short_flag(rest, "xX", skip_after=frozenset({"-e", "-E", "-t", "-c", "-d"})) or any(
        t in _RO_FD_MUTATE_FLAGS or t.startswith(("--exec=", "--exec-batch=")) for t in rest
    )
    return "command-executing `fd -x/--exec`" if bad else None


def _check_ro_yq(rest: list[str]) -> str | None:
    bad = _has_short_flag(rest, "i") or any(t == "--inplace" or t.startswith("--inplace=") for t in rest)
    return "mutating `yq -i`" if bad else None


def _check_ro_find(rest: list[str]) -> str | None:
    return "mutating `find` action" if any(t in _RO_FIND_MUTATE_FLAGS for t in rest) else None


def _has_cli_write_flag(rest: list[str]) -> bool:
    for tok in rest:
        flag = tok.split("=", 1)[0]
        if flag in _RO_CLI_WRITE_FLAGS:
            return True
    return False


def _check_ro_cli_tool(base: str, rest: list[str]) -> str | None:
    if _has_cli_write_flag(rest):
        return f"file-writing flag on `{base}`"
    if not rest or rest[0] in ("--help", "-h", "--version", "-v"):
        return None
    if base == "agent-os":
        if rest[0] in _RO_ALLOWED_AGENT_OS or (len(rest) >= 2 and (rest[0], rest[1]) in _RO_ALLOWED_AGENT_OS_PAIR):
            return None
        return f"non-read-only `agent-os {rest[0]}`"
    return None if rest[0] in _RO_ALLOWED_REPO_GUARD else f"non-read-only `repo-guard {rest[0]}`"


_RO_SPECIAL_HANDLERS = {
    "sort": _check_ro_sort,
    "tree": _check_ro_tree,
    "uniq": _check_ro_uniq,
    "rg": _check_ro_rg,
    "fd": _check_ro_fd,
    "yq": _check_ro_yq,
    "find": _check_ro_find,
    "sed": _check_ro_sed,
    "git": _check_ro_git,
}


def _is_ro_mutating_stage(stage: list[str]) -> str | None:
    if not stage:
        return None
    base, rest = os.path.basename(stage[0]).lower(), stage[1:]
    if base in _RO_ALLOWED_PURE_BINS:
        return None
    if handler := _RO_SPECIAL_HANDLERS.get(base):
        return handler(rest)
    if base in ("agent-os", "repo-guard"):
        return _check_ro_cli_tool(base, rest)
    return f"non-read-only command `{base}`"


def _split_ro_segments(command: str) -> list[list[str]]:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";|&()\n")
    lexer.whitespace, lexer.whitespace_split, lexer.commenters = " \t\r", True, ""
    try:
        tokens = list(lexer)
    except ValueError:
        tokens = command.split()
    seps = frozenset({"|", "||", "|&", "&&", ";", "&", "\n", "(", ")", "{", "}"})
    segments: list[list[str]] = [[]]
    for tok in tokens:
        if tok in seps:
            if segments[-1]:
                segments.append([])
        else:
            segments[-1].append(tok)
    return segments


def _strip_ro_env_prefixes(seg: list[str]) -> list[str]:
    idx = 0
    while idx < len(seg) and _PREFIX_ENV_ASSIGN_RE.match(seg[idx]):
        idx += 1
    return seg[idx:]


def check_read_only_shell_command(role: str, command: str) -> str | None:
    """Enforce a strict positive read-only shell allowlist for read-only roles."""
    if not command or not command.strip():
        return None
    if _has_file_redirection(command):
        return f"Blocked shell write redirection for read-only role '{role}'."
    if _RO_SUBSHELL_RE.search(_strip_single_quoted(command)):
        return f"Blocked subshell or command substitution for read-only role '{role}'."
    for seg in _split_ro_segments(command):
        stripped = _strip_ro_env_prefixes(seg)
        if hit := _is_ro_mutating_stage(stripped):
            return f"Blocked {hit} for read-only role '{role}'."
    return None
