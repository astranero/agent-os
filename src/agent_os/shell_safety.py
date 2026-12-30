#!/usr/bin/env python3
"""Zero-dependency shell command safety analyzer for Agent OS hooks.

Parses POSIX pipelines, lists, command substitutions, heredocs, and common
wrappers (`env`, `sudo`, `nice`, `timeout`, `xargs`, `docker/kubectl exec`)
to block destructive git, destructive SQL, pipe-to-shell, NEVER_GRANTABLE
`gh` actions, and live provider secrets.
"""

from __future__ import annotations

import os
import re
import shlex

from agent_os import fs_safety, shell_safety_rules
from agent_os.shell_safety_rules import (
    DESTRUCTIVE_SQL_RE,
    GH_PROTECTED_API_SEGMENTS,
    GIT_GLOBAL_OPTS,
    GIT_PUSH_VALUE_OPTS,
    HEREDOC_TOKEN_RE,
    SECRET_PATTERNS,
    SQL_BLOCK_COMMENT_RE,
    SQL_CLI_BINARIES,
    SQL_LINE_COMMENT_RE,
    SQL_SINGLE_STR_RE,
    find_live_secret,
)

LIST_SEPARATORS = frozenset({";", "&&", "||", "\n", "&"})
GROUP_TOKENS = frozenset({"(", ")", "{", "}"})
PIPE_SEPARATORS = frozenset({"|", "|&"})
SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
REMOTE_FETCHERS = frozenset({"curl", "wget", "fetch"})
INTERPRETER_SINKS = SHELL_BINARIES | frozenset({"python", "python3", "perl", "ruby"})
SIMPLE_WRAPPERS = frozenset({"command", "time", "nohup", "builtin", "exec"})
STDIN_FEEDERS = frozenset({"echo", "printf"})

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
PURE_OPERATOR_RE = re.compile(r"^[;&|(){}\n]+$")
SPLIT_OPERATOR_RE = re.compile(r"&&|\|\||\|\&|<<-?|<<<|[;&|(){}\n]")
REMOTE_SUBST_RE = re.compile(r"(?:\$\(|`)\s*(?:curl|wget|fetch)\b", re.IGNORECASE)

TIMEOUT_OPTS = frozenset({"-k", "--kill-after", "-s", "--signal"})
WRAPPER_VALUE_OPTS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "-C", "-S"}),
    "sudo": frozenset({"-u", "-g", "-p", "-C", "-h", "-r", "-t", "-T"}),
    "nice": frozenset({"-n"}),
    "xargs": frozenset({
        "-I", "-J", "-L", "-n", "-P", "-s", "-E", "-d", "-a", "-R", "-S",
        "--max-args", "--max-lines", "--max-procs", "--replace", "--delimiter", "--eof", "--arg-file",
    }),
}
CONTAINER_GLOBAL_OPTS: dict[str, frozenset[str]] = {
    "docker": frozenset({"-H", "--host", "-c", "--context", "--config", "-l", "--log-level"}),
    "podman": frozenset({"-H", "--host", "-c", "--context", "--config", "-l", "--log-level"}),
    "compose": frozenset({"-f", "--file", "-p", "--project-name", "--env-file", "--profile"}),
    "kubectl": frozenset({"-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user"}),
}
CONTAINER_EXEC_OPTS = frozenset({"-u", "--user", "-w", "--workdir", "-e", "--env", "--env-file", "-n", "--namespace", "-c", "--container"})

__all__ = [
    "DESTRUCTIVE_SQL_RE",
    "GH_PROTECTED_API_SEGMENTS",
    "GIT_GLOBAL_OPTS",
    "GIT_PUSH_VALUE_OPTS",
    "HEREDOC_TOKEN_RE",
    "SECRET_PATTERNS",
    "SQL_BLOCK_COMMENT_RE",
    "SQL_CLI_BINARIES",
    "SQL_LINE_COMMENT_RE",
    "SQL_SINGLE_STR_RE",
    "evaluate_command",
    "find_live_secret",
]


def _step_quotes(text: str, idx: int, in_s: bool, in_d: bool) -> tuple[int, bool, bool, bool]:
    """Consume an escape or quote toggle at `idx`."""
    ch = text[idx]
    if not in_s and ch == "\\" and idx + 1 < len(text):
        return idx + 2, in_s, in_d, True
    if ch == "'" and not in_d:
        return idx + 1, not in_s, in_d, True
    if ch == '"' and not in_s:
        return idx + 1, in_s, not in_d, True
    return idx, in_s, in_d, False


def _parse_heredoc_delim(line: str, pos: int) -> tuple[str, int]:
    """Parse a heredoc delimiter starting at `pos`."""
    length = len(line)
    while pos < length and line[pos] in " \t":
        pos += 1
    if pos < length and line[pos] in ("'", '"'):
        end = line.find(line[pos], pos + 1)
        if end != -1:
            return line[pos + 1 : end], end + 1
    chars: list[str] = []
    while pos < length and line[pos] not in " \t;|&<>()#":
        pos += int(line[pos] == "\\" and pos + 1 < length)
        chars.append(line[pos])
        pos += 1
    return "".join(chars), pos


def _try_parse_heredoc(line: str, idx: int) -> tuple[int, int, str, bool] | None:
    """Parse a `<<`/`<<-` heredoc header at `idx` (excluding `<<<` and arithmetic `$(())` shifts)."""
    if line[idx : idx + 2] != "<<" or line[idx : idx + 3] == "<<<":
        return None
    prefix = line[:idx]
    if prefix.count("((") > prefix.count("))"):
        return None
    pos = idx + 2
    strip_tabs = pos < len(line) and line[pos] == "-"
    delim, end = _parse_heredoc_delim(line, pos + int(strip_tabs))
    return (idx, end, delim, strip_tabs) if delim else None


def _scan_line_heredocs(
    line: str, in_s: bool, in_d: bool
) -> tuple[list[tuple[int, int, str, bool]], bool, bool]:
    """Find unquoted heredoc headers on one shell line."""
    matches: list[tuple[int, int, str, bool]] = []
    idx, at_word = 0, True
    while idx < len(line):
        next_idx, in_s, in_d, consumed = _step_quotes(line, idx, in_s, in_d)
        if consumed:
            idx, at_word = next_idx, False
            continue
        if in_s or in_d:
            idx += 1
            continue
        if line[idx] == "#" and at_word:
            break
        if line[idx : idx + 3] == "<<<":
            idx, at_word = idx + 3, False
            continue
        parsed = _try_parse_heredoc(line, idx)
        if parsed:
            matches.append(parsed)
            idx, at_word = parsed[1], False
            continue
        at_word = line[idx] in " \t;|&()"
        idx += 1
    return matches, in_s, in_d


def _consume_heredoc_body(lines: list[str], idx: int, delim: str, strip_tabs: bool) -> tuple[str, int]:
    """Consume heredoc body lines until `delim` is reached."""
    body: list[str] = []
    while idx < len(lines):
        line = lines[idx]
        idx += 1
        if (line.strip() if strip_tabs else line) == delim:
            break
        body.append(line)
    return "\n".join(body), idx


def _extract_heredocs(command: str) -> tuple[str, dict[str, str]]:
    """Replace heredoc bodies with placeholder tokens and return `{token: body}`."""
    lines, clean_lines, bodies = command.splitlines(), [], {}
    in_s, in_d, idx = False, False, 0
    while idx < len(lines):
        line = lines[idx]
        idx += 1
        matches, in_s, in_d = _scan_line_heredocs(line, in_s, in_d)
        if not matches:
            clean_lines.append(line)
            continue
        out, slots, cursor = [], [], 0
        for offset, (start, end, delim, strip_tabs) in enumerate(matches):
            token = f"__HEREDOC_{len(bodies) + offset}__"
            out.extend((line[cursor:start], f" << {token} "))
            slots.append((token, delim, strip_tabs))
            cursor = end
        out.append(line[cursor:])
        clean_lines.append("".join(out))
        for token, delim, strip_tabs in slots:
            bodies[token], idx = _consume_heredoc_body(lines, idx, delim, strip_tabs)
    return "\n".join(clean_lines), bodies


def _strip_shell_comments(command: str) -> str:
    """Strip POSIX `#` comments when `#` starts an unquoted word."""
    out, in_s, in_d, at_word, idx = [], False, False, True, 0
    while idx < len(command):
        next_idx, in_s, in_d, consumed = _step_quotes(command, idx, in_s, in_d)
        if consumed:
            out.append(command[idx:next_idx])
            idx, at_word = next_idx, False
            continue
        ch = command[idx]
        if not in_s and not in_d and ch == "#" and at_word:
            newline = command.find("\n", idx)
            if newline == -1:
                break
            idx = newline
            continue
        out.append(ch)
        at_word = not in_s and not in_d and ch in " \t\r\n;|&()"
        idx += 1
    return "".join(out)


def _scan_dollar_paren(text: str, start: int) -> tuple[str, int]:
    """Extract inner text of a `$(...)` substitution starting after `$(`."""
    depth, in_s, in_d, idx = 1, False, False, start
    while idx < len(text):
        next_idx, in_s, in_d, consumed = _step_quotes(text, idx, in_s, in_d)
        if consumed:
            idx = next_idx
            continue
        if not in_s and not in_d:
            depth += (text[idx] == "(") - (text[idx] == ")")
            if depth == 0:
                return text[start:idx], idx + 1
        idx += 1
    return text[start:], len(text)


def _scan_backtick(text: str, start: int) -> tuple[str, int]:
    """Extract inner text of a backtick substitution starting after `` ` ``."""
    idx = start
    while idx < len(text):
        if text[idx] == "\\" and idx + 1 < len(text):
            idx += 2
        elif text[idx] == "`":
            return text[start:idx], idx + 1
        else:
            idx += 1
    return text[start:], len(text)


def _extract_cmd_substitutions(command: str) -> list[str]:
    """Extract active `$(...)` and backtick command substitutions outside single quotes."""
    subs, in_s, in_d, idx = [], False, False, 0
    while idx < len(command):
        next_idx, in_s, in_d, consumed = _step_quotes(command, idx, in_s, in_d)
        if consumed:
            idx = next_idx
            continue
        if not in_s and command[idx : idx + 2] == "$(":
            body, idx = _scan_dollar_paren(command, idx + 2)
            if body.strip():
                subs.append(body)
        elif not in_s and command[idx] == "`":
            body, idx = _scan_backtick(command, idx + 1)
            if body.strip():
                subs.append(body)
        else:
            idx += 1
    return subs


def _tokenize_shell(command: str) -> list[str]:
    """Tokenize a comment- and heredoc-stripped shell command keeping operators separate."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";|&<>()\n")
    lexer.whitespace, lexer.whitespace_split, lexer.commenters = " \t\r", True, ""
    try:
        raw_tokens = list(lexer)
    except ValueError:
        raw_tokens = re.findall(r"&&|\|\||\|\&|<<-?|<<<|;|\||\n|[()]|[^\s;&|\n()]+", command)
    tokens: list[str] = []
    for tok in raw_tokens:
        tokens.extend(SPLIT_OPERATOR_RE.findall(tok) if PURE_OPERATOR_RE.match(tok) else [tok])
    return tokens


def _split_by_separators(tokens: list[str], separators: frozenset[str]) -> list[list[str]]:
    """Split `tokens` into non-empty chunks separated by any token in `separators`."""
    chunks, current = [], []
    for tok in tokens:
        if tok in separators:
            if current:
                chunks.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        chunks.append(current)
    return chunks


def _strip_opt_prefix(tokens: list[str], value_flags: frozenset[str]) -> list[str]:
    """Skip leading flags (and their values) from wrapper commands."""
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            return tokens[idx + 1 :]
        if tok in value_flags:
            idx += 2
            continue
        if (tok.startswith("-") and tok != "-") or ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        break
    return tokens[idx:]


def _unwrap_container(base: str, rest: list[str]) -> list[str] | None:
    """Return inner command tokens for `docker/podman/kubectl/docker-compose exec`."""
    key = "compose" if base == "docker-compose" else base
    sub = _strip_opt_prefix(rest, CONTAINER_GLOBAL_OPTS[key])
    if base in ("docker", "podman") and sub and sub[0] == "compose":
        sub = _strip_opt_prefix(sub[1:], CONTAINER_GLOBAL_OPTS["compose"])
    if len(sub) < 2 or sub[0] != "exec":
        return None
    exec_args = sub[1:]
    if "--" in exec_args:
        return exec_args[exec_args.index("--") + 1 :]
    inner = _strip_opt_prefix(exec_args, CONTAINER_EXEC_OPTS)
    return inner[1:] if len(inner) >= 2 else inner


_LEADING_REDIR_RE = re.compile(r"^(?:\d*)(?:>>?|<<-?|<<<|<&|>&|<>)$")
_ATTACHED_REDIR_RE = re.compile(r"^(?:\d*)(?:>>?|<<-?|<<<|<&|>&)\S+")


def _split_env_string(raw: str, tail: list[str]) -> list[str]:
    try:
        return [*shlex.split(raw), *tail]
    except ValueError:
        return [raw, *tail]


def _unwrap_env_tokens(rest: list[str]) -> list[str]:
    """Unwrap `env` flags/assignments including `-S`/`--split-string` after preceding flags."""
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok == "--":
            return rest[idx + 1 :]
        if tok in ("-S", "--split-string") and idx + 1 < len(rest):
            return _split_env_string(rest[idx + 1], rest[idx + 2 :])
        if tok.startswith("--split-string="):
            return _split_env_string(tok.split("=", 1)[1], rest[idx + 1 :])
        if tok in WRAPPER_VALUE_OPTS["env"]:
            idx += 2
        elif (tok.startswith("-") and tok != "-") or ENV_ASSIGN_RE.match(tok):
            idx += 1
        else:
            return rest[idx:]
    return []


def _unwrap_once(tokens: list[str]) -> list[str] | None:
    """Strip one leading redirection, grouping brace/paren, env assignment, or wrapper command."""
    head = tokens[0]
    if head in ("(", ")", "{", "}") or ENV_ASSIGN_RE.match(head) or _ATTACHED_REDIR_RE.match(head):
        return tokens[1:]
    if _LEADING_REDIR_RE.match(head):
        return tokens[2:] if len(tokens) >= 2 else []
    base = os.path.basename(head).lower()
    if base in SIMPLE_WRAPPERS:
        return tokens[1:]
    if base == "env":
        return _unwrap_env_tokens(tokens[1:])
    if base in WRAPPER_VALUE_OPTS:
        return _strip_opt_prefix(tokens[1:], WRAPPER_VALUE_OPTS[base])
    if base in ("timeout", "gtimeout"):
        rest = _strip_opt_prefix(tokens[1:], TIMEOUT_OPTS)
        return rest[1:] if len(rest) >= 2 else []
    if base in ("docker", "podman", "kubectl", "docker-compose"):
        return _unwrap_container(base, tokens[1:])
    return None


def _unwrap_command(stage: list[str]) -> list[str]:
    """Strip leading env assignments and transparent wrappers from one stage."""
    tokens = list(stage)
    while tokens:
        next_tokens = _unwrap_once(tokens)
        if next_tokens is None:
            break
        tokens = next_tokens
    return tokens


def _check_pipe_to_shell(stages: list[list[str]]) -> str | None:
    """Block remote fetch commands piped directly into a shell or script interpreter."""
    fetcher_idx = next((i for i, st in enumerate(stages) if st and os.path.basename(st[0]).lower() in REMOTE_FETCHERS), None)
    if fetcher_idx is None:
        return None
    for st in stages[fetcher_idx + 1 :]:
        if st and os.path.basename(st[0]).lower() in INTERPRETER_SINKS:
            return f"Blocked remote pipe-to-shell: `{os.path.basename(stages[fetcher_idx][0])} | {os.path.basename(st[0])}`."
    return None


def _c_flag_payload(unwrapped: list[str], idx: int, tok: str) -> str | None:
    """Return attached `-c<cmd>` or following positional command argument."""
    after_c = tok[1:].split("c", 1)[1]
    if after_c and not after_c.isalpha():
        return after_c
    cmd_idx = idx + 1 + int(idx + 1 < len(unwrapped) and unwrapped[idx + 1] == "--")
    return unwrapped[cmd_idx] if cmd_idx < len(unwrapped) else None


def _extract_nested_shell_cmd(unwrapped: list[str]) -> str | None:
    """Extract command string from `sh -c '...'`, `bash -lc -- '...'`, or attached `-c<cmd>`."""
    if not unwrapped or os.path.basename(unwrapped[0]).lower() not in SHELL_BINARIES:
        return None
    for idx, tok in enumerate(unwrapped[1:], start=1):
        if tok == "--":
            break
        if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
            return _c_flag_payload(unwrapped, idx, tok)
    return None


def _collect_stdin_payloads(stages: list[list[str]], heredocs: dict[str, str]) -> list[str]:
    """Collect heredoc and upstream `echo`/`printf` strings feeding a shell."""
    payloads: list[str] = []
    for st in stages:
        payloads.extend(heredocs[tok] for tok in st if HEREDOC_TOKEN_RE.match(tok) and tok in heredocs)
        if st and os.path.basename(st[0]).lower() in STDIN_FEEDERS:
            payloads.append(" ".join(st[1:]).replace("\\n", "\n").replace("\\t", "\t"))
    return payloads


def _check_shell_stdin(stages: list[list[str]], heredocs: dict[str, str], depth: int) -> str | None:
    """Recursively evaluate heredoc or `echo`/`printf` inputs fed into a shell stage."""
    shell_indices = [i for i, st in enumerate(stages) if st and os.path.basename(st[0]).lower() in SHELL_BINARIES] if depth < 3 else []
    for text in _collect_stdin_payloads(stages[: max(shell_indices) + 1], heredocs) if shell_indices else ():
        reason = evaluate_command(text, depth=depth + 1)
        if reason:
            return reason
    return None


_STAGE_CHECKERS = {
    "git": shell_safety_rules.check_git_stage,
    "gh": shell_safety_rules.check_gh_stage,
    "rm": fs_safety.check_rm_stage,
    "find": fs_safety.check_find_stage,
}


def _check_single_stage(stage: list[str], depth: int) -> str | None:
    """Check one unwrapped stage for git, gh, rm/find wipes, remote eval, or nested shell `-c`."""
    if not stage:
        return None
    base = os.path.basename(stage[0]).lower()
    checker = _STAGE_CHECKERS.get(base)
    if checker is not None:
        return checker(stage[1:])
    if base in (SHELL_BINARIES | {"eval"}) and REMOTE_SUBST_RE.search(" ".join(stage[1:])):
        return f"Blocked remote code execution via `{base}` with embedded curl/wget substitution."
    if base == "eval" and len(stage) > 1 and depth < 3:
        return evaluate_command(" ".join(stage[1:]), depth=depth + 1)
    nested = _extract_nested_shell_cmd(stage) if depth < 3 else None
    return evaluate_command(nested, depth=depth + 1) if nested else None


def _check_xargs_rm_pipeline(raw_pipeline: list[list[str]], unwrapped: list[list[str]]) -> str | None:
    """Catch `echo .git | xargs rm -rf` where upstream feeds catastrophic targets into `xargs rm`."""
    for idx, (raw_st, st) in enumerate(zip(raw_pipeline, unwrapped, strict=True)):
        if idx == 0 or not st or os.path.basename(st[0]).lower() != "rm":
            continue
        if not any(os.path.basename(tok).lower() == "xargs" for tok in raw_st):
            continue
        upstream_tokens = [tok for up in unwrapped[:idx] for tok in up[1:] if not tok.startswith("-")]
        if upstream_tokens:
            if hit := fs_safety.check_rm_stage([*st[1:], *upstream_tokens]):
                return hit
    return None


def _check_pipeline(pipeline: list[list[str]], heredocs: dict[str, str], depth: int) -> str | None:
    """Evaluate all safety rules across one parsed shell pipeline."""
    cleaned_pipe = [[t for t in st if t not in GROUP_TOKENS] for st in pipeline]
    for raw_st in cleaned_pipe:
        if env_err := shell_safety_rules.check_stage_env_prefixes(raw_st):
            return env_err
    stages = [_unwrap_command(stage) for stage in cleaned_pipe]
    reason = _check_pipe_to_shell(stages) or _check_xargs_rm_pipeline(cleaned_pipe, stages)
    for stage in stages:
        reason = reason or _check_single_stage(stage, depth)
    return reason or _check_shell_stdin(stages, heredocs, depth) or shell_safety_rules.check_sql_pipeline(stages, heredocs)


_VERIFY_HELP_FLAGS = frozenset({"-h", "--help", "-V", "--version"})
_VERIFY_SINGLE_BINS = frozenset({"pytest", "vitest", "jest", "verify.sh"})
_VERIFY_FIRST_ARG: dict[str, str] = {
    "agent-os": "verify", "agent_os": "verify",
    "repo-guard": "check", "ai-repo": "check",
    "cargo": "test", "go": "test", "swift": "test", "make": "test",
}
_VERIFY_JS_RUNNERS = frozenset({"npm", "pnpm", "yarn"})


def _python_or_shell_verifies(base: str, rest: list[str]) -> bool:
    if not rest:
        return False
    if base in ("python", "python3"):
        is_mod = len(rest) >= 2 and rest[0] == "-m" and rest[1] in ("unittest", "pytest")
        return is_mod or os.path.basename(rest[0]).lower() == "verify_harness.py"
    return base in SHELL_BINARIES and os.path.basename(rest[0]).lower() == "verify.sh"


def _stage_is_verification(stage: list[str]) -> bool:
    """Return True iff one unwrapped executable stage runs an actual verification/test command."""
    if not stage or any(tok in _VERIFY_HELP_FLAGS for tok in stage[1:]):
        return False
    base, rest = os.path.basename(stage[0]).lower(), stage[1:]
    if base in _VERIFY_SINGLE_BINS:
        return True
    expected = _VERIFY_FIRST_ARG.get(base)
    if expected is not None:
        return bool(rest) and rest[0] == expected
    if base in _VERIFY_JS_RUNNERS:
        return bool(rest) and (rest[0] == "test" or rest[:2] == ["run", "test"])
    return _python_or_shell_verifies(base, rest)


def is_verification_command(command: str) -> bool:
    """Return True if a parsed shell command actually executes a verification or test stage."""
    if not command or not command.strip():
        return False
    joined_cmd = re.sub(r"\\\r?\n", "", command)
    stripped, _ = _extract_heredocs(joined_cmd)
    no_comments = _strip_shell_comments(stripped)
    for list_chunk in _split_by_separators(_tokenize_shell(no_comments), LIST_SEPARATORS):
        for stage in _split_by_separators(list_chunk, PIPE_SEPARATORS):
            cleaned = [t for t in stage if t not in GROUP_TOKENS]
            if _stage_is_verification(_unwrap_command(cleaned)):
                return True
    return False


def evaluate_command(command: str, depth: int = 0) -> str | None:
    """Return a denial reason if `command` violates any shell safety rule, else `None`."""
    if not command or not command.strip():
        return None
    matched_rule = shell_safety_rules.match_leak_rule(command)
    if matched_rule:
        return f"Blocked command containing live secret material ({matched_rule})."
    joined_cmd = re.sub(r"\\\r?\n", "", command)
    stripped, heredocs = _extract_heredocs(joined_cmd)
    no_comments = _strip_shell_comments(stripped)
    for list_chunk in _split_by_separators(_tokenize_shell(no_comments), LIST_SEPARATORS):
        reason = _check_pipeline(_split_by_separators(list_chunk, PIPE_SEPARATORS), heredocs, depth)
        if reason:
            return reason
    for sub in _extract_cmd_substitutions(no_comments) if depth < 3 else ():
        reason = evaluate_command(sub, depth=depth + 1)
        if reason:
            return reason
    return None
