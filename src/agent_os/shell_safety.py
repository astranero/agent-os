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

LIST_SEPARATORS = frozenset({";", "&&", "||", "\n", "&", "(", ")"})
PIPE_SEPARATORS = frozenset({"|", "|&"})
SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
REMOTE_FETCHERS = frozenset({"curl", "wget", "fetch"})
INTERPRETER_SINKS = SHELL_BINARIES | frozenset({"python", "python3", "perl", "ruby"})
SIMPLE_WRAPPERS = frozenset({"command", "time", "nohup", "builtin", "exec"})
STDIN_FEEDERS = frozenset({"echo", "printf"})

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
PURE_OPERATOR_RE = re.compile(r"^[;&|()\n]+$")
SPLIT_OPERATOR_RE = re.compile(r"&&|\|\||\|\&|<<-?|<<<|[;&|()\n]")
HEREDOC_TOKEN_RE = re.compile(r"^__HEREDOC_\d+__$")
REMOTE_SUBST_RE = re.compile(r"(?:\$\(|`)\s*(?:curl|wget|fetch)\b", re.IGNORECASE)

SQL_CLI_BINARIES = frozenset({
    "psql", "mysql", "mariadb", "sqlite", "sqlite3", "duckdb",
    "clickhouse-client", "sqlcmd", "usql", "pgcli", "mycli", "snowsql", "turso",
})
SQL_SINGLE_STR_RE = re.compile(r"'(?:''|[^'])*'")
SQL_LINE_COMMENT_RE = re.compile(r"--[^\n]*")
SQL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(?:DROP\s+(?:TEMPORARY\s+)?(?:TABLE|DATABASE|SCHEMA)\b"
    r"|TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?"
    r"(?:\"[^\"]+\"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_$.]*\b)(?!\s*\())",
    re.IGNORECASE,
)

GIT_GLOBAL_OPTS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"})
GIT_PUSH_VALUE_OPTS = frozenset({"-o", "--push-option", "--receive-pack", "--exec", "--repo"})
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
GH_PROTECTED_API_SEGMENTS = ("/rulesets", "/protection", "/branch-protection", "/code-scanning/alerts", "rulesets")

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Anthropic/OpenAI API Key", re.compile(r"\bsk-(?:proj-|ant-api\d*-)[A-Za-z0-9_-]{20,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
)


def find_live_secret(text: str) -> str | None:
    """Return the matched provider label if `text` contains a live secret pattern."""
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            return label
    return None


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
    """Parse a `<<`/`<<-` heredoc header at `idx` (excluding `<<<`)."""
    if line[idx : idx + 2] != "<<" or line[idx : idx + 3] == "<<<":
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
        is_redir = bool(tok) and tok[0] in "<>" and any(ch in tok for ch in ";|&()\n") and tok not in (">&", "<&")
        tokens.extend(SPLIT_OPERATOR_RE.findall(tok) if (PURE_OPERATOR_RE.match(tok) or is_redir) else [tok])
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


def _unwrap_once(tokens: list[str]) -> list[str] | None:
    """Strip one leading env assignment or wrapper command, or return None."""
    head = tokens[0]
    if ENV_ASSIGN_RE.match(head):
        return tokens[1:]
    base = os.path.basename(head).lower()
    if base in SIMPLE_WRAPPERS:
        return tokens[1:]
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


def _check_push_option(tok: str) -> str | None:
    """Return denial reason if a `git push` flag is `--force` or short `-f`."""
    if tok == "--force":
        return "Blocked destructive command: `git push --force` is denied (use `--force-with-lease`)."
    if tok.startswith("--") or len(tok) <= 1:
        return None
    short_part = tok[1:].split("o", 1)[0]
    if "f" in short_part:
        return "Blocked destructive command: `git push -f` is denied (use `--force-with-lease`)."
    return None


def _check_git_push(sub_args: list[str]) -> str | None:
    """Deny `git push --force`, `-f`, and `+refspec` while allowing `--force-with-lease`."""
    positional, idx = [], 0
    while idx < len(sub_args):
        tok = sub_args[idx]
        idx += 1
        if tok == "--":
            positional.extend(sub_args[idx:])
            break
        if tok in GIT_PUSH_VALUE_OPTS:
            idx += 1
        elif tok.startswith("-"):
            reason = _check_push_option(tok)
            if reason:
                return reason
        else:
            positional.append(tok)
    if any(ref.startswith("+") and len(ref) > 1 for ref in positional[1:]):
        return "Blocked destructive command: `git push` with `+refspec` force-push is denied."
    return None


def _collect_clean_flags(sub_args: list[str]) -> set[str]:
    """Collect active flags for `git clean` prior to `--`."""
    flags: set[str] = set()
    idx = 0
    while idx < len(sub_args):
        tok = sub_args[idx]
        if tok == "--":
            break
        if tok in ("-e", "--exclude"):
            idx += 2
            continue
        if tok in ("--force", "--dry-run"):
            flags.add(tok)
        elif tok.startswith("-") and not tok.startswith("--"):
            flags.update(tok[1:].split("e", 1)[0])
        idx += 1
    return flags


def _check_git_clean(sub_args: list[str]) -> str | None:
    """Deny `git clean` combining `-f`/`--force` with `-d`/`-x`/`-X` unless dry-run."""
    flags = _collect_clean_flags(sub_args)
    has_force = bool(flags & {"f", "--force"})
    has_destructive = bool(flags & {"d", "x", "X"})
    is_dry_run = bool(flags & {"n", "--dry-run"})
    if has_force and has_destructive and not is_dry_run:
        return "Blocked destructive command: `git clean` with `-f` and `-d`/`-x` deletes untracked files."
    return None


def _check_git_reset(sub_args: list[str]) -> str | None:
    """Deny `git reset --hard` before `--`."""
    pre_dash = sub_args[: sub_args.index("--")] if "--" in sub_args else sub_args
    if "--hard" in pre_dash:
        return "Blocked destructive command: `git reset --hard` discards uncommitted work."
    return None


def _parse_git_subcommand(args: list[str]) -> tuple[str, list[str]]:
    """Return `(subcommand, sub_args)` skipping leading git global options."""
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in GIT_GLOBAL_OPTS:
            idx += 2
        elif tok.startswith("-"):
            idx += 1
        else:
            return tok, args[idx + 1 :]
    return "", []


def _check_git_stage(args: list[str]) -> str | None:
    """Inspect a git command invocation for blocked destructive subcommands."""
    subcmd, sub_args = _parse_git_subcommand(args)
    checkers = {"push": _check_git_push, "reset": _check_git_reset, "clean": _check_git_clean}
    checker = checkers.get(subcmd)
    return checker(sub_args) if checker else None


def _check_gh_stage(args: list[str]) -> str | None:
    """Block `NEVER_GRANTABLE` GitHub CLI operations (merge, rulesets, workflow disable)."""
    non_flags = [tok for tok in args if not tok.startswith("-")]
    pair = tuple(non_flags[:2])
    if pair == ("pr", "merge"):
        return "Blocked NEVER_GRANTABLE action: `gh pr merge` (`merge_pull_request`) is human-only."
    if pair == ("workflow", "disable"):
        return "Blocked NEVER_GRANTABLE action: `gh workflow disable` (`disable_security_workflows`) is forbidden."
    head = non_flags[0] if non_flags else ""
    if head == "ruleset":
        return "Blocked NEVER_GRANTABLE action: `gh ruleset` (`modify_branch_protection`) is human-only."
    if head == "api" and any(seg in " ".join(args).lower() for seg in GH_PROTECTED_API_SEGMENTS):
        return "Blocked NEVER_GRANTABLE action: `gh api` against branch protection/rulesets/security alerts is human-only."
    return None


def _is_sql_cli(stage: list[str]) -> bool:
    """Return True if an unwrapped stage invokes a CLI SQL client."""
    if not stage:
        return False
    base = os.path.basename(stage[0]).lower()
    second = stage[1] if len(stage) > 1 else ""
    return base in SQL_CLI_BINARIES or (base == "cockroach" and second == "sql") or (base == "bq" and second == "query")


def _find_destructive_sql(text: str) -> str | None:
    """Return matched destructive SQL statement after stripping SQL literals and comments."""
    cleaned = SQL_BLOCK_COMMENT_RE.sub(" ", SQL_LINE_COMMENT_RE.sub("", SQL_SINGLE_STR_RE.sub("''", text)))
    match = DESTRUCTIVE_SQL_RE.search(cleaned)
    return match.group(0).upper() if match else None


def _scan_stage_sql(stage: list[str], heredocs: dict[str, str]) -> str | None:
    """Scan one pipeline stage and its heredocs for destructive SQL."""
    surface = " ".join(
        tok[2:] if (len(tok) > 2 and tok[0] == "-" and tok[1] in "ceQq" and tok[2] != "-") else tok
        for tok in stage
    )
    hit = _find_destructive_sql(surface)
    if hit:
        return f"Blocked destructive SQL via shell client (`{hit}`)."
    for tok in stage:
        body = heredocs.get(tok) if HEREDOC_TOKEN_RE.match(tok) else None
        hhit = _find_destructive_sql(body) if body else None
        if hhit:
            return f"Blocked destructive SQL heredoc via shell client (`{hhit}`)."
    return None


def _check_sql_pipeline(stages: list[list[str]], heredocs: dict[str, str]) -> str | None:
    """Check SQL CLI stages and upstream inputs for destructive SQL."""
    sql_indices = [idx for idx, st in enumerate(stages) if _is_sql_cli(st)]
    if not sql_indices:
        return None
    for st in stages[: max(sql_indices) + 1]:
        reason = _scan_stage_sql(st, heredocs)
        if reason:
            return reason
    return None


def _check_pipe_to_shell(stages: list[list[str]]) -> str | None:
    """Block remote fetch commands piped directly into a shell or script interpreter."""
    fetcher_idx = next((i for i, st in enumerate(stages) if st and os.path.basename(st[0]).lower() in REMOTE_FETCHERS), None)
    if fetcher_idx is None:
        return None
    for st in stages[fetcher_idx + 1 :]:
        if st and os.path.basename(st[0]).lower() in INTERPRETER_SINKS:
            return f"Blocked remote pipe-to-shell: `{os.path.basename(stages[fetcher_idx][0])} | {os.path.basename(st[0])}`."
    return None


def _extract_nested_shell_cmd(unwrapped: list[str]) -> str | None:
    """Extract command string from `sh -c '...'` / `bash -lc -- '...'` invocations."""
    if not unwrapped or os.path.basename(unwrapped[0]).lower() not in SHELL_BINARIES:
        return None
    for idx, tok in enumerate(unwrapped[1:], start=1):
        if tok == "--":
            break
        if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
            cmd_idx = idx + 1 + int(idx + 1 < len(unwrapped) and unwrapped[idx + 1] == "--")
            return unwrapped[cmd_idx] if cmd_idx < len(unwrapped) else None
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


def _check_single_stage(stage: list[str], depth: int) -> str | None:
    """Check one unwrapped stage for git, gh, remote eval, or nested shell `-c` hazards."""
    if not stage:
        return None
    base = os.path.basename(stage[0]).lower()
    if base == "git":
        return _check_git_stage(stage[1:])
    if base == "gh":
        return _check_gh_stage(stage[1:])
    if base in (SHELL_BINARIES | {"eval"}) and REMOTE_SUBST_RE.search(" ".join(stage[1:])):
        return f"Blocked remote code execution via `{base}` with embedded curl/wget substitution."
    nested = _extract_nested_shell_cmd(stage) if depth < 3 else None
    return evaluate_command(nested, depth=depth + 1) if nested else None


def _check_pipeline(pipeline: list[list[str]], heredocs: dict[str, str], depth: int) -> str | None:
    """Evaluate all safety rules across one parsed shell pipeline."""
    stages = [_unwrap_command(stage) for stage in pipeline]
    reason = _check_pipe_to_shell(stages)
    for stage in stages:
        reason = reason or _check_single_stage(stage, depth)
    return reason or _check_shell_stdin(stages, heredocs, depth) or _check_sql_pipeline(stages, heredocs)


def evaluate_command(command: str, depth: int = 0) -> str | None:
    """Return a denial reason if `command` violates any shell safety rule, else `None`."""
    if not command or not command.strip():
        return None
    secret_label = find_live_secret(command)
    if secret_label:
        return f"Blocked command containing live secret material ({secret_label})."
    stripped, heredocs = _extract_heredocs(command)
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
