#!/usr/bin/env python3
"""Domain rule tables and stage checkers for Agent OS shell command safety.

Provides zero-dependency rules for:
* Live provider secrets (`find_live_secret`)
* Destructive `git` operations (`check_git_stage`)
* Human-only `NEVER_GRANTABLE` `gh` CLI mutations (`check_gh_stage`)
* Destructive SQL statements passed to CLI SQL clients (`check_sql_pipeline`)
"""

from __future__ import annotations

import os
import re

HEREDOC_TOKEN_RE = re.compile(r"^__HEREDOC_\d+__$")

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
DANGEROUS_GIT_ENV_VARS = frozenset({
    "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_EXEC_PATH", "GIT_EXTERNAL_DIFF",
    "GIT_DIR", "GIT_COMMON_DIR",
})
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
    if any(ref.startswith("+") and len(ref) > 1 for ref in positional):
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
        return (
            "Blocked destructive command: `git clean` with `-f` and `-d`/`-x` deletes untracked files. "
            "Preview with `git clean -nd` or ask the user to confirm."
        )
    return None


def _check_git_reset(sub_args: list[str]) -> str | None:
    """Deny `git reset --hard` before `--`."""
    pre_dash = sub_args[: sub_args.index("--")] if "--" in sub_args else sub_args
    if "--hard" in pre_dash:
        return (
            "Blocked destructive command: `git reset --hard` discards uncommitted work. "
            "Use `git stash` or ask the user how to proceed."
        )
    return None


def _check_git_config(sub_args: list[str]) -> str | None:
    """Allow pure read-only `git config` queries while blocking all config mutations (CVE-2026-55607)."""
    readonly_flags = frozenset({"--list", "-l", "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color", "--get-colorbool"})
    mutate_flags = frozenset({
        "--unset", "--unset-all", "--add", "--replace-all", "--remove-section", "--rename-section",
        "--edit", "-e", "--global", "--system", "--local", "--worktree", "--file", "-f",
    })
    has_ro = False
    positionals = 0
    for tok in sub_args:
        if tok == "--":
            break
        if tok in mutate_flags or tok.startswith(("--file=", "--blob=")):
            return "Blocked trust-handoff mutation: `git config` write/edit flags are denied."
        if tok in readonly_flags:
            has_ro = True
        elif not tok.startswith("-"):
            positionals += 1
    if has_ro and positionals <= 1:
        return None
    return "Blocked trust-handoff mutation: `git config` mutations are denied (read-only `--get`/`--list` only)."


def _check_git_worktree(sub_args: list[str]) -> str | None:
    """Allow `git worktree list` while blocking worktree add/remove/prune/move mutations."""
    action = next((tok for tok in sub_args if not tok.startswith("-")), "")
    if action == "list":
        return None
    return f"Blocked trust-handoff mutation: `git worktree {action or '<subcmd>'}` is denied."


def _check_git_global_overrides(args: list[str]) -> str | None:
    """Block inline `git -c` and `git --config-env` config injection (CVE-2026-55607)."""
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in ("-c", "--config-env") or tok.startswith(("-c", "--config-env=")):
            return "Blocked trust-handoff mutation: inline `git -c`/`--config-env` overrides are denied."
        if tok in GIT_GLOBAL_OPTS:
            idx += 2
        elif tok.startswith("-"):
            idx += 1
        else:
            break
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


def check_git_stage(args: list[str]) -> str | None:
    """Inspect a git command invocation for blocked destructive or trust-handoff subcommands."""
    if override_err := _check_git_global_overrides(args):
        return override_err
    subcmd, sub_args = _parse_git_subcommand(args)
    checkers = {
        "push": _check_git_push,
        "reset": _check_git_reset,
        "clean": _check_git_clean,
        "config": _check_git_config,
        "worktree": _check_git_worktree,
    }
    checker = checkers.get(subcmd)
    return checker(sub_args) if checker else None


GH_VALUE_OPTS = frozenset({"-R", "--repo", "-H", "--hostname"})


def _gh_non_flag_tokens(args: list[str]) -> list[str]:
    out: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in GH_VALUE_OPTS:
            idx += 2
            continue
        if not tok.startswith("-"):
            out.append(tok)
        idx += 1
    return out


def check_gh_stage(args: list[str]) -> str | None:
    """Block `NEVER_GRANTABLE` GitHub CLI operations (merge, rulesets, workflow disable)."""
    non_flags = _gh_non_flag_tokens(args)
    pair = tuple(non_flags[:2])
    if pair == ("pr", "merge"):
        return "Blocked NEVER_GRANTABLE action: `gh pr merge` (`merge_pull_request`) is human-only."
    if pair == ("workflow", "disable"):
        return "Blocked NEVER_GRANTABLE action: `gh workflow disable` (`disable_security_workflows`) is forbidden."
    head = non_flags[0] if non_flags else ""
    if head == "ruleset":
        return "Blocked NEVER_GRANTABLE action: `gh ruleset` (`modify_branch_protection`) is human-only."
    if head == "api":
        joined = " ".join(args).lower()
        if any(seg in joined for seg in GH_PROTECTED_API_SEGMENTS) or (
            "/pulls/" in joined and "/merge" in joined
        ) or ("/actions/workflows/" in joined and "/disable" in joined):
            return "Blocked NEVER_GRANTABLE action: `gh api` against branch protection/rulesets/merge/workflows is human-only."
    return None


def is_sql_cli(stage: list[str]) -> bool:
    """Return True if an unwrapped stage invokes a CLI SQL client."""
    if not stage:
        return False
    base = os.path.basename(stage[0]).lower()
    second = stage[1] if len(stage) > 1 else ""
    return base in SQL_CLI_BINARIES or (base == "cockroach" and second == "sql") or (base == "bq" and second == "query")


def find_destructive_sql(text: str) -> str | None:
    """Return matched destructive SQL statement after stripping SQL comments then string literals."""
    no_comments = SQL_BLOCK_COMMENT_RE.sub(" ", SQL_LINE_COMMENT_RE.sub("", text))
    cleaned = SQL_SINGLE_STR_RE.sub("''", no_comments)
    match = DESTRUCTIVE_SQL_RE.search(cleaned)
    return match.group(0).upper() if match else None


_SQL_VALUE_FLAGS = frozenset({"-c", "-e", "-q", "-Q", "--command", "--execute", "--query"})


def _extract_sql_arg_parts(stage: list[str]) -> list[str]:
    """Extract non-flag arguments, SQL value-flag payloads (even starting with `--`), and `--command=`/`--execute=`."""
    parts: list[str] = []
    idx = 1
    while idx < len(stage):
        tok = stage[idx]
        if tok in _SQL_VALUE_FLAGS and idx + 1 < len(stage):
            parts.append(stage[idx + 1])
            idx += 2
            continue
        if len(tok) > 2 and tok[0] == "-" and tok[1] in "ceQq" and tok[2] != "-":
            parts.append(tok[2:])
        elif tok.startswith(("--command=", "--execute=", "--query=")):
            parts.append(tok.split("=", 1)[1])
        elif not tok.startswith("-"):
            parts.append(tok)
        idx += 1
    return parts


def _scan_stage_sql(stage: list[str], heredocs: dict[str, str]) -> str | None:
    """Scan one pipeline stage and its heredocs for destructive SQL without CLI `--flag` comment masking."""
    sql_parts = _extract_sql_arg_parts(stage)
    for text in (*sql_parts, " ".join(sql_parts)):
        if hit := find_destructive_sql(text):
            return f"Blocked destructive SQL via shell client (`{hit}`)."
    for tok in stage:
        if HEREDOC_TOKEN_RE.match(tok) and (body := heredocs.get(tok)):
            if hhit := find_destructive_sql(body):
                return f"Blocked destructive SQL heredoc via shell client (`{hhit}`)."
    return None


def check_sql_pipeline(stages: list[list[str]], heredocs: dict[str, str]) -> str | None:
    """Check SQL CLI stages and upstream inputs for destructive SQL."""
    sql_indices = [idx for idx, st in enumerate(stages) if is_sql_cli(st)]
    if not sql_indices:
        return None
    for st in stages[: max(sql_indices) + 1]:
        reason = _scan_stage_sql(st, heredocs)
        if reason:
            return reason
    return None


_PREFIX_SIMPLE_WRAPPERS = frozenset({"command", "time", "nohup", "builtin", "exec"})
_PREFIX_LEADING_REDIR_RE = re.compile(r"^(?:\d*)(?:>>?|<<-?|<<<|<&|>&|<>)$")
_PREFIX_ATTACHED_REDIR_RE = re.compile(r"^(?:\d*)(?:>>?|<<-?|<<<|<&|>&)\S+")
_PREFIX_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def check_dangerous_env_token(tok: str) -> str | None:
    """Return denial reason if `tok` assigns a trust-handoff dangerous `GIT_*` env var."""
    key, sep, _ = tok.partition("=")
    if sep and key.upper() in DANGEROUS_GIT_ENV_VARS:
        return f"Blocked trust-handoff env override: `{key}=...` is denied."
    return None


def _split_env_s(raw: str, tail: list[str]) -> list[str]:
    import shlex
    try:
        return [*shlex.split(raw), *tail]
    except ValueError:
        return [raw, *tail]


def _check_env_wrapper_args(rest: list[str]) -> str | None:
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok == "--":
            return None
        if tok in ("-S", "--split-string") and idx + 1 < len(rest):
            return check_stage_env_prefixes(_split_env_s(rest[idx + 1], rest[idx + 2 :]))
        if tok.startswith("--split-string="):
            return check_stage_env_prefixes(_split_env_s(tok.split("=", 1)[1], rest[idx + 1 :]))
        if tok in ("-u", "-C"):
            idx += 2
            continue
        if hit := check_dangerous_env_token(tok):
            return hit
        if not tok.startswith("-") and "=" not in tok:
            return check_stage_env_prefixes(rest[idx:])
        idx += 1
    return None


def _skip_leading_noise(tokens: list[str]) -> list[str]:
    while tokens:
        head = tokens[0]
        if head in ("(", ")", "{", "}") or _PREFIX_ATTACHED_REDIR_RE.match(head):
            tokens = tokens[1:]
        elif _PREFIX_LEADING_REDIR_RE.match(head):
            tokens = tokens[2:] if len(tokens) >= 2 else []
        elif os.path.basename(head).lower() in _PREFIX_SIMPLE_WRAPPERS:
            tokens = tokens[1:]
        else:
            break
    return tokens


def check_stage_env_prefixes(raw_stage: list[str]) -> str | None:
    """Block dangerous `GIT_*` env assignments in command prefixes, `env`, or `export`."""
    tokens = _skip_leading_noise(list(raw_stage))
    while tokens and _PREFIX_ENV_ASSIGN_RE.match(tokens[0]):
        if hit := check_dangerous_env_token(tokens[0]):
            return hit
        tokens = _skip_leading_noise(tokens[1:])
    if not tokens:
        return None
    base = os.path.basename(tokens[0]).lower()
    if base == "export":
        return next((h for t in tokens[1:] if (h := check_dangerous_env_token(t))), None)
    if base == "env":
        return _check_env_wrapper_args(tokens[1:])
    return None


_RO_ALLOWED_PURE_BINS = frozenset({
    "cat", "head", "tail", "ls", "dir", "tree", "wc", "stat", "file", "pwd",
    "which", "type", "readlink", "realpath", "basename", "dirname", "nl",
    "cut", "tr", "uniq", "comm", "diff", "cmp", "md5", "md5sum", "shasum",
    "sha256sum", "echo", "printf", "true", "false", "test", "[", "rg",
    "grep", "egrep", "fgrep", "ag", "fd", "jq",
})
_RO_ALLOWED_GIT = frozenset({
    "status", "diff", "log", "show", "rev-parse", "ls-files", "ls-tree",
    "cat-file", "describe", "shortlog", "blame", "grep", "merge-base",
    "rev-list", "name-rev", "check-ignore", "ls-remote", "count-objects",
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
_RO_FIND_MUTATE_FLAGS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls",
})
_RO_REDIR_RE = re.compile(r"(?:\d*)(?:>>?|>\||<>|&>>?)\s*(\S*)")
_RO_SED_DANGEROUS_CMD_RE = re.compile(r"(?:^|[;\s0-9$,/!])(?:[wW]\s+\S|e(?:\s|$|;))")
_RO_SUBSHELL_RE = re.compile(r"(?:\$\(|`|[<>]\()")


def _strip_single_quoted(text: str) -> str:
    """Remove single-quoted literal segments (where `$(...)` and backticks are NOT evaluated)."""
    out: list[str] = []
    in_s = in_d = False
    idx = 0
    while idx < len(text):
        ch = text[idx]
        if not in_s and ch == "\\" and idx + 1 < len(text):
            out.append(ch)
            out.append(text[idx + 1])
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
    for match in _RO_REDIR_RE.finditer(unquoted):
        target = match.group(1).strip()
        if target not in ("/dev/null", "&1", "&2"):
            return True
    return False


_RO_GIT_BRANCH_MUTATE = frozenset({
    "-d", "-D", "-m", "-M", "-c", "-C", "-f", "--delete", "--move", "--copy",
    "--force", "--set-upstream-to", "-u", "--unset-upstream", "--edit-description",
})


def _check_ro_git_branch(after: list[str]) -> str | None:
    if any(t in _RO_GIT_BRANCH_MUTATE for t in after) or any(not t.startswith("-") for t in after):
        return "mutating `git branch`"
    return None


def _check_ro_git(rest: list[str]) -> str | None:
    sub, after = _parse_git_subcommand(rest)
    if not sub:
        return None if any(t in ("--version", "-v", "--help", "-h") for t in rest) else "unrecognized `git` invocation"
    if sub in _RO_ALLOWED_GIT:
        return None
    if sub == "branch":
        return _check_ro_git_branch(after)
    if sub == "config":
        return None if any(t in ("--get", "--get-all", "--list", "-l", "--show-origin") for t in after) else "mutating `git config`"
    if sub == "worktree":
        return None if (after and after[0] == "list") else "mutating `git worktree`"
    return f"non-read-only `git {sub}`"


def _check_ro_sed(rest: list[str]) -> str | None:
    for tok in rest:
        if tok in ("-i", "-f", "--file") or tok.startswith(("-i", "--in-place", "--file=")):
            return f"mutating `sed` flag `{tok}`"
        if _RO_SED_DANGEROUS_CMD_RE.search(tok):
            return "mutating `sed` write/exec command"
    return None


def _check_ro_sort(rest: list[str]) -> str | None:
    bad = any(t in ("-o", "--output") or t.startswith(("-o", "--output=")) for t in rest)
    return "mutating `sort -o`" if bad else None


def _check_ro_yq(rest: list[str]) -> str | None:
    bad = any(t in ("-i", "--inplace") or t.startswith("--inplace=") for t in rest)
    return "mutating `yq -i`" if bad else None


def _check_ro_find(rest: list[str]) -> str | None:
    return "mutating `find` action" if any(t in _RO_FIND_MUTATE_FLAGS for t in rest) else None


def _check_ro_cli_tool(base: str, rest: list[str]) -> str | None:
    if not rest or rest[0] in ("--help", "-h", "--version", "-v"):
        return None
    if base == "agent-os":
        if rest[0] in _RO_ALLOWED_AGENT_OS or (len(rest) >= 2 and (rest[0], rest[1]) in _RO_ALLOWED_AGENT_OS_PAIR):
            return None
        return f"non-read-only `agent-os {rest[0]}`"
    return None if rest[0] in _RO_ALLOWED_REPO_GUARD else f"non-read-only `repo-guard {rest[0]}`"


_RO_SPECIAL_HANDLERS = {
    "sort": _check_ro_sort,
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
    import shlex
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
