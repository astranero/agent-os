#!/usr/bin/env python3
"""Render workspace-agnostic global rules and the standalone Antigravity plugin bundle.

Keeps `plugins/agent-os/` (`plugin.json`, `assets/logo.svg`, `rules/AGENTS.md`,
`hooks.json`, `hooks/run_hook.py`, and `skills/*/SKILL.md`) strictly
synchronized with `.ai/` while ensuring:

* `plugins/agent-os/rules/AGENTS.md` is workspace-agnostic (zero repo-local
  `tools/*.py` command leaks);
* `plugins/agent-os/hooks/run_hook.py` works 100% standalone when copied to any
  isolated directory with empty `PYTHONPATH` and never silently fails open.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from agent_os import __version__

PLUGIN_PREFIX = "plugins/agent-os"

LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect width="64" height="64" rx="14" fill="#0F172A"/>
  <path d="M32 10L50 18V33C50 44.5 42.2 52.7 32 56C21.8 52.7 14 44.5 14 33V18L32 10Z" stroke="#38BDF8" stroke-width="3" fill="#1E293B"/>
  <path d="M24 33L29.5 38.5L41 26" stroke="#34D399" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""

RUN_HOOK_SHIM = '''#!/usr/bin/env python3
"""Standalone Agent OS lifecycle hook launcher with fail-closed stdlib guard.

Resolution priority:
1. Repository checkout `tools/hook_runtime.py` when run inside a checkout.
2. Installed `agent_os` package or `agent-os` executable on PATH.
3. Built-in stdlib safety fallback denying destructive git/SQL, remote
   pipe-to-shell, NEVER_GRANTABLE `gh` commands, and leaked live secrets.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

_SHELL_TOOLS = frozenset({
    "run_command", "bash", "shell", "execute_command", "shell_command",
    "exec_command", "run_shell_command", "run_terminal_cmd", "beforeshellexecution",
})
_SQL_CLIS = frozenset({"psql", "mysql", "mariadb", "sqlite", "sqlite3", "duckdb", "sqlcmd", "pgcli", "mycli", "turso"})
_WRAPPERS = frozenset({"env", "sudo", "nice", "command", "time", "nohup", "exec"})
_WRAPPER_VAL_OPTS = frozenset({"-u", "-g", "-p", "-C", "-S", "-n", "-k", "-s"})
_LEAK_RULE_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key", re.compile(r"\\bAKIA[0-9A-Z]{16}\\b")),
    ("GitHub Token", re.compile(r"\\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\\bgithub_pat_[A-Za-z0-9_]{22,}\\b")),
    ("API Key", re.compile(r"\\bsk-(?:proj-|ant-api\\d*-)[A-Za-z0-9_-]{20,}\\b")),
    ("Slack Token", re.compile(r"\\bxox[baprs]-[A-Za-z0-9-]{10,}\\b")),
    ("Google API Key", re.compile(r"\\bAIza[0-9A-Za-z_-]{35}\\b")),
    ("Private Key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
)
_PIPE_SHELL_RE = re.compile(
    r"\\b(?:curl|wget|fetch)\\b[^\\n|]*\\|\\s*(?:sudo\\s+)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby)\\b",
    re.IGNORECASE,
)
_SUBSHELL_FETCH_RE = re.compile(
    r"\\b(?:sh|bash|zsh|eval)\\b[^\\n]*(?:\\$\\(|`)\\s*(?:curl|wget|fetch)\\b", re.IGNORECASE
)
_SQL_DANGER_RE = re.compile(
    r"\\b(?:DROP\\s+(?:TEMPORARY\\s+)?(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\\s+(?:TABLE\\s+)?)\\b",
    re.IGNORECASE,
)
_GH_RULESET_API_RE = re.compile(r"(?:/rulesets|/protection|/branch-protection|/code-scanning/alerts)", re.IGNORECASE)
_SUBSHELL_CMD_RE = re.compile(r"\\$\\(([^()]+)\\)|`([^`]+)`")


def _try_repo_tools(argv: list[str]) -> int | None:
    """Invoke checkout `tools/hook_runtime.py` if present next to `plugins/agent-os/`."""
    here = Path(__file__).resolve()
    if len(here.parents) <= 3:
        return None
    repo_tools = here.parents[3] / "tools"
    if not (repo_tools / "hook_runtime.py").is_file():
        return None
    if str(repo_tools) not in sys.path:
        sys.path.insert(0, str(repo_tools))
    try:
        import hook_runtime  # type: ignore[import-not-found]
    except ImportError:
        return None
    return int(hook_runtime.main(argv))


def _try_installed_package(argv: list[str]) -> int | None:
    """Invoke `agent_os.hook_runtime` directly when installed in the active Python."""
    try:
        from agent_os import hook_runtime as pkg_hook  # type: ignore[import-not-found]
    except ImportError:
        return None
    return int(pkg_hook.main(argv))


def _find_agent_os_bin() -> str | None:
    """Locate `agent-os` on PATH or common user install locations (`~/.local/bin`, uv tools)."""
    if (found := shutil.which("agent-os")):
        return found
    home = Path.home()
    for cand in (home / ".local" / "bin" / "agent-os", home / ".local" / "share" / "uv" / "tools" / "agent-os" / "bin" / "agent-os"):
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _shebang_python(binary: str) -> str | None:
    try:
        first_line = Path(binary).read_bytes()[:256].splitlines()[0].decode("utf-8", errors="ignore")
    except (OSError, IndexError):
        return None
    if not first_line.startswith("#!"):
        return None
    parts = first_line[2:].strip().split()
    interp = parts[0] if parts else ""
    if interp and "python" in Path(interp).name.lower() and os.path.isfile(interp) and os.access(interp, os.X_OK):
        return interp
    return None


def _resolve_venv_python() -> str | None:
    """Locate `agent-os` venv Python via binary shebang or `~/.local/share/uv/tools/agent-os/bin/python`."""
    binary = _find_agent_os_bin()
    if binary and (interp := _shebang_python(binary)):
        return interp
    uv_bin = Path.home() / ".local" / "share" / "uv" / "tools" / "agent-os" / "bin"
    for name in ("python", "python3"):
        cand = uv_bin / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _try_exec_venv_hook(argv: list[str]) -> None:
    """Replace current process with `venv-python -m agent_os.hook_runtime` (POSIX only)."""
    if os.name == "nt" or os.environ.get("_AGENT_OS_HOOK_REEXEC") == "1":
        return
    interp = _resolve_venv_python()
    if not interp or os.path.realpath(interp) == os.path.realpath(sys.executable):
        return
    os.environ["_AGENT_OS_HOOK_REEXEC"] = "1"
    try:
        os.execv(interp, [interp, "-m", "agent_os.hook_runtime", *argv])
    except OSError:
        return


def _try_cli_binary(argv: list[str], raw_stdin: str) -> int | None:
    """Invoke `agent-os hook ...` when the CLI executable is installed on PATH or user bin."""
    binary = _find_agent_os_bin()
    if not binary:
        return None
    try:
        proc = subprocess.run([binary, "hook", *argv], input=raw_stdin, text=True, check=False)
    except OSError:
        return None
    return int(proc.returncode)


def _parse_cli_flags(argv: list[str]) -> tuple[str, str]:
    """Extract `(event, fmt)` from hook CLI arguments regardless of flag order."""
    event, fmt, idx = "", "antigravity", 0
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--format" and idx + 1 < len(argv):
            fmt = argv[idx + 1]
            idx += 2
            continue
        if tok.startswith("--format="):
            fmt = tok.split("=", 1)[1]
        elif tok in ("--root", "--home") and idx + 1 < len(argv):
            idx += 2
            continue
        elif not tok.startswith("-") and not event:
            event = tok
        idx += 1
    return event or "pre-tool", fmt


def _extract_shell_cmd(payload: dict[str, Any]) -> str:
    """Extract shell command text from Antigravity, Claude, Codex, Cursor, or Gemini payloads."""
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        name = str(tool_call.get("name") or "").strip().lower()
        args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
    elif payload.get("tool_name"):
        name = str(payload.get("tool_name") or "").strip().lower()
        args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    elif isinstance(payload.get("command"), str):
        name, args = "beforeshellexecution", payload
    else:
        return ""
    if name not in _SHELL_TOOLS:
        return ""
    for key in ("CommandLine", "commandLine", "command", "cmd"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _skip_wrapper_opts(tokens: list[str]) -> list[str]:
    """Advance past wrapper flags and `KEY=VALUE` assignments while keeping inner command flags."""
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            return tokens[idx + 1 :]
        if tok in _WRAPPER_VAL_OPTS:
            idx += 2
            continue
        if tok.startswith("-") or ("=" in tok and not tok.startswith("-")):
            idx += 1
            continue
        break
    return tokens[idx:]


def _strip_wrappers(tokens: list[str]) -> list[str]:
    """Peel env assignments, simple wrappers, and `timeout <dur>` prefixes."""
    cur = list(tokens)
    while cur:
        head = cur[0]
        base = os.path.basename(head).lower()
        if "=" in head and not head.startswith("-"):
            cur = cur[1:]
        elif base in _WRAPPERS:
            cur = _skip_wrapper_opts(cur[1:])
        elif base in ("timeout", "gtimeout"):
            rest = _skip_wrapper_opts(cur[1:])
            cur = rest[1:] if len(rest) >= 2 else []
        else:
            break
    return cur


def _deny_git_push(rest: list[str]) -> str | None:
    """Deny `git push --force`, `-f`, or `+refspec` while permitting `--force-with-lease`."""
    pos: list[str] = []
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        idx += 1
        if tok == "--":
            pos.extend(rest[idx:])
            break
        if tok in ("-o", "--push-option", "--receive-pack", "--exec", "--repo"):
            idx += 1
        elif tok == "--force" or (tok.startswith("-") and not tok.startswith("--") and "f" in tok[1:].split("o", 1)[0]):
            return "Blocked destructive command: `git push --force`/`-f` is denied."
        elif not tok.startswith("-"):
            pos.append(tok)
    if any(ref.startswith("+") and len(ref) > 1 for ref in pos[1:]):
        return "Blocked destructive command: `git push` with `+refspec` force-push is denied."
    return None


def _deny_git_clean(rest: list[str]) -> str | None:
    """Deny `git clean` combining `-f`/`--force` with `-d`/`-x`/`-X` unless dry-run."""
    joined = "".join(t[1:] for t in rest if t.startswith("-") and not t.startswith("--"))
    has_f = ("--force" in rest) or ("f" in joined)
    has_dx = bool(set(joined) & {"d", "x", "X"})
    is_dry = ("--dry-run" in rest) or ("n" in joined)
    if has_f and has_dx and not is_dry:
        return "Blocked destructive command: `git clean -fd/-fx` is denied."
    return None


def _deny_git_tokens(tokens: list[str]) -> str | None:
    """Check tokenized `git` command for force-push, hard reset, or destructive clean."""
    idx = 1
    while idx < len(tokens) and tokens[idx].startswith("-"):
        idx += 2 if tokens[idx] in ("-C", "-c", "--git-dir", "--work-tree") else 1
    if idx >= len(tokens):
        return None
    sub, rest = tokens[idx], tokens[idx + 1 :]
    if sub == "push":
        return _deny_git_push(rest)
    if sub == "reset" and "--hard" in rest:
        return "Blocked destructive command: `git reset --hard` is denied."
    if sub == "clean":
        return _deny_git_clean(rest)
    return None


def _deny_gh_tokens(tokens: list[str], segment: str) -> str | None:
    """Deny human-only `gh` CLI mutations (merge, disable workflow, ruleset, protection API)."""
    words = [t for t in tokens[1:] if not t.startswith("-")]
    pair = tuple(words[:2])
    if pair == ("pr", "merge"):
        return "Blocked NEVER_GRANTABLE action: `gh pr merge` is human-only."
    if pair == ("workflow", "disable") or (words and words[0] == "ruleset"):
        return "Blocked NEVER_GRANTABLE GitHub CLI mutation."
    if words and words[0] == "api" and _GH_RULESET_API_RE.search(segment):
        return "Blocked NEVER_GRANTABLE `gh api` protection/ruleset mutation."
    return None


_CATASTROPHIC_TARGETS = frozenset({
    "/", "/*", "/.", "/..", "/Users", "/home", "/etc", "/usr", "/var",
    "/System", "/Library", "/Applications", ".", "./", "./*", "*",
    "..", "../", "../*", "~", "~/", "~/*", "$HOME", "${HOME}", "$HOME/*", "$PWD", "${PWD}", "$PWD/*",
})


def _norm_rm_path(tok: str) -> str:
    """Normalize an `rm` path operand while preserving `/` and dotfiles."""
    clean = tok.strip().strip("'\\\"")
    norm = "/" if (clean.startswith("/") and clean.rstrip("/") == "") else clean.rstrip("/")
    while norm.startswith("./") and len(norm) > 2:
        norm = norm[2:]
    return norm


def _parse_rm_opts(args: list[str]) -> tuple[bool, list[str]]:
    """Return `(is_recursive, positional_targets)` for an `rm` invocation."""
    recursive, targets, after_dd = False, [], False
    for tok in args:
        if tok == "--" and not after_dd:
            after_dd = True
        elif not after_dd and tok.startswith("-"):
            recursive = recursive or tok == "--recursive" or (not tok.startswith("--") and bool(set(tok[1:]) & {"r", "R"}))
        else:
            targets.append(tok)
    return recursive, targets


def _deny_rm_tokens(tokens: list[str]) -> str | None:
    """Deny `.git` deletion and recursive wipes of workspace, home, or system root."""
    recursive, targets = _parse_rm_opts(tokens[1:])
    home_str = str(Path.home().resolve()).rstrip("/")
    for tok in targets:
        norm = _norm_rm_path(tok)
        if ".git" in [p for p in norm.split("/") if p]:
            return f"Blocked irreversible command: `rm` targeting `{tok}` destroys `.git` history. Ask the user."
        if recursive and (norm in _CATASTROPHIC_TARGETS or norm in (home_str, f"{home_str}/*")):
            return f"Blocked irreversible command: recursive `rm` on `{tok}` wipes workspace/home/root. Ask the user."
    return None


def _find_has_delete(rest: list[str]) -> bool:
    """Return True if `find` args contain `-delete` or `-exec`/`-execdir rm`."""
    for idx, tok in enumerate(rest):
        if tok == "-delete":
            return True
        if tok in ("-exec", "-execdir") and idx + 1 < len(rest) and os.path.basename(rest[idx + 1]).lower() == "rm":
            return True
    return False


def _find_has_include(expr: list[str]) -> bool:
    """Return True if `find` expression includes a non-negated, non-pruned name/path filter."""
    for idx, tok in enumerate(expr):
        if tok not in ("-name", "-iname", "-path", "-ipath", "-empty"):
            continue
        prev = expr[idx - 1] if idx > 0 else ""
        nxt = expr[idx + 2] if idx + 2 < len(expr) else ""
        if prev not in ("!", "-not") and nxt != "-prune":
            return True
    return False


def _deny_find_tokens(tokens: list[str]) -> str | None:
    """Deny unfiltered `find ... -delete` / `-exec rm` wipes and `.git` deletion."""
    rest = tokens[1:]
    if not _find_has_delete(rest):
        return None
    idx = 0
    while idx < len(rest) and not rest[idx].startswith("-") and rest[idx] not in ("(", ")", "!", ","):
        idx += 1
    paths, expr = (rest[:idx] or ["."]), rest[idx:]
    if any(".git" in p.split("/") for p in paths):
        return "Blocked irreversible command: `find` deleting `.git` is denied. Ask the user."
    if not _find_has_include(expr):
        return "Blocked irreversible command: unfiltered `find` deletion is denied. Add `-name` filter or ask the user."
    return None


def _deny_shell_inline(tokens: list[str], depth: int) -> str | None:
    """Recursively evaluate nested `-c` shell commands up to depth 2."""
    for idx, tok in enumerate(tokens[1:], start=1):
        if tok == "--":
            break
        if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:] and idx + 1 < len(tokens):
            return _fallback_deny_reason(tokens[idx + 1], depth + 1)
    return None


def _deny_segment(segment: str, depth: int) -> str | None:
    """Evaluate one shell segment for git, gh, rm/find wipes, or nested `-c` shell hazards."""
    try:
        tokens = _strip_wrappers(shlex.split(segment))
    except ValueError:
        tokens = _strip_wrappers(segment.split())
    if not tokens:
        return None
    base = os.path.basename(tokens[0]).lower()
    handlers = {"git": _deny_git_tokens, "rm": _deny_rm_tokens, "find": _deny_find_tokens}
    if base in handlers:
        return handlers[base](tokens)
    if base == "gh":
        return _deny_gh_tokens(tokens, segment)
    if depth >= 2:
        return None
    if base == "eval" and len(tokens) > 1:
        return _fallback_deny_reason(" ".join(tokens[1:]), depth + 1)
    return _deny_shell_inline(tokens, depth) if base in ("sh", "bash", "zsh") else None


def _check_static_hazards(command: str) -> str | None:
    """Check command text for live secrets, pipe-to-shell, and destructive SQL CLIs."""
    for rule_name, pattern in _LEAK_RULE_RES:
        if pattern.search(command):
            return f"Blocked command containing live secret material ({rule_name})."
    if _PIPE_SHELL_RE.search(command) or _SUBSHELL_FETCH_RE.search(command):
        return "Blocked remote pipe-to-shell execution."
    if _SQL_DANGER_RE.search(command):
        words = {os.path.basename(tok).lower() for tok in re.findall(r"[A-Za-z0-9_./-]+", command)}
        if words & _SQL_CLIS:
            return "Blocked destructive SQL statement via CLI client."
    return None


def _check_subshells(command: str, depth: int) -> str | None:
    """Recursively evaluate `$(...)` and backtick substitutions up to depth 2."""
    if depth >= 2:
        return None
    for match in _SUBSHELL_CMD_RE.finditer(command):
        reason = _fallback_deny_reason(match.group(1) or match.group(2) or "", depth + 1)
        if reason:
            return reason
    return None


def _fallback_deny_reason(command: str, depth: int = 0) -> str | None:
    """Return a denial reason for destructive or forbidden shell commands, else None."""
    if not command:
        return None
    if hit := _check_static_hazards(command):
        return hit
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=";|&\\n")
        lex.whitespace_split = True
        toks = list(lex)
    except ValueError:
        toks = command.split()
    segs, cur = [], []
    for tok in toks:
        if tok in ("&&", "||", ";", "|", "&", "\\n"):
            if cur: segs.append(shlex.join(cur)); cur = []
        else: cur.append(tok)
    for seg in (*segs, *([shlex.join(cur)] if cur else [])):
        if reason := _deny_segment(seg, depth): return reason
    return _check_subshells(command, depth)


def _emit_decision(event: str, fmt: str, reason: str | None) -> int:
    """Emit protocol-compliant JSON/exit code for standalone fallback decisions."""
    if event != "pre-tool":
        out = {"decision": "allow"} if (event == "stop" and fmt in ("antigravity", "gemini")) else {}
        sys.stdout.write(json.dumps(out) + "\\n")
        return 0
    if fmt == "claude":
        if reason:
            sys.stderr.write(reason + "\\n")
            return 2
        sys.stdout.write("{}\\n")
        return 0
    if fmt == "cursor":
        payload = (
            {"permission": "deny", "userMessage": reason, "agentMessage": reason}
            if reason
            else {"permission": "allow"}
        )
        sys.stdout.write(json.dumps(payload) + "\\n")
        return 0
    payload = {"decision": "deny", "reason": reason} if reason else {"decision": "allow"}
    sys.stdout.write(json.dumps(payload) + "\\n")
    return 0


def main(argv: list[str]) -> int:
    """Forward hook events to full runtime or enforce standalone stdlib safety gate."""
    for runner in (_try_repo_tools, _try_installed_package):
        code = runner(argv)
        if code is not None:
            return code

    _try_exec_venv_hook(argv)
    raw_stdin = "" if sys.stdin.isatty() else sys.stdin.read()
    cli_code = _try_cli_binary(argv, raw_stdin)
    if cli_code is not None:
        return cli_code

    event, fmt = _parse_cli_flags(argv)
    try:
        parsed = json.loads(raw_stdin) if raw_stdin.strip() else {}
    except json.JSONDecodeError:
        parsed = {}
    payload = parsed if isinstance(parsed, dict) else {}
    reason = _fallback_deny_reason(_extract_shell_cmd(payload)) if event == "pre-tool" else None
    return _emit_decision(event, fmt, reason)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
'''


def _positive_summary(description: str) -> str:
    summary = description.split(" Do not use", 1)[0].strip()
    return summary.rstrip(".") + "." if summary else ""


def render_global_rules_md(version: str, never_grantables: Iterable[str], workflows: list[dict[str, Any]]) -> str:
    """Render workspace-agnostic global rules for plugins and user-level harness configs."""
    forbidden = ", ".join(f"`{cap}`" for cap in sorted(never_grantables))
    skill_lines = [f"- `{wf['name']}` — {_positive_summary(wf['description'])}" for wf in workflows]
    lines = [
        f"<!-- Generated by Agent OS v{version}. Workspace-agnostic global engineering rules. -->", "",
        f"# Agent OS — Global Engineering Guardrails (v{version})", "",
        "Universal engineering invariants applied across any workspace or coding harness.", "", "## Core Invariants", "",
        "- **Small-Batch Vertical Slices:** Target `<= 300` net LOC and `<= 5` files per slice; separate refactors from behavior changes; hard PR ceiling is `400` changed lines unless waived with recorded rationale.",
        "- **RED-GREEN-REFACTOR TDD:** Write a failing behavioral test first, confirm it fails for the expected reason, write minimal passing code, and refactor while green. Never weaken, skip, or delete tests.",
        "- **Generator != Verifier:** Never self-certify with prose; run deterministic tests and static checks after the final edit and emit a Verification Receipt naming any Unverified Surface.",
        "- **3-Strike Debugging Cap:** Test at most 3 distinct hypotheses per failure, then stop and escalate with a minimal reproducer, raw output, ruled-out hypotheses, and `git diff --stat`.",
        "- **Code Quality & Security (OWASP ASI01-ASI10):** Keep functions `<= 60` lines (CC `<= 12`, CogC `<= 15`), modules `<= 600` lines, cohesive classes (`LCOM4 == 1`), parameterized SQL, list-form `subprocess` (no `shell=True`), zero hardcoded secrets, zero Trojan Source Unicode, and zero remote pipe-to-shell commands.",
        "- **Reuse-First Order:** Prefer existing code -> proven open-source -> build -> paid (paid requires explicit human approval).",
        "- **Version-Grounded APIs:** Check installed lockfile/manifest versions and verify unfamiliar library/SDK APIs against local types or official docs/MCP (e.g. Context7) before coding; flag unverified signatures.",
        "- **Contract-First Services (when building a network backend or repo has `catalog-info.yaml`):** Keep bounded services under `services/<svc>/` with machine-readable contracts (`service-decomposition` / `service-contracts`), retrieve consumed contracts via `contract-retriever` (`contract-retrieval`) instead of reading sibling internals, and enforce `agent-os catalog validate --fit`.",
        f"- **Human-Only Boundaries (`NEVER_GRANTABLE`):** {forbidden}.", "", "## Verification Discovery", "",
        "- **When a repository contains `.ai/`:** Run `agent-os verify` (and `agent-os compile --check`) after the final edit.",
        "- **In any other repository:** Run the project's native test suite (`pytest`, `npm test`, `cargo test`, `go test`, `make test`, or `./verify.sh`) and `repo-guard check` when installed.",
        "", "## Bundled Workflow Skills", "", *skill_lines, "",
    ]
    return "\n".join(lines)


def _plugin_manifest_json() -> str:
    """Return the Antigravity `plugins/agent-os/plugin.json` manifest content."""
    payload = {
        "name": "agent-os", "displayName": "Agent OS", "version": __version__,
        "description": "Controlled AI engineering operating system with canonical .ai/ principles, role permissions, progressive-disclosure workflow skills, multi-provider compilation, and deterministic verification gates.",
        "logo": "assets/logo.svg",
        "author": {"name": "astranero", "url": "https://github.com/astranero"},
        "repository": {"type": "git", "url": "https://github.com/astranero/agent-os"},
        "suggestedPrompts": [
            "Validate the .ai/ constitution, templates, workflows, and compiled provider artifacts in this repository",
            "Implement the next Ready card following RED-GREEN-REFACTOR TDD within small-batch vertical slices and emit a Verification Receipt",
            "Run a multi-pass review sweep across security, architecture, docs, and compiled AI context",
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def build_hooks_json(script_path: str, tool_matcher: str, *, command_prefix: str | None = None) -> str:
    """Render strict Antigravity camelCase protojson `hooks.json` for `script_path`."""
    prefix = command_prefix or f"PYTHONDONTWRITEBYTECODE=1 python3 {script_path}"
    def handler(event_arg: str, timeout: int) -> dict[str, object]:
        return {"type": "command", "command": f"{prefix} {event_arg} --format antigravity", "timeout": timeout}
    payload = {
        "agent-os-guardrails": {
            "PreToolUse": [{"matcher": tool_matcher, "hooks": [handler("pre-tool", 10)]}],
            "PostToolUse": [{"matcher": tool_matcher, "hooks": [handler("post-tool", 15)]}],
            "PreInvocation": [handler("pre-invocation", 5)], "Stop": [handler("stop", 5)],
        }
    }
    return json.dumps(payload, indent=2) + "\n"


def render_plugin_files(global_rules_md: str, skill_files: dict[str, str], tool_matcher: str) -> dict[str, str]:
    """Build the complete relative-path mapping for `plugins/agent-os/`."""
    files: dict[str, str] = {
        f"{PLUGIN_PREFIX}/plugin.json": _plugin_manifest_json(),
        f"{PLUGIN_PREFIX}/assets/logo.svg": LOGO_SVG,
        f"{PLUGIN_PREFIX}/rules/AGENTS.md": global_rules_md,
        f"{PLUGIN_PREFIX}/hooks.json": build_hooks_json("hooks/run_hook.py", tool_matcher),
        f"{PLUGIN_PREFIX}/hooks/run_hook.py": RUN_HOOK_SHIM,
    }
    files.update({f"{PLUGIN_PREFIX}/skills/{k}/SKILL.md": v for k, v in sorted(skill_files.items())})
    return files
