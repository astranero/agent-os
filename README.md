# Agent OS — Portable AI Engineering Operating System (v0.4.0)

Agent OS is a self-contained, harness-neutral engineering operating system that
governs coding agents (**Antigravity**, **Claude Code**, **Codex CLI**,
**Cursor**, **Gemini CLI**, and **GitHub Copilot**) with canonical `.ai/`
governance, deterministic multi-provider compilation, fail-closed in-loop hooks,
offline OWASP ASI01–ASI10 security auditing, paved-road verification receipts,
and 1-command clean-machine setup.

## Clean Machine Quickstart (3 Commands)

On any fresh laptop or new coding harness:

```bash
# 1. Install the self-contained CLI wheel (bundles all runtime modules & .ai/ templates)
uv tool install git+https://github.com/astranero/agent-os

# 2. Configure installed harnesses non-destructively (auto-detect or all 6 harnesses)
agent-os setup --harness auto     # or --harness all [--dry-run] [--profile ~/my-profile.yaml]

# 3. Actively verify self-containment, fail-closed hooks, duplicates, and surface security
agent-os doctor
```

> `agent-os setup` is idempotent, creates `.bak` backups before atomic JSON/Markdown
> merges, and never overwrites user hooks, credentials, tokens, or MCP secrets.

## Harness Support Matrix

| Harness | User-Level Setup (`agent-os setup`) | Hooks Protocol | Rules & Skills | Fail-Closed Probe (`doctor`) |
|---|---|---|---|---|
| **Antigravity** | `~/.gemini/config/plugins/agent-os/` (standalone plugin bundle) | `PreToolUse`, `PostToolUse`, `PreInvocation`, `Stop` (`--format antigravity`) | `rules/AGENTS.md` + 11 skills | Active `git push --force` deny + `agy plugin validate --strict` |
| **Claude Code** | `~/.claude/{settings.json,skills/,agents/,CLAUDE.md}` | `PreToolUse`, `PostToolUse`, `Stop` (`--format claude`, exit 2 deny) | Marker-delimited `CLAUDE.md` + 11 skills + 7 agents | Active `Bash` force-push deny (exit 2) |
| **Codex CLI** | `~/.codex/{hooks.json,skills/,AGENTS.md}` | `PreToolUse`, `PostToolUse`, `Stop` (`--format claude`) | Marker-delimited `AGENTS.md` + 11 skills | Active `shell_command` force-push deny (exit 2) |
| **Cursor** | `~/.cursor/{hooks.json,skills/}` | `beforeShellExecution`, `afterFileEdit`, `stop` (`--format cursor`) | 11 skills (repo: `.cursor/rules/*.mdc`) | Active `beforeShellExecution` `permission: deny` |
| **Gemini CLI** | `~/.gemini/{settings.json,GEMINI.md}` | `BeforeTool`, `AfterTool`, `BeforeAgent`, `AfterAgent` (`--format gemini`) | Marker-delimited `GEMINI.md` | Active `run_shell_command` `decision: deny` |
| **GitHub Copilot** | `~/.copilot/skills/` (repo: `.github/copilot-instructions.md` & `.github/agents/`) | N/A (skills & repo instructions) | 11 skills | Surface security audit |

Adding any future coding harness is a single declarative `HarnessSpec` entry in
[`src/agent_os/harness_adapters.py`](src/agent_os/harness_adapters.py).

## Per-Repo Setup: Thin Default vs. Vendored Tools

Agent OS defaults to **thin mode** so TypeScript, Go, Rust, or polyglot repos
stay completely free of vendored Python scripts:

```bash
# Fresh project (thin mode: .ai/, compiled harness files, .gitignore, CODEOWNERS, lightweight CI)
agent-os init /path/to/new-repo --owner @you

# Non-destructive adoption into an existing repo:
# Preserves custom README.md and custom AGENTS.md prose via marker-delimited
# `<!-- agent-os:start -->...<!-- agent-os:end -->` so `compile --check` & `verify` pass cleanly.
agent-os adopt /path/to/existing-repo --owner @you

# Opt-in vendored mode (copies tools/*.py shims + requirements*.txt for self-contained Python CI)
agent-os init /path/to/python-repo --owner @you --vendor-tools
```

## Personal Machine Profile (Keep Public Core Generic)

Keep your personal skills, companion plugins (`repo-guard`, `subagent-watchdog`,
domain plugins), and non-secret MCP checklists in a private YAML manifest:

```bash
# Export non-secret harness, extra-skill, and companion-plugin names from this machine
# (STRICTLY never reads mcp_config.json secrets, settings tokens, or credentials)
agent-os profile export --output ~/my-machine-profile.yaml

# Preview and apply on a new machine
agent-os profile apply ~/my-machine-profile.yaml --dry-run
agent-os profile apply ~/my-machine-profile.yaml
```

See [`examples/machine-profile.example.yaml`](examples/machine-profile.example.yaml)
for the documented schema. `agent-os profile apply` enforces two hard security
gates before writing any file:

1. **Zero-secret enforcement:** Any literal secret or non-`${ENV_VAR}` value in
   `mcp_servers` (`env`, sensitive `headers`, or secret `args`) is hard-refused.
2. **Pre-copy security audit:** Every local `extra_skills` and `extra_plugins`
   directory is audited by `audit_agent_surface` (OWASP ASI01–ASI10 + `SKILL.md`
   compliance + symlink escape checks) before a single byte is copied.

## Architecture

1. **Canonical Control Plane (`.ai/` & bundled `src/agent_os/data/`):**
   - `.ai/principles/` — Constitution, engineering (small-batch vertical slices,
     complexity bounds), architecture, security (OWASP ASI01–ASI10), testing
     (RED-GREEN-REFACTOR, anti-theater integrity), and frontend standards.
   - `.ai/roles/` & `.ai/policies/role-permissions.yaml` — 7 least-privilege
     roles and 7 code-enforced `NEVER_GRANTABLE_CAPABILITIES` (human-only).
   - `.ai/workflows/` — 11 progressive-disclosure playbooks (`test-driven-development`,
     `systematic-debugging`, `verification-harness`, `small-batch-delivery`,
     `code-review`, `review-sweep`, `vsm-bottleneck-audit`,
     `skill-security-audit`, `using-git-worktrees`, `documentation-and-adrs`,
     `skill-creator`).
   - `.ai/templates/` — Canonical card, user-story, pull-request, ADR,
     threat-model, and interface contract templates.

2. **Multi-Provider Compiler (`agent-os compile --check`):**
   Deterministically compiles `.ai/` into `AGENTS.md` (`<= 120` lines / `< 8 KB`,
   full or marker-delimited), `CLAUDE.md -> AGENTS.md`, `.agents/skills/*/SKILL.md`,
   `.agents/hooks.json`, `.github/copilot-instructions.md`, `.github/agents/*.md`,
   `.cursor/rules/*.mdc`, `plugins/agent-os/` (workspace-agnostic global rules +
   standalone fail-closed `hooks/run_hook.py`), and `src/agent_os/data/`.
   Optional targets: `gemini`, `gemini-extension`, `claude-hooks`, `codex-hooks`,
   `cursor-hooks`, `multi-hooks`, `claude-plugin`.

3. **In-Loop Fail-Closed Hook Runtime (`agent-os hook`):**
   Zero-third-party-dep hook engine supporting `--format antigravity|claude|cursor|gemini`:
   - `pre-tool`: shell-parses pipelines, wrappers (`sudo`/`env`/`timeout`/`xargs`/`docker exec`),
     heredocs, and subshells to hard-block `git push --force`/`-f`/`+refspec`,
     `git reset --hard`, `git clean -fd/-fx`, destructive SQL (`DROP`/`TRUNCATE`),
     remote pipe-to-shell (`curl | sh`), `NEVER_GRANTABLE` GitHub CLI mutations,
     live secrets, and active-role protected-path writes.
   - `post-tool`: tracks edited code files (cleared on passing `agent-os verify`,
     `pytest`, `unittest`, `npm/pnpm/yarn test`, `cargo test`, `go test`, `make test`,
     `verify.sh`, or `repo-guard check`) and scans edited files for Trojan Source
     Unicode, secrets, silent `except: pass`, and test weakening.
   - `pre-invocation` & `stop`: one-shot hazard alert injection and repo-aware
     **Generator != Verifier** verification reminder.

4. **Paved-Road Verification, Audit & Coordination (`verify`, `audit`, `claim`, `worktree`, `watchdog`):**
   Single deterministic `agent-os verify` suite emitting JUnit XML + Verification
   Receipt with explicit Unverified Surface, offline `agent-os audit`, and
   git-native card claiming, isolated worktrees, and 3-strike watchdog escalations.

## Unified CLI Reference

```bash
# Machine & harness portability
agent-os setup --harness <auto|all|name,...> [--scope user|repo] [--home PATH] [--dry-run] [--json]
agent-os doctor [--home PATH] [--root PATH] [--json]
agent-os profile export [--home PATH] --output ~/my-profile.yaml
agent-os profile apply ~/my-profile.yaml [--home PATH] [--dry-run]

# Repository bootstrap & compilation
agent-os init /path/to/new-repo --owner @you [--vendor-tools]
agent-os adopt /path/to/existing-repo --owner @you [--vendor-tools]
agent-os compile [--check] [--targets LIST] [--root DIR]

# Verification, security audit, cards, PRs, and coordination
agent-os verify [--junit /tmp/junit.xml] [--receipt /tmp/receipt.md]
agent-os audit [--json]
agent-os card validate .ai/templates/examples/pilot-create-account.md
agent-os pr check --pr-body pr.md --card card.md --draft false
agent-os packet --pr-body pr.md --card card.md --receipt /tmp/receipt.md --output packet.md
agent-os claim pilot-create-account --role backend-developer --worktree
agent-os status
agent-os watchdog
```

All `PYTHONDONTWRITEBYTECODE=1 python3 tools/<script>.py` entrypoints remain
available as thin compatibility shims delegating to `src/agent_os/`.

## Layout

```text
.ai/                Canonical principles, roles, policies, templates, and 11 workflows
.agents/            Compiled progressive-disclosure skills and Antigravity hooks.json
.cursor/rules/      Compiled Cursor .mdc rules
.github/            Compiled Copilot instructions/agents, generated templates, CI, CODEOWNERS
AGENTS.md           Compiled root agent contract (CLAUDE.md -> AGENTS.md symlink)
examples/           Starter templates (machine-profile.example.yaml)
plugins/agent-os/   Standalone Antigravity plugin bundle (`agy plugin validate --strict`)
pyproject.toml      Self-contained PEP 621 wheel (`src/agent_os/` + `src/agent_os/data/`)
src/agent_os/       Core runtime modules, harness adapters, setup/doctor/profile CLIs, bundled data
tools/              Thin compatibility shims delegating to `src/agent_os/`
tests/              Behavioral unittest suite
```

## CI & Protecting `main`

`.github/workflows/quality-gates.yml` maintains exact 4-job lockstep with
`.ai/policies/main-branch-ruleset.json` (`integration_id: 15368`, SHA-pinned
actions, read-only permissions except `codeql`):

1. `Tests, constitution, and template drift`
2. `Pull request and linked card`
3. `Dependency review`
4. `CodeQL`

`.github/CODEOWNERS` protects `/.ai/`, `/.agents/`, `/tools/`, and `/.github/`.
`HANDOFF.md` is local vault-only and remains untracked/gitignored.
