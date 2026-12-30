<p align="center">
  <img src="docs/assets/hero-banner.jpg" alt="Agent OS — Portable Multi-Harness AI Engineering Operating System" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/runtime%20deps-PyYAML%20only-10B981?style=flat-square" alt="Runtime deps: PyYAML only" />
  <img src="https://img.shields.io/badge/harnesses-6%20supported-6366F1?style=flat-square" alt="6 Harnesses" />
  <img src="https://img.shields.io/badge/security-OWASP%20ASI01--10-8B5CF6?style=flat-square" alt="OWASP ASI01-10" />
  <a href="https://github.com/astranero/repo-guard"><img src="https://img.shields.io/badge/engine-repo--guard-06B6D4?style=flat-square" alt="Analysis Engine: repo-guard" /></a>
</p>

# Agent OS — Portable AI Engineering Operating System (v0.5.0)

Agent OS is a self-contained, harness-neutral engineering operating system (only **1 runtime dependency: `PyYAML`**) that governs coding agents — **Antigravity**, **Claude Code**, **Codex CLI**, **Cursor**, **Gemini CLI**, and **GitHub Copilot** — with canonical `.ai/` governance, deterministic multi-provider compilation, fail-closed in-loop hooks, offline OWASP ASI01–ASI10 surface auditing, paved-road verification receipts, and 1-command clean-machine setup.

---

## Clean Machine Quickstart

On any fresh laptop or new coding harness:

```bash
# 1. Install the self-contained CLI wheel (bundles all runtime modules & .ai/ templates)
uv tool install git+https://github.com/astranero/agent-os

# 2a. Configure all detected harnesses (standalone — PyYAML only)
agent-os setup --harness auto

# 2b. Or provision Agent OS + companion repo-guard (MCP, engine plugin, daily feed schedule) in 1 command
agent-os setup --harness auto --with-repo-guard

# 3. Actively verify self-containment, fail-closed hooks, companion hygiene & surface security
agent-os doctor
```

> `agent-os setup` is idempotent, supports `--dry-run`, creates `.bak` backups before atomic JSON/Markdown merges, and never overwrites user hooks, credentials, tokens, or MCP secrets.

---

## Closed-Loop Engineering Lifecycle

<p align="center">
  <img src="docs/assets/workflow-lifecycle.jpg" alt="Agent OS Closed-Loop Engineering Lifecycle" width="100%" />
</p>

---

## Harness Support Matrix

| Harness | User-Level Setup (`agent-os setup`) | Hooks Protocol | Rules & Skills | Fail-Closed Probe (`doctor`) |
|---|---|---|---|---|
| **Antigravity** | `~/.gemini/config/plugins/agent-os/` (standalone plugin bundle) | `PreToolUse`, `PostToolUse`, `PreInvocation`, `Stop` (`--format antigravity`) | `rules/AGENTS.md` + 16 skills + 3 agents | Active `git push --force` deny + `agy plugin validate --strict` |
| **Claude Code** | `~/.claude/{settings.json,skills/,agents/,CLAUDE.md}` | `PreToolUse`, `PostToolUse`, `Stop` (`--format claude`, exit 2 deny) | Marker-delimited `CLAUDE.md` + 16 skills + 10 agents | Active `Bash` force-push deny (exit 2) |
| **Codex CLI** | `~/.codex/{hooks.json,skills/,AGENTS.md}` | `PreToolUse`, `PostToolUse`, `Stop` (`--format claude`) | Marker-delimited `AGENTS.md` + 16 skills | Active `shell_command` force-push deny (exit 2) |
| **Cursor** | `~/.cursor/{hooks.json,skills/}` | `beforeShellExecution`, `afterFileEdit`, `stop` (`--format cursor`) | 16 skills (repo: `.cursor/rules/*.mdc`) | Active `beforeShellExecution` `permission: deny` |
| **Gemini CLI** | `~/.gemini/{settings.json,GEMINI.md}` | `BeforeTool`, `AfterTool`, `BeforeAgent`, `AfterAgent` (`--format gemini`) | Marker-delimited `GEMINI.md` | Active `run_shell_command` `decision: deny` |
| **GitHub Copilot** | `~/.copilot/skills/` (repo: `.github/copilot-instructions.md` & `.github/agents/`) | N/A (skills & repo instructions) | 16 skills | Surface security audit |

Adding any future coding harness is a single declarative `HarnessSpec` entry in [`src/agent_os/harness_adapters.py`](src/agent_os/harness_adapters.py).

---

## Control Plane + Analysis Engine ([`repo-guard`](https://github.com/astranero/repo-guard))

<p align="center">
  <img src="docs/assets/architecture.jpg" alt="Control Plane (Agent OS) + Analysis Engine (repo-guard) Architecture" width="100%" />
</p>

`agent-os` stays ultra-lightweight (`PyYAML` only) and integrates cleanly with **[`repo-guard`](https://github.com/astranero/repo-guard)** as its optional deep static-analysis and supply-chain engine:

- **Zero-overlap in-loop hooks:** `agent-os` owns POSIX shell/git/SQL/role guards, test-weakening checks, and the authoritative Tier-A `Stop` gate. When `repo-guard` is co-installed via `--with-repo-guard`, its plugin runs in non-overlapping `engine` mode (slopsquatting package checks, 17+ auto-updated provider secrets, LibCST/Tree-sitter SAST, invisible Unicode smuggling, JIT hints, and 24h feed freshness notices) with zero duplicate `Stop` prompts.
- **Explicit directory ownership:** `.ai/` holds committed `agent-os` governance; `.repo-guard/` holds machine-generated analysis baselines, OpenVEX attestations, and config (append-only `.repo-guard/*.jsonl` telemetry logs are excluded from PR batch-size ceilings).
- **Receipts & PR Review Packets:** `agent-os verify --receipt receipt.md --json-out verify.json` embeds `repo-guard` release-gate scores, top findings, and DORA `value-stream` telemetry (including `--repo-guard-diff` fallback); `agent-os packet --repo-guard-json verify.json` renders both sections deterministically into PR review packets.
- **Unified diagnostics:** `agent-os doctor` verifies `repo-guard` hook-mode overlap, Antigravity MCP registration, and zero-network feed freshness/schedule status alongside all 5 harness fail-closed probes.

---

## Contract-First Services, Context Budgets & Parallel Build Loop (v0.5.0)

Agent OS v0.5.0 introduces a complete contract-first, context-rot-resistant engineering loop (Constitution Rules 17 & 18, ADR-001):

- **Backstage-Compatible Service Catalog KB (`agent-os catalog`, `agent-os service new`):** Per-project `catalog-info.yaml` (`Domain`/`System`/`Component`/`API`/`Location`), machine-readable contracts (`OpenAPI 3.1`, `AsyncAPI 3`, `.proto`) alongside fixed-section service `README.md` docs, plus deterministic static-first **Context Packs** (`agent-os catalog query --budget 3000`) with explicit `Gaps` reporting.
- **Weighted/BPE Context-Fit Gate (`agent-os catalog validate --fit`):** Enforces absolute token ceilings (`<= 25K` green / `25–50K` amber / `> 50K` split, public surface `<= 3K/5K`, fan-out `<= 5`, `<= 15` services per System) using file-type-weighted divisors (`3.2` code, `2.8` JSON/YAML/OpenAPI, `4.2` Markdown) or optional `tiktoken` (`o200k_base`) — never `chars/4`.
- **Parallel-by-Default Build Loop (`agent-os build`):** DAG + file-lease scheduler (`--parallel N` auto-capped by `agy usage` quota slots, `--parallel 1` deterministic mode), isolated local-disk worktrees and atomic run ledgers (`~/.local/state/agent-os/`), static-first prompt-cache prefix assembly (strict Tier 0–1 cost mode by default), diversified 3-strike retry ladder (stripped failure digest + contrarian Attempt 2 + cross-family Attempt 3 → `needs_human`), concurrent deterministic gates (unit tests, diff-aware test tampering, context fit, contract drift/boundaries, diff-scoped mutation gate), read-only cross-family `service-verifier` running alongside hidden `holdout` acceptance tests, serial rebase-and-reverify merge queue, and concurrent `build integrate` (Schemathesis + Arazzo 1.1 CLI + `repo-guard`).
- **Step-Level OTLP GenAI Telemetry & Calibration (`agent-os telemetry`, `agent-os bench`, `agent-os queue`):** Fail-open stdlib OTLP JSON spans (`gen_ai.*` + `agent_os.*`) with W3C `TRACEPARENT` propagation, `telemetry trace` waterfall, `telemetry where` failure funnel, `telemetry context` / `build report` (exogenous `initial_context_tokens` stratification, Wilson 95% CIs, `n >= 30 / 80` sample floors, optional DuckDB + MLflow 3 OTLP export), 20-card A/B benchmark (`bench`) + paired Tier-2 lever promotion harness with 10% holdback kill switch, and off-peak `queue`.

---

## Frontier Containment, Anti-Reward-Hacking & Signed Receipts

Beyond compiled `.ai/` governance and sub-35ms stdlib-only JSON Hook IR (`PyYAML` excluded from hook runtime), Agent OS ships three defense-in-depth verification and containment planes:

- **Kernel Capability Airlock (`agent-os airlock`):** Runs unmodified coding harnesses inside macOS Seatbelt (`/usr/bin/sandbox-exec`) or Linux `nono` / `bwrap` *(optional external Linux backends)* blocking `~/.ssh`, `~/.aws`, outside writes, and Linux D-Bus/systemd Unix sockets, replaces env secrets with opaque placeholders swapped by a `127.0.0.1` 256-bit authenticated Credential Broker, and enforces a persistent SQLite **Session-Scoped IFC Store** (Meta Rule of Two + APPA prospective gate, `0.52 ms` p50).
- **ACH JiTTest Mutation Gate & Trajectory Audit (`agent-os jittest` & `agent-os verify --jittest`):** Synthesizes targeted AST mutations on changed Python code inside an isolated shadow copy to expose test theater, flags RLVR extensional hardcoding / `__eq__` / `sys.exit(0)` cheats, and audits JSONL execution transcripts for verifier probing, test tampering, and iterative evasion.
- **Cryptographic Verification Receipts (`agent-os attest` & `agent-os verify-receipt`):** Emits offline-verifiable **DSSE / in-toto v1 / SLSA v1.2** envelopes signed via ECDSA P-256 (`openssl`) or HMAC-SHA256, plus starter OPA/`witness` *(optional external binary)* Rego policies, a drop-in GitHub Action (`.github/actions/agent-os-gate/`), and a pre-release Homebrew formula template (`packaging/homebrew/agent-os.rb`, SHA-256 populated on release tag).
- **Closed-Loop Tricorder Pruning (`agent-os patterns audit-fp`):** Retires superseded prose rules and stale pattern entries automatically to prevent `AGENTS.md` context bloat.

---

## Per-Repo Setup: Thin Default vs. Vendored Tools

Agent OS defaults to **thin mode** so TypeScript, Go, Rust, or polyglot repos stay completely free of vendored Python scripts:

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

---

## Personal Machine Profile (Keep Public Core Generic)

Keep your personal skills, companion `repo-guard` config, extra plugins (`subagent-watchdog`, domain plugins), and non-secret MCP checklists in a private YAML manifest:

```bash
# Export non-secret harness, repo-guard, extra-skill, and companion-plugin state
# (STRICTLY never reads mcp_config.json secrets, settings tokens, or credentials)
agent-os profile export --output ~/my-machine-profile.yaml

# Preview and apply on a new machine
agent-os profile apply ~/my-machine-profile.yaml --dry-run
agent-os profile apply ~/my-machine-profile.yaml
```

See [`examples/machine-profile.example.yaml`](examples/machine-profile.example.yaml) for the documented schema (including the optional `repo_guard:` block). `agent-os profile apply` enforces two hard security gates before writing any file:

1. **Zero-secret enforcement:** Any literal secret or non-`${ENV_VAR}` value in `mcp_servers` (`env`, sensitive `headers`, or secret `args`) or `repo_guard.source` is hard-refused.
2. **Pre-copy security audit:** Every local `extra_skills` and `extra_plugins` directory is audited by `audit_agent_surface` (OWASP ASI01–ASI10 + `SKILL.md` compliance + symlink escape checks) before a single byte is copied.

---

## Architecture

1. **Canonical Control Plane (`.ai/` & bundled `src/agent_os/data/`):**
   - `.ai/principles/` — Constitution, engineering (small-batch vertical slices, complexity bounds), architecture (`.ai/` vs `.repo-guard/` ownership), security (OWASP ASI01–ASI10), testing (RED-GREEN-REFACTOR, anti-theater integrity), and frontend standards.
   - `.ai/roles/`, `.ai/subagents/`, & `.ai/policies/role-permissions.yaml` — 10 least-privilege roles (including `service-coder`, `service-verifier`, `contract-retriever`), 3 validated Antigravity plugin agents, and 7 code-enforced `NEVER_GRANTABLE_CAPABILITIES` (human-only).
   - `.ai/workflows/` — 16 progressive-disclosure playbooks (adding `service-decomposition`, `service-contracts`, `contract-retrieval`, `service-build`).
   - `.ai/templates/` — Canonical card, user-story, pull-request, ADR, threat-model, and interface contract templates.

2. **Multi-Provider Compiler (`agent-os compile --check`):**
   Deterministically compiles `.ai/` into `AGENTS.md` (`<= 120` lines / `< 8 KB`, full or marker-delimited), `CLAUDE.md -> AGENTS.md`, `.agents/skills/*/SKILL.md`, `.agents/hooks.json`, `.github/copilot-instructions.md`, `.github/agents/*.md`, `.cursor/rules/*.mdc`, `plugins/agent-os/` (workspace-agnostic global rules + standalone fail-closed `hooks/run_hook.py`), and `src/agent_os/data/`.

3. **In-Loop Fail-Closed Hook Runtime (`agent-os hook`):**
   Zero-third-party-dep hook engine (`hook_runtime.py`, `hook_hazards.py`, `shell_safety.py`, `shell_safety_rules.py`, `fs_safety.py`) supporting `--format antigravity|claude|cursor|gemini`:
   - `pre-tool`: shell-parses pipelines, wrappers (`sudo`/`env`/`timeout`/`xargs`/`docker exec`), heredocs, and subshells to hard-block `git push --force`/`-f`/`+refspec`, `git reset --hard`, `git clean -fd/-fx`, destructive SQL (`DROP`/`TRUNCATE`), destructive `rm`/`find`, remote pipe-to-shell (`curl | sh`), `NEVER_GRANTABLE` GitHub CLI mutations, live secrets, and active-role protected-path writes.
   - `post-tool`: tracks edited code files (cleared only on passing verification) and scans edited files for test weakening, silent `except: pass`, blanket `# noqa`/`@ts-ignore`, plus Trojan Source/secret fallback when `repo-guard` is absent.
   - `pre-invocation` & `stop`: one-shot hazard alert injection and authoritative repo-aware **Generator != Verifier** verification gate.

4. **Paved-Road Verification, Audit & Coordination (`verify`, `audit`, `packet`, `patterns`, `claim`, `worktree`, `watchdog`):**
   Single deterministic `agent-os verify` suite emitting JUnit XML + Verification Receipt (with embedded `repo-guard` scores & DORA value stream + explicit Unverified Surface), offline `agent-os audit`, recurring antipattern buffering (`patterns`), and git-native card claiming, isolated worktrees, and 3-strike watchdog escalations.

---

## Unified CLI Reference

```bash
# Machine & harness portability (+ optional companion repo-guard)
agent-os setup --harness <auto|all|name,...> [--with-repo-guard] [--schedule daily|weekly|none] [--dry-run] [--json]
agent-os doctor [--home PATH] [--root PATH] [--json]
agent-os profile export [--home PATH] --output ~/my-machine-profile.yaml
agent-os profile apply ~/my-machine-profile.yaml [--home PATH] [--dry-run]

# Repository bootstrap & compilation
agent-os init /path/to/new-repo --owner @you [--vendor-tools]
agent-os adopt /path/to/existing-repo --owner @you [--vendor-tools]
agent-os compile [--check] [--targets LIST] [--root DIR]

# Contract-first service catalog, parallel build loop, telemetry, benchmark & off-peak queue
agent-os catalog <validate|query|graph> [--fit] [--budget 3000] [--service NAME] [--root DIR] [--json]
agent-os service new <name> --kind <http|events> --lang <py|ts> [--topology modular-monolith|microservices]
agent-os build <plan|next|record|status|run|integrate|report|emit-workflow> [--parallel N] [--root DIR] [--json]
agent-os telemetry <trace|where|context|ingest|export> [--since 7d] [--by stage|category|service|lever] [--otlp-endpoint URL]
agent-os bench <run|report|label> [options]
agent-os queue <add|list|run> [options]

# Verification, security audit, cards, PRs, patterns, and coordination
agent-os verify [--junit /tmp/junit.xml] [--receipt /tmp/receipt.md] [--json-out /tmp/verify.json] [--repo-guard-diff RANGE] [--jittest]
agent-os audit [--json]
agent-os patterns <add|list|clusters|resolve|mine-transcripts|audit-fp> [options]
agent-os airlock <run|check|status|declassify|profile> [options]
agent-os jittest [--root DIR] [--diff RANGE] [--trajectory PATH] [--json]
agent-os attest [--root DIR] [--key PATH] [--output receipt.dsse.json] [--jittest]
agent-os verify-receipt receipt.dsse.json [--public-key PATH] [--json]
agent-os card validate .ai/templates/examples/pilot-create-account.md
agent-os pr check --pr-body pr.md --card card.md --draft false
agent-os packet --pr-body pr.md --card card.md --receipt /tmp/receipt.md --repo-guard-json /tmp/verify.json --output packet.md
agent-os claim pilot-create-account --role backend-developer --worktree
agent-os <attempt|complete|heartbeat|abort|status|watchdog> [options]
```

All `PYTHONDONTWRITEBYTECODE=1 python3 tools/<script>.py` entrypoints remain available as thin compatibility shims delegating to `src/agent_os/`.

---

## Layout

```text
.ai/                Canonical principles, roles, subagents, policies, templates, and 16 workflows
.agents/            Compiled progressive-disclosure skills and Antigravity hooks.json
.cursor/rules/      Compiled Cursor .mdc rules
.github/            Compiled Copilot instructions/agents, generated templates, CI, CODEOWNERS
AGENTS.md           Compiled root agent contract (CLAUDE.md -> AGENTS.md symlink)
docs/assets/        README hero banner, lifecycle diagram, and control-plane architecture visual
examples/           Starter templates (machine-profile.example.yaml)
plugins/agent-os/   Standalone Antigravity plugin bundle (`agy plugin validate --strict`)
pyproject.toml      Self-contained PEP 621 wheel (`src/agent_os/` + `src/agent_os/data/`)
src/agent_os/       Core runtime modules, repo-guard bridge, companion setup, harness adapters, bundled data
tools/              Thin compatibility shims delegating to `src/agent_os/`
tests/              Behavioral unittest suite
```

## CI & Protecting `main`

`.github/workflows/quality-gates.yml` maintains exact 4-job lockstep with `.ai/policies/main-branch-ruleset.json` (`integration_id: 15368`, SHA-pinned actions, read-only permissions except `codeql`):

1. `Tests, constitution, and template drift`
2. `Pull request and linked card`
3. `Dependency review`
4. `CodeQL`

`.github/CODEOWNERS` protects `/.ai/`, `/.agents/`, `/tools/`, and `/.github/`. See [SECURITY.md](SECURITY.md) for vulnerability reporting.
