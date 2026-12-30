<!-- Generated from .ai/ by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# AGENTS.md — Agent OS (v0.5.0)

Canonical governance lives in `.ai/`. Never edit compiled provider files by hand;
update `.ai/` and run `PYTHONDONTWRITEBYTECODE=1 python3 tools/compile_providers.py`.

## Verify & Test Commands

Run all deterministic gates after the final edit before handoff:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 tools/verify_harness.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 tools/validate_constitution.py
PYTHONDONTWRITEBYTECODE=1 python3 tools/generate_github_templates.py --check
PYTHONDONTWRITEBYTECODE=1 python3 tools/compile_providers.py --check
PYTHONDONTWRITEBYTECODE=1 python3 tools/validate_repository_rules.py
PYTHONDONTWRITEBYTECODE=1 python3 tools/audit_agent_surface.py
```

## Core Invariants

- **Generator != Verifier:** Never self-certify with prose; run deterministic oracles and emit a Verification Receipt naming any Unverified Surface.
- **3-Strike Self-Healing Cap:** Test at most 3 distinct hypotheses per failure, then stop and escalate with reproducer, raw output, and `git diff --stat`.
- **Small Batches:** Target <= 300 net LOC and <= 5 files; hard PR ceiling is 400 changed lines (excluding lockfiles & generated files) unless `size/waived` has rationale.
- **Code Bounds:** Functions <= 60 lines (CC <= 12, CogC <= 15), modules <= 600 lines, cohesive classes (`LCOM4 == 1`), list-form `subprocess`, zero secrets.
- **Version-Grounded APIs:** Check installed lockfile/manifest versions and verify unfamiliar library/SDK APIs against local types or official docs/MCP before coding; flag unverified signatures.
- **Hard-Forbidden Capabilities (human-only):** `approve_own_pull_request`, `commit_to_paid_service`, `disable_security_workflows`, `downgrade_critical_finding`, `merge_pull_request`, `modify_branch_protection`, `suppress_security_finding`.
- **Constitution Rules Loaded:** 18 active rules in `.ai/principles/constitution.md`.

## Layout & Roles

- `.ai/` — Canonical principles (`v0.5.0`), roles, policies, templates, and workflows (do NOT delete).
- `.agents/` — Compiled progressive-disclosure skills and Antigravity lifecycle hooks.
- `tools/` & `tests/` — Validators, compilers, review-packet generators, and `unittest` suite.
- **Roles (`.github/agents/*.md`):** `project-manager`, `architect`, `backend-developer`, `frontend-developer`, `test-engineer`, `reviewer`, `security-reviewer`, `service-coder`, `service-verifier`, `contract-retriever`.

## Progressive-Disclosure Skills

- `code-review` (`.agents/skills/code-review/SKILL.md`) — Performs a structured adversarial pre-merge code review on a PR, branch diff, or working tree covering plan alignment, edge cases, security boundaries, complexity, and test integrity with prioritized findings.
- `contract-retrieval` (`.agents/skills/contract-retrieval/SKILL.md`) — Fetches consumed API contracts and service READMEs via the read-only contract-retriever subagent (or CLI fallback) before cross-service edits, returning a budgeted static-first Context Pack with a Gaps section.
- `documentation-and-adrs` (`.agents/skills/documentation-and-adrs/SKILL.md`) — Authors and updates immutable Architecture Decision Records (ADRs), interface contracts, READMEs, and compiled agent instructions so documentation stays synchronized with code and architectural invariants.
- `harness-hardening` (`.agents/skills/harness-hardening/SKILL.md`) — Buffers recurring antipatterns and agent mistakes, clusters root causes, promotes systemic fixes up the deterministic constraint ladder (types, linters, repo-guard rules, scripts, hooks), and prunes mechanical prose rules into code. Use when hardening a repo or fixing repeated failures.
- `review-sweep` (`.agents/skills/review-sweep/SKILL.md`) — Runs an autonomous multi-pass security, database, architecture, documentation, and AI-context drift review across a repository, applying mechanical fixes per pass while surfacing decision forks.
- `service-build` (`.agents/skills/service-build/SKILL.md`) — Runs the contract-first service build loop over Ready cards via agent-os build plan, run, next, integrate, and report with parallel DAG scheduling, fail-fast gates, diversified 3-strike retries, and strict cost mode.
- `service-contracts` (`.agents/skills/service-contracts/SKILL.md`) — Authors and evolves spec-first API contracts (OpenAPI 3.1, AsyncAPI 3, protobuf) using non-breaking expand-migrate-remove steps for consumers, generated clients, Schemathesis conformance, and drift gates.
- `service-decomposition` (`.agents/skills/service-decomposition/SKILL.md`) — Splits a product goal or new backend into bounded Domain/System services (modular-monolith or microservices) with clear boundaries, ADRs, contract stubs, Ready cards with file leases, and hidden holdout tests.
- `skill-creator` (`.agents/skills/skill-creator/SKILL.md`) — Guides authoring and validating focused, portable agent skills from scratch, enforcing strict YAML frontmatter, line and byte budgets, router descriptions with negative triggers, and 16-20 prompt trigger eval sets.
- `skill-security-audit` (`.agents/skills/skill-security-audit/SKILL.md`) — Statically audits third-party agent skills, plugins, lifecycle hooks, and MCP server configs for data exfiltration combos, prompt injection, Trojan Source Unicode, secrets, and unscoped tools before installation.
- `small-batch-delivery` (`.agents/skills/small-batch-delivery/SKILL.md`) — Enforces small-batch vertical slicing (<= 300 net LOC and <= 5 source files), separate prep-refactor vs. behavior commits, reuse-before-generate checks, and clean version-control checkpoints on multi-file changes.
- `systematic-debugging` (`.agents/skills/systematic-debugging/SKILL.md`) — Enforces a 4-phase root-cause debugging protocol: read full error traces, build a minimal reliable reproducer, trace data flow to the root cause, and test one minimal hypothesis at a time with a failing regression test and a 3-strike cap.
- `test-driven-development` (`.agents/skills/test-driven-development/SKILL.md`) — Guides feature implementation and behavioral changes through a strict RED-GREEN-REFACTOR loop: write a failing behavioral test first, verify it fails for the expected reason, implement minimal passing code, and refactor while green.
- `using-git-worktrees` (`.agents/skills/using-git-worktrees/SKILL.md`) — Creates, bootstraps, verifies, and safely cleans up isolated git worktrees outside cloud-synced folders for parallel agent tasks, risky refactors, or side-by-side branch reviews.
- `verification-harness` (`.agents/skills/verification-harness/SKILL.md`) — Enforces two-tier Generator-not-equal-Verifier discipline: deterministic runtime/UI/perf oracles, fresh-context adversarial verifier subagents, diff-quality auditing, and 3-strike self-healing before handoff.
- `vsm-bottleneck-audit` (`.agents/skills/vsm-bottleneck-audit/SKILL.md`) — Audits a software delivery workflow using Value Stream Management, all five DORA 2025 metrics including Deployment Rework Rate, the DORA AI Capabilities Model, and Theory-of-Constraints ROI gates.
