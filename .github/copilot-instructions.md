<!-- Generated from .ai/principles/constitution.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# GitHub Copilot Repository Instructions

Canonical rules live in `.ai/` (never hand-edit compiled files under `.agents/`, `.cursor/rules/`, or `.github/agents/`).

## Core engineering rules

- Small, independently reviewable changes
- No unrequested scope expansion
- Contracts before implementation
- Tests before implementation
- Observable behavior over implementation details
- Explicit error handling
- Secure defaults
- Accessibility by default
- Backward compatibility
- Reversible decisions where possible
- Human approval for irreversible decisions
- Evidence before completion
- Reuse first, pay last
- Generator ≠ Verifier
- Bounded self-healing (3-strike cap)
- Active runtime enforcement
- Contract-first services
- Context budgets

## Required local verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 tools/verify_harness.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 tools/validate_constitution.py
PYTHONDONTWRITEBYTECODE=1 python3 tools/generate_github_templates.py --check
PYTHONDONTWRITEBYTECODE=1 python3 tools/compile_providers.py --check
PYTHONDONTWRITEBYTECODE=1 python3 tools/validate_repository_rules.py
PYTHONDONTWRITEBYTECODE=1 python3 tools/audit_agent_surface.py
```

## Available roles and workflow playbooks

- **Roles:** project-manager, architect, backend-developer, frontend-developer, test-engineer, reviewer, security-reviewer, service-coder, service-verifier, contract-retriever (see `.github/agents/<role>.md`)
- **Workflows:** code-review, contract-retrieval, documentation-and-adrs, harness-hardening, review-sweep, service-build, service-contracts, service-decomposition, skill-creator, skill-security-audit, small-batch-delivery, systematic-debugging, test-driven-development, using-git-worktrees, verification-harness, vsm-bottleneck-audit (see `.agents/skills/<name>/SKILL.md`)
