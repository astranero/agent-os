---
version: 0.3.0
status: accepted
owner: security-reviewer
---

# Security principles

## Layered detection, human escalation

- No single scanner and no language model is the only security control.
  Every pull request runs independent tools: secret scanning, dependency
  scanning, static analysis (CodeQL and Semgrep), agent-surface security
  auditing, and container or infrastructure scanning where relevant.
- Tools are expected to miss things. High-risk changes, such as
  authentication, authorization, cryptography, payment, personal data, and
  file handling, always get a human security review in addition to scans.

## Severity policy

| Severity | Effect on merge | Who can waive |
|---|---|---|
| Critical | Blocked; human escalation immediately | Nobody; must be fixed |
| High | Blocked until fixed or waived | Named human approver, with expiry |
| Medium | Reviewer decision required | Reviewer, with recorded reason |
| Low | Tracked; optional fix | Not required |
| Informational | Recorded; not blocking | Not required |

- A finding is never suppressed, dismissed, or downgraded without a recorded
  authorization that names the approver, the reason, and an expiry date.
- No agent may disable, skip, or weaken a security workflow.

## Secure defaults

- Deny by default. Every endpoint and action has an explicit authorization
  rule and a test for the unauthorized case.
- Validate and encode all external input and output at trust boundaries.
- Use parameterized queries, list-form `subprocess` calls (never `shell=True`
  with untrusted input), safe deserialization (`yaml.safe_load`), and strict
  path-traversal validation.
- Secrets live in a secret manager or CI secrets, never in code, logs,
  fixtures, screenshots, or review packets.
- Use well-reviewed libraries for cryptography, sessions, and parsing.
- Agents run with least privilege: scoped tokens, no production credentials,
  sandboxed execution, and network egress limited to what the card needs.

## Agentic security (OWASP ASI01–ASI10)

Coding agents, skills, hooks, and MCP servers expand the attack surface and
must be governed as executable code:

- **Prompt injection and Trojan Source (ASI01, ASI04):** Scan `AGENTS.md`,
  `CLAUDE.md`, `.ai/`, `.agents/`, `.cursor/`, `.github/agents/`, and `.mcp.json`
  for hidden bidirectional/zero-width Unicode characters, instruction-hijacking
  directives, and stealth override blocks.
- **Tool and runtime safety gates (ASI02, ASI05):** Enforce `PreToolUse` hooks
  that parse pipelines and subshells to hard-block destructive git commands
  (`git push --force`, `git reset --hard`, `git clean -fd`), destructive SQL
  (`DROP`, `TRUNCATE`), pipe-to-shell execution (`curl | sh`), live secret
  leaks, and `NEVER_GRANTABLE` GitHub actions.
- **Skill, plugin, and MCP supply chain (ASI04, ASI08):** Audit every third-party
  skill, hook, or MCP server statically before enabling it (`skill-security-audit`),
  rejecting exfiltration combos (sensitive local files paired with outbound
  network sinks), unpinned package runners (`npx -y`, `uvx`), and browser
  profile-attachment flags (`--autoConnect`) that expose authenticated personal
  sessions instead of isolated test profiles.
- **Privilege and blast-radius bounds (ASI03, ASI06, ASI10):** Enforce role
  boundaries from `.ai/policies/role-permissions.yaml`, isolate parallel work
  in dedicated branches or worktrees, and cap automated retries at 3 attempts.

## Threat models

- A story that adds or changes a trust boundary includes a threat model in
  `.ai/quality/threat-models/` using `.ai/templates/threat-model.md` before it
  becomes Ready.
- Every identified threat maps to a mitigation and to a test or a scanner
  rule that would detect regression.

## Supply chain

- New dependencies require a licence check, slopsquatting/age verification,
  and a vulnerability check.
- Pin direct dependencies and commit lockfiles; pin CI actions to full commit
  SHAs.
- Dependency updates are separate, small pull requests with their own
  scan results.
