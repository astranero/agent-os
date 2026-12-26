# Threat model — <feature, service, or trust boundary>

<!--
Canonical Threat Model template.
Save feature threat models under `.ai/quality/threat-models/<slug>.md` before
the card moves to Ready whenever a trust boundary is added or modified.
-->

- Card / Story: <CARD-ID or link>
- Owner: <security-reviewer or architect>
- Date: <YYYY-MM-DD>

## Scope and assets

<Components, credentials, user data, and invariants protected by this change.>

## Trust boundaries and data flows

<Entry points, callers, privileges, external services, agent/MCP tool
surfaces, and where untrusted input crosses into trusted execution.>

## Threats and mitigations

<!-- Map STRIDE and OWASP ASI01–ASI10 threats to concrete mitigations and tests. -->

| Threat ID | Category (STRIDE / OWASP ASI) | Threat scenario | Impact | Mitigation | Verification test or scanner |
|---|---|---|---|---|---|
| T-01 | <e.g. Spoofing / ASI01> | <how an attacker abuses the boundary> | <impact> | <control implemented> | <test name or CI scanner> |

## Residual risks and waivers

<Unmitigated risks, compensating controls, or human-approved waivers naming
the approver, reason, and expiry date (or "None").>

## Review sign-off

- Security reviewer: <name or handle>
- Human approver (for High/Critical waivers only): <name or "Not required">
