---
name: vsm-bottleneck-audit
description: >-
  Audits a software delivery workflow using Value Stream Management, all five
  DORA 2025 metrics including Deployment Rework Rate, the DORA AI
  Capabilities Model, and Theory-of-Constraints ROI gates. Do not use for
  single-PR code reviews or bug debugging (use code-review or systematic-
  debugging).
---

<!-- Generated from .ai/workflows/vsm-bottleneck-audit.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Value Stream Management & Bottleneck Audit

AI amplifies the surrounding engineering system: accelerating code generation
while review, testing, or release stays choked grows queues and spikes rework.
Ground workflow improvements in measured end-to-end flow data rather than
local typing speed.

## 1. Map the 7-stage Value Stream

Walk a representative card from intake to user feedback, separating active
**Process Time (PT)** from idle **Wait Time (WT)**:

1. Idea / Intake
2. Spec / Card Design
3. Implementation
4. Code Review
5. CI / Verification
6. Deploy / Release
7. Production / User Feedback

Compute **Flow Efficiency** = `Sum(PT) / (Sum(PT) + Sum(WT))` and identify the
single stage with the highest wait time and queue buildup as the **Current
System Constraint**.

## 2. Baseline all five DORA 2025 metrics

Never judge delivery health by raw LOC or "feels faster" impressions. Measure:

- **Throughput:** Change Lead Time, Deployment Frequency, Failed Deployment
  Recovery Time.
- **Instability:** Change Fail Rate and **Deployment Rework Rate** (% of
  deploys that are unplanned defect fixes or reverts).
- **Leading AI quality signals:** 14-day code churn, PR batch size (p50/p90
  LOC), review wait time, duplication rate, and user-outcome movement.

Tag any missing metric explicitly as `uninstrumented` — never invent numbers.

## 3. Score the 7 DORA AI Capabilities (0–2 rubric)

Rate each capability (`0 = absent`, `1 = ad-hoc`, `2 = systematic/enforced`):
1. Clear, communicated AI stance (auto-apply vs. human-gated vs. forbidden).
2. Healthy specs, schemas, and data ecosystems.
3. AI-accessible internal context (compiled `AGENTS.md`, skills, real commands).
4. Strong version control (branches, worktrees, atomic commits, fast rollback).
5. Working in small batches (`<= 300` net LOC soft / `<= 400` hard).
6. User-centric outcomes tied to validated user stories.
7. Quality internal platform (one-command local verify, runtime hooks, CI).

## 4. Apply the constraint and ROI gate

1. **Constraint test:** Reject or re-scope any intervention that only speeds up
   an upstream non-constraint instead of shrinking wait time or rework at the #1
   system constraint.
2. **Net ROI check:** Weigh onboarding dip, compute/token cost, and review/
   rework tax against conservative, realistic, and optimistic outcome bounds.

## Stop-and-Ask boundaries

- **Uninstrumented baselines:** Stop and confirm instrumentation priorities
  with the project manager before proposing paid tooling or process overhauls.
- **Paid tools or services:** Escalate per `constitution.md` Rule 13 before
  recommending any paid platform when existing or open-source tooling suffices.

## Verification gate

Emit a concise **1-Page Value Stream Diagnostic** containing:
1. 7-stage PT / WT / Flow Efficiency table.
2. 5-metric DORA baseline (with explicit `uninstrumented` gaps).
3. 7-capability scorecard highlighting every `0` foundation gap.
4. The #1 system constraint, single targeted intervention, what NOT to automate
   yet, and a 30-day metric contract with instability guardrails.
