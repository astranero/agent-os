---
name: skill-creator
description: >-
  Guides authoring and validating focused, portable agent skills from scratch,
  enforcing strict YAML frontmatter, line and byte budgets, router
  descriptions with negative triggers, and 16-20 prompt trigger eval sets.
  Do not use for third-party security audits (use skill-security-audit).
---

<!-- Generated from .ai/workflows/skill-creator.md by tools/compile_providers.py. Do not edit by hand; edit .ai/ and re-run compile_providers.py. -->

# Skill Creator

Author focused, low-bloat progressive-disclosure skills that route accurately,
respect context budgets, and pass deterministic validation across harnesses.

## Step 1: Choose narrowest valid scope

Place a new skill at the narrowest valid scope so global context budgets stay
lean:
- **Canonical workflow (compiled into all repos/harnesses):**
  `.ai/workflows/<skill-name>.md`
- **Repository-specific skill:** `<repo>/.agents/skills/<skill-name>/SKILL.md`
- **Universal user baseline:** global harness skills or plugin directory

## Step 2: Enforce structure and budget contracts

```text
<skill-name>/
├── SKILL.md          # Required: concise workflow (< 250 lines, < 24 KB)
├── references/       # Optional: bulky tables or examples loaded on demand
└── scripts/          # Optional: deterministic helpers linked via relative paths
```

### Mandatory `SKILL.md` rules
- **Strict PyYAML frontmatter:**
  - `name`: lowercase kebab-case matching the folder (or workflow stem) verbatim.
  - `description`: use `description: >-` block scalar (prevents unquoted-colon
    YAML parse failures), written in **third person**, `200–350` chars
    (`<= 1024` hard limit), stating **what** it does, **when** to trigger, and
    an explicit **negative trigger** ("Do not use for X (use Y instead)").
- **Tight body budget:** Keep compiled `SKILL.md` `< 250` lines and `< 24 KB`
  (canonical `.ai/workflows/*.md` `<= 180` lines). Move bulky lookup tables into
  `references/<topic>.md` and reference them cleanly.
- **High signal only:** Omit generic advice the model already knows. Include
  concrete procedural steps, **Stop-and-Ask boundaries**, and a
  **Verification gate**.
- **Portable paths:** Never hardcode personal absolute paths, stale legacy
  directories, or unresolved environment variables.

## Step 3: Build a 16–20 prompt trigger evaluation set

Before finalizing a skill, draft a trigger evaluation matrix to verify routing
precision:
- **8–10 positive prompts:** 4–5 direct requests plus 4–5 realistic paraphrases
  that never mention the skill name.
- **8–10 negative prompts:** Near-miss asks that belong to sibling skills (e.g.
  `code-review` vs. `review-sweep`, `systematic-debugging` vs.
  `test-driven-development`) or need no skill at all.
- Tighten `description` whenever a negative prompt would plausibly
  false-trigger or a positive prompt lacks a clear routing cue.

## Stop-and-Ask boundaries

- Ask before promoting a domain-specific skill into a global user-wide skill
  directory or overwriting an existing skill.
- Ask before bundling executable scripts that require external packages,
  network access, or elevated filesystem access (audit with
  `skill-security-audit` first).

## Verification gate

Run deterministic validation after the final edit:
1. Parse frontmatter with `yaml.safe_load` and confirm `name == folder_name`,
   description length within bounds, and body under line and byte budgets.
2. Run `agent-os audit` (and `agent-os compile --check` if authored under
   `.ai/workflows/`) with exit code `0`.
3. If packaged inside an Antigravity plugin, run
   `agy plugin validate <plugin-dir> --strict` with zero warnings or errors.
