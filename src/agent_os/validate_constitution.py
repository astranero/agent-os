#!/usr/bin/env python3
"""Validate the engineering constitution, workflows, templates, and role manifest.

Checks the `.ai/` control tree:

* every required principle file exists and declares a version and status;
* every role profile contains the required sections;
* the capability manifest only uses known capabilities, never grants a
  capability that no agent role may hold, and denies those explicitly;
* role profiles and manifest entries correspond one to one;
* when present, `.ai/workflows/*.md` playbooks satisfy frontmatter, length,
  and structural section requirements;
* when present, `.ai/templates/` contains all required canonical templates
  with expected headings.

Usage:
    python3 tools/validate_constitution.py [path/to/.ai]

Exit code 0 means valid; 1 means errors were printed; 2 means bad usage.
"""

import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from agent_os import _yaml_fast
from agent_os.paths import resolve_project_root

REQUIRED_PRINCIPLE_FILES = (
    "constitution.md",
    "engineering.md",
    "architecture.md",
    "security.md",
    "testing.md",
    "frontend.md",
)

REQUIRED_TEMPLATE_FILES = (
    "implementation-card.md",
    "pull-request.md",
    "user-story.md",
    "adr.md",
    "threat-model.md",
    "contract.md",
)

TEMPLATE_REQUIRED_SECTIONS: dict[str, tuple[str, ...]] = {
    "adr.md": (
        "Context",
        "Decision",
        "Alternatives considered",
        "Reuse and cost",
        "Consequences",
        "Reversibility",
    ),
    "threat-model.md": (
        "Scope and assets",
        "Trust boundaries and data flows",
        "Threats and mitigations",
        "Residual risks and waivers",
        "Review sign-off",
    ),
    "contract.md": (
        "Purpose",
        "Interface specification",
        "Error schema",
        "Compatibility and migration",
        "Verification and contract tests",
    ),
}

REQUIRED_WORKFLOW_SECTIONS = (
    "Stop-and-Ask boundaries",
    "Verification gate",
)

WORKFLOW_DESCRIPTION_MIN_CHARS = 200
WORKFLOW_DESCRIPTION_MAX_CHARS = 350
WORKFLOW_MAX_LINES = 180

REQUIRED_ROLE_SECTIONS = (
    "Mission",
    "Responsibilities",
    "Non-responsibilities",
    "Approved tools",
    "Forbidden actions",
    "Required inputs",
    "Required outputs",
    "Review checklist",
    "Escalation rules",
    "Evidence requirements",
)

REQUIRED_ROLE_FIELDS = ("profile", "can", "cannot", "escalates_to")

ALLOWED_STATUSES = ("proposed", "accepted", "superseded")

# These stay in code rather than in the manifest so that editing the manifest
# alone can never grant them. Merging, exceptions, and spending money are
# human decisions.
NEVER_GRANTABLE_CAPABILITIES = frozenset(
    {
        "merge_pull_request",
        "approve_own_pull_request",
        "modify_branch_protection",
        "disable_security_workflows",
        "suppress_security_finding",
        "downgrade_critical_finding",
        "commit_to_paid_service",
    }
)

HUMAN_ESCALATION_TARGET = "human"
MANIFEST_RELATIVE_PATH = Path("policies") / "role-permissions.yaml"
SEMANTIC_VERSION_PATTERN = re.compile(r"^\d+\.\d+\.\d+$")
WORKFLOW_NAME_PATTERN = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
FRONT_MATTER_PATTERN = re.compile(r"\A---\n(.*?)\n---\n", re.DOTALL)
SECTION_HEADING_PATTERN = re.compile(r"^##\s+(.+?)\s*$", re.MULTILINE)


def validate_control_tree(ai_root: Path | str) -> list[str]:
    """Return a list of human-readable errors; an empty list means valid."""
    root = Path(ai_root)
    errors: list[str] = []
    errors.extend(validate_principles(root / "principles"))
    errors.extend(validate_workflows(root / "workflows"))
    errors.extend(validate_templates(root / "templates"))

    manifest, manifest_errors = load_manifest(root / MANIFEST_RELATIVE_PATH)
    errors.extend(manifest_errors)
    if manifest is None:
        return errors

    errors.extend(validate_manifest(manifest, root))
    errors.extend(find_profiles_without_manifest_entry(manifest, root / "roles"))
    return errors


def validate_principles(principles_directory: Path) -> list[str]:
    """Verify every required principle file exists with valid version and status."""
    errors: list[str] = []
    for file_name in REQUIRED_PRINCIPLE_FILES:
        path = principles_directory / file_name
        if not path.is_file():
            errors.append(f"principles/{file_name} is missing")
            continue
        front_matter = read_front_matter(path)
        errors.extend(validate_version_and_status(file_name, front_matter))
    return errors


def _validate_workflow_front_matter(
    label: str, stem: str, fields: dict[str, Any]
) -> list[str]:
    """Validate workflow YAML frontmatter fields (`name`, `description`, version, status)."""
    errors = validate_version_and_status(label, fields)
    name = fields.get("name")
    if not isinstance(name, str) or not name.strip():
        errors.append(f"{label}: missing 'name'")
    elif not WORKFLOW_NAME_PATTERN.match(name):
        errors.append(f"{label}: name '{name}' must be lowercase kebab-case")
    elif name != stem:
        errors.append(f"{label}: name '{name}' must match filename stem '{stem}'")

    description = fields.get("description")
    if not isinstance(description, str) or not description.strip():
        errors.append(f"{label}: missing 'description'")
        return errors
    desc_len = len(" ".join(description.split()))
    if not (WORKFLOW_DESCRIPTION_MIN_CHARS <= desc_len <= WORKFLOW_DESCRIPTION_MAX_CHARS):
        errors.append(
            f"{label}: description length {desc_len} must be between "
            f"{WORKFLOW_DESCRIPTION_MIN_CHARS} and {WORKFLOW_DESCRIPTION_MAX_CHARS} characters"
        )
    return errors


def _validate_workflow_file(path: Path) -> list[str]:
    """Validate one canonical workflow playbook file under `.ai/workflows/`."""
    label = f"workflows/{path.name}"
    text = path.read_text(encoding="utf-8")
    front_matter = read_front_matter(path)
    errors = _validate_workflow_front_matter(label, path.stem, front_matter)

    line_count = len(text.splitlines())
    if line_count > WORKFLOW_MAX_LINES:
        errors.append(
            f"{label}: {line_count} lines exceeds maximum of {WORKFLOW_MAX_LINES}"
        )

    body = FRONT_MATTER_PATTERN.sub("", text, count=1).strip()
    if not body:
        errors.append(f"{label}: workflow body is empty")
        return errors

    present_sections = set(SECTION_HEADING_PATTERN.findall(body))
    for section in REQUIRED_WORKFLOW_SECTIONS:
        if section not in present_sections:
            errors.append(f"{label}: missing required section '{section}'")
    return errors


def validate_workflows(workflows_directory: Path) -> list[str]:
    """Validate canonical workflow playbooks when `.ai/workflows/` exists."""
    if not workflows_directory.is_dir():
        return []
    workflow_files = sorted(workflows_directory.glob("*.md"))
    if not workflow_files:
        return ["workflows/: directory contains no workflow playbooks"]
    errors: list[str] = []
    for path in workflow_files:
        errors.extend(_validate_workflow_file(path))
    return errors


def validate_templates(templates_directory: Path) -> list[str]:
    """Validate required canonical templates and headings when `.ai/templates/` exists."""
    if not templates_directory.is_dir():
        return []
    errors: list[str] = []
    for file_name in REQUIRED_TEMPLATE_FILES:
        path = templates_directory / file_name
        if not path.is_file():
            errors.append(f"templates/{file_name} is missing")
            continue
        text = path.read_text(encoding="utf-8").strip()
        if not text:
            errors.append(f"templates/{file_name} is empty")
            continue
        present_sections = set(SECTION_HEADING_PATTERN.findall(text))
        for section in TEMPLATE_REQUIRED_SECTIONS.get(file_name, ()):
            if section not in present_sections:
                errors.append(
                    f"templates/{file_name}: missing required section '{section}'"
                )
    return errors


def validate_version_and_status(label: str, fields: dict[str, Any]) -> list[str]:
    """Validate semantic `version` and allowed `status` fields."""
    errors: list[str] = []
    version = fields.get("version")
    status = fields.get("status")
    if version is None:
        errors.append(f"{label}: missing 'version'")
    elif not SEMANTIC_VERSION_PATTERN.match(str(version)):
        errors.append(f"{label}: version '{version}' is not MAJOR.MINOR.PATCH")
    if status is None:
        errors.append(f"{label}: missing 'status'")
    elif status not in ALLOWED_STATUSES:
        errors.append(
            f"{label}: status '{status}' is not one of {', '.join(ALLOWED_STATUSES)}"
        )
    return errors


def read_front_matter(path: Path) -> dict[str, Any]:
    """Read YAML front matter from a Markdown file; return `{}` when absent."""
    match = FRONT_MATTER_PATTERN.match(path.read_text(encoding="utf-8"))
    if not match:
        return {}
    parsed = _yaml_fast.load_single(match.group(1))
    return parsed if isinstance(parsed, dict) else {}


def load_manifest(
    manifest_path: Path,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Load and parse `policies/role-permissions.yaml` safely."""
    if not manifest_path.is_file():
        return None, [f"{MANIFEST_RELATIVE_PATH} is missing"]
    try:
        manifest = _yaml_fast.load_single(manifest_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as parse_error:
        return None, [f"{MANIFEST_RELATIVE_PATH}: cannot parse YAML: {parse_error}"]
    if not isinstance(manifest, dict):
        return None, [f"{MANIFEST_RELATIVE_PATH}: top level must be a mapping"]
    return manifest, []


def validate_manifest(manifest: dict[str, Any], ai_root: Path) -> list[str]:
    """Validate top-level capability definitions and every declared role."""
    label = str(MANIFEST_RELATIVE_PATH)
    errors = validate_version_and_status(label, manifest)

    capabilities = manifest.get("capabilities")
    roles = manifest.get("roles")
    if not isinstance(capabilities, dict) or not capabilities:
        errors.append(f"{label}: 'capabilities' must be a non-empty mapping")
        capabilities = {}
    if not isinstance(roles, dict) or not roles:
        errors.append(f"{label}: 'roles' must be a non-empty mapping")
        return errors

    missing_never_grantable = NEVER_GRANTABLE_CAPABILITIES - set(capabilities)
    for capability in sorted(missing_never_grantable):
        errors.append(
            f"{label}: never-grantable capability '{capability}' must be defined "
            "in 'capabilities' so roles can deny it"
        )

    known_capabilities = set(capabilities)
    escalation_targets = set(roles) | {HUMAN_ESCALATION_TARGET}
    for role_name, role in roles.items():
        errors.extend(
            validate_role(
                role_name, role, known_capabilities, escalation_targets, ai_root
            )
        )
    return errors


def _validate_role_capabilities(
    prefix: str, role: dict[str, Any], known_capabilities: set[str]
) -> list[str]:
    """Verify granted/denied capabilities are known, disjoint, and deny never-grantables."""
    granted = set(role.get("can") or [])
    denied = set(role.get("cannot") or [])
    errors = [
        f"{prefix}: unknown capability '{capability}'"
        for capability in sorted((granted | denied) - known_capabilities)
    ]
    errors.extend(
        f"{prefix}: '{capability}' is in both can and cannot"
        for capability in sorted(granted & denied)
    )
    errors.extend(
        f"{prefix}: must never be granted '{capability}'"
        for capability in sorted(granted & NEVER_GRANTABLE_CAPABILITIES)
    )
    errors.extend(
        f"{prefix}: must explicitly deny '{capability}'"
        for capability in sorted(NEVER_GRANTABLE_CAPABILITIES - denied - granted)
    )
    return errors


def _validate_role_escalations(
    prefix: str, role: dict[str, Any], escalation_targets: set[str]
) -> list[str]:
    """Verify every escalation target is a known role or human."""
    return [
        f"{prefix}: escalates to unknown role '{target}'"
        for target in (role.get("escalates_to") or [])
        if target not in escalation_targets
    ]


def validate_role(
    role_name: str,
    role: Any,
    known_capabilities: set[str],
    escalation_targets: set[str],
    ai_root: Path,
) -> list[str]:
    """Validate one role entry's fields, capabilities, escalations, and profile."""
    prefix = f"role '{role_name}'"
    if not isinstance(role, dict):
        return [f"{prefix}: must be a mapping"]

    errors = [
        f"{prefix}: missing field '{field}'"
        for field in REQUIRED_ROLE_FIELDS
        if field not in role
    ]
    errors.extend(_validate_role_capabilities(prefix, role, known_capabilities))
    errors.extend(_validate_role_escalations(prefix, role, escalation_targets))

    profile = role.get("profile")
    if profile:
        errors.extend(validate_role_profile(prefix, ai_root / profile))
    return errors


def validate_role_profile(prefix: str, profile_path: Path) -> list[str]:
    """Validate that a role Markdown profile exists, has required sections, and frontmatter."""
    if not profile_path.is_file():
        return [f"{prefix}: profile file not found: {profile_path.name}"]
    text = profile_path.read_text(encoding="utf-8")
    present_sections = set(SECTION_HEADING_PATTERN.findall(text))
    errors = [
        f"{prefix}: {profile_path.name} missing section '{section}'"
        for section in REQUIRED_ROLE_SECTIONS
        if section not in present_sections
    ]
    errors.extend(
        validate_version_and_status(profile_path.name, read_front_matter(profile_path))
    )
    return errors


def find_profiles_without_manifest_entry(
    manifest: dict[str, Any], roles_directory: Path
) -> list[str]:
    """Return errors for any role profile Markdown file not referenced in the manifest."""
    if not roles_directory.is_dir():
        return ["roles/ directory is missing"]
    referenced = {
        Path(role.get("profile", "")).name
        for role in (manifest.get("roles") or {}).values()
        if isinstance(role, dict)
    }
    return [
        f"roles/{path.name} has no entry in role-permissions.yaml"
        for path in sorted(roles_directory.glob("*.md"))
        if path.name not in referenced
    ]


def main(arguments: Sequence[str]) -> int:
    """CLI entrypoint for validating the `.ai/` control tree."""
    if len(arguments) > 1:
        print(__doc__, file=sys.stderr)
        return 2
    ai_root = Path(arguments[0]) if arguments else (resolve_project_root() / ".ai")
    errors = validate_control_tree(ai_root)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        print(f"\n{len(errors)} error(s) in {ai_root}")
        return 1
    print(f"OK: constitution and role capabilities are valid ({ai_root})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
