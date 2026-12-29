"""Behavioral tests for `agent_os.service_catalog` (slice A2)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

try:  # jsonschema is a dev-only dependency; the runtime validator is hand-coded.
    import jsonschema
except ImportError:  # pragma: no cover - reported via skip reason
    jsonschema = None

SCHEMA_PATH = PROJECT_ROOT / ".ai" / "policies" / "service-catalog.schema.json"


class SchemaCrossCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_schema_is_valid_draft_2020_12(self) -> None:
        if jsonschema is None:
            raise unittest.SkipTest("jsonschema not installed: schema cross-check UNVERIFIED")
        validator_cls = jsonschema.validators.validator_for(self.schema)
        validator_cls.check_schema(self.schema)
        self.assertEqual(self.schema["properties"]["apiVersion"]["const"], "backstage.io/v1alpha1")
        self.assertEqual(
            tuple(self.schema["properties"]["kind"]["enum"]),
            ("Domain", "System", "Component", "API", "Location"),
        )


if __name__ == "__main__":
    unittest.main()
