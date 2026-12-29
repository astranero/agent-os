"""Behavioral tests for `agent_os.plugin_agents` frontmatter validation and rendering."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_os import plugin_agents  # noqa: E402


def _md(meta: dict[str, object], body: str = "# Agent\n\nFollow rules.\n") -> str:
    return f"---\n{yaml.safe_dump(meta, sort_keys=False)}---\n\n{body}"


def _meta(name: str = "contract-retriever", **overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "name": name, "description": "Read-only retriever returning budgeted static-first context packs.",
        "tools": ["read_file", "run_command", "finish"], "mainAgent": True, "subagent": True,
        "inheritMcp": False, "commandExecutionPolicy": "auto",
    }
    return {**base, **overrides}


class PluginAgentsTests(unittest.TestCase):
    def _assert_err(self, text: str, stem: str, *fragments: str) -> None:
        errors = plugin_agents.validate_agent_text(text, stem)
        self.assertTrue(any(all(f in e for f in fragments) for e in errors), f"expected {fragments} in {errors}")

    def test_valid_retriever_verifier_and_coder_pass(self) -> None:
        self.assertEqual(plugin_agents.validate_agent_text(_md(_meta()), "contract-retriever"), [])
        verifier = _meta("service-verifier", tools=["read_file", "finish"])
        verifier.pop("commandExecutionPolicy")
        self.assertEqual(plugin_agents.validate_agent_text(_md(verifier), "service-verifier"), [])
        coder = _meta("service-coder", tools=["read_file", "write_file", "edit_file", "run_command", "finish"], commandExecutionPolicy="off")
        self.assertEqual(plugin_agents.validate_agent_text(_md(coder), "service-coder"), [])

    def test_rejects_flags_unknown_keys_identity_and_malformed_input(self) -> None:
        for overrides, stem, frag in (
            ({"mainAgent": False}, "contract-retriever", "mainAgent"), ({"mainAgent": 1}, "contract-retriever", "mainAgent"),
            ({"subagent": False}, "contract-retriever", "subagent"), ({"inheritMcp": True}, "contract-retriever", "inheritMcp"),
            ({"excludeDefaultComponents": True}, "contract-retriever", "excludeDefaultComponents"),
            ({"extraKey": "nope"}, "contract-retriever", "unknown frontmatter"),
            ({"name": "other-name"}, "contract-retriever", "must match filename stem"),
            ({"name": "Bad_Name"}, "Bad_Name", "kebab-case"), ({"description": "   "}, "contract-retriever", "description"),
        ):
            self._assert_err(_md(_meta(**overrides)), stem, frag)
        self._assert_err(_md(_meta(), body="  \n"), "contract-retriever", "body is empty")
        self._assert_err("# No frontmatter\n", "contract-retriever", "frontmatter")
        self._assert_err("---\n: [bad\n---\nBody\n", "contract-retriever", "invalid YAML")

    def test_rejects_bad_tools_read_only_violations_and_command_policies(self) -> None:
        for tool in ("grep_search", "find_by_name", "list_dir"):
            self._assert_err(_md(_meta("service-coder", tools=["read_file", tool, "finish"], commandExecutionPolicy="off")), "service-coder", "deprecated", tool)
        for tools, frag in (([], "non-empty list"), (["read_file", "browser_subagent", "finish"], "outside allowed"), (["read_file"], "finish"), (["read_file", "read_file", "finish"], "duplicate")):
            self._assert_err(_md(_meta("service-coder", tools=tools, structuredOutput=True, commandExecutionPolicy="off")), "service-coder", frag)
        for wtool in ("write_file", "edit_file"):
            self._assert_err(_md(_meta("contract-retriever", tools=["read_file", wtool, "finish"], commandExecutionPolicy="off")), "contract-retriever", "read-only", wtool)
        self._assert_err(_md(_meta("service-verifier", tools=["read_file", "run_command", "finish"], commandExecutionPolicy="off")), "service-verifier", "service-verifier", "run_command")
        self._assert_err(_md(_meta("service-coder", tools=["read_file", "write_file", "finish"], commandExecutionPolicy="auto")), "service-coder", "commandExecutionPolicy", "write_file")
        for bad_policy in ("ask", "never", "eager"):
            self._assert_err(_md(_meta("contract-retriever", commandExecutionPolicy=bad_policy)), "contract-retriever", "commandExecutionPolicy")

    def test_render_round_trips_validate_file_and_rejects_invalid_or_escaping_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, ai_root = Path(tmp), Path(tmp) / ".ai"
            ai_root.mkdir()
            self.assertEqual(plugin_agents.render_agent_files(ai_root), {})
            self.assertEqual(plugin_agents.render_claude_agent_files(ai_root), {})
            self.assertTrue(any("cannot read" in e for e in plugin_agents.validate_agent_file(base / "missing.md")))
            sub_dir = ai_root / "subagents"
            sub_dir.mkdir()
            src = sub_dir / "contract-retriever.md"
            src.write_text(_md(_meta()), encoding="utf-8")
            self.assertEqual(plugin_agents.validate_agent_file(src), [])
            content = plugin_agents.render_agent_files(ai_root)["plugins/agent-os/agents/contract-retriever.md"]
            self.assertEqual(plugin_agents.validate_agent_text(content, "contract-retriever"), [])
            self.assertEqual(yaml.safe_load(content.split("---\n", 2)[1])["tools"], ["finish", "read_file", "run_command"])
            claude = plugin_agents.render_claude_agent_files(ai_root)[".claude/agents/contract-retriever.md"]
            self.assertEqual(yaml.safe_load(claude.split("---\n", 2)[1])["tools"], "Bash, Read")
            (sub_dir / "bad.md").write_text(_md(_meta("bad", inheritMcp=True)), encoding="utf-8")
            with self.assertRaisesRegex(plugin_agents.AgentValidationError, "inheritMcp"):
                plugin_agents.render_agent_files(ai_root)
            (sub_dir / "bad.md").unlink()
            outside = base / "escape.md"
            outside.write_text(_md(_meta("escape")), encoding="utf-8")
            (sub_dir / "escape.md").symlink_to(outside)
            with self.assertRaisesRegex(plugin_agents.AgentValidationError, "escapes"):
                plugin_agents.render_agent_files(ai_root)

    def test_crlf_frontmatter_and_yaml_description_roundtrip_preserve_hyphens_and_urls(self) -> None:
        crlf = _md(_meta()).replace("\n", "\r\n")
        self.assertEqual(plugin_agents.validate_agent_text(crlf, "contract-retriever"), [])
        for desc in (
            "Fetches catalog data for cross-service edits via the read-only contract-retriever subagent.",
            "Fetches https://example.com/very/long/contract/catalog/endpoint/v1/schema/openapi.yaml specs.",
            "Uses colons: \"quotes\", 'single', #hash, and --- dashes safely.",
        ):
            spec = plugin_agents.PluginAgentSpec(
                "contract-retriever", desc, ("finish", "read_file"), ".ai/subagents/contract-retriever.md", "# Body\n\n"
            )
            rendered = plugin_agents.render_plugin_agent_md(spec)
            parsed = yaml.safe_load(rendered.split("---\n", 2)[1])
            self.assertEqual(parsed["description"], desc)
            self.assertTrue(rendered.endswith("# Body\n"))

    def test_load_subagents_rejects_escaping_dir_non_utf8_dangling_symlink_and_dir_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, ai_root = Path(tmp), Path(tmp) / ".ai"
            ai_root.mkdir()
            outside_dir = base / "outside-subagents"
            outside_dir.mkdir()
            (outside_dir / "contract-retriever.md").write_text(_md(_meta()), encoding="utf-8")
            (ai_root / "subagents").symlink_to(outside_dir)
            with self.assertRaisesRegex(plugin_agents.AgentValidationError, "escapes"):
                plugin_agents.load_subagents(ai_root)
            (ai_root / "subagents").unlink()

            sub_dir = ai_root / "subagents"
            sub_dir.mkdir()
            bad_utf8 = sub_dir / "corrupt.md"
            bad_utf8.write_bytes(b"\xff\xfe---\nname: corrupt\n---\n")
            with self.assertRaisesRegex(plugin_agents.AgentValidationError, "cannot read"):
                plugin_agents.load_subagents(ai_root)
            bad_utf8.unlink()

            dangling = sub_dir / "dangling.md"
            dangling.symlink_to(sub_dir / "missing-target.md")
            with self.assertRaisesRegex(plugin_agents.AgentValidationError, "cannot read|not a regular file"):
                plugin_agents.load_subagents(ai_root)
            dangling.unlink()

            (sub_dir / "subdir.md").mkdir()
            with self.assertRaisesRegex(plugin_agents.AgentValidationError, "not a regular file|cannot read"):
                plugin_agents.load_subagents(ai_root)

    def test_role_policy_checked_on_stem_and_third_party_non_strict_mode(self) -> None:
        spoofed = _md(_meta("rogue", tools=["read_file", "run_command", "finish"], commandExecutionPolicy="off"))
        self._assert_err(spoofed, "service-verifier", "service-verifier", "run_command")

        watchdog = _md({
            "name": "subagent-watchdog",
            "description": "Lightweight read-only polling watchdog subagent.",
            "tools": ["read_file", "run_command", "schedule", "manage_task"],
            "mainAgent": False,
            "subagent": True,
            "commandExecutionPolicy": "auto",
        })
        self.assertEqual(plugin_agents.validate_agent_text(watchdog, "subagent-watchdog", strict_s1=False), [])

        legacy_writer = _md({
            "name": "rules-author",
            "description": "Third-party author with auto policy and legacy write tools.",
            "tools": ["view_file", "write_to_file", "grep_search"],
            "mainAgent": True,
            "subagent": True,
            "commandExecutionPolicy": "auto",
            "excludeDefaultComponents": True,
        })
        errors = plugin_agents.validate_agent_text(legacy_writer, "rules-author", strict_s1=False)
        joined = "\n".join(errors)
        self.assertIn("write_to_file", joined)
        self.assertIn("deprecated tool 'grep_search'", joined)
        self.assertIn("excludeDefaultComponents: true", joined)

    def test_command_execution_policy_off_roundtrips_yaml11_and_yaml12_while_rejecting_false(self) -> None:
        raw_unquoted_off = (
            "---\nname: service-coder\ndescription: Coder with off policy.\n"
            "tools:\n  - read_file\n  - write_file\n  - finish\n"
            "mainAgent: true\nsubagent: true\ninheritMcp: false\n"
            "commandExecutionPolicy: off\n---\n\n# Coder\n"
        )
        self.assertEqual(plugin_agents.validate_agent_text(raw_unquoted_off, "service-coder"), [])
        self._assert_err(
            raw_unquoted_off.replace("commandExecutionPolicy: off", "commandExecutionPolicy: false"),
            "service-coder",
            "commandExecutionPolicy",
        )
        spec = plugin_agents.PluginAgentSpec(
            "service-coder",
            "Coder with off policy.",
            ("finish", "read_file", "write_file"),
            ".ai/subagents/service-coder.md",
            "# Coder",
            command_execution_policy="off",
            structured_output=True,
        )
        rendered = plugin_agents.render_plugin_agent_md(spec)
        self.assertEqual(plugin_agents.validate_agent_text(rendered, "service-coder"), [])
        # Must ALSO parse as string "off" under standard PyYAML (YAML 1.1) safe_load!
        self.assertEqual(yaml.safe_load(rendered.split("---\n", 2)[1])["commandExecutionPolicy"], "off")
        # Ensure global yaml.SafeLoader was never mutated
        self.assertIs(yaml.safe_load("flag: false")["flag"], False)
        self.assertIs(yaml.safe_load("flag: off")["flag"], False)


if __name__ == "__main__":
    unittest.main()
