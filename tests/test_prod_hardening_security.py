"""Regression tests for v0.5.0 production security hardening (#3, #4, #9, #13, #14, #15, #16)."""

from __future__ import annotations

import io
import os
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from agent_os import (  # noqa: E402
    coordinator,
    hook_policy,
    jittest_gate,
    merge_queue,
    parallel_scheduler,
    repo_guard_bridge,
    repo_guard_gates,
    service_build_gates,
    service_build_prep,
    service_build_runner,
    service_integrate,
    telemetry,
    verify_diff_audit,
)


def _init_git_repo(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
    for cmd in (
        ["git", "init", "-q", "-b", "main"],
        ["git", "config", "user.email", "sec@example.com"],
        ["git", "config", "user.name", "Sec Test"],
        ["git", "add", "."],
        ["git", "commit", "-q", "-m", "init"],
    ):
        subprocess.run(cmd, cwd=str(root), check=True)


class SecurityHardeningTests(unittest.TestCase):
    def test_cwe22_cwe78_service_name_traversal_and_injection_blocked(self) -> None:
        for bad_svc in ("../../outside", "../escape", "svc; touch /tmp/pwn", "svc name", "svc\nline", "a/b", "a\\b"):
            with self.subTest(bad_svc=bad_svc):
                card_md = f"---\ncard_id: C-1\nservice: {bad_svc!r}\n---\n# C-1 — Test\n"
                with self.assertRaises(parallel_scheduler.SchedulerError):
                    parallel_scheduler.parse_card_metadata(card_md)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            outside = base / "outside"
            (repo / "services" / "billing" / "tests").mkdir(parents=True)
            outside.mkdir(parents=True)

            with self.assertRaises(ValueError):
                service_build_gates.append_progress_note(repo, "../../outside", "C-1", "pwned")
            self.assertFalse((outside / "PROGRESS.md").exists())

            with self.assertRaises(ValueError):
                service_build_gates._list_service_files(repo, "../../outside")
            with self.assertRaises(ValueError):
                service_build_prep.progress_tail(repo, "../../outside")
            with self.assertRaises(ValueError):
                service_build_prep.read_service_files_snapshot(repo, "../../outside", "HEAD")

            ctx_bad = service_build_gates.GateContext(
                worktree=repo, card_id="C-1", service="billing; echo pwn", attempt=1, base_ref="HEAD", log_dir=base / "logs",
            )
            with self.assertRaises(ValueError):
                service_build_gates._default_test_commands(ctx_bad)

            # Symlink escape inside services/ must also be rejected
            (repo / "services" / "evil").symlink_to(outside)
            with self.assertRaises(ValueError):
                service_build_gates.append_progress_note(repo, "evil", "C-1", "escape")
            self.assertFalse((outside / "PROGRESS.md").exists())

            # Valid service uses shlex-quoted sys.executable instead of hardcoded python3
            ctx_ok = service_build_gates.GateContext(
                worktree=repo, card_id="C-1", service="billing", attempt=1, base_ref="HEAD", log_dir=base / "logs",
            )
            cmds = service_build_gates._default_test_commands(ctx_ok)
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0], f"{shlex.quote(sys.executable)} -m unittest discover -s services/billing/tests")

    def test_cwe88_git_and_cli_option_injection_blocked_everywhere(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            _init_git_repo(repo)
            marker = base / "pwned.txt"
            evil_ref = f"--output={marker}"

            for bad in (evil_ref, "-x", "HEAD main", "HEAD\n--output=x", "HEAD\r", "HEAD\x00", ""):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        repo_guard_gates.validate_diff_base(bad)

            with self.assertRaises(ValueError):
                verify_diff_audit.audit_git_diff(repo, diff_base=evil_ref)
            with self.assertRaises(ValueError):
                jittest_gate.run_jittest_gate(repo, diff_range=evil_ref)
            with self.assertRaises(ValueError):
                jittest_gate._git_diff_py_files(repo, evil_ref)
            with self.assertRaises(ValueError):
                jittest_gate._git_changed_lines(repo, "app.py", diff_range=evil_ref)
            with self.assertRaises(ValueError):
                service_build_prep.git_diff_with_untracked(repo, evil_ref)
            with self.assertRaises(ValueError):
                service_build_prep.read_service_files_snapshot(repo, "billing", evil_ref)
            with self.assertRaises(ValueError):
                service_build_prep._batch_git_show(repo, "HEAD", ["a.py\nHEAD:b.py"])
            with self.assertRaises(ValueError):
                coordinator.create_worktree(repo, "card/c1", base_ref=evil_ref, worktree_base=base / "wts")
            with self.assertRaises(ValueError):
                merge_queue.MergeQueue(repo, base_branch=evil_ref)
            with self.assertRaises(ValueError):
                merge_queue.merge_completed_worktree(repo, repo, card_id="C-1", base_branch=evil_ref)
            with self.assertRaises(ValueError):
                repo_guard_bridge.run_repo_guard_check(repo, diff_range=evil_ref)
            self.assertFalse(marker.exists())

    def test_cwe22_transcript_path_and_conversation_id_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            conv_dir = base / "conversations"
            conv_dir.mkdir()
            secret_file = base / "secret.jsonl"
            secret_file.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")

            # Outside transcript_path must be rejected
            resp_tp = service_build_runner.RunnerResponse(ok=True, returncode=0, transcript_path=str(secret_file))
            self.assertIsNone(service_build_runner._resolve_transcript_candidate(resp_tp, conv_dir))

            # Malicious conversation_id traversal must be rejected
            for bad_cid in ("../outside", "../../etc/passwd", "a/b", "a\\b", ".hidden", "id with space", "bad\nid"):
                with self.subTest(bad_cid=bad_cid):
                    resp_cid = service_build_runner.RunnerResponse(ok=True, returncode=0, conversation_id=bad_cid)
                    self.assertIsNone(service_build_runner._resolve_transcript_candidate(resp_cid, conv_dir))

            # Symlink escaping conversations_dir must be rejected
            esc_dir = conv_dir / "legit-id"
            esc_dir.mkdir()
            (esc_dir / "transcript_full.jsonl").symlink_to(secret_file)
            resp_sym = service_build_runner.RunnerResponse(ok=True, returncode=0, conversation_id="legit-id")
            self.assertIsNone(service_build_runner._resolve_transcript_candidate(resp_sym, conv_dir))

            # Legitimate transcript inside conversations_dir still resolves
            ok_file = conv_dir / "good-id-1" / "transcript_full.jsonl"
            ok_file.parent.mkdir()
            ok_file.write_text("{}\n", encoding="utf-8")
            resp_ok = service_build_runner.RunnerResponse(ok=True, returncode=0, conversation_id="good-id-1")
            self.assertEqual(service_build_runner._resolve_transcript_candidate(resp_ok, conv_dir), ok_file.resolve())
            resp_ok_tp = service_build_runner.RunnerResponse(ok=True, returncode=0, transcript_path=str(ok_file))
            self.assertEqual(service_build_runner._resolve_transcript_candidate(resp_ok_tp, conv_dir), ok_file.resolve())

    def test_cwe377_private_tmp_dirs_enforce_uid_mode_and_reject_symlinks(self) -> None:
        from agent_os import _telemetry_index

        with tempfile.TemporaryDirectory() as tmp:
            fake_tmp = Path(tmp)
            target = fake_tmp / "attacker"
            target.mkdir()
            uid = getattr(os, "getuid", lambda: "user")()

            # Normal hook session state path uses per-uid 0o700 dir
            with mock.patch("tempfile.gettempdir", return_value=str(fake_tmp)):
                st_path = hook_policy.session_state_path({"session_id": "s1"}, fake_tmp)
                self.assertEqual(st_path.parent.name, f"agent-os-hooks-{uid}")
                self.assertEqual(stat.S_IMODE(st_path.parent.lstat().st_mode), 0o700)

            # Symlinked hook dir is rejected
            fake_tmp2 = fake_tmp / "t2"
            fake_tmp2.mkdir()
            (fake_tmp2 / f"agent-os-hooks-{uid}").symlink_to(target)
            with mock.patch("tempfile.gettempdir", return_value=str(fake_tmp2)):
                with self.assertRaises(PermissionError):
                    hook_policy.session_state_path({"session_id": "s1"}, fake_tmp2)

            # Symlinked telemetry index fallback dir is rejected
            fake_tmp3 = fake_tmp / "t3"
            fake_tmp3.mkdir()
            (fake_tmp3 / f"agent-os-tel-index-{uid}").symlink_to(target)
            with (
                mock.patch("tempfile.gettempdir", return_value=str(fake_tmp3)),
                mock.patch.dict(os.environ, {"AGENT_OS_CACHE_DIR": str(fake_tmp3 / "blocked")}, clear=False),
                mock.patch.object(Path, "mkdir", side_effect=OSError("ro")),
            ):
                with self.assertRaises(PermissionError):
                    _telemetry_index._index_root()

    def test_telemetry_fail_redacts_secrets_and_validates_file_date(self) -> None:
        gh_tok = "ghp_" + ("A" * 36)
        aws_key = "AKIA" + ("1234567890ABCDEF")
        uri = "postgres://" + "admin" + ":" + "supersecret" + "@db.internal:5432/app"
        sp = telemetry.Span("test", "test", None)
        sp.fail("infra", message=f"failed auth {gh_tok} and {aws_key} via {uri} Bearer eyJhbGciOiJIUzI1NiJ9.abcdef")
        self.assertNotIn(gh_tok, sp.status_message)
        self.assertNotIn(aws_key, sp.status_message)
        self.assertNotIn("supersecret", sp.status_message)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", sp.status_message)
        self.assertIn("[REDACTED]", sp.status_message)

        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "tel"
            telemetry.reset_warning_state()
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                ok = telemetry.write_otlp_spans([sp.to_otlp()], file_date="../../evil", directory=store)
            self.assertFalse(ok)
            self.assertFalse((Path(tmp) / "spans-evil.jsonl").exists())
            self.assertFalse(store.exists())

    def test_terminate_process_tree_guards_missing_killpg_and_probe_catches_value_error(self) -> None:
        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.pid = 99999
        fake_proc.wait.side_effect = [subprocess.TimeoutExpired(cmd=["x"], timeout=0.4), 0]

        orig_hasattr = hasattr
        with mock.patch("builtins.hasattr", side_effect=lambda obj, name: False if (obj is os and name == "killpg") else orig_hasattr(obj, name)):
            service_build_prep.terminate_process_tree(fake_proc)
        fake_proc.terminate.assert_called_once()
        fake_proc.kill.assert_called_once()

        self.assertFalse(service_integrate._probe_once("http://127.0.0.1:99999/health", 0.2))
        self.assertFalse(service_integrate._probe_once("http://127.0.0.1:notaport/health", 0.2))


if __name__ == "__main__":
    unittest.main()
