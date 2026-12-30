#!/usr/bin/env python3
"""Card discovery, static-prefix snapshotting, concurrent prep, and git worktree helpers (A11)."""

from __future__ import annotations

import concurrent.futures
import contextlib
import contextvars
import os
import re
import shlex
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

from agent_os import (
    catalog_query,
    context_fit,
    cost_policy,
    holdout,
    parallel_scheduler,
    paths,
    quota_scheduler,
    repo_guard_gates,
    run_ledger,
    service_build_sandbox,
    service_catalog,
    service_catalog_schema,
    telemetry,
    validate_card,
)

terminate_process_tree = service_build_sandbox.terminate_process_tree

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_FORBIDDEN_SHELL_TOKENS = frozenset({"|", ";", "||", ">", ">>", "<", "<<", "&"})
_FENCE_BLOCK_RE = re.compile(r"```[^\n]*\n(.*?)```", re.DOTALL)

CODER_STATIC_TOOLS: tuple[str, ...] = ("edit_file", "finish", "read_file", "run_command", "write_file")
STATIC_CODER_RULES = (
    "Follow strict RED-GREEN-REFACTOR TDD, edit only target service files and card leases, "
    "never commit generated artifacts, never weaken/skip tests, and return terse JSON via finish."
)


def git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run a trust-handoff-safe list-form git command in `cwd`."""
    return subprocess.run(
        [*service_build_sandbox.SAFE_GIT_PREFIX, *args], cwd=str(cwd), capture_output=True, text=True, check=False,
    )


def detect_base_branch(repo_root: Path, explicit: str | None) -> str:
    """Resolve explicit base branch or detect current repository branch (default `'main'`)."""
    if explicit:
        return explicit
    proc = git(repo_root, "rev-parse", "--abbrev-ref", "HEAD")
    branch = proc.stdout.strip()
    return branch if proc.returncode == 0 and branch and branch != "HEAD" else "main"


def resolve_cards_dir(repo_root: Path, cards_dir: Path | str | None) -> Path:
    """Resolve explicit cards dir or prefer `.ai/cards`, falling back to `cards/`."""
    if cards_dir is not None:
        raw = Path(cards_dir)
        return (repo_root / raw).resolve() if not raw.is_absolute() else raw.resolve()
    for cand in (repo_root / ".ai" / "cards", repo_root / "cards"):
        if cand.is_dir():
            return cand.resolve()
    return (repo_root / "cards").resolve()


def load_cards(root: Path | str, cards_dir: Path | str | None = None) -> list[parallel_scheduler.CardSpec]:
    """Load and parse all Markdown card specs in `cards_dir` enriched with catalog metadata."""
    repo_root = Path(root).resolve()
    folder = resolve_cards_dir(repo_root, cards_dir)
    if not folder.is_dir():
        return []
    cat_index = service_catalog.build_index(repo_root) if (repo_root / "catalog-info.yaml").is_file() else None
    return [parallel_scheduler.load_card_spec(p, catalog_index=cat_index) for p in sorted(folder.glob("*.md")) if p.is_file()]


def validate_catalog_fit(repo_root: Path) -> context_fit.CatalogFitReport | None:
    """Validate `catalog-info.yaml` and evaluate context-fit budgets when a catalog exists."""
    if not (repo_root / "catalog-info.yaml").is_file():
        return None
    cat = service_catalog.load_catalog(repo_root)
    issues = service_catalog.validate_catalog(cat)
    if issues:
        raise service_catalog.CatalogError("; ".join(str(i) for i in issues))
    return context_fit.evaluate_catalog_fit(service_catalog.build_index(cat))


def resolve_service_dir(root: Path, service: str | None) -> Path | None:
    """Validate `service` against `NAME_PATTERN` and enforce `root/services/<service>` containment."""
    if not service:
        return None
    if "\n" in service or "\r" in service or not service_catalog_schema.NAME_PATTERN.fullmatch(service):
        raise ValueError(f"invalid service name: {service!r}")
    services_root = (Path(root).resolve() / "services").resolve()
    svc_dir = (services_root / service).resolve()
    if not paths.is_within_root(svc_dir, services_root) or svc_dir == services_root:
        raise ValueError(f"service directory escapes services root: {service!r}")
    return svc_dir


def _list_service_paths(repo_root: Path, prefix: str, ref: str) -> list[str]:
    safe_ref = repo_guard_gates.validate_diff_base(ref) or "HEAD"
    ls = git(repo_root, "ls-tree", "-r", "--name-only", safe_ref, "--", prefix)
    if ls.returncode == 0 and ls.stdout.strip():
        return sorted(p.strip() for p in ls.stdout.splitlines() if p.strip())
    svc_dir = repo_root / prefix
    return [p.relative_to(repo_root).as_posix() for p in sorted(svc_dir.rglob("*")) if p.is_file()] if svc_dir.is_dir() else []


def _parse_cat_file_batch(buf: bytes, rels: list[str]) -> dict[str, str]:
    pos, total = 0, len(buf)
    out: dict[str, str] = {}
    for rel in rels:
        nl = buf.find(b"\n", pos)
        if nl == -1:
            break
        parts = buf[pos:nl].decode("utf-8", errors="replace").split()
        pos = nl + 1
        if len(parts) >= 2 and parts[-1] in ("missing", "ambiguous", "excluded"):
            continue
        if len(parts) < 3 or not parts[2].isdigit():
            break
        size = int(parts[2])
        raw = buf[pos : pos + size]
        pos = min(total, pos + size + 1)
        if parts[1] == "blob":
            out[rel] = raw[:65536].decode("utf-8", errors="replace")[:16_000]
    return out


def _batch_git_show(repo_root: Path, ref: str, rels: list[str]) -> dict[str, str]:
    """Read multiple `<ref>:<rel>` blobs in one `git cat-file --batch` subprocess."""
    safe_ref = repo_guard_gates.validate_diff_base(ref)
    if not rels:
        return {}
    if any(ch in rel for rel in rels for ch in ("\n", "\r", "\x00")):
        raise ValueError("git cat-file path contains control character")
    stdin_bytes = ("\n".join(f"{safe_ref}:{rel}" for rel in rels) + "\n").encode("utf-8", errors="surrogateescape")
    proc = subprocess.run(
        [*service_build_sandbox.SAFE_GIT_PREFIX, "cat-file", "--batch"],
        cwd=str(repo_root), input=stdin_bytes, capture_output=True, timeout=60, check=False,
    )
    return _parse_cat_file_batch(proc.stdout, rels) if proc.returncode == 0 else {}


def read_service_files_snapshot(repo_root: Path, service: str | None, ref: str) -> tuple[tuple[str, str], ...]:
    """Read byte-stable target-service files at git `ref`, excluding `PROGRESS.md` and lockfiles."""
    svc_dir = resolve_service_dir(repo_root, service)
    if svc_dir is None:
        return ()
    safe_ref = repo_guard_gates.validate_diff_base(ref) or "HEAD"
    prefix = f"services/{service}"
    wanted = [
        rel for rel in _list_service_paths(repo_root, prefix, safe_ref)
        if (sub := Path(rel).relative_to(prefix)).name != "PROGRESS.md" and not context_fit.is_excluded_path(sub)
    ]
    batched = _batch_git_show(repo_root, safe_ref, wanted)
    files: list[tuple[str, str]] = []
    for rel in wanted:
        content = batched.get(rel)
        if content is None:
            disk = (repo_root / rel).resolve()
            content = disk.read_text(encoding="utf-8", errors="replace")[:16_000] if disk.is_file() and paths.is_within_root(disk, svc_dir) else None
        if content is not None:
            files.append((rel, content))
    return tuple(files)


def prep_context_pack(repo_root: Path, card: parallel_scheduler.CardSpec) -> tuple[str, str]:
    """Build a service-scoped Context Pack (`budget=3000`) and return `(full_md, static_head)`."""
    with telemetry.span("context_pack", card_id=card.card_id, service=card.service) as sp:
        if not (repo_root / "catalog-info.yaml").is_file():
            sp.set("agent_os.catalog.pack_tokens", 0)
            return "", ""
        task_key = f"service {card.service}" if card.service else card.card_id
        pack = catalog_query.query_catalog(repo_root, task_key, service=card.service, budget=catalog_query.DEFAULT_BUDGET_TOKENS)
        sp.update({
            "agent_os.catalog.pack_tokens": pack.tokens_used,
            "agent_os.catalog.gap_count": len(pack.gaps),
            "agent_os.catalog.services_in_scope": len(pack.services_in_scope),
        })
        return pack.markdown, pack.markdown.split(catalog_query.CACHE_BREAKPOINT, 1)[0].strip()


def run_concurrent_prep(
    repo_root: Path,
    card: parallel_scheduler.CardSpec,
    base_ref: str,
    quota_fn: Callable[[], quota_scheduler.QuotaDecision],
) -> tuple[str, dict[str, Any], quota_scheduler.QuotaDecision]:
    """Run Context Pack retrieval, static-prefix snapshot, and quota check concurrently."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        f_pack = pool.submit(contextvars.copy_context().run, prep_context_pack, repo_root, card)
        f_files = pool.submit(contextvars.copy_context().run, read_service_files_snapshot, repo_root, card.service, base_ref)
        f_quota = pool.submit(contextvars.copy_context().run, quota_fn)
        pack_md, pack_static = f_pack.result()
        svc_files = f_files.result()
        q_dec = f_quota.result()
    static_sec = {
        "tools": CODER_STATIC_TOOLS,
        "global_rules": STATIC_CODER_RULES,
        "contract_and_readme": pack_static or f"Service: {card.service or 'root'}",
        "service_files": svc_files,
    }
    return pack_md, static_sec, q_dec


def extract_context_pack_gaps(pack_md: str) -> str:
    """Extract the dynamic `## Gaps` tail below `CACHE_BREAKPOINT` from a Context Pack."""
    if not pack_md:
        return ""
    if catalog_query.CACHE_BREAKPOINT in pack_md:
        return pack_md.split(catalog_query.CACHE_BREAKPOINT, 1)[1].strip()
    idx = pack_md.find("## Gaps")
    return pack_md[idx:].strip() if idx != -1 else ""


def _require_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = git(cwd, *args)
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise RuntimeError(f"git {' '.join(args[:2])} failed: {detail}")
    return proc


def reset_worktree_for_retry(repo_root: Path, wt: Path, base_branch: str, run: dict[str, Any]) -> None:
    """Reset card worktree to latest `base_branch` before a retry while preserving `.agent-os/run.json`."""
    safe_branch = repo_guard_gates.validate_diff_base(base_branch) or "main"
    rev = _require_git(repo_root, "rev-parse", f"refs/heads/{safe_branch}")
    base_sha = rev.stdout.strip() or "HEAD"
    _require_git(wt, "reset", "--hard", base_sha)
    _require_git(wt, "clean", "-fd", "-e", ".agent-os")
    run_ledger.write_run_pointer(repo_root, run)


def progress_tail(wt: Path, service: str | None) -> str:
    """Return the last 20 lines of `services/<svc>/PROGRESS.md` (dynamic section below breakpoint)."""
    svc_dir = resolve_service_dir(wt, service)
    if svc_dir is None:
        return ""
    p = svc_dir / "PROGRESS.md"
    return "\n".join(p.read_text(encoding="utf-8").splitlines()[-20:]) if p.is_file() and paths.is_within_root(p, svc_dir) else ""


def commit_worktree_changes(wt: Path, card_id: str, service: str | None) -> None:
    """Stage and commit worktree changes (excluding `.agent-os/`) ahead of serial MergeQueue."""
    _require_git(wt, "add", "-A")
    subprocess.run(
        [*service_build_sandbox.SAFE_GIT_PREFIX, "reset", "-q", "--", ".agent-os"],
        cwd=str(wt), capture_output=True, text=True, check=False,
    )
    diff = _require_git(wt, "diff", "--cached", "--name-only")
    if diff.stdout.strip():
        _require_git(wt, "commit", "-m", f"feat({service or 'repo'}): complete {card_id}")


def merge_with_progress(
    merge_queue: parallel_scheduler.MergeQueue,
    wt: Path,
    card_meta: tuple[str, str | None, str | None, str],
    progress_fn: Callable[[Path, str | None, str, str], Any],
    *,
    touches: tuple[str, ...] = (),
    holdout_promote: tuple[Path, str] | None = None,
    reverify_fn: Callable[[Path], Any] | None = None,
) -> parallel_scheduler.MergeResult:
    """Commit card edits and run serial MergeQueue, promoting holdout & appending `PROGRESS.md` inside the merge lock."""
    card_id, service, branch, summary = card_meta
    commit_worktree_changes(wt, card_id, service)
    user_regen = merge_queue.regenerate_fn

    def _regen(target: Path) -> None:
        if holdout_promote is not None:
            ho_path, dest_rel = holdout_promote
            if ho_path.is_dir():
                holdout.promote_holdout_tests(ho_path, target, dest_rel)
        progress_fn(target, service, card_id, summary)
        if user_regen is not None:
            user_regen(target)

    eff_reverify = merge_queue.reverify_fn if merge_queue.reverify_fn is not None else reverify_fn
    opts = parallel_scheduler.MergeOptions(
        base_branch=merge_queue.base_branch, branch=branch, service=service, touches=touches,
        reverify_fn=eff_reverify, regenerate_fn=_regen,
    )
    return parallel_scheduler.merge_completed_worktree(merge_queue.repo_root, wt, card_id=card_id, options=opts)


class GateCancelToken:
    """Thread-safe fail-fast cancellation token that terminates tracked gate child processes."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._procs: set[subprocess.Popen[str]] = set()
        self._managed_active = 0

    def is_cancelled(self) -> bool:
        return self._event.is_set()

    @contextlib.contextmanager
    def track_gate(self) -> Iterator[None]:
        with self._cond:
            self._managed_active += 1
        try:
            yield
        finally:
            with self._cond:
                self._managed_active = max(0, self._managed_active - 1)
                if self._managed_active == 0:
                    self._cond.notify_all()

    def wait_managed_gates(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + max(0.1, float(timeout))
        with self._cond:
            while self._managed_active > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._cond.wait(timeout=rem)
            return True

    def register(self, proc: subprocess.Popen[str]) -> bool:
        """Track `proc`; if already cancelled, terminate it immediately and return False."""
        with self._lock:
            if self._event.is_set():
                should_kill = True
            else:
                self._procs.add(proc)
                should_kill = False
        if should_kill:
            terminate_process_tree(proc)
            return False
        return True

    def unregister(self, proc: subprocess.Popen[str]) -> None:
        with self._lock:
            self._procs.discard(proc)

    def cancel(self) -> None:
        """Signal fail-fast cancellation and terminate all tracked child process groups."""
        self._event.set()
        with self._lock:
            active = list(self._procs)
            self._procs.clear()
        for proc in active:
            terminate_process_tree(proc)


def parse_verification_commands(card_text: str) -> tuple[str, ...]:
    """Extract executable lines from `## Verification commands` code fence in a card."""
    _, sections = validate_card.split_sections(card_text or "")
    raw = sections.get("Verification commands", "")
    if not raw.strip():
        return ()
    blocks = _FENCE_BLOCK_RE.findall(raw)
    body = "\n".join(blocks) if blocks else raw
    return tuple(ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#"))


def _split_segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = [[]]
    for tok in tokens:
        if tok in _FORBIDDEN_SHELL_TOKENS or "$(" in tok or "`" in tok:
            raise ValueError(f"unsupported shell operator in verification command: {tok!r}")
        if tok == "&&":
            if segments[-1]:
                segments.append([])
        else:
            segments[-1].append(tok)
    return [seg for seg in segments if seg]


def _parse_segment_env(seg: list[str], cmd_line: str) -> tuple[dict[str, str], list[str]]:
    env_ov: dict[str, str] = {}
    idx = 0
    while idx < len(seg) and _ENV_ASSIGN_RE.match(seg[idx]):
        k, _, v = seg[idx].partition("=")
        env_ov[k] = v
        idx += 1
    argv = seg[idx:]
    if not argv:
        raise ValueError(f"verification command has no executable: {cmd_line!r}")
    return env_ov, argv


def _test_cmd_env(cwd: Path, env_ov: dict[str, str]) -> dict[str, str]:
    merged = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **env_ov}
    pp = [str(p) for p in (cwd / "src", cwd) if p.is_dir()]
    if pp:
        existing = merged.get("PYTHONPATH", "")
        merged["PYTHONPATH"] = os.pathsep.join([*pp, existing] if existing else pp)
    return telemetry.child_env(merged)


def exec_test_command(
    cmd_line: str, cwd: Path, timeout_s: int, token: GateCancelToken | None = None,
    *, service: str | None = None, unsafe_no_sandbox: bool = False, unverified_out: list[str] | None = None,
) -> tuple[int, str, bool]:
    """Execute one shell-free chained test command inside Airlock sandbox with fail-fast cancellation."""
    try:
        tokens = shlex.split(cmd_line)
        steps = [_parse_segment_env(seg, cmd_line) for seg in _split_segments(tokens)] if tokens else []
    except ValueError as exc:
        return 2, str(exc), False
    chunks: list[str] = []
    deny = service_build_sandbox.build_default_deny_reads(cwd, service)
    for env_ov, argv in steps:
        raw_env = _test_cmd_env(cwd, env_ov)
        with service_build_sandbox.sandboxed_command(
            argv, workspace=cwd, env=raw_env, label="Test gate", no_network=True, allow_loopback=True,
            unsafe_no_sandbox=unsafe_no_sandbox, extra_deny_reads=deny,
        ) as (eff_argv, clean_env, surf):
            if surf and unverified_out is not None and surf not in unverified_out:
                unverified_out.append(surf)
            rc, out, timed_out = service_build_sandbox.run_cancellable_argv(eff_argv, cwd, clean_env, timeout_s, token)
        chunks.append(f"$ {' '.join(argv)}\n{out}".rstrip())
        if rc != 0:
            return rc, "\n".join(chunks), timed_out
    return 0, "\n".join(chunks), False


def _render_untracked_diff(worktree: Path, rel: str, remaining: int) -> str:
    if remaining <= 0 or rel.startswith(".agent-os/") or context_fit.is_excluded_path(rel):
        return ""
    candidate = (worktree / rel).resolve()
    if not candidate.is_file() or not paths.is_within_root(candidate, worktree.resolve()):
        return ""
    try:
        raw = candidate.read_bytes()
    except OSError:
        return ""
    if b"\x00" in raw[:4096]:
        return ""
    lines = raw.decode("utf-8", errors="replace").splitlines()
    body = "\n".join(f"+{ln}" for ln in lines)
    header = f"diff --git a/{rel} b/{rel}\nnew file mode 100644\n--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,{len(lines)} @@\n"
    return (header + body + "\n")[:remaining]


def git_diff_with_untracked(worktree: Path, base_ref: str, *, max_chars: int = 24_000) -> str:
    """Return `git diff <base_ref>` plus synthetic diffs for newly created untracked worktree files."""
    safe_ref = repo_guard_gates.validate_diff_base(base_ref) or "HEAD"
    proc = git(worktree, "diff", "--no-ext-diff", "--no-color", safe_ref, "--")
    chunks: list[str] = [proc.stdout] if proc.returncode == 0 and proc.stdout else []
    used = sum(len(c) for c in chunks)
    st = git(worktree, "status", "--porcelain", "-z", "-uall")
    if st.returncode == 0 and used < max_chars:
        for entry in st.stdout.split("\0"):
            if entry.startswith("?? ") and used < max_chars:
                block = _render_untracked_diff(worktree, entry[3:], max_chars - used)
                if block:
                    chunks.append(block)
                    used += len(block)
    return "".join(chunks)[:max_chars]


def ledger_card_id(card: parallel_scheduler.CardSpec) -> str:
    """Return the exact sanitized ledger key used by `coordinator.claim_card` for `card`."""
    if card.card_path:
        return run_ledger.sanitize_id(Path(card.card_path).stem)
    return run_ledger.sanitize_id(card.card_id)


def family_reset_at(snap: quota_scheduler.QuotaSnapshot | None, family: str) -> str | None:
    """Return the most relevant reset timestamp for `family` (checking weekly exhaustion and 5h window)."""
    if snap is None or not family:
        return None
    wk = snap.bucket(family, "weekly")
    fh = snap.bucket(family, "five_hour")
    wk_out = wk is not None and (wk.disabled or (wk.remaining_pct is not None and wk.remaining_pct <= 0))
    if wk_out and wk is not None and wk.reset_at:
        return wk.reset_at
    if fh is not None and fh.reset_at:
        return fh.reset_at
    return wk.reset_at if wk is not None else None


def _extract_full_log_path(err_text: str) -> str:
    for line in err_text.splitlines():
        if line.strip().startswith("Full log:"):
            return line.split("Full log:", 1)[1].strip()
    return ""


def _last_failed_attempt(run: Mapping[str, Any]) -> tuple[Mapping[str, Any] | None, int]:
    failed = [a for a in (run.get("attempts") or ()) if isinstance(a, Mapping) and a.get("outcome") == "fail"]
    return (failed[-1], len(failed)) if failed else (None, 0)


def rehydrate_last_digest(run: Mapping[str, Any], log_dir: Path) -> cost_policy.GateDigest | None:
    """Reconstruct the last failed attempt's `GateDigest` without double-wrapping formatted digests."""
    last, fail_count = _last_failed_attempt(run)
    if last is None:
        return None
    err_text = str(last.get("error") or "").strip()
    if not err_text:
        return None
    log_path_str = _extract_full_log_path(err_text)
    if err_text.startswith("### Gate Digest:") and log_path_str:
        gate_name = err_text.splitlines()[0].split(":", 1)[1].strip() or "previous_attempt"
        return cost_policy.GateDigest(
            gate_name=gate_name, full_log_path=log_path_str, failing_tests=(), assertion_messages=(),
            top_stack_frames=(), violated_rules=(), summary_text=err_text, truncated=False,
            raw_line_count=len(err_text.splitlines()),
        )
    if not log_path_str:
        fallback_log = log_dir / f"attempt{last.get('number', fail_count)}_resume.log"
        fallback_log.parent.mkdir(parents=True, exist_ok=True)
        fallback_log.write_text(err_text + "\n", encoding="utf-8")
        log_path_str = str(fallback_log)
    return cost_policy.build_gate_digest("previous_attempt", log_path_str, err_text)


def escalate_run_in_ledger(repo_root: Path, ledger_id: str, reason: str) -> dict[str, Any] | None:
    """Atomically transition an active run to `escalated` and release active pointers."""
    with run_ledger.card_lock(repo_root, ledger_id):
        run = run_ledger.load_run(repo_root, ledger_id)
        if run is None or run.get("status") != "in_progress":
            return run
        run.update({"status": "escalated", "escalated_at": run_ledger.utc_now(), "escalation_reason": reason})
        run_ledger.save_run(repo_root, run)
        run_ledger.clear_run_pointers(repo_root, run)
    run_ledger.emit_ledger_span("escalate", run, message=reason)
    return run


def _diff_size_stats(worktree: Path | None, base_ref: str | None) -> tuple[int | None, int | None]:
    if worktree is None or not worktree.is_dir():
        return None, None
    safe_ref = repo_guard_gates.validate_diff_base(base_ref or "HEAD") or "HEAD"
    proc = git(worktree, "diff", "--numstat", safe_ref, "--")
    if proc.returncode != 0:
        return None, None
    loc, files = 0, 0
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            files += 1
            loc += (int(parts[0]) if parts[0].isdigit() else 0) + (int(parts[1]) if parts[1].isdigit() else 0)
    return loc, files


def attempt_metrics(
    usage: Mapping[str, Any], levers: tuple[str, ...], failure_cat: str | None = None,
    *, worktree: Path | None = None, base_ref: str | None = None,
) -> run_ledger.AttemptTelemetry:
    """Build `AttemptTelemetry` from runner usage dict + optional worktree diff stats without inventing absent fields."""
    loc, files = _diff_size_stats(worktree, base_ref)
    return run_ledger.AttemptTelemetry(
        initial_context_tokens=usage.get("initial_context_tokens"), peak_context_tokens=usage.get("peak_context_tokens"),
        cache_read_tokens=usage.get("cache_read_tokens"), cache_write_tokens=usage.get("cache_write_tokens"),
        request_model=usage.get("request_model"), response_model=usage.get("response_model"),
        levers=levers, failure_category=failure_cat,
        net_loc=usage.get("net_loc") if usage.get("net_loc") is not None else loc,
        files_touched=usage.get("files_touched") if usage.get("files_touched") is not None else files,
        quota_pct_used=usage.get("quota_pct_used"),
    )


def build_escalation_packet(
    repo_root: Path, card: parallel_scheduler.CardSpec, state_info: Mapping[str, Any], reason: str,
) -> dict[str, Any]:
    """Assemble full provenance escalation packet for a Strike-3 or `needs_human` halt."""
    ledger_id = str(state_info["ledger_id"])
    worktree = Path(state_info["worktree"])
    last_digest = state_info.get("last_digest")
    run = run_ledger.load_run(repo_root, ledger_id) or state_info.get("run") or {}
    diff_stat = git(worktree, "diff", "--stat").stdout.strip() or "(clean)"
    return {
        "card_id": card.card_id, "service": card.service, "reason": reason,
        "attempts": list(run.get("attempts") or ()), "git_diff_stat": diff_stat, "worktree_path": str(worktree),
        "last_failure_digest": last_digest.summary_text if last_digest else "",
        "unverified_surfaces": sorted(set(state_info.get("unverified") or ())),
    }


def resolve_active_levers(
    repo_root: Path, card_id: str | None, requested: tuple[str, ...] | None, cost_mode: str | None,
) -> tuple[str, ...]:
    """Load cost policy and validate active levers against strict/experiment mode."""
    c_policy = cost_policy.load_cost_policy(repo_root=repo_root)
    raw = requested if requested is not None else cost_policy.default_active_levers(c_policy)
    return cost_policy.validate_levers(raw, policy=c_policy, mode=cost_mode, card_id=card_id)


def partition_ledger_statuses(
    repo_root: Path, cards: list[parallel_scheduler.CardSpec],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Map tracked run ledger statuses back to `(completed, resumable, escalated)` card IDs."""
    lid_to_cid = {ledger_card_id(c): c.card_id for c in cards}
    runs = run_ledger.list_runs(repo_root)
    by_st = lambda sts: tuple(sorted({lid_to_cid.get(str(r["card_id"]), str(r["card_id"])) for r in runs if r.get("status") in sts}))
    return by_st({"completed"}), by_st({"in_progress", "quota_pause"}), by_st({"escalated"})
