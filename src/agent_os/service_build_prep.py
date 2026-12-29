#!/usr/bin/env python3
"""Card discovery, static-prefix snapshotting, concurrent prep, and git worktree helpers (A11)."""

from __future__ import annotations

import concurrent.futures
import contextvars
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_os import (
    catalog_query,
    context_fit,
    parallel_scheduler,
    quota_scheduler,
    run_ledger,
    service_catalog,
    telemetry,
)

CODER_STATIC_TOOLS: tuple[str, ...] = ("edit_file", "finish", "read_file", "run_command", "write_file")
STATIC_CODER_RULES = (
    "Follow strict RED-GREEN-REFACTOR TDD, edit only target service files and card leases, "
    "never commit generated artifacts, never weaken/skip tests, and return terse JSON via finish."
)


def git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run a list-form git command safely in `cwd`."""
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=False)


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


def _list_service_paths(repo_root: Path, prefix: str, ref: str) -> list[str]:
    ls = git(repo_root, "ls-tree", "-r", "--name-only", ref, "--", prefix)
    if ls.returncode == 0 and ls.stdout.strip():
        return sorted(p.strip() for p in ls.stdout.splitlines() if p.strip())
    svc_dir = repo_root / prefix
    return [p.relative_to(repo_root).as_posix() for p in sorted(svc_dir.rglob("*")) if p.is_file()] if svc_dir.is_dir() else []


def _read_snapshot_content(repo_root: Path, ref: str, rel: str) -> str | None:
    proc = git(repo_root, "show", f"{ref}:{rel}")
    if proc.returncode == 0:
        return proc.stdout[:16_000]
    disk = repo_root / rel
    return disk.read_text(encoding="utf-8", errors="replace")[:16_000] if disk.is_file() else None


def read_service_files_snapshot(repo_root: Path, service: str | None, ref: str) -> tuple[tuple[str, str], ...]:
    """Read byte-stable target-service files at git `ref`, excluding `PROGRESS.md` and lockfiles."""
    if not service:
        return ()
    prefix = f"services/{service}"
    files: list[tuple[str, str]] = []
    for rel in _list_service_paths(repo_root, prefix, ref):
        sub = Path(rel).relative_to(prefix)
        if sub.name == "PROGRESS.md" or context_fit.is_excluded_path(sub):
            continue
        if (content := _read_snapshot_content(repo_root, ref, rel)) is not None:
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


def reset_worktree_for_retry(repo_root: Path, wt: Path, base_branch: str, run: dict[str, Any]) -> None:
    """Reset card worktree to latest `base_branch` before a retry while preserving `.agent-os/run.json`."""
    base_sha = git(repo_root, "rev-parse", f"refs/heads/{base_branch}").stdout.strip() or "HEAD"
    git(wt, "reset", "--hard", base_sha)
    git(wt, "clean", "-fd", "-e", ".agent-os")
    run_ledger.write_run_pointer(repo_root, run)


def progress_tail(wt: Path, service: str | None) -> str:
    """Return the last 20 lines of `services/<svc>/PROGRESS.md` (dynamic section below breakpoint)."""
    if not service:
        return ""
    p = wt / "services" / service / "PROGRESS.md"
    return "\n".join(p.read_text(encoding="utf-8").splitlines()[-20:]) if p.is_file() else ""


def commit_worktree_changes(wt: Path, card_id: str, service: str | None) -> None:
    """Stage and commit worktree changes (excluding `.agent-os/`) ahead of serial MergeQueue."""
    git(wt, "add", "-A", "--", ".", ":!.agent-os")
    if git(wt, "diff", "--cached", "--name-only").stdout.strip():
        git(wt, "commit", "-m", f"feat({service or 'repo'}): complete {card_id}")


def merge_with_progress(
    merge_queue: parallel_scheduler.MergeQueue,
    wt: Path,
    card_meta: tuple[str, str | None, str | None, str],
    progress_fn: Callable[[Path, str | None, str, str], Any],
) -> parallel_scheduler.MergeResult:
    """Commit card edits and run serial MergeQueue, appending `PROGRESS.md` inside the merge lock."""
    card_id, service, branch, summary = card_meta
    commit_worktree_changes(wt, card_id, service)
    user_regen = merge_queue.regenerate_fn

    def _regen(target: Path) -> None:
        progress_fn(target, service, card_id, summary)
        if user_regen is not None:
            user_regen(target)

    opts = parallel_scheduler.MergeOptions(
        base_branch=merge_queue.base_branch, branch=branch, service=service,
        reverify_fn=merge_queue.reverify_fn, regenerate_fn=_regen,
    )
    return parallel_scheduler.merge_completed_worktree(merge_queue.repo_root, wt, card_id=card_id, options=opts)
