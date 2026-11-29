"""Shared test helpers for synthetic transcripts, git repos, and hook invocations."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
HOOK_SCRIPT = REPO_ROOT / "hooks" / "epistemic_guard.py"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> Path:
    """Write a list of JSON objects as newline-delimited JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(json.dumps(r, separators=(",", ":")) for r in rows) + "\n"
    path.write_text(text, encoding="utf-8")
    return path


def run_git(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run a git command inside repo with deterministic author/committer identity."""
    env = dict(os.environ)
    env.setdefault("GIT_AUTHOR_NAME", "Test Author")
    env.setdefault("GIT_AUTHOR_EMAIL", "test@example.com")
    env.setdefault("GIT_COMMITTER_NAME", "Test Author")
    env.setdefault("GIT_COMMITTER_EMAIL", "test@example.com")
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        text=True,
        capture_output=True,
        env=env,
        check=True,
    )


def init_git_repo(repo: Path) -> Path:
    """Initialize a fresh temporary git repository."""
    repo.mkdir(parents=True, exist_ok=True)
    run_git(repo, "init")
    run_git(repo, "config", "user.name", "Test Author")
    run_git(repo, "config", "user.email", "test@example.com")
    return repo


def run_hook_subprocess(
    stdin_text: str,
    *,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Execute hooks/epistemic_guard.py with raw stdin text."""
    env = dict(os.environ)
    env["EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG"] = "1"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(HOOK_SCRIPT)],
        input=stdin_text,
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )
