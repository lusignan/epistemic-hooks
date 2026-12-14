"""Tests for v0.3.2: executed-entrypoint trial recording, exit-code exclusion, delta brief_hashes, audit-trials, and compact-trials."""
from __future__ import annotations

import builtins
import contextlib
import datetime as dt
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from epistemic_hooks import (  # noqa: E402
    EpistemicConfig,
    ReportConfig,
    append_trial_record,
    audit_report,
    audit_trial_ledger,
    clear_brief_hash_cache,
    compact_trial_ledger,
    compute_brief_manifest_sha256,
    compute_file_hashes,
    discover_prereg_brief_hashes,
    evaluate_payload,
    read_trial_count,
    read_trial_records,
    reconstruct_trial_brief_hashes,
)
from epistemic_hooks import prereg as prereg_mod  # noqa: E402
from tests.helpers import REPO_ROOT, init_git_repo, run_git  # noqa: E402


def _cli_env() -> dict[str, str]:
    return {
        **os.environ,
        "PYTHONPATH": str(REPO_ROOT / "src"),
        "EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG": "1",
    }


def _make_git_eval_repo(root: Path) -> tuple[Path, Path, Path, Path]:
    repo = init_git_repo(root / "repo")
    exp_dir = repo / "experiments" / "cache"
    logs_dir = exp_dir / "logs"
    exp_dir.mkdir(parents=True)
    brief = exp_dir / "hypothesis.md"
    brief.write_text(
        "# Cache Latency Hypothesis\n\n"
        "## Primary Question\n\n"
        "Does batched prefetch reduce API p99 latency below 110 ms?\n\n"
        "## Baseline\n\n"
        "- Baseline API p99 latency: 142.8 ms\n"
        "- Baseline error rate: 0.0041\n",
        encoding="utf-8",
    )
    (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
    run_git(repo, "add", ".")
    run_git(
        repo,
        "commit",
        "-m",
        "prereg: lock hypothesis",
        env_extra={
            "GIT_AUTHOR_DATE": "2026-11-28T10:00:00Z",
            "GIT_COMMITTER_DATE": "2026-11-28T10:00:00Z",
        },
    )
    logs_dir.mkdir(parents=True)
    (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
    report = exp_dir / "REPORT.md"
    report.write_text(
        "# Cache Report\n\n"
        "Yes: batched prefetch cut API p99 latency from 142.8 ms to 104.2 ms "
        "(-38.6 ms, 95% CI [-41.2, -36.0]) while holding error rate at 0.0041.\n\n"
        "## Results\n\n"
        "| Metric | Baseline | Candidate | Delta | 95% CI |\n"
        "|---|---:|---:|---:|---|\n"
        "| API p99 latency (ms) | 142.8 | 104.2 | -38.6 | [-41.2, -36.0] |\n"
        "| Error rate | 0.0041 | 0.0041 | 0.0000 | [-0.0002, 0.0002] |\n\n"
        "## Provenance\n\n"
        "- Commit: `a1b2c3d4e5f6`\n"
        "- Start time: 2026-11-28T10:10:00Z\n"
        "- End time: 2026-11-28T10:25:00Z\n\n"
        "```bash\n"
        "python3 experiments/cache/run_eval.py --out experiments/cache/logs/results.json\n"
        "```\n\n"
        "## Artifacts\n\n"
        "- Runner script: `experiments/cache/run_eval.py`\n"
        "- Raw metrics: [results.json](experiments/cache/logs/results.json)\n",
        encoding="utf-8",
    )
    run_git(repo, "add", ".")
    run_git(
        repo,
        "commit",
        "-m",
        "eval: commit outputs and report",
        env_extra={
            "GIT_AUTHOR_DATE": "2026-11-28T11:00:00Z",
            "GIT_COMMITTER_DATE": "2026-11-28T11:00:00Z",
        },
    )
    return repo, brief, report, logs_dir


class TestExecutedEntrypointAndExitExclusion(unittest.TestCase):
    def test_passive_search_vcs_static_and_collect_commands_do_not_record(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            ledger = ws / ".agents" / "state" / "epistemic_trials.jsonl"
            cfg = EpistemicConfig(
                eval_command_patterns=(
                    re.compile(r"run_eval\.py", re.IGNORECASE),
                    re.compile(r"\beval_suite\b", re.IGNORECASE),
                    re.compile(r"test_eval\.py", re.IGNORECASE),
                ),
            )
            passive_cmds = (
                "grep -n run_eval.py README.md",
                "egrep 'run_eval.py|eval_suite' docs/*.md",
                "fgrep run_eval.py Makefile",
                "rg run_eval.py src/ tests/",
                "ag run_eval.py .",
                "ack run_eval.py .",
                "nl -ba experiments/cache/run_eval.py | sed -n '1,60p'",
                "cat experiments/cache/run_eval.py",
                "bat experiments/cache/run_eval.py",
                "head -n 40 experiments/cache/run_eval.py",
                "tail -n 40 experiments/cache/run_eval.py",
                "less experiments/cache/run_eval.py",
                "more experiments/cache/run_eval.py",
                "sed -n '10,30p' experiments/cache/run_eval.py",
                "sed -i 's/foo/bar/' experiments/cache/run_eval.py",
                "awk '{print $1}' experiments/cache/run_eval.py",
                "wc -l experiments/cache/run_eval.py",
                "ls -la experiments/cache/run_eval.py",
                "find experiments -name 'run_eval.py'",
                "find experiments -name 'run_eval.py' -exec wc -l {} \\;",
                "find experiments -name 'run_eval.py' -exec python3 {} --dry-run \\;",
                "fd run_eval.py",
                "stat experiments/cache/run_eval.py",
                "file experiments/cache/run_eval.py",
                "diff -u a/run_eval.py b/run_eval.py",
                "cmp a/run_eval.py b/run_eval.py",
                "comm a/run_eval.py b/run_eval.py",
                "sort experiments/cache/run_eval.py | uniq",
                "cut -d' ' -f1 experiments/cache/run_eval.py | tr a-z A-Z",
                "echo 'python3 experiments/cache/run_eval.py --seed 1'",
                "printf '%s\\n' run_eval.py",
                "true && test -f experiments/cache/run_eval.py",
                "[ -f experiments/cache/run_eval.py ]",
                "false || echo run_eval.py",
                "git log -p -n 3 -- experiments/cache/run_eval.py",
                "git diff HEAD -- experiments/cache/run_eval.py",
                "gh pr view 42 --json body | grep run_eval.py",
                "mypy --strict experiments/cache/run_eval.py",
                "pyright experiments/cache/run_eval.py",
                "ruff check experiments/cache/run_eval.py",
                "flake8 experiments/cache/run_eval.py",
                "black --check experiments/cache/run_eval.py",
                "isort --check experiments/cache/run_eval.py",
                "pylint experiments/cache/run_eval.py",
                "ast-merge-gate check experiments/cache/run_eval.py",
                "epistemic-hooks check-report --brief experiments/cache/run_eval.py",
                "python3 -m py_compile experiments/cache/run_eval.py",
                "python3 -m compileall -q experiments/cache/run_eval.py",
                "python3 -m mypy experiments/cache/run_eval.py",
                "python3 -m ruff check experiments/cache/run_eval.py",
                "python3 -m flake8 experiments/cache/run_eval.py",
                "python3 -m black --check experiments/cache/run_eval.py",
                "python3 -m ast_merge_gate check experiments/cache/run_eval.py",
                "python3 -m epistemic_hooks --explain",
                "pytest --collect-only tests/test_eval.py",
                "pytest --co tests/test_eval.py",
                "python3 -m pytest --collect-only tests/test_eval.py",
                "python3 -m pytest --co tests/test_eval.py",
                "command -v run_eval.py",
                # Heredoc written to cat without executing pipe
                "cat <<'EOF'\npython3 experiments/cache/run_eval.py --seed 1\nEOF",
                # Eval file passed as data argument to an unrelated script
                "python3 tools/inspect_ast.py experiments/cache/run_eval.py",
                # Pipe into python3 -c read-only counter (does not execute stdin as code)
                'cat experiments/cache/run_eval.py | python3 -c "import sys; print(len(sys.stdin.read()))"',
                # xargs running passive wc
                "ls experiments/cache/run_eval.py | xargs wc -l",
                # Pure read-only inline Python reflection and schema inspection
                'python3 -c "import inspect, eval_suite; print(inspect.getsource(eval_suite.main))"',
                (
                    "python3 - <<'PY'\n"
                    "import ast, pathlib\n"
                    "tree = ast.parse(pathlib.Path('experiments/cache/run_eval.py').read_text())\n"
                    "print([n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)])\n"
                    "PY"
                ),
                (
                    "python3 - <<'PY'\n"
                    "import polars as pl\n"
                    "print(pl.read_parquet_schema('data/eval_suite.parquet'))\n"
                    "PY"
                ),
                # Fast-fail flags alongside dry-run flags
                "python3 experiments/cache/run_eval.py --fast-fail",
                "python3 experiments/cache/run_eval.py --smoke-fast-fail",
                "python3 experiments/cache/run_eval.py --stage-fast-fail=true",
                "python3 experiments/cache/run_eval.py --stage fast-fail",
                "execution-governor reserve run --ram-gb 4 -- python3 experiments/cache/run_eval.py --dry-run",
                "execution-governor reserve run --ram-gb 4 -- grep run_eval.py README.md",
            )
            for cmd in passive_cmds:
                with self.subTest(cmd=cmd):
                    dec = evaluate_payload(
                        {
                            "hook_event_name": "PostToolUse",
                            "cwd": str(ws),
                            "tool_name": "Bash",
                            "tool_input": {"command": cmd},
                        },
                        cfg,
                    )
                    self.assertNotIn("trials.recorded", dec.rule_ids, msg=f"False trial on: {cmd}")
            self.assertEqual(read_trial_count(ledger), 0)

    def test_transparent_wrappers_and_inline_eval_calls_record_trials(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            ledger = ws / ".agents" / "state" / "epistemic_trials.jsonl"
            cfg = EpistemicConfig(
                eval_command_patterns=(
                    re.compile(r"run_eval\.py", re.IGNORECASE),
                    re.compile(r"\beval_suite\b", re.IGNORECASE),
                ),
            )
            executed_cmds = (
                "FOO=1 env -C /tmp command time nice -n 5 timeout 120 nohup python3 experiments/cache/run_eval.py --seed 1",
                "uv run --python 3.12 python3 experiments/cache/run_eval.py --seed 2",
                "poetry run python3 experiments/cache/run_eval.py --seed 3",
                "conda run -n ml --no-capture-output python3 experiments/cache/run_eval.py --seed 4",
                "execution-governor reserve run --ram-gb 8 --cpus 4 -- python3 experiments/cache/run_eval.py --seed 5",
                "python3 tools/heavy_reservation.py run --ram-gb 8 -- python3 experiments/cache/run_eval.py --seed 6",
                "python3 -m execution_governor reserve run --ram-gb 8 -- uv run python3 experiments/cache/run_eval.py --seed 7",
                "python3 experiments/cache/run_eval.py --fast-fail=false --seed 8",
                "python3 experiments/cache/run_eval.py --seed 9 -- --fast-fail",
                'python3 -c "import eval_suite; eval_suite.evaluate(seed=10)"',
                (
                    "python3 - <<'PY'\n"
                    "from eval_suite import run_fold\n"
                    "print(run_fold(seed=11))\n"
                    "PY"
                ),
                "cat <<'EOF' | bash\npython3 experiments/cache/run_eval.py --seed 12\nEOF",
                "find experiments -name 'run_eval.py' -exec python3 {} --seed 13 \\;",
            )
            for idx, cmd in enumerate(executed_cmds, start=1):
                with self.subTest(cmd=cmd):
                    dec = evaluate_payload(
                        {
                            "hook_event_name": "PostToolUse",
                            "cwd": str(ws),
                            "tool_name": "Bash",
                            "tool_input": {"command": cmd},
                        },
                        cfg,
                    )
                    self.assertIn("trials.recorded", dec.rule_ids, msg=f"Missed real eval: {cmd}")
                    self.assertEqual(read_trial_count(ledger), idx)

    def test_nonzero_exit_and_error_payloads_excluded_across_all_three_harnesses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            ledger = ws / ".agents" / "state" / "epistemic_trials.jsonl"
            cfg = EpistemicConfig(
                eval_command_patterns=(re.compile(r"run_eval\.py", re.IGNORECASE),),
            )
            cmd = "python3 experiments/cache/run_eval.py --seed 1"
            failed_payloads: list[dict[str, object]] = [
                # Claude Code PostToolUse failures
                {
                    "hook_event_name": "PostToolUse",
                    "cwd": str(ws),
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "exit_code": 1,
                },
                {
                    "hook_event_name": "PostToolUse",
                    "cwd": str(ws),
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "tool_response": {"exit_code": 2, "stderr": "boom"},
                },
                {
                    "hook_event_name": "PostToolUse",
                    "cwd": str(ws),
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "tool_response": {"returncode": 137},
                },
                {
                    "hook_event_name": "PostToolUse",
                    "cwd": str(ws),
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "tool_response": {"is_error": True},
                },
                {
                    "hook_event_name": "PostToolUse",
                    "cwd": str(ws),
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "tool_response": {"interrupted": True},
                },
                # Google Antigravity PostToolUse failures
                {
                    "hookEventName": "PostToolUse",
                    "cwd": str(ws),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                    "exitCode": 1,
                },
                {
                    "hookEventName": "PostToolUse",
                    "cwd": str(ws),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                    "status": "ERROR",
                },
                {
                    "hookEventName": "PostToolUse",
                    "cwd": str(ws),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                    "status": "CANCELED",
                },
                {
                    "hookEventName": "PostToolUse",
                    "cwd": str(ws),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                    "toolResponse": "Command exited with code 1.\nTraceback (most recent call last):",
                },
                # Gemini CLI AfterTool failures
                {
                    "hook_event_name": "AfterTool",
                    "cwd": str(ws),
                    "tool_name": "run_shell_command",
                    "tool_input": {"command": cmd},
                    "tool_response": {"exitCode": 2},
                },
                {
                    "hook_event_name": "AfterTool",
                    "cwd": str(ws),
                    "tool_name": "run_shell_command",
                    "tool_input": {"command": cmd},
                    "tool_response": {"error": "execution failed"},
                },
                {
                    "hook_event_name": "AfterTool",
                    "cwd": str(ws),
                    "tool_name": "run_shell_command",
                    "tool_input": {"command": cmd},
                    "status": "ERROR",
                },
            ]
            for payload in failed_payloads:
                with self.subTest(payload=payload):
                    dec = evaluate_payload(payload, cfg)
                    self.assertNotIn("trials.recorded", dec.rule_ids)
                    self.assertIn("failed command", dec.reason.lower())
            self.assertEqual(read_trial_count(ledger), 0)

            # Successful exit_code=0 / "Command exited with code 0." still records!
            ok_dec = evaluate_payload(
                {
                    "hookEventName": "PostToolUse",
                    "cwd": str(ws),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                    "toolResponse": "Command exited with code 0.\np99=104.2 z=2.85",
                },
                cfg,
            )
            self.assertIn("trials.recorded", ok_dec.rule_ids)
            self.assertEqual(read_trial_count(ledger), 1)
            rows = read_trial_records(ledger)
            self.assertAlmostEqual(float(rows[0]["z_stat"]), 2.85, places=6)


class TestDeltaBriefHashesAndPrioritization(unittest.TestCase):
    def test_delta_dedup_roundtrip_cmd_preview_redaction_and_check_report_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, brief, report, logs_dir = _make_git_eval_repo(Path(td))
            # Add 5 sibling briefs so single-file edits stay under half the map (delta mode).
            for idx in range(1, 6):
                other = repo / "experiments" / f"exp_{idx:02d}" / "hypothesis.md"
                other.parent.mkdir(parents=True, exist_ok=True)
                other.write_text(f"# Sibling Brief {idx}\n", encoding="utf-8")

            ledger = repo / ".agents" / "state" / "epistemic_trials.jsonl"
            clear_brief_hash_cache()

            # Verify zero git subprocesses are spawned during brief discovery & trial append.
            with mock.patch("subprocess.run", side_effect=AssertionError("git subprocess forbidden")):
                secret_cmd = (
                    "API_KEY=supersecretvalue123 python3 experiments/cache/run_eval.py "
                    "--token mytoken456 --url https://alice:pw789@example.org/api "
                    "--header 'Bearer abcdef1234567890' --key sk-1234567890abcdef1234 "
                    + ("--pad " + "x" * 220)
                )
                r1 = append_trial_record(ledger, cmd=secret_cmd, z_stat=2.90, workspace_root=repo)
                r2 = append_trial_record(
                    ledger, cmd="python3 experiments/cache/run_eval.py --seed 2", z_stat=3.10, workspace_root=repo
                )

                # Modify 1 of 6 briefs -> should emit brief_hashes_delta (1 <= 6/2).
                sib1 = repo / "experiments" / "exp_01" / "hypothesis.md"
                sib1.write_text("# Sibling Brief 1 updated\n", encoding="utf-8")
                r3 = append_trial_record(
                    ledger, cmd="python3 experiments/cache/run_eval.py --seed 3", z_stat=3.25, workspace_root=repo
                )

                # Remove 1 brief -> delta with removed=[...].
                sib5 = repo / "experiments" / "exp_05" / "hypothesis.md"
                sib5.unlink()
                r4 = append_trial_record(
                    ledger, cmd="python3 experiments/cache/run_eval.py --seed 4", z_stat=3.40, workspace_root=repo
                )

                # Modify 4 of 5 remaining briefs (> half) -> falls back to full keyframe.
                for idx in range(1, 5):
                    p = repo / "experiments" / f"exp_{idx:02d}" / "hypothesis.md"
                    p.write_text(f"# Sibling Brief {idx} v3\n", encoding="utf-8")
                r5 = append_trial_record(
                    ledger, cmd="python3 experiments/cache/run_eval.py --seed 5", z_stat=3.55, workspace_root=repo
                )

            # Verify cmd_preview redaction & length <= 200.
            preview = str(r1.get("cmd_preview") or "")
            self.assertTrue(preview)
            self.assertLessEqual(len(preview), 200)
            for leaked in ("supersecretvalue123", "mytoken456", "pw789", "abcdef1234567890", "sk-1234567890abcdef1234"):
                self.assertNotIn(leaked, preview)
            self.assertIn("<REDACTED>", preview)

            # Verify raw on-disk encoding for rows 1..5.
            raw_rows = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(raw_rows), 5)
            self.assertIn("brief_hashes", raw_rows[0])
            self.assertIn("brief_manifest_sha256", raw_rows[0])

            self.assertTrue(raw_rows[1].get("brief_hashes_unchanged"))
            self.assertNotIn("brief_hashes", raw_rows[1])
            self.assertEqual(raw_rows[1]["brief_manifest_sha256"], raw_rows[0]["brief_manifest_sha256"])

            self.assertIn("brief_hashes_delta", raw_rows[2])
            self.assertNotIn("brief_hashes", raw_rows[2])
            self.assertIn("experiments/exp_01/hypothesis.md", raw_rows[2]["brief_hashes_delta"]["added_or_changed"])
            self.assertEqual(raw_rows[2]["brief_hashes_delta"]["removed"], [])

            self.assertIn("brief_hashes_delta", raw_rows[3])
            self.assertNotIn("brief_hashes", raw_rows[3])
            self.assertEqual(raw_rows[3]["brief_hashes_delta"]["removed"], ["experiments/exp_05/hypothesis.md"])

            # Row 5 changed > half the map -> full keyframe fallback.
            self.assertIn("brief_hashes", raw_rows[4])
            self.assertNotIn("brief_hashes_delta", raw_rows[4])
            self.assertEqual(r5["brief_manifest_sha256"], compute_brief_manifest_sha256(raw_rows[4]["brief_hashes"]))
            self.assertEqual(r2["brief_hashes_unchanged"], True)
            self.assertIn("brief_hashes_delta", r3)
            self.assertIn("brief_hashes_delta", r4)

            # read_trial_records transparently materializes full brief_hashes on every row!
            mat_rows = read_trial_records(ledger)
            self.assertEqual(len(mat_rows), 5)
            for idx, mr in enumerate(mat_rows):
                self.assertIsInstance(mr.get("brief_hashes"), dict)
                self.assertEqual(
                    compute_brief_manifest_sha256(mr["brief_hashes"]),
                    raw_rows[idx]["brief_manifest_sha256"],
                )
            self.assertEqual(len(mat_rows[0]["brief_hashes"]), 6)
            self.assertEqual(mat_rows[1]["brief_hashes"], mat_rows[0]["brief_hashes"])
            self.assertNotIn("experiments/exp_05/hypothesis.md", mat_rows[3]["brief_hashes"])

            # check-report (audit_report) remains 100% compatible with delta/unchanged ledgers!
            report.write_text(
                report.read_text(encoding="utf-8")
                + "\n## Multiple Testing\n- Cumulative trials: K = 5\n- Observed z = 3.55\n",
                encoding="utf-8",
            )
            run_git(repo, "add", "experiments/cache/REPORT.md")
            run_git(repo, "commit", "-m", "eval: disclose K=5")
            cfg = EpistemicConfig(
                check_report=ReportConfig(require_deflated_hurdle=True, hurdle_alpha=0.05),
            )
            audit_ok = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg,
            )
            by_ok = {c.name: c for c in audit_ok.checks}
            self.assertEqual(by_ok["git_preregistration_order"].status, "pass", msg=str(by_ok["git_preregistration_order"]))
            self.assertEqual(by_ok["deflated_trial_hurdle"].status, "pass", msg=str(by_ok["deflated_trial_hurdle"]))

    def test_gt_64_brief_discovery_and_priority_ordering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            # Create 80 historical briefs under archive/ (exceeds legacy cap of 64) + 5 active under experiments/.
            base_mtime = 1_700_000_000
            for idx in range(80):
                p = ws / "archive" / f"a_{idx:03d}" / "hypothesis.md"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(f"# Archived {idx}\n", encoding="utf-8")
                os.utime(p, (base_mtime + idx, base_mtime + idx))

            newest_exp = ws / "experiments" / "z_active" / "hypothesis.md"
            newest_exp.parent.mkdir(parents=True, exist_ok=True)
            newest_exp.write_text("# Active Experiment Brief\n", encoding="utf-8")
            os.utime(newest_exp, (base_mtime + 10_000, base_mtime + 10_000))

            older_exp = ws / "experiments" / "a_older" / "hypothesis.md"
            older_exp.parent.mkdir(parents=True, exist_ok=True)
            older_exp.write_text("# Older Experiment Brief\n", encoding="utf-8")
            os.utime(older_exp, (base_mtime + 50, base_mtime + 50))

            # Default cap (512) discovers all 82 briefs without dropping the 65th+!
            clear_brief_hash_cache()
            hashes, _ = discover_prereg_brief_hashes(ws)
            self.assertEqual(len(hashes), 82)
            self.assertIn("experiments/z_active/hypothesis.md", hashes)

            # Under a tight cap, active experiments/** and newest mtime_ns take strict priority over older archive/ files.
            with mock.patch.object(prereg_mod, "_MAX_DISCOVERED_BRIEFS", 5):
                top5, _ = discover_prereg_brief_hashes(ws)
            self.assertEqual(len(top5), 5)
            self.assertIn("experiments/z_active/hypothesis.md", top5)
            self.assertIn("experiments/a_older/hypothesis.md", top5)
            # Remaining 3 slots must go to the 3 newest archive files (079, 078, 077), not 000..002!
            self.assertIn("archive/a_079/hypothesis.md", top5)
            self.assertIn("archive/a_078/hypothesis.md", top5)
            self.assertIn("archive/a_077/hypothesis.md", top5)
            self.assertNotIn("archive/a_000/hypothesis.md", top5)

            # Verify stat-cache hit returns identical digest and updates cleanly when file changes.
            h_before = compute_file_hashes(newest_exp)
            h_cached = compute_file_hashes(newest_exp)
            self.assertEqual(h_before, h_cached)
            newest_exp.write_text("# Active Experiment Brief v2 (changed length)\n", encoding="utf-8")
            h_after = compute_file_hashes(newest_exp)
            self.assertNotEqual(h_before, h_after)


class TestAuditAndCompactTrialsCLI(unittest.TestCase):
    def test_audit_trials_and_lossless_compact_trials_cli_and_check_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, brief, report, logs_dir = _make_git_eval_repo(Path(td))
            ledger = repo / ".agents" / "state" / "epistemic_trials.jsonl"
            ledger.parent.mkdir(parents=True, exist_ok=True)

            # Build a legacy bloated ledger with 20 repeated brief_hashes entries across 15 rows,
            # 2 manifest transitions, 1 burst cluster (< 15s), and rows missing z_stat.
            brief_sha, brief_blob = compute_file_hashes(brief)
            base_map: dict[str, dict[str, str]] = {
                "experiments/cache/hypothesis.md": {"sha256": brief_sha, "git_blob": brief_blob}
            }
            for idx in range(1, 20):
                base_map[f"experiments/hist_{idx:02d}/hypothesis.md"] = {
                    "sha256": f"{idx:064x}",
                    "git_blob": f"{idx:040x}",
                }

            base_dt = dt.datetime(2026, 11, 28, 10, 5, 0, tzinfo=dt.timezone.utc)
            legacy_rows: list[dict[str, object]] = []
            for k in range(1, 16):
                cur_map = {rel: dict(val) for rel, val in base_map.items()}
                if k >= 6:
                    cur_map["experiments/hist_01/hypothesis.md"] = {
                        "sha256": "a" * 64,
                        "git_blob": "b" * 40,
                    }
                if k >= 12:
                    cur_map["experiments/hist_02/hypothesis.md"] = {
                        "sha256": "c" * 64,
                        "git_blob": "d" * 40,
                    }
                # Rows 10..13 occur 3 seconds apart (burst cluster < 15s); others 60s apart.
                if k < 10:
                    ts = base_dt + dt.timedelta(seconds=60 * k)
                elif k <= 13:
                    ts = base_dt + dt.timedelta(seconds=600 + 3 * (k - 10))
                else:
                    ts = base_dt + dt.timedelta(seconds=900 + 60 * (k - 14))
                row: dict[str, object] = {
                    "trial_index": k,
                    "timestamp_utc": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "cmd_sha256": f"{k:064x}",
                    "brief_snapshot_taken": True,
                    "brief_hashes": cur_map,
                    "brief_path": "experiments/cache/hypothesis.md",
                    "brief_sha256": brief_sha,
                    "brief_git_blob": brief_blob,
                }
                if k in (1, 5, 15):
                    row["z_stat"] = round(2.5 + 0.1 * k, 2)
                legacy_rows.append(row)

            legacy_raw = "\n".join(json.dumps(r, separators=(",", ":")) for r in legacy_rows) + "\n"
            ledger.write_text(legacy_raw, encoding="utf-8")
            orig_bytes = ledger.read_bytes()
            orig_reconstructed = reconstruct_trial_brief_hashes(legacy_rows)

            # 1. audit-trials CLI --json (read-only)
            audit_proc = subprocess.run(
                [sys.executable, "-m", "epistemic_hooks", "audit-trials", "--cwd", str(repo), "--json"],
                text=True,
                capture_output=True,
                env=_cli_env(),
                check=True,
            )
            audit_data = json.loads(audit_proc.stdout)
            self.assertEqual(ledger.read_bytes(), orig_bytes)  # strictly read-only!
            self.assertTrue(audit_data["exists"])
            self.assertEqual(audit_data["effective_k"], 15)
            self.assertEqual(audit_data["row_count"], 15)
            self.assertEqual(audit_data["byte_size"], len(orig_bytes))
            self.assertEqual(audit_data["manifest_transitions"], 2)
            self.assertEqual(audit_data["distinct_manifests"], 3)
            self.assertEqual(audit_data["rows_with_z_stat"], 3)
            self.assertEqual(audit_data["rows_missing_z_stat"], 12)
            self.assertEqual(audit_data["burst_cluster_count"], 1)
            self.assertEqual(audit_data["burst_clusters"][0]["trial_indices"], [10, 11, 12, 13])
            self.assertGreater(audit_data["estimated_savings_pct"], 70.0)

            # Human-readable audit-trials output works cleanly too.
            audit_txt = subprocess.run(
                [sys.executable, "-m", "epistemic_hooks", "audit-trials", "--cwd", str(repo)],
                text=True,
                capture_output=True,
                env=_cli_env(),
                check=True,
            )
            self.assertIn("Effective K", audit_txt.stdout)
            self.assertIn("Burst clusters", audit_txt.stdout)

            # 2. compact-trials CLI --json (lossless in-place deduplication)
            compact_proc = subprocess.run(
                [sys.executable, "-m", "epistemic_hooks", "compact-trials", "--cwd", str(repo), "--json"],
                text=True,
                capture_output=True,
                env=_cli_env(),
                check=True,
            )
            compact_data = json.loads(compact_proc.stdout)
            self.assertTrue(compact_data["compacted"])
            self.assertTrue(compact_data["verified_lossless"])
            self.assertEqual(compact_data["effective_k"], 15)
            self.assertEqual(compact_data["row_count"], 15)
            self.assertEqual(compact_data["bytes_before"], len(orig_bytes))
            self.assertLess(compact_data["bytes_after"], compact_data["bytes_before"] // 3)
            self.assertEqual(compact_data["full_brief_hash_rows_after"], 1)
            self.assertEqual(compact_data["delta_brief_hash_rows_after"], 2)
            self.assertEqual(compact_data["unchanged_brief_hash_rows_after"], 12)

            # Verify exact lossless preservation of every field and reconstructed brief_hashes!
            after_rows = read_trial_records(ledger)
            self.assertEqual(len(after_rows), 15)
            self.assertEqual(read_trial_count(ledger), 15)
            for orig, after, expected_map in zip(legacy_rows, after_rows, orig_reconstructed):
                self.assertEqual(after["trial_index"], orig["trial_index"])
                self.assertEqual(after["cmd_sha256"], orig["cmd_sha256"])
                self.assertEqual(after.get("z_stat"), orig.get("z_stat"))
                self.assertEqual(after["brief_hashes"], expected_map)

            # Re-running compact-trials is idempotent.
            second = compact_trial_ledger(ledger)
            self.assertFalse(second["compacted"])
            self.assertEqual(second["bytes_saved"], 0)
            self.assertTrue(second["verified_lossless"])

            # Regression guard: neither src nor dst may hold an open file handle when
            # os.replace(src, dst) runs (prevents Windows PermissionError and POSIX inode-lock races).
            guard_ledger = Path(td) / "guard_trials.jsonl"
            guard_ledger.write_text(legacy_raw, encoding="utf-8")
            real_open = io.open
            real_mkstemp = tempfile.mkstemp
            real_close = os.close
            real_replace = os.replace
            open_by_path: dict[str, int] = {}
            open_fds: dict[int, str] = {}
            replace_calls: list[tuple[str, str]] = []

            def _norm_path(path_obj: Any) -> str:
                return os.path.normcase(os.path.realpath(os.fsdecode(path_obj)))

            class _TrackedHandle:
                def __init__(self, inner: Any, norm_p: str | None, owned_fd: int | None = None) -> None:
                    self._inner = inner
                    self._norm_p = norm_p
                    self._owned_fd = owned_fd
                    self._released = False

                def _release(self) -> None:
                    if not self._released:
                        self._released = True
                        if self._norm_p is not None:
                            open_by_path[self._norm_p] = max(0, open_by_path.get(self._norm_p, 0) - 1)
                        if self._owned_fd is not None:
                            open_fds.pop(self._owned_fd, None)

                def close(self) -> None:
                    try:
                        self._inner.close()
                    finally:
                        self._release()

                def __enter__(self) -> _TrackedHandle:
                    self._inner.__enter__()
                    return self

                def __exit__(self, *exc: object) -> Any:
                    try:
                        return self._inner.__exit__(*exc)
                    finally:
                        self._release()

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._inner, name)

            def _tracked_open(file: Any, *args: Any, **kwargs: Any) -> Any:
                fh = real_open(file, *args, **kwargs)
                if isinstance(file, int):
                    return _TrackedHandle(fh, open_fds.get(file), owned_fd=file)
                norm_p = _norm_path(file)
                open_by_path[norm_p] = open_by_path.get(norm_p, 0) + 1
                return _TrackedHandle(fh, norm_p)

            def _tracked_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
                fd, tmp_name = real_mkstemp(*args, **kwargs)
                norm_p = _norm_path(tmp_name)
                open_fds[fd] = norm_p
                open_by_path[norm_p] = open_by_path.get(norm_p, 0) + 1
                return fd, tmp_name

            def _tracked_close(fd: int) -> None:
                norm_p = open_fds.pop(fd, None)
                if norm_p is not None:
                    open_by_path[norm_p] = max(0, open_by_path.get(norm_p, 0) - 1)
                real_close(fd)

            def _tracked_replace(src: Any, dst: Any) -> None:
                src_norm = _norm_path(src)
                dst_norm = _norm_path(dst)
                self.assertEqual(
                    open_by_path.get(src_norm, 0),
                    0,
                    f"os.replace called while src still has open handle: {src}",
                )
                self.assertEqual(
                    open_by_path.get(dst_norm, 0),
                    0,
                    f"os.replace called while dst still has open handle: {dst}",
                )
                replace_calls.append((src_norm, dst_norm))
                real_replace(src, dst)

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(builtins, "open", side_effect=_tracked_open))
                stack.enter_context(mock.patch.object(io, "open", side_effect=_tracked_open))
                stack.enter_context(mock.patch.object(tempfile, "mkstemp", side_effect=_tracked_mkstemp))
                stack.enter_context(mock.patch.object(os, "close", side_effect=_tracked_close))
                stack.enter_context(mock.patch.object(os, "replace", side_effect=_tracked_replace))
                guard_res = compact_trial_ledger(guard_ledger)
            self.assertTrue(guard_res["compacted"])
            self.assertTrue(guard_res["verified_lossless"])
            self.assertEqual(len(replace_calls), 1)
            self.assertEqual(open_by_path.get(_norm_path(guard_ledger), 0), 0)
            self.assertTrue((guard_ledger.parent / f".{guard_ledger.name}.lock").is_file())
            post_row = append_trial_record(guard_ledger, cmd="python3 eval.py --seed 16")
            self.assertEqual(post_row["trial_index"], 16)
            self.assertEqual(read_trial_count(guard_ledger), 16)

            # audit_trial_ledger on missing file returns clean empty summary.
            missing_audit = audit_trial_ledger(repo / ".agents" / "state" / "does_not_exist.jsonl")
            self.assertFalse(missing_audit["exists"])
            self.assertEqual(missing_audit["effective_k"], 0)

            # check-report still passes identically after compaction!
            report.write_text(
                report.read_text(encoding="utf-8")
                + "\n## Multiple Testing\n- Cumulative trials: K = 15\n- Observed z = 4.00\n",
                encoding="utf-8",
            )
            run_git(repo, "add", "experiments/cache/REPORT.md")
            run_git(repo, "commit", "-m", "eval: disclose K=15")
            audit_after = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=EpistemicConfig(
                    check_report=ReportConfig(require_deflated_hurdle=True, hurdle_alpha=0.05)
                ),
            )
            by_after = {c.name: c for c in audit_after.checks}
            self.assertEqual(by_after["git_preregistration_order"].status, "pass")
            self.assertEqual(by_after["deflated_trial_hurdle"].status, "pass")


if __name__ == "__main__":
    unittest.main()
