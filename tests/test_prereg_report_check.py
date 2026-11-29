"""Real temporary git-repository tests for epistemic-hooks check-report (prereg.py)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from epistemic_hooks.prereg import (  # noqa: E402
    audit_report,
    parse_markdown_sections,
    parse_markdown_tables,
    parse_toml_subset,
)
from tests.helpers import REPO_ROOT, init_git_repo, run_git  # noqa: E402


def _valid_brief() -> str:
    return (
        "# Experiment Brief: Redis L2 Cache Prefetch\n\n"
        "## Primary Question\n\n"
        "Does partitioned L2 cache prefetching reduce API p99 latency below 110 ms?\n\n"
        "## Baseline\n\n"
        "- Baseline API p99 latency: 142.8 ms\n"
        "- Baseline error rate: 0.0041\n"
    )


def _valid_report() -> str:
    return (
        "# Redis L2 Cache Prefetch Evaluation Report\n\n"
        "Yes: partitioned L2 cache prefetching reduced API p99 latency from 142.8 ms to 104.2 ms "
        "(-38.6 ms, 95% CI [-41.2, -36.0]) while holding error rate at 0.0041.\n\n"
        "## Results\n\n"
        "| Metric | Baseline | Candidate | Delta | 95% CI |\n"
        "|---|---:|---:|---:|---|\n"
        "| API p99 latency (ms) | 142.8 | 104.2 | -38.6 | [-41.2, -36.0] |\n"
        "| Error rate | 0.0041 | 0.0041 | 0.0000 | [-0.0002, 0.0002] |\n\n"
        "## External Sources\n\n"
        "| Source | Claim | Grade |\n"
        "|---|---|---|\n"
        "| Redis 7.4 Release Notes | Pipelined prefetch lowers tail RTT | measured |\n"
        "| Internal RFC-42 | Partitioning avoids hot-key lock contention | argued |\n\n"
        "## Artifacts\n\n"
        "- Runner script: `experiments/cache/run_eval.py`\n"
        "- Raw metrics: [results.json](experiments/cache/logs/results.json)\n\n"
        "```markdown\n"
        "# Fake Heading Inside Code Fence\n"
        "| Bad | Delta |\n"
        "|---|---|\n"
        "| x | -5.0 |\n"
        "```\n"
    )


class TestPreregReportCheck(unittest.TestCase):
    def test_full_pass_when_hypothesis_committed_before_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)

            # Commit 1: preregistration brief + runner script.
            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            script = exp_dir / "run_eval.py"
            script.write_text("print('ok')\n", encoding="utf-8")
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

            # Commit 2: output logs + report strictly after preregistration.
            logs_dir.mkdir(parents=True)
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"
            report.write_text(_valid_report(), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(
                repo,
                "commit",
                "-m",
                "eval: commit measured logs and report",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-11-28T11:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T11:00:00Z",
                },
            )

            audit = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            self.assertTrue(audit.passed, msg=str(audit.to_dict()))
            self.assertEqual(audit.exit_code, 0)
            by_name = {c.name: c for c in audit.checks}
            for expected in (
                "answer_first",
                "evidence_grades",
                "baseline_reproduced",
                "git_preregistration_order",
                "paired_deltas_and_intervals",
                "cited_artifacts_exist",
                "path_containment",
            ):
                self.assertEqual(by_name[expected].status, "PASS", msg=f"{expected}: {by_name[expected]}")

    def test_post_hoc_hypothesis_committed_after_outputs_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            logs_dir.mkdir(parents=True)

            # Commit 1: outputs committed FIRST!
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"
            report.write_text(_valid_report(), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(
                repo,
                "commit",
                "-m",
                "eval: commit outputs first",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-11-28T10:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T10:00:00Z",
                },
            )

            # Commit 2: post-hoc hypothesis committed AFTER outputs -> FAIL!
            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(
                repo,
                "commit",
                "-m",
                "post-hoc hypothesis",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-11-28T11:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T11:00:00Z",
                },
            )

            audit = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            by_name = {c.name: c for c in audit.checks}
            self.assertEqual(by_name["git_preregistration_order"].status, "FAIL")
            self.assertEqual(audit.exit_code, 1)

    def test_same_commit_registration_and_output_returns_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            logs_dir.mkdir(parents=True)

            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"
            report.write_text(_valid_report(), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "single combined commit")

            audit = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            by_name = {c.name: c for c in audit.checks}
            self.assertEqual(by_name["git_preregistration_order"].status, "NEEDS_REVIEW")
            self.assertEqual(audit.exit_code, 0)

    def test_delta_intervals_missing_script_and_path_containment_violations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            (repo / "src").mkdir()
            exp_dir.mkdir(parents=True)

            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg")

            # Bad report: delta table lacks paired quantities & CI, cites missing script, invalid grade,
            # and commit ALSO writes outside declared scope into src/unrelated.py!
            logs_dir.mkdir(parents=True)
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            (repo / "src" / "unrelated.py").write_text("LEAK = True\n", encoding="utf-8")
            report = exp_dir / "REPORT.md"
            report.write_text(
                "# Report\n\n"
                "Yes, partitioned L2 cache prefetching improved API p99 latency from 142.8 ms "
                "with error rate 0.0041.\n\n"
                "## Results\n\n"
                "| Metric | Delta |\n"
                "|---|---:|\n"
                "| p99 latency | -38.6 |\n\n"
                "## External Sources\n\n"
                "| Source | Claim | Grade |\n"
                "|---|---|---|\n"
                "| Blog Post | Faster cache | guessed |\n\n"
                "## Scripts\n\n"
                "- `experiments/cache/nonexistent_runner.py`\n",
                encoding="utf-8",
            )
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "eval with violations")

            audit = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            by_name = {c.name: c for c in audit.checks}
            self.assertEqual(by_name["paired_deltas_and_intervals"].status, "FAIL")
            self.assertEqual(by_name["cited_artifacts_exist"].status, "FAIL")
            self.assertEqual(by_name["path_containment"].status, "FAIL")
            self.assertEqual(by_name["evidence_grades"].status, "FAIL")
            self.assertEqual(audit.exit_code, 1)

    def test_toml_subset_parser_and_fenced_markdown_parser(self) -> None:
        manifest_text = (REPO_ROOT / "examples" / "prereg-manifest.example.toml").read_text(encoding="utf-8")
        parsed = parse_toml_subset(manifest_text)
        self.assertEqual(parsed["experiment"]["name"], "redis-l2-prefetch-p99-ablation")
        self.assertEqual(parsed["experiment"]["baseline_metrics"], ["142.8", "0.0041"])
        self.assertEqual(parsed["evidence"]["valid_grades"], ["measured", "argued", "asserted"])

        md = (
            "# Real Heading\n\n"
            "```markdown\n"
            "## Fake Heading\n"
            "| A | B |\n"
            "|---|---|\n"
            "| 1 | 2 |\n"
            "```\n"
        )
        self.assertEqual([s.heading for s in parse_markdown_sections(md)], ["Real Heading"])
        self.assertEqual(parse_markdown_tables(md), ())

    def test_cli_check_report_json_and_missing_input_exit_2(self) -> None:
        env = {
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG": "1",
        }
        proc_missing = subprocess.run(
            [
                sys.executable,
                "-m",
                "epistemic_hooks",
                "check-report",
                "--brief",
                "/nonexistent/brief.md",
                "--report",
                "/nonexistent/report.md",
                "--logs",
                "/nonexistent/logs",
            ],
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc_missing.returncode, 2)

        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp = repo / "exp"
            logs = exp / "logs"
            exp.mkdir()
            brief = exp / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp / "run_eval.py").write_text("pass\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg")

            logs.mkdir()
            (logs / "results.json").write_text("{}\n", encoding="utf-8")
            report = exp / "REPORT.md"
            report.write_text(
                _valid_report().replace("experiments/cache/", "exp/"),
                encoding="utf-8",
            )
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "eval")

            proc_ok = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "epistemic_hooks",
                    "check-report",
                    "--brief",
                    str(brief),
                    "--report",
                    str(report),
                    "--logs",
                    str(logs),
                    "--root",
                    str(repo),
                    "--json",
                ],
                text=True,
                capture_output=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stdout + proc_ok.stderr)
            data = json.loads(proc_ok.stdout)
            self.assertTrue(data["passed"])
            self.assertEqual(len(data["checks"]), 7)

    def test_post_hoc_registration_edit_after_outputs_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)

            # Commit A: initial preregistration.
            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg: lock hypothesis")

            # Commit B: outputs committed after initial preregistration.
            logs_dir.mkdir(parents=True)
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"
            report.write_text(_valid_report(), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "eval: outputs")

            # Commit C: post-hoc rewrite of hypothesis.md AFTER outputs were committed!
            brief.write_text(_valid_brief() + "\n- Post-hoc threshold tweak\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "post-hoc edit hypothesis")

            audit = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            by_name = {c.name: c for c in audit.checks}
            self.assertEqual(by_name["git_preregistration_order"].status, "FAIL")
            self.assertEqual(audit.exit_code, 1)

    def test_scripts_in_logs_dir_and_external_manifest_do_not_false_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            # Initial repo commit creates unrelated src/app.py and external examples/manifest.toml.
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text("APP = 1\n", encoding="utf-8")
            (repo / "examples").mkdir()
            ext_manifest = repo / "examples" / "manifest.toml"
            ext_manifest.write_text(
                '[experiment]\nname = "short-tokens"\n'
                'primary_question = "Does L2 reduce p99?"\n'
                'baseline_metrics = ["142.8", "0.0041"]\n',
                encoding="utf-8",
            )
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "initial repo scaffold")

            # Commit 2: preregistration brief + runner script + co-located manifest inside exp_dir.
            exp_dir = repo / "experiments" / "cache"
            exp_dir.mkdir(parents=True)
            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg: lock hypothesis and runner")

            # Commit 3: measured outputs inside exp_dir (passing logs_dir=exp_dir directly).
            (exp_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"
            report.write_text(
                "# Report\n\n"
                "Yes, L2 reduced p99 from 142.8 ms to 104.2 ms with error rate 0.0041.\n\n"
                "## Results\n\n"
                "| Metric | Baseline | Candidate | Delta | 95% CI |\n"
                "|---|---:|---:|---:|---|\n"
                "| p99 | 142.8 | 104.2 | -38.6 | [-41.2, -36.0] |\n\n"
                "## Artifacts\n\n"
                "- `experiments/cache/run_eval.py`\n"
                "- `experiments/cache/results.json`\n",
                encoding="utf-8",
            )
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "eval: outputs and report")

            audit = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=exp_dir,
                repo_root=repo,
                manifest_path=ext_manifest,
            )
            by_name = {c.name: c for c in audit.checks}
            self.assertEqual(by_name["answer_first"].status, "PASS", msg=str(by_name["answer_first"]))
            self.assertEqual(
                by_name["git_preregistration_order"].status,
                "PASS",
                msg=str(by_name["git_preregistration_order"]),
            )
            self.assertEqual(
                by_name["path_containment"].status,
                "PASS",
                msg=str(by_name["path_containment"]),
            )
            self.assertTrue(audit.passed, msg=str(audit.to_dict()))


if __name__ == "__main__":
    unittest.main()
