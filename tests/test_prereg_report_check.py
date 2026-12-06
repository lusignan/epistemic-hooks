"""Real temporary git-repository tests for epistemic-hooks 12-check check-report (prereg.py)."""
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

from epistemic_hooks.config import EpistemicConfig, ReportConfig  # noqa: E402
from epistemic_hooks.prereg import (  # noqa: E402
    VALID_CHECK_STATUSES,
    audit_report,
    format_report_audit,
    parse_markdown_sections,
    parse_markdown_tables,
    parse_toml_subset,
)
from tests.helpers import REPO_ROOT, init_git_repo, run_git  # noqa: E402

ALL_12_CHECKS: tuple[str, ...] = (
    "answer_first",
    "evidence_grades",
    "baseline_reproduced",
    "git_preregistration_order",
    "paired_deltas_and_intervals",
    "cited_artifacts_exist",
    "path_containment",
    "provenance_sources",
    "log_storage_hygiene",
    "early_stop_justification",
    "evidence_mix_balance",
    "paired_quantities_in_deltas",
)


def _valid_brief() -> str:
    return (
        "# Experiment Brief: Redis L2 Cache Prefetch\n\n"
        "## Primary Question\n\n"
        "Does partitioned L2 cache prefetching reduce API p99 latency below 110 ms?\n\n"
        "## Baseline\n\n"
        "- Baseline API p99 latency: 142.8 ms\n"
        "- Baseline error rate: 0.0041\n"
    )


def _valid_report(*, include_provenance: bool = True) -> str:
    prov = (
        "## Provenance\n\n"
        "- Commit: `a1b2c3d4e5f6`\n"
        "- Start time: 2026-11-28T10:10:00Z\n"
        "- End time: 2026-11-28T10:55:00Z\n\n"
        "```bash\n"
        "python3 experiments/cache/run_eval.py --out experiments/cache/logs/results.json\n"
        "```\n\n"
        if include_provenance
        else ""
    )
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
        f"{prov}"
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
    def test_full_pass_all_12_checks_when_hypothesis_committed_before_outputs(self) -> None:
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
            report.write_text(_valid_report(include_provenance=True), encoding="utf-8")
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
                strict_reader=True,
            )
            self.assertTrue(audit.passed, msg=str(audit.to_dict()))
            self.assertEqual(audit.exit_code, 0)
            self.assertEqual(len(audit.checks), 12)
            by_name = {c.name: c for c in audit.checks}
            for expected in ALL_12_CHECKS:
                self.assertIn(by_name[expected].status, VALID_CHECK_STATUSES)
                self.assertEqual(by_name[expected].status, "pass", msg=f"{expected}: {by_name[expected]}")
            payload = audit.to_dict()
            self.assertEqual(payload["counts"], {"pass": 12, "fail": 0, "needs_reader": 0})
            self.assertTrue(payload["strict_reader"])
            formatted = format_report_audit(audit)
            self.assertIn("pass=12 fail=0 needs_reader=0", formatted)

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
                    "GIT_AUTHOR_DATE": "2026-11-28T11:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T11:00:00Z",
                },
            )

            # Commit 2: post-hoc hypothesis committed AFTER outputs -> fail!
            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(
                repo,
                "commit",
                "-m",
                "post-hoc hypothesis",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-11-28T12:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T12:00:00Z",
                },
            )

            audit = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            by_name = {c.name: c for c in audit.checks}
            self.assertEqual(by_name["git_preregistration_order"].status, "fail")
            self.assertEqual(audit.exit_code, 1)

    def test_same_commit_intro_returns_needs_reader_and_later_edit_fails(self) -> None:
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
            run_git(
                repo,
                "commit",
                "-m",
                "single combined commit",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-11-28T11:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T11:00:00Z",
                },
            )

            audit_lenient = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            by_name = {c.name: c for c in audit_lenient.checks}
            self.assertEqual(by_name["git_preregistration_order"].status, "needs_reader")
            self.assertEqual(audit_lenient.exit_code, 0)

            # strict_reader=True turns needs_reader into exit_code=1
            audit_strict = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                strict_reader=True,
            )
            self.assertFalse(audit_strict.passed)
            self.assertEqual(audit_strict.exit_code, 1)

            # Now edit brief in a subsequent commit after same-commit intro -> FAIL!
            brief.write_text(_valid_brief() + "\n- Post-hoc tweak\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(
                repo,
                "commit",
                "-m",
                "edit brief after combined commit",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-11-28T12:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T12:00:00Z",
                },
            )
            audit_after_edit = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            by_name_edit = {c.name: c for c in audit_after_edit.checks}
            self.assertEqual(by_name_edit["git_preregistration_order"].status, "fail")
            self.assertEqual(audit_after_edit.exit_code, 1)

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
            self.assertEqual(by_name["paired_deltas_and_intervals"].status, "fail")
            self.assertEqual(by_name["paired_quantities_in_deltas"].status, "fail")
            self.assertEqual(by_name["cited_artifacts_exist"].status, "fail")
            self.assertEqual(by_name["path_containment"].status, "fail")
            self.assertEqual(by_name["evidence_grades"].status, "fail")
            self.assertEqual(audit.exit_code, 1)

    def test_provenance_sources_optional_required_and_clock_ordering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)

            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(
                repo,
                "commit",
                "-m",
                "prereg",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-11-28T10:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T10:00:00Z",
                },
            )

            logs_dir.mkdir()
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"
            # Omitted optional provenance -> pass by default, partial timestamp -> needs_reader, missing required -> fail
            report.write_text(_valid_report(include_provenance=False), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(
                repo,
                "commit",
                "-m",
                "eval no prov",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-11-28T11:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T11:00:00Z",
                },
            )

            audit_opt = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            by_opt = {c.name: c for c in audit_opt.checks}
            self.assertEqual(by_opt["provenance_sources"].status, "pass")
            self.assertEqual(audit_opt.verdict, "pass")

            # Partial timestamps (start only, no end) when optional -> needs_reader
            partial_ts_report = _valid_report(include_provenance=False) + (
                "\n## Provenance\n- Start time: 2026-11-28T10:10:00Z\n"
            )
            report.write_text(partial_ts_report, encoding="utf-8")
            audit_partial = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual({c.name: c for c in audit_partial.checks}["provenance_sources"].status, "needs_reader")
            self.assertEqual(audit_partial.verdict, "needs_reader")

            report.write_text(_valid_report(include_provenance=False), encoding="utf-8")
            cfg_req = EpistemicConfig(check_report=ReportConfig(require_provenance_sources=True))
            audit_req = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_req,
            )
            self.assertEqual({c.name: c for c in audit_req.checks}["provenance_sources"].status, "fail")

            # Impossible clock order: end < start -> fail
            bad_clock = _valid_report(include_provenance=False) + (
                "\n## Provenance\n"
                "- Commit: `deadbe1`\n"
                "- Start time: 2026-11-28T10:55:00Z\n"
                "- End time: 2026-11-28T10:10:00Z\n"
                "```bash\npython3 experiments/cache/run_eval.py\n```\n"
            )
            report.write_text(bad_clock, encoding="utf-8")
            audit_clock = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual({c.name: c for c in audit_clock.checks}["provenance_sources"].status, "fail")

            # Git commit timestamp earlier than end - max_clock_skew_seconds -> fail
            future_end_report = _valid_report(include_provenance=False) + (
                "\n## Provenance\n"
                "- Commit: `deadbe1`\n"
                "- Start time: 2026-11-28T10:10:00Z\n"
                "- End time: 2026-11-28T14:00:00Z\n"
                "```bash\npython3 experiments/cache/run_eval.py\n```\n"
            )
            report.write_text(future_end_report, encoding="utf-8")
            audit_git_clock = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            self.assertEqual(
                {c.name: c for c in audit_git_clock.checks}["provenance_sources"].status,
                "fail",
            )

    def test_log_storage_hygiene_forbidden_json_allowed_and_zero_byte(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)

            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg")

            logs_dir.mkdir()
            report = exp_dir / "REPORT.md"
            report.write_text(_valid_report(), encoding="utf-8")

            # Empty logs dir -> needs_reader
            audit_empty = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual({c.name: c for c in audit_empty.checks}["log_storage_hygiene"].status, "needs_reader")

            # Zero-byte file -> needs_reader
            zero_file = logs_dir / "empty.log"
            zero_file.write_text("", encoding="utf-8")
            audit_zero = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual({c.name: c for c in audit_zero.checks}["log_storage_hygiene"].status, "needs_reader")
            zero_file.unlink()

            # Forbidden .pkl file -> fail
            pkl_file = logs_dir / "model.pkl"
            pkl_file.write_bytes(b"pickle")
            audit_pkl = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual({c.name: c for c in audit_pkl.checks}["log_storage_hygiene"].status, "fail")
            pkl_file.unlink()

            # forbid_json_log_dumps -> fail on .json
            json_file = logs_dir / "results.json"
            json_file.write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            cfg_no_json = EpistemicConfig(check_report=ReportConfig(forbid_json_log_dumps=True))
            audit_no_json = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_no_json,
            )
            self.assertEqual({c.name: c for c in audit_no_json.checks}["log_storage_hygiene"].status, "fail")

            # allowed_log_suffixes -> fail on unlisted suffix
            cfg_csv_only = EpistemicConfig(check_report=ReportConfig(allowed_log_suffixes=(".csv",)))
            audit_allowed = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_csv_only,
            )
            self.assertEqual({c.name: c for c in audit_allowed.checks}["log_storage_hygiene"].status, "fail")

    def test_early_stop_justification_floors_placement_and_open_questions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)

            brief = exp_dir / "hypothesis.md"
            brief.write_text(
                _valid_brief()
                + "\nMinimum budget: 4.0 hours\nMinimum iterations: 100\n\n"
                "## Open Questions\n"
                "- Does memory overhead remain bounded under fan-out?\n"
                "- Does eviction latency degrade on cold keys?\n",
                encoding="utf-8",
            )
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg")

            logs_dir.mkdir()
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"

            # 1. Floor met -> pass
            report.write_text(
                _valid_report() + "\nElapsed: 4.5 hours\nIterations completed: 120\n",
                encoding="utf-8",
            )
            audit_met = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual({c.name: c for c in audit_met.checks}["early_stop_justification"].status, "pass")

            # 2. Usage unrecorded (no timestamps, no duration/iters) -> needs_reader
            report.write_text(_valid_report(include_provenance=False), encoding="utf-8")
            audit_unrec = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual(
                {c.name: c for c in audit_unrec.checks}["early_stop_justification"].status,
                "needs_reader",
            )

            # 3. Below floor without early-stop section -> fail
            report.write_text(
                _valid_report() + "\nElapsed: 1.0 hours\nIterations completed: 25\n",
                encoding="utf-8",
            )
            audit_missing_es = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual(
                {c.name: c for c in audit_missing_es.checks}["early_stop_justification"].status,
                "fail",
            )

            # 4. Below floor with early-stop section omitting second open question -> fail
            report.write_text(
                _valid_report()
                + "\nElapsed: 1.0 hours\nIterations completed: 25\n\n"
                "## Early Stopping Justification\n\n"
                "Further compute would not change conclusions because the p99 gain plateaued. "
                "Memory overhead stayed at 6% under fan-out.\n",
                encoding="utf-8",
            )
            audit_partial_es = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual(
                {c.name: c for c in audit_partial_es.checks}["early_stop_justification"].status,
                "fail",
            )

            # 5. Below floor with complete closing early-stop section addressing all open questions -> pass
            report.write_text(
                _valid_report()
                + "\nElapsed: 1.0 hours\nIterations completed: 25\n\n"
                "## Early Stopping Justification\n\n"
                "Further compute would not change conclusions because the confidence interval "
                "already cleared the target threshold by 10x. "
                "Memory overhead remained bounded at 6% under peak fan-out, and eviction latency "
                "on cold keys showed zero degradation.\n",
                encoding="utf-8",
            )
            audit_full_es = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual(
                {c.name: c for c in audit_full_es.checks}["early_stop_justification"].status,
                "pass",
            )

    def test_evidence_mix_balance_and_row_level_paired_quantities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)

            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg")

            logs_dir.mkdir()
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"

            # Row 2 has delta without paired numbers; all external sources asserted; minus header without interval
            report.write_text(
                "# Report\n\n"
                "Yes, partitioned L2 cache prefetching reduced API p99 latency from 142.8 ms "
                "with error rate 0.0041.\n\n"
                "## Results\n\n"
                "| Metric | Baseline | Candidate | Candidate minus Baseline |\n"
                "|---|---:|---:|---:|\n"
                "| p99 | 142.8 | 104.2 | -38.6 |\n"
                "| error | n/a | n/a | -0.0001 |\n\n"
                "## External Sources\n\n"
                "| Source | Claim | Grade |\n"
                "|---|---|---|\n"
                "| Blog A | Prefetch helps | asserted |\n\n"
                "## Artifacts\n\n"
                "- `experiments/cache/run_eval.py`\n",
                encoding="utf-8",
            )
            audit = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            by_name = {c.name: c for c in audit.checks}
            # Table-level paired columns exist, interval omitted -> Check 5 is needs_reader
            self.assertEqual(by_name["paired_deltas_and_intervals"].status, "needs_reader")
            # Row-level paired values missing on row 2 -> Check 12 is fail
            self.assertEqual(by_name["paired_quantities_in_deltas"].status, "fail")
            # 100% asserted external sources -> needs_reader
            self.assertEqual(by_name["evidence_mix_balance"].status, "needs_reader")

            # mixed_research_mode fails when no external sources present
            no_ext = (
                "# Report\n\n"
                "Yes, partitioned L2 cache prefetching reduced API p99 latency from 142.8 ms "
                "with error rate 0.0041.\n\n"
                "## Results\n\n"
                "No-resample exact-count census across all endpoints.\n\n"
                "| Metric | Baseline | Candidate | Candidate minus Baseline |\n"
                "|---|---:|---:|---:|\n"
                "| p99 | 142.8 | 104.2 | -38.6 |\n"
            )
            report.write_text(no_ext, encoding="utf-8")
            cfg_mixed = EpistemicConfig(
                check_report=ReportConfig(
                    mixed_research_mode=True,
                    min_measured_grade_share=0.5,
                )
            )
            audit_mixed = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_mixed,
            )
            by_mixed = {c.name: c for c in audit_mixed.checks}
            self.assertEqual(by_mixed["evidence_mix_balance"].status, "fail")
            self.assertEqual(by_mixed["paired_deltas_and_intervals"].status, "pass")
            self.assertEqual(by_mixed["paired_quantities_in_deltas"].status, "pass")

            # Inverted uncertainty interval [lo, hi] where lo > hi -> fail
            inverted_ci = (
                "# Report\n\n"
                "Yes, partitioned L2 cache prefetching reduced API p99 latency from 142.8 ms "
                "with error rate 0.0041.\n\n"
                "## Results\n\n"
                "| Metric | Baseline | Candidate | Delta | 95% CI |\n"
                "|---|---:|---:|---:|---|\n"
                "| p99 | 142.8 | 104.2 | -38.6 | [-36.0, -41.2] |\n"
            )
            report.write_text(inverted_ci, encoding="utf-8")
            audit_inv = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual({c.name: c for c in audit_inv.checks}["paired_deltas_and_intervals"].status, "fail")

    def test_toml_subset_parser_and_fenced_markdown_parser(self) -> None:
        manifest_text = (REPO_ROOT / "examples" / "prereg-manifest.example.toml").read_text(encoding="utf-8")
        parsed = parse_toml_subset(manifest_text)
        self.assertEqual(parsed["experiment"]["name"], "redis-l2-prefetch-p99-ablation")
        self.assertEqual(parsed["experiment"]["baseline_metrics"], ["142.8", "0.0041"])
        self.assertEqual(parsed["evidence"]["valid_grades"], ["measured", "argued", "asserted"])
        self.assertEqual(parsed["logs"]["forbidden_suffixes"], [".pkl", ".pickle", ".joblib", ".dill"])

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

    def test_cli_check_report_json_strict_reader_and_missing_input_exit_2(self) -> None:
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
            run_git(
                repo,
                "commit",
                "-m",
                "prereg",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-11-28T10:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T10:00:00Z",
                },
            )

            logs.mkdir()
            (logs / "results.json").write_text("{}\n", encoding="utf-8")
            report = exp / "REPORT.md"
            report.write_text(
                _valid_report(include_provenance=False).replace("experiments/cache/", "exp/")
                + "\n## Provenance\n- Start time: 2026-11-28T10:10:00Z\n",
                encoding="utf-8",
            )
            run_git(repo, "add", ".")
            run_git(
                repo,
                "commit",
                "-m",
                "eval",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-11-28T11:00:00Z",
                    "GIT_COMMITTER_DATE": "2026-11-28T11:00:00Z",
                },
            )

            base_cmd = [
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
            ]
            proc_ok = subprocess.run(base_cmd, text=True, capture_output=True, env=env, check=False)
            self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stdout + proc_ok.stderr)
            data = json.loads(proc_ok.stdout)
            self.assertTrue(data["passed"])
            self.assertEqual(data["verdict"], "needs_reader")
            self.assertEqual(len(data["checks"]), 12)
            self.assertEqual(data["counts"]["needs_reader"], 1)

            # With --strict-reader, the single needs_reader causes exit 1
            proc_strict = subprocess.run(
                [*base_cmd, "--strict-reader"],
                text=True,
                capture_output=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc_strict.returncode, 1, msg=proc_strict.stdout + proc_strict.stderr)
            strict_data = json.loads(proc_strict.stdout)
            self.assertFalse(strict_data["passed"])
            self.assertTrue(strict_data["strict_reader"])

            # With --config setting strict_reader=true, exit 1 as well
            cfg_file = Path(tmp) / "epistemic.json"
            cfg_file.write_text(json.dumps({"strict_reader": True}), encoding="utf-8")
            proc_cfg = subprocess.run(
                [*base_cmd, "--config", str(cfg_file)],
                text=True,
                capture_output=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc_cfg.returncode, 1, msg=proc_cfg.stdout + proc_cfg.stderr)
            self.assertFalse(json.loads(proc_cfg.stdout)["passed"])

    def test_post_hoc_registration_edit_after_outputs_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)

            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg: lock hypothesis")

            logs_dir.mkdir(parents=True)
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"
            report.write_text(_valid_report(), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "eval: outputs")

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
            self.assertEqual(by_name["git_preregistration_order"].status, "fail")
            self.assertEqual(audit.exit_code, 1)

    def test_scripts_in_logs_dir_and_external_manifest_do_not_false_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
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

            exp_dir = repo / "experiments" / "cache"
            exp_dir.mkdir(parents=True)
            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg: lock hypothesis and runner")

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
            self.assertEqual(by_name["answer_first"].status, "pass", msg=str(by_name["answer_first"]))
            self.assertEqual(
                by_name["git_preregistration_order"].status,
                "pass",
                msg=str(by_name["git_preregistration_order"]),
            )
            self.assertEqual(
                by_name["path_containment"].status,
                "pass",
                msg=str(by_name["path_containment"]),
            )
            self.assertEqual(
                by_name["log_storage_hygiene"].status,
                "pass",
                msg=str(by_name["log_storage_hygiene"]),
            )
            self.assertTrue(audit.passed, msg=str(audit.to_dict()))

    def test_log_hygiene_symlink_and_script_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = init_git_repo(root / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)
            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg")

            logs_dir.mkdir()
            report = exp_dir / "REPORT.md"
            report.write_text(_valid_report(), encoding="utf-8")

            # Script alone in logs_dir does not satisfy non-empty logs check
            (logs_dir / "helper.py").write_text("print('helper')\n", encoding="utf-8")
            audit_script_only = audit_report(
                brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo
            )
            self.assertEqual(
                {c.name: c for c in audit_script_only.checks}["log_storage_hygiene"].status,
                "needs_reader",
            )

            # Forbidden .py suffix still fails even when allowed_log_suffixes is configured
            cfg_forbid_py = EpistemicConfig(
                check_report=ReportConfig(
                    forbidden_log_suffixes=(".pkl", ".py"),
                    allowed_log_suffixes=(".csv",),
                )
            )
            audit_forbid_py = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_forbid_py,
            )
            self.assertEqual(
                {c.name: c for c in audit_forbid_py.checks}["log_storage_hygiene"].status,
                "fail",
            )

            # External symlink inside logs_dir must not crash with ValueError
            outside_log = root / "external.csv"
            outside_log.write_text("metric,val\np99,104.2\n", encoding="utf-8")
            (logs_dir / "linked.csv").symlink_to(outside_log)
            cfg_allow_csv = EpistemicConfig(
                check_report=ReportConfig(allowed_log_suffixes=(".csv",))
            )
            audit_symlink = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_allow_csv,
            )
            self.assertEqual(
                {c.name: c for c in audit_symlink.checks}["log_storage_hygiene"].status,
                "pass",
                msg=str({c.name: c for c in audit_symlink.checks}["log_storage_hygiene"]),
            )

    def test_early_stop_iteration_regex_and_child_subheadings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_git_repo(Path(tmp) / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)

            brief = exp_dir / "hypothesis.md"
            brief.write_text(
                _valid_brief()
                + "\nmin_budget_hours: 4.0\nmin_iterations: 100\n\n"
                "## Open Questions\n"
                "- Does memory overhead remain bounded under fan-out?\n"
                "- Does eviction latency degrade on cold keys?\n",
                encoding="utf-8",
            )
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg")

            logs_dir.mkdir()
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"

            # Must not misparse "4" from "4.5 hours" before "Iterations completed: 120."
            report.write_text(
                _valid_report()
                + "\nElapsed: 4.5 hours\nRun stopped after 4.5 hours. Iterations completed: 120.\n",
                encoding="utf-8",
            )
            audit_iters = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual(
                {c.name: c for c in audit_iters.checks}["early_stop_justification"].status,
                "pass",
                msg=str({c.name: c for c in audit_iters.checks}["early_stop_justification"]),
            )

            # Must not misparse "2026" from "Run completed 2026-11-28" as iterations
            report.write_text(
                _valid_report(include_provenance=False)
                + "\nElapsed: 4.5 hours\nRun completed 2026-11-28 cleanly.\n",
                encoding="utf-8",
            )
            audit_date = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual(
                {c.name: c for c in audit_date.checks}["early_stop_justification"].status,
                "needs_reader",
                msg=str({c.name: c for c in audit_date.checks}["early_stop_justification"]),
            )

            # Child subheadings under ## Early Stopping Justification must be absorbed
            report.write_text(
                _valid_report()
                + "\nElapsed: 1.0 hours\nIterations completed: 25\n\n"
                "## Early Stopping Justification\n\n"
                "Further compute would not change conclusions because the p99 gain plateaued.\n\n"
                "### Open Question 1: Memory Overhead\n\n"
                "Memory overhead remained bounded at 6% under fan-out.\n\n"
                "### Open Question 2: Eviction Latency\n\n"
                "Eviction latency on cold keys showed zero degradation.\n\n"
                "## Artifacts\n\n"
                "- `experiments/cache/run_eval.py`\n",
                encoding="utf-8",
            )
            audit_sub = audit_report(brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo)
            self.assertEqual(
                {c.name: c for c in audit_sub.checks}["early_stop_justification"].status,
                "pass",
                msg=str({c.name: c for c in audit_sub.checks}["early_stop_justification"]),
            )

    def test_prereg_outside_repo_fails_and_duplicate_headings_and_comma_intervals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = init_git_repo(root / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)
            logs_dir.mkdir()

            outside_brief = root / "hypothesis.md"
            outside_brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"
            report.write_text(_valid_report(), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "outputs with external brief")

            # Brief outside repo_root must fail git_preregistration_order (not silently pass)
            audit_ext = audit_report(
                brief_path=outside_brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            self.assertEqual(
                {c.name: c for c in audit_ext.checks}["git_preregistration_order"].status,
                "fail",
            )

            # Comma-formatted bracket interval [1,050.0, 1,150.0] passes interval detection
            brief_in = exp_dir / "hypothesis.md"
            brief_in.write_text(_valid_brief(), encoding="utf-8")
            report.write_text(
                "# Report\n\n"
                "Yes, partitioned L2 cache prefetching reduced API p99 latency from 142.8 ms "
                "with error rate 0.0041.\n\n"
                "## Results\n\n"
                "| Metric | Baseline | Candidate | Delta | Interval |\n"
                "|---|---:|---:|---:|---|\n"
                "| throughput | 1,000.0 | 2,100.0 | +1,100.0 | [1,050.0, 1,150.0] |\n",
                encoding="utf-8",
            )
            audit_comma = audit_report(
                brief_path=brief_in,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            by_comma = {c.name: c for c in audit_comma.checks}
            self.assertEqual(by_comma["paired_deltas_and_intervals"].status, "pass")
            self.assertEqual(by_comma["paired_quantities_in_deltas"].status, "pass")

            # Duplicate ### Results headings must not leak exact-count disclosure across sections
            report.write_text(
                "# Report\n\n"
                "Yes, partitioned L2 cache prefetching reduced API p99 latency from 142.8 ms "
                "with error rate 0.0041.\n\n"
                "## Experiment A\n\n"
                "### Results\n\n"
                "No-resample exact-count census.\n\n"
                "| Metric | Baseline | Candidate | Delta |\n"
                "|---|---:|---:|---:|\n"
                "| p99 | 142.8 | 104.2 | -38.6 |\n\n"
                "## Experiment B\n\n"
                "### Results\n\n"
                "| Metric | Baseline | Candidate | Delta |\n"
                "|---|---:|---:|---:|\n"
                "| p99 | 142.8 | 110.0 | -32.8 |\n",
                encoding="utf-8",
            )
            audit_dup = audit_report(
                brief_path=brief_in,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            by_dup = {c.name: c for c in audit_dup.checks}
            self.assertEqual(by_dup["paired_deltas_and_intervals"].status, "needs_reader")
            self.assertEqual(by_dup["paired_quantities_in_deltas"].status, "needs_reader")

    def test_path_containment_preserves_leading_dot_on_hidden_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = init_git_repo(root / "repo")
            exp_dir = repo / "experiments" / "cache"
            logs_dir = exp_dir / "logs"
            exp_dir.mkdir(parents=True)

            manifest = exp_dir / "scope_manifest.toml"
            manifest.write_text(
                '[experiment]\n'
                'allowed_write_paths = [\n'
                '    ".agents/skills/research-loop/SKILL.md",\n'
                '    "./.claude/settings.json",\n'
                ']\n',
                encoding="utf-8",
            )
            brief = exp_dir / "hypothesis.md"
            brief.write_text(_valid_brief(), encoding="utf-8")
            (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "prereg: lock brief and manifest")

            # Commit touching declared hidden dot-directory paths must pass containment
            skill_file = repo / ".agents" / "skills" / "research-loop" / "SKILL.md"
            skill_file.parent.mkdir(parents=True, exist_ok=True)
            skill_file.write_text("# Skill\n", encoding="utf-8")
            claude_cfg = repo / ".claude" / "settings.json"
            claude_cfg.parent.mkdir(parents=True, exist_ok=True)
            claude_cfg.write_text('{"hooks": {}}\n', encoding="utf-8")

            logs_dir.mkdir(parents=True, exist_ok=True)
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            report = exp_dir / "REPORT.md"
            report.write_text(_valid_report(), encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "eval: report with declared hidden paths")

            audit_ok = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                manifest_path=manifest,
            )
            by_ok = {c.name: c for c in audit_ok.checks}
            self.assertEqual(
                by_ok["path_containment"].status,
                "pass",
                msg=str(by_ok["path_containment"]),
            )

            # An undeclared hidden dot-directory path must fail containment
            undeclared_hidden = repo / ".github" / "workflows" / "ci.yml"
            undeclared_hidden.parent.mkdir(parents=True, exist_ok=True)
            undeclared_hidden.write_text("name: ci\n", encoding="utf-8")
            report.write_text(_valid_report() + "\n", encoding="utf-8")
            run_git(repo, "add", ".")
            run_git(repo, "commit", "-m", "eval: touch undeclared hidden path")

            audit_bad = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                manifest_path=manifest,
            )
            by_bad = {c.name: c for c in audit_bad.checks}
            self.assertEqual(
                by_bad["path_containment"].status,
                "fail",
                msg=str(by_bad["path_containment"]),
            )
            self.assertTrue(
                any(".github/workflows/ci.yml" in ev for ev in by_bad["path_containment"].evidence),
                msg=str(by_bad["path_containment"].evidence),
            )

            # Dotless manifest entry must not falsely match hidden dot-directory file
            dotless_manifest = exp_dir / "dotless_manifest.toml"
            dotless_manifest.write_text(
                '[experiment]\n'
                'allowed_write_paths = [\n'
                '    "agents/skills/research-loop/SKILL.md",\n'
                '    "claude/settings.json",\n'
                '    ".github/workflows/ci.yml",\n'
                ']\n',
                encoding="utf-8",
            )
            audit_dotless = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                manifest_path=dotless_manifest,
            )
            by_dotless = {c.name: c for c in audit_dotless.checks}
            self.assertEqual(
                by_dotless["path_containment"].status,
                "fail",
                msg=str(by_dotless["path_containment"]),
            )


if __name__ == "__main__":
    unittest.main()
