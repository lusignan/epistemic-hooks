"""Regression tests for check-report hardening, dry-run exclusion, and harvester provenance guards."""
from __future__ import annotations

import contextlib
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

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from epistemic_hooks import (  # noqa: E402
    EpistemicConfig,
    LoopIntegrityError,
    ReportConfig,
    append_trial_record,
    audit_report,
    cli,
    decide,
    read_trial_count,
    verify_title_match,
)
from epistemic_hooks import harvester as hv  # noqa: E402
from epistemic_hooks.clock import decode_file_uri  # noqa: E402
from epistemic_hooks.prereg import (  # noqa: E402
    _normalize_cited_artifact_ref,
    _section_declares_null_verdict,
)


def _run_git(repo: Path, *args: str, date_iso: str = "2026-11-28T10:00:00Z") -> None:
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "Test Runner"
    env["GIT_AUTHOR_EMAIL"] = "test@example.invalid"
    env["GIT_COMMITTER_NAME"] = "Test Runner"
    env["GIT_COMMITTER_EMAIL"] = "test@example.invalid"
    env["GIT_AUTHOR_DATE"] = date_iso
    env["GIT_COMMITTER_DATE"] = date_iso
    res = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr}")


def _cli(argv: list[str]) -> tuple[int, Any, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    txt = out.getvalue().strip()
    return rc, (json.loads(txt) if txt.startswith(("{", "[")) else txt), err.getvalue()


def _brief_text() -> str:
    return (
        "# Preregistered Brief: Cache Prefetch\n\n"
        "## Primary Question\n"
        "Does partitioned L2 cache prefetching reduce API p99 latency without raising error rate?\n\n"
        "## Baseline\n"
        "- Baseline p99 latency: 142.8 ms\n"
        "- Baseline error rate: 0.0041\n"
    )


def _report_text(
    *,
    opening: str | None = None,
    artifacts_block: str | None = None,
    extra: str = "",
) -> str:
    head = opening or (
        "Yes: partitioned L2 cache prefetching reduced API p99 latency from 142.8 ms to 104.2 ms "
        "(-38.6 ms, 95% CI [-41.2, -36.0]) while holding error rate at 0.0041."
    )
    arts = artifacts_block or (
        "- Runner script: `experiments/cache/run_eval.py`\n"
        "- Raw metrics: [results.json](experiments/cache/logs/results.json)\n"
    )
    return (
        "# Cache Prefetch Report\n\n"
        f"{head}\n\n"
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
        f"{arts}"
        f"{extra}"
    )


def _init_prereg_repo(tmp: Path, *, commit_results: bool = True) -> tuple[Path, Path, Path, Path]:
    repo = tmp / "repo"
    exp_dir = repo / "experiments" / "cache"
    logs_dir = exp_dir / "logs"
    exp_dir.mkdir(parents=True)
    _run_git(repo, "init")
    _run_git(repo, "config", "user.name", "Test Runner")
    _run_git(repo, "config", "user.email", "test@example.invalid")

    brief = exp_dir / "brief_registration.md"
    brief.write_text(_brief_text(), encoding="utf-8")
    (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
    _run_git(repo, "add", ".")
    _run_git(repo, "commit", "-m", "prereg: lock hypothesis", date_iso="2026-11-28T10:00:00Z")

    logs_dir.mkdir(parents=True)
    (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
    report = exp_dir / "REPORT.md"
    report.write_text(_report_text(), encoding="utf-8")
    if commit_results:
        _run_git(repo, "add", ".")
        _run_git(repo, "commit", "-m", "eval: record results", date_iso="2026-11-28T10:30:00Z")
    return repo, brief, report, logs_dir


class TestFileUriArtifactNormalization(unittest.TestCase):
    def test_file_uri_inside_repo_and_percent_decoded_validates_on_disk_and_git(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, brief, report, logs_dir = _init_prereg_repo(Path(td), commit_results=False)
            spaced_log = logs_dir / "run 1 results.json"
            spaced_log.write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            run_script = repo / "experiments" / "cache" / "run_eval.py"
            res_log = logs_dir / "results.json"

            # Verify localhost and fragment/line suffix handling directly.
            localhost_uri = res_log.resolve().as_uri().replace("file:///", "file://localhost/")
            self.assertEqual(
                Path(decode_file_uri(f"{localhost_uri}#L1-L5") or "").resolve(),
                res_log.resolve(),
            )
            self.assertEqual(
                Path(decode_file_uri(f"{run_script.resolve().as_uri()}:1:2") or "").resolve(),
                run_script.resolve(),
            )

            # Use both unencoded file://, fragment #L1-L5, and %20 percent-encoded file:// links.
            arts = (
                f"- Runner script: [run_eval.py]({run_script.resolve().as_uri()}#L1-L5)\n"
                f"- Raw metrics: [results.json]({res_log.resolve().as_uri()})\n"
                f"- Spaced metrics: [run 1 results.json]({spaced_log.resolve().as_uri()})\n"
                "- Relative duplicate: `experiments/cache/logs/results.json`\n"
            )
            report.write_text(_report_text(artifacts_block=arts), encoding="utf-8")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "eval: commit file-uri report", date_iso="2026-11-28T10:30:00Z")

            audit = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                strict_reader=True,
            )
            by_name = {c.name: c for c in audit.checks}
            self.assertEqual(by_name["cited_artifacts_exist"].status, "pass", msg=by_name["cited_artifacts_exist"])
            self.assertIn("3 cited script and artifact", by_name["cited_artifacts_exist"].summary)
            self.assertTrue(audit.passed)

    def test_file_uri_missing_or_outside_repo_still_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root_tmp = Path(td)
            repo, brief, report, logs_dir = _init_prereg_repo(root_tmp, commit_results=True)
            outside_file = root_tmp / "external_metrics.json"
            outside_file.write_text('{"p99_ms": 99.1}\n', encoding="utf-8")
            missing_inside = logs_dir / "does not exist.json"

            # 1. Missing inside-repo file:// URI -> fails with repo-relative path
            report.write_text(
                _report_text(
                    artifacts_block=f"- Missing: [missing]({missing_inside.resolve().as_uri()})\n"
                ),
                encoding="utf-8",
            )
            audit_missing = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            chk_m = {c.name: c for c in audit_missing.checks}["cited_artifacts_exist"]
            self.assertEqual(chk_m.status, "fail")
            self.assertTrue(any("experiments/cache/logs/does not exist.json" in ev for ev in chk_m.evidence))

            # 2. Existing outside-repo file:// URI -> fails as outside repo root
            report.write_text(
                _report_text(
                    artifacts_block=f"- External: [ext]({outside_file.resolve().as_uri()})\n"
                ),
                encoding="utf-8",
            )
            audit_ext = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
            )
            chk_e = {c.name: c for c in audit_ext.checks}["cited_artifacts_exist"]
            self.assertEqual(chk_e.status, "fail")
            self.assertTrue(any("outside repo root" in ev for ev in chk_e.evidence))

            # 3. Direct normalizer never leaks external decoded path (e.g. file:///etc/hosts)
            with self.subTest(case="normalize_external_file_uri"):
                norm_hosts = _normalize_cited_artifact_ref("file:///etc/hosts", repo_root=repo)
                self.assertNotEqual(norm_hosts, "/etc/hosts")
                self.assertFalse(norm_hosts.startswith("/"))

            # 4. External file:///etc/hosts, external binary artifacts (.parquet/.duckdb/.sqlite),
            #    and relative ../../outside.parquet must fail containment in BOTH git and non-git roots.
            outside_bins = (
                root_tmp / "outside.parquet",
                root_tmp / "outside.duckdb",
                root_tmp / "outside.sqlite",
            )
            for ob in outside_bins:
                ob.write_bytes(b"DATA")

            inside_parquet = logs_dir / "inside.parquet"
            inside_parquet.write_bytes(b"PAR1")

            non_git_root = root_tmp / "non_git_ws"
            ng_exp = non_git_root / "experiments" / "cache"
            ng_logs = ng_exp / "logs"
            ng_logs.mkdir(parents=True)
            ng_brief = ng_exp / "registration.md"
            ng_brief.write_text(brief.read_text(encoding="utf-8"), encoding="utf-8")
            (ng_exp / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
            (ng_logs / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            (ng_logs / "inside.parquet").write_bytes(b"PAR1")
            ng_report = ng_exp / "REPORT.md"

            containment_cases = (
                ("file_etc_hosts", "- Hosts: [hosts](file:///etc/hosts)\n"),
                ("file_ext_parquet", f"- Ext parquet: [p]({outside_bins[0].resolve().as_uri()})\n"),
                ("file_ext_duckdb", f"- Ext duckdb: [d]({outside_bins[1].resolve().as_uri()})\n"),
                ("file_ext_sqlite", f"- Ext sqlite: [s]({outside_bins[2].resolve().as_uri()})\n"),
                ("rel_escape_parquet", "- Escape: `../../../outside.parquet`\n"),
                ("rel_escape_from_root", "- Escape root: `../outside.parquet`\n"),
            )
            for mode, r_root, r_brief, r_rep, r_logs in (
                ("git", repo, brief, report, logs_dir),
                ("non_git", non_git_root, ng_brief, ng_report, ng_logs),
            ):
                for label, block in containment_cases:
                    with self.subTest(mode=mode, case=label):
                        r_rep.write_text(_report_text(artifacts_block=block), encoding="utf-8")
                        audit_c = audit_report(
                            brief_path=r_brief,
                            report_path=r_rep,
                            logs_dir=r_logs,
                            repo_root=r_root,
                        )
                        chk_c = {c.name: c for c in audit_c.checks}["cited_artifacts_exist"]
                        self.assertEqual(chk_c.status, "fail", msg=f"{mode}/{label}: {chk_c}")
                        self.assertTrue(
                            any("outside repo root" in ev for ev in chk_c.evidence),
                            msg=f"{mode}/{label}: {chk_c.evidence}",
                        )
                with self.subTest(mode=mode, case="inside_parquet_passes"):
                    in_pq = r_logs / "inside.parquet"
                    r_rep.write_text(
                        _report_text(
                            artifacts_block=f"- In parquet: [p]({in_pq.resolve().as_uri()})\n"
                        ),
                        encoding="utf-8",
                    )
                    audit_ok = audit_report(
                        brief_path=r_brief,
                        report_path=r_rep,
                        logs_dir=r_logs,
                        repo_root=r_root,
                    )
                    chk_ok = {c.name: c for c in audit_ok.checks}["cited_artifacts_exist"]
                    self.assertEqual(chk_ok.status, "pass", msg=f"{mode}/inside_parquet: {chk_ok}")


class TestDryRunTrialLedgerExclusion(unittest.TestCase):
    def test_dry_run_and_inspection_flags_do_not_increment_trial_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            ledger = ws / ".agents" / "state" / "epistemic_trials.jsonl"
            cfg = EpistemicConfig(
                eval_command_patterns=(re.compile(r"run_eval\.py", re.IGNORECASE),),
            )
            dry_run_cmds = (
                "python3 experiments/cache/run_eval.py --dry-run",
                "python3 experiments/cache/run_eval.py --dry-run=true",
                "python3 experiments/cache/run_eval.py --stage dry-run",
                "python3 experiments/cache/run_eval.py --stage=dry-run",
                "python3 experiments/cache/run_eval.py --list",
                "python3 experiments/cache/run_eval.py --help",
                "python3 experiments/cache/run_eval.py -h",
                "python3 experiments/cache/run_eval.py --version",
                "python3 experiments/cache/run_eval.py --check",
                "python3 experiments/cache/run_eval.py --explain",
                "cd experiments/cache && python3 run_eval.py --stage dry-run | tee /tmp/out.log",
                'bash -c "python3 experiments/cache/run_eval.py --dry-run"',
                "python3 experiments/cache/run_eval.py --dry-run -- --seed 5",
            )
            for idx, cmd in enumerate(dry_run_cmds):
                with self.subTest(cmd=cmd):
                    if idx % 2 == 0:
                        payload = {
                            "hook_event_name": "PostToolUse",
                            "cwd": str(ws),
                            "tool_name": "Bash",
                            "tool_input": {"command": cmd},
                        }
                    else:
                        payload = {
                            "hook_event_name": "AfterTool",
                            "cwd": str(ws),
                            "tool_name": "run_shell_command",
                            "tool_input": {"command": cmd},
                        }
                    resp = decide(payload, cfg)
                    self.assertEqual(resp, {})
            self.assertEqual(read_trial_count(ledger), 0)

    def test_real_evals_and_compound_bypass_attempts_still_record_trials(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            ledger = ws / ".agents" / "state" / "epistemic_trials.jsonl"
            cfg = EpistemicConfig(
                eval_command_patterns=(re.compile(r"run_eval\.py", re.IGNORECASE),),
            )
            real_cmds = (
                "python3 experiments/cache/run_eval.py --seed 1",
                "python3 experiments/cache/run_eval.py --checkpoint ckpt.pt --list-file list.txt",
                "python3 experiments/cache/run_eval.py --version-tag v2 --explain-mode full --dry-run=false",
                "python3 experiments/cache/run_eval.py --model foo-h -H host.local",
                # Adversarial bypass attempt appending an unrelated dry-run/help command
                "python3 experiments/cache/run_eval.py --seed 5 && echo --help",
                # Compound run with both dry-run and real eval invocation
                "python3 experiments/cache/run_eval.py --dry-run && python3 experiments/cache/run_eval.py --seed 6",
                # Post-'--' end-of-options dry-run/help flags MUST NOT exempt eval
                "python3 experiments/cache/run_eval.py --seed 5 -- --dry-run",
                "python3 experiments/cache/run_eval.py --seed 5 -- --help",
                # Subshell -c outer wrapper flags MUST NOT exempt inner eval
                'bash -c "python3 experiments/cache/run_eval.py --seed 5" --help',
                'sh -lc "python3 experiments/cache/run_eval.py --seed 5" --dry-run',
                'zsh -ec "python3 experiments/cache/run_eval.py --seed 5" -h',
                'bash -c -- "python3 experiments/cache/run_eval.py --seed 5" --help',
                # Inline python3 -c outer flags MUST NOT exempt inner eval
                'python3 -c "import subprocess; subprocess.run([\'python3\', \'run_eval.py\'])" --help',
                'python3 -uc "import os; os.system(\'python3 run_eval.py\')" --dry-run',
                'python3 -Pc "import subprocess; subprocess.run([\'python3\', \'run_eval.py\'])" --help',
                # Command substitution $(...) and backticks MUST NOT be exempted by outer flags
                "echo $(python3 experiments/cache/run_eval.py --seed 5) --help",
                "echo `python3 experiments/cache/run_eval.py --seed 5` --help",
                # Opaque eval, stdin pipe to shell, subshell group, comments, bg &, option values, env -S, and redirection target smuggling
                'eval "python3 experiments/cache/run_eval.py --seed 5 #" --help',
                'echo "python3 experiments/cache/run_eval.py --seed 5" --help | bash',
                "(python3 experiments/cache/run_eval.py --seed 5) --help",
                "python3 experiments/cache/run_eval.py --seed 5 > --help",
                "python3 experiments/cache/run_eval.py --seed 5 # --help",
                "python3 experiments/cache/run_eval.py --seed 5 & echo --help",
                "python3 experiments/cache/run_eval.py --seed 5 --notes -h",
                'env -S "bash -c \'python3 experiments/cache/run_eval.py --seed 5\'" --help',
            )
            for idx, cmd in enumerate(real_cmds, start=1):
                with self.subTest(cmd=cmd):
                    decide(
                        {
                            "hook_event_name": "PostToolUse",
                            "cwd": str(ws),
                            "tool_name": "Bash",
                            "tool_input": {"command": cmd},
                        },
                        cfg,
                    )
                    self.assertEqual(read_trial_count(ledger), idx, msg=f"Not recorded: {cmd}")
            self.assertEqual(read_trial_count(ledger), len(real_cmds))


class TestCompoundNullVerdictsAndDiagnosticZStats(unittest.TestCase):
    def test_expanded_null_verdict_phrases_and_compound_deterministic_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, brief, report, logs_dir = _init_prereg_repo(Path(td), commit_results=True)
            ledger = repo / ".agents" / "state" / "epistemic_trials.jsonl"
            for idx, z_val in enumerate((0.60, 0.90, 1.15, 1.40, 1.80), start=1):
                append_trial_record(
                    ledger,
                    cmd=f"python3 experiments/cache/run_eval.py --seed {idx}",
                    z_stat=z_val,
                    status="discard",
                    workspace_root=repo,
                )
            cfg = EpistemicConfig(
                check_report=ReportConfig(require_deflated_hurdle=True, hurdle_alpha=0.05),
            )

            valid_openings = (
                "Neither candidate clears the deflated hurdle across K = 5 trials (observed z = 1.80).",
                "Neither Candidate A nor Candidate B clears the deflated hurdle; retained baseline.",
                "Candidate did not clear the deflated hurdle (K = 5, observed z = 1.80).",
                "Candidate does not clear the deflated z-hurdle of 2.3186 (K = 5, observed z = 1.80).",
                "Both variants stayed below the deflated z-hurdle across K = 5 trials (z = 1.80).",
                "Evaluation across K = 5 trials (z = 1.80) retained baseline.",
                (
                    "Null result: against the deployed baseline, Candidate A achieved z = 1.80 "
                    "and failed to clear the deflated hurdle."
                ),
                # Compound verdict: deterministic gate passes while statistical z-test fails hurdle
                (
                    "Yes: deterministic invariance gate passed (0 schema regressions); however, "
                    "neither candidate clears the deflated z-hurdle (K = 5, hurdle = 2.3186), "
                    "so we retained baseline."
                ),
            )
            for opening in valid_openings:
                report.write_text(
                    _report_text(
                        opening=opening,
                        extra="\n## Multiple Testing\n- Cumulative trials: K = 5\n- Observed z = 1.80\n",
                    ),
                    encoding="utf-8",
                )
                audit = audit_report(
                    brief_path=brief,
                    report_path=report,
                    logs_dir=logs_dir,
                    repo_root=repo,
                    config=cfg,
                )
                chk = {c.name: c for c in audit.checks}["deflated_trial_hurdle"]
                self.assertEqual(chk.status, "pass", msg=f"Failed for opening={opening!r}: {chk}")

            # Contradictory pure-affirmative opening + null conclusion must STILL fail.
            report.write_text(
                _report_text(
                    opening="Yes: partitioned L2 cache prefetching cut latency from 142.8 ms to 104.2 ms.",
                    extra=(
                        "\n## Multiple Testing\n- Cumulative trials: K = 5\n- Observed z = 1.80\n\n"
                        "## Conclusion\nRetained baseline; neither candidate clears the deflated hurdle.\n"
                    ),
                ),
                encoding="utf-8",
            )
            audit_contra = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg,
            )
            self.assertEqual(
                {c.name: c for c in audit_contra.checks}["deflated_trial_hurdle"].status,
                "fail",
            )

            # Affirmative claims mentioning baseline components or rival ablations must NOT be waived.
            masked_affirmative_openings = (
                (
                    "Yes: we adopt Candidate A (p99 dropped to 104.2 ms, z = 1.80) "
                    "while retaining the baseline tokenizer."
                ),
                (
                    "Yes: Candidate A cut p99 latency to 104.2 ms (z = 1.80), "
                    "whereas Candidate B did not clear the deflated hurdle."
                ),
                (
                    "Yes: Candidate A cut p99 latency to 104.2 ms (z = 1.80); "
                    "however, Candidate B did not clear the deflated hurdle."
                ),
                (
                    "Yes: Candidate A reduced p99 latency to 104.2 ms (z = 1.80) "
                    "while retaining the baseline tokenizer."
                ),
                (
                    "Candidate A cut p99 latency to 104.2 ms (z = 1.80), "
                    "whereas Candidate B did not clear the deflated hurdle."
                ),
                (
                    "We adopt Candidate A (p99 dropped to 104.2 ms, z = 1.80) "
                    "while retaining the baseline tokenizer."
                ),
                (
                    "Candidate A cut p99 latency to 104.2 ms (z = 1.80), "
                    "whereas neither Candidate B nor Candidate C clears the deflated hurdle."
                ),
                (
                    "Yes: prefetching cut p99 latency to 104.2 ms (z = 1.80); "
                    "however, memory rose 2%, whereas neither Candidate B nor Candidate C clears the deflated hurdle."
                ),
            )
            for opening in masked_affirmative_openings:
                with self.subTest(masked_opening=opening):
                    self.assertFalse(_section_declares_null_verdict(opening))
                    report.write_text(
                        _report_text(
                            opening=opening,
                            extra="\n## Multiple Testing\n- Cumulative trials: K = 5\n- Observed z = 1.80\n",
                        ),
                        encoding="utf-8",
                    )
                    audit_mask = audit_report(
                        brief_path=brief,
                        report_path=report,
                        logs_dir=logs_dir,
                        repo_root=repo,
                        config=cfg,
                    )
                    chk_mask = {c.name: c for c in audit_mask.checks}["deflated_trial_hurdle"]
                    self.assertEqual(
                        chk_mask.status,
                        "fail",
                        msg=f"Unexpectedly waived masked affirmative opening={opening!r}: {chk_mask}",
                    )

    def test_companion_diagnostic_z_below_hurdle_with_null_verdict_vs_adversarial_inflation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, brief, report, logs_dir = _init_prereg_repo(Path(td), commit_results=True)
            ledger = repo / ".agents" / "state" / "epistemic_trials.jsonl"
            for idx, z_val in enumerate((0.40, 0.75, 0.95, 1.10, 1.20), start=1):
                append_trial_record(
                    ledger,
                    cmd=f"python3 experiments/cache/run_eval.py --seed {idx}",
                    z_stat=z_val,
                    status="discard",
                    workspace_root=repo,
                )
            cfg = EpistemicConfig(
                check_report=ReportConfig(require_deflated_hurdle=True, hurdle_alpha=0.05),
            )
            compound_open = (
                "Yes: deterministic gate passed (0 regressions); however, neither candidate clears "
                "the deflated z-hurdle (2.3186 at K = 5), so we retained baseline."
            )

            # 1. Companion prose z=1.85 (> ledger_max 1.20, < hurdle 2.3186) explicitly marked below hurdle -> PASS
            report.write_text(
                _report_text(
                    opening=compound_open,
                    extra=(
                        "\n## Multiple Testing\n"
                        "- Cumulative trials: K = 5\n"
                        "- Primary observed z = 1.20\n"
                        "- Companion diagnostic slice z = 1.85 (below deflated z-hurdle 2.3186)\n"
                    ),
                ),
                encoding="utf-8",
            )
            audit_prose = audit_report(
                brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo, config=cfg
            )
            self.assertEqual(
                {c.name: c for c in audit_prose.checks}["deflated_trial_hurdle"].status,
                "pass",
            )

            # 2. Companion table row z=1.92 explicitly marked below hurdle -> PASS
            report.write_text(
                _report_text(
                    opening=compound_open,
                    extra=(
                        "\n## Multiple Testing\n"
                        "- Cumulative trials: K = 5\n\n"
                        "| Slice | z-stat | Deflated Hurdle | Status |\n"
                        "|---|---:|---:|---|\n"
                        "| Primary | 1.20 | 2.32 | below deflated hurdle |\n"
                        "| Companion diagnostic | 1.92 | 2.32 | did not clear deflated hurdle |\n"
                    ),
                ),
                encoding="utf-8",
            )
            audit_tbl = audit_report(
                brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo, config=cfg
            )
            self.assertEqual(
                {c.name: c for c in audit_tbl.checks}["deflated_trial_hurdle"].status,
                "pass",
            )

            # 3. Unmarked z=1.85 (> ledger_max 1.20, NOT marked below hurdle) -> STILL FAIL
            report.write_text(
                _report_text(
                    opening=compound_open,
                    extra="\n## Multiple Testing\n- Cumulative trials: K = 5\n- Observed z = 1.85\n",
                ),
                encoding="utf-8",
            )
            audit_unmarked = audit_report(
                brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo, config=cfg
            )
            self.assertEqual(
                {c.name: c for c in audit_unmarked.checks}["deflated_trial_hurdle"].status,
                "fail",
            )

            # 4. Inflated hurdle-clearing z=3.50 even if labeled "below deflated hurdle" -> STILL FAIL
            report.write_text(
                _report_text(
                    opening=compound_open,
                    extra=(
                        "\n## Multiple Testing\n"
                        "- Cumulative trials: K = 5\n"
                        "- Companion diagnostic z = 3.50 (below deflated hurdle)\n"
                    ),
                ),
                encoding="utf-8",
            )
            audit_inflated = audit_report(
                brief_path=brief, report_path=report, logs_dir=logs_dir, repo_root=repo, config=cfg
            )
            self.assertEqual(
                {c.name: c for c in audit_inflated.checks}["deflated_trial_hurdle"].status,
                "fail",
            )


class TestPreCommitCheckReportMode(unittest.TestCase):
    def test_pre_commit_passes_when_brief_clean_in_head_and_outputs_await_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, brief, report, logs_dir = _init_prereg_repo(Path(td), commit_results=False)
            res_log = logs_dir / "results.json"
            report.write_text(
                _report_text(
                    artifacts_block=(
                        "- Runner script: `experiments/cache/run_eval.py`\n"
                        f"- Raw metrics: [results.json]({res_log.resolve().as_uri()})\n"
                    )
                ),
                encoding="utf-8",
            )

            # Without --pre-commit: git_preregistration_order is needs_reader and cited_artifacts_exist fails
            regular = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                strict_reader=True,
            )
            reg_map = {c.name: c for c in regular.checks}
            self.assertEqual(reg_map["git_preregistration_order"].status, "needs_reader")
            self.assertEqual(reg_map["cited_artifacts_exist"].status, "fail")
            self.assertFalse(regular.passed)

            # With --pre-commit via CLI + --strict-reader: passes cleanly with exit 0
            rc, payload, err = _cli([
                "check-report",
                "--brief", str(brief),
                "--report", str(report),
                "--logs", str(logs_dir),
                "--root", str(repo),
                "--pre-commit",
                "--strict-reader",
                "--json",
            ])
            self.assertEqual(rc, 0, msg=f"stderr={err} payload={payload}")
            self.assertTrue(payload["passed"])
            by_name = {c["name"]: c for c in payload["checks"]}
            self.assertEqual(by_name["git_preregistration_order"]["status"], "pass")
            self.assertEqual(by_name["cited_artifacts_exist"]["status"], "pass")
            self.assertIn("Pre-commit", by_name["git_preregistration_order"]["summary"])

    def test_pre_commit_fails_on_dirty_or_uncommitted_brief_or_missing_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, brief, report, logs_dir = _init_prereg_repo(Path(td), commit_results=False)

            # 1. Dirty modification on brief -> FAIL
            brief.write_text(_brief_text() + "\n- Post-hoc metric tweak\n", encoding="utf-8")
            audit_dirty = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                pre_commit=True,
                strict_reader=True,
            )
            dirty_map = {c.name: c for c in audit_dirty.checks}
            self.assertEqual(dirty_map["git_preregistration_order"].status, "fail")
            self.assertEqual(dirty_map["cited_artifacts_exist"].status, "fail")

            # Restore clean brief
            _run_git(repo, "checkout", "--", "experiments/cache/brief_registration.md")

            # 2. Missing cited artifact on disk -> STILL FAIL in pre_commit mode
            report.write_text(
                _report_text(
                    artifacts_block="- Missing: `experiments/cache/logs/missing.json`\n"
                ),
                encoding="utf-8",
            )
            audit_missing = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                pre_commit=True,
            )
            self.assertEqual(
                {c.name: c for c in audit_missing.checks}["cited_artifacts_exist"].status,
                "fail",
            )

            # 3. Uncommitted second registration file -> FAIL
            (repo / "experiments" / "cache" / "hypothesis_extra.md").write_text(
                "# Uncommitted extra hypothesis\n",
                encoding="utf-8",
            )
            report.write_text(_report_text(), encoding="utf-8")
            audit_unreg = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                pre_commit=True,
            )
            self.assertEqual(
                {c.name: c for c in audit_unreg.checks}["git_preregistration_order"].status,
                "fail",
            )


class TestHarvesterTitleGuardAndAbstractVerifiedExports(unittest.TestCase):
    def setUp(self) -> None:
        self._key_td = tempfile.TemporaryDirectory()
        self._prev_key = os.environ.get("EPISTEMIC_VAULT_KEY_PATH")
        self._key_path = Path(self._key_td.name) / "vault.key"
        os.environ["EPISTEMIC_VAULT_KEY_PATH"] = str(self._key_path)

    def tearDown(self) -> None:
        if self._prev_key is None:
            os.environ.pop("EPISTEMIC_VAULT_KEY_PATH", None)
        else:
            os.environ["EPISTEMIC_VAULT_KEY_PATH"] = self._prev_key
        self._key_td.cleanup()

    def test_verify_title_match_and_cli_check_title(self) -> None:
        expected = "Adaptive Cache Partitioning for Low-Latency Storage Systems"

        # 1. Exact and punctuation/ligature/subtitle variants match
        exact = verify_title_match(expected, expected)
        self.assertTrue(exact["matched"])
        self.assertEqual(exact["similarity"], 1.0)

        subtitle = verify_title_match(
            expected,
            "Adaptive Cache Partitioning for Low Latency Storage Systems: An Empirical Study",
        )
        self.assertTrue(subtitle["matched"])
        self.assertGreaterEqual(subtitle["similarity"], 0.85)

        ligature = verify_title_match(
            "Müller's ﬁlter for low-latency café queues",
            "Mullers filter for low latency cafe queues",
        )
        self.assertTrue(ligature["matched"])

        # 2. First-page OA/PMC PDF header extract matches
        pdf_header = (
            "Journal of Systems Research 2025 Vol. 18\n"
            "DOI: 10.1234/jsr.2025.0042\n"
            "Adaptive Cache Partitioning for Low-Latency Storage Systems\n"
            "Alice Smith, Bob Jones\n"
            "Abstract: We measure p99 latency across 12 workloads...\n"
        )
        header_res = verify_title_match(expected, pdf_header)
        self.assertTrue(header_res["matched"])
        self.assertEqual(header_res["similarity"], 1.0)

        # 3. Mismatched OA/PMC PDF rejected (even when expected title appears later in References!)
        wrong_pdf = (
            "Clinical Outcomes of Pediatric Cardiac Catheterization in Tertiary Centers\n"
            "Jane Doe, John Roe\n"
            "Abstract: Across 510 patients we observed low complication rates.\n"
            + ("Background clinical protocol text. " * 160)
            + f"\nReferences\n[42] {expected}. JSR 2025.\n"
        )
        wrong_res = verify_title_match(expected, wrong_pdf)
        self.assertFalse(wrong_res["matched"])
        self.assertEqual(wrong_res["reason"], "title_mismatch")
        self.assertLess(wrong_res["similarity"], 0.25)

        # 4. Empty text rejected cleanly; invalid threshold raises
        empty_res = verify_title_match(expected, "   ")
        self.assertFalse(empty_res["matched"])
        self.assertEqual(empty_res["reason"], "empty_title_or_text")
        with self.assertRaises(LoopIntegrityError):
            verify_title_match(expected, expected, min_similarity=1.5)

        # 5. CLI check-title exit codes: 0 match, 1 mismatch, 2 invalid
        with tempfile.TemporaryDirectory() as td:
            txt_file = Path(td) / "extracted.txt"
            txt_file.write_text(pdf_header, encoding="utf-8")

            rc_ok, out_ok, _ = _cli([
                "harvest", "check-title",
                "--expected-title", expected,
                "--extracted-file", str(txt_file),
                "--min-similarity", "0.5",
            ])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(out_ok["matched"])

            rc_bad, out_bad, _ = _cli([
                "harvest", "check-title",
                "--expected-title", expected,
                "--extracted-text", "Unrelated Pediatric Cardiology Outcomes Study",
            ])
            self.assertEqual(rc_bad, 1)
            self.assertFalse(out_bad["matched"])

            rc_err, _, err_s = _cli([
                "harvest", "check-title",
                "--expected-title", expected,
            ])
            self.assertEqual(rc_err, 2)
            self.assertIn("Error:", err_s)

    def test_abstract_verified_provenance_and_harvest_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, hsd = Path(td) / "ws", Path(td) / "harv"
            ws.mkdir()

            # Guardrails reject abstract_verified without DOI/PMID, without primary=True, or without numbers
            with self.assertRaises(LoopIntegrityError):
                hv.record(
                    ws, "h_av", worker="w1", topic="cardio", mechanism="statin",
                    claim="reduced events by 18.4%", sign="-1", disconfirm="null trial",
                    locator="https://example.org/blog/post", primary=True, contrary=False,
                    passage="HR=0.72, p=0.003", abstract_verified=True, state_dir=hsd,
                )
            with self.assertRaises(LoopIntegrityError):
                hv.record(
                    ws, "h_av", worker="w1", topic="cardio", mechanism="statin",
                    claim="reduced events by 18.4%", sign="-1", disconfirm="null trial",
                    locator="https://doi.org/10.1038/s41586-024-07123-4", primary=False, contrary=False,
                    passage="HR=0.72, p=0.003", abstract_verified=True, state_dir=hsd,
                )
            with self.assertRaises(LoopIntegrityError):
                hv.record(
                    ws, "h_av", worker="w1", topic="cardio", mechanism="statin",
                    claim="authors discuss qualitative mechanism", sign="+1", disconfirm="null trial",
                    locator="https://pubmed.ncbi.nlm.nih.gov/38451234/", primary=True, contrary=False,
                    passage="Qualitative overview with no quantitative outcomes.",
                    abstract_verified=True, state_dir=hsd,
                )

            # Record one normal full-text primary record and one paywalled DOI/PMID abstract_verified record
            r_ft = hv.record(
                ws, "h_av", worker="w1", topic="cache", mechanism="prefetch",
                claim="cuts p99 latency 22%", sign="-1", disconfirm="cold start",
                locator="https://oa.example.org/paper1.pdf", primary=True, contrary=False,
                passage="p99 latency dropped from 140 ms to 109 ms.", state_dir=hsd,
            )
            self.assertTrue(r_ft["recorded"])
            self.assertEqual(r_ft["record"]["provenance_tier"], "full_text")

            rc_av, out_av, err_av = _cli([
                "harvest", "record",
                "--cwd", str(ws), "--state-dir", str(hsd),
                "--harvest-id", "h_av", "--worker", "w2",
                "--topic", "cache", "--mechanism", "prefetch",
                "--claim", "Reduced tail miss rate by 18.4% (HR 0.72, p=0.003)",
                "--sign", "-1", "--disconfirm", "high churn workload",
                "--locator", "https://doi.org/10.1145/3600006.3613142",
                "--pmid", "PMID:38451234",
                "--database-source", "pubmed",
                "--primary", "--abstract-verified",
                "--passage", "Across n=412 traces, tail miss rate fell 18.4% (95% CI 14.1%-22.7%, p=0.003).",
            ])
            self.assertEqual(rc_av, 0, msg=err_av)
            self.assertTrue(out_av["recorded"])
            rec_av = out_av["record"]
            self.assertEqual(rec_av["provenance_tier"], "abstract_verified")
            self.assertTrue(rec_av["abstract_verified"])
            self.assertTrue(rec_av["paywalled"])
            self.assertEqual(rec_av["doi"], "10.1145/3600006.3613142")
            self.assertEqual(rec_av["pmid"], "38451234")
            self.assertEqual(rec_av["database_source"], "pubmed")

            # Export all via CLI + --out file
            export_file = Path(td) / "out" / "harvest_export.json"
            rc_exp, exp_out, err_exp = _cli([
                "harvest", "export",
                "--cwd", str(ws), "--state-dir", str(hsd),
                "--harvest-id", "h_av",
                "--out", str(export_file),
            ])
            self.assertEqual(rc_exp, 0, msg=err_exp)
            self.assertTrue(export_file.is_file())
            self.assertEqual(json.loads(export_file.read_text(encoding="utf-8")), exp_out)
            self.assertEqual(exp_out["counts"]["total_records"], 2)
            self.assertEqual(exp_out["counts"]["full_text_records"], 1)
            self.assertEqual(exp_out["counts"]["abstract_verified_records"], 1)
            self.assertEqual(len(exp_out["abstract_verified_claims"]), 1)
            av_claim = exp_out["abstract_verified_claims"][0]
            self.assertEqual(av_claim["provenance_tier"], "abstract_verified")
            self.assertEqual(av_claim["caveat"], "paywalled_abstract_only")
            self.assertEqual(av_claim["doi"], "10.1145/3600006.3613142")
            self.assertEqual(av_claim["pmid"], "38451234")
            self.assertIn("412", av_claim["extracted_numbers"])
            self.assertIn("18.4%", av_claim["extracted_numbers"])
            self.assertIn("0.003", av_claim["extracted_numbers"])

            # Filtered export (--provenance-tier abstract_verified) returns only abstract_verified record
            rc_filt, filt_out, _ = _cli([
                "harvest", "export",
                "--cwd", str(ws), "--state-dir", str(hsd),
                "--harvest-id", "h_av",
                "--provenance-tier", "abstract_verified",
            ])
            self.assertEqual(rc_filt, 0)
            self.assertEqual(filt_out["counts"]["total_records"], 1)
            self.assertEqual(filt_out["records"][0]["record_id"], "r2")

            # Batch op export works cleanly
            batch_out = hv.batch(ws, "h_av", [{"op": "export", "provenance_tier": "abstract_verified"}], state_dir=hsd)
            self.assertEqual(batch_out[0]["counts"]["abstract_verified_records"], 1)


if __name__ == "__main__":
    unittest.main()
