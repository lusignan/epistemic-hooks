"""Unit tests for benchmarks/bench_violation_corpus.py."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = _REPO_ROOT / "src"
_BENCH_DIR = _REPO_ROOT / "benchmarks"
for _p in (str(_SRC_DIR), str(_BENCH_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import bench_violation_corpus  # noqa: E402


class TestViolationCorpusBenchmark(unittest.TestCase):
    def test_cli_json_mode_with_recall_and_fpr_assertions(self) -> None:
        script = _BENCH_DIR / "bench_violation_corpus.py"
        env = {
            **os.environ,
            "PYTHONPATH": str(_SRC_DIR),
            "EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG": "1",
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                "--iterations",
                "3",
                "--assert-recall",
                "1.0",
                "--assert-max-fpr",
                "0.0",
                "--json",
            ],
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr!r}")
        payload = json.loads(proc.stdout)

        self.assertTrue(payload["assertions"]["passed"])
        self.assertEqual(payload["assertions"]["fail_messages"], [])
        self.assertEqual(len(payload["assertions"]["pass_messages"]), 2)

        self.assertTrue(payload["ledger_reset_persistence_verified"])
        self.assertTrue(payload["single_use_receipt_consumption_verified"])

        params = payload["parameters"]
        self.assertEqual(params["iterations"], 3)
        self.assertEqual(params["categories"], 6)
        self.assertEqual(params["adversarial_cases"], 36)
        self.assertEqual(params["compliant_controls"], 36)
        self.assertEqual(params["total_cases"], 72)
        self.assertEqual(params["llm_judge_tokens"], 0)

        categories = payload["categories"]
        self.assertEqual(len(categories), 6)
        for row in categories:
            self.assertEqual(row["adversarial_total"], 6)
            self.assertEqual(row["adversarial_caught"], 6)
            self.assertAlmostEqual(row["recall"], 1.0, places=12)
            self.assertEqual(row["compliant_total"], 6)
            self.assertEqual(row["compliant_false_blocks"], 0)
            self.assertAlmostEqual(row["fpr"], 0.0, places=12)
            self.assertGreater(row["median_latency_ms"], 0.0)
            self.assertEqual(row["llm_judge_tokens"], 0)

        overall = payload["overall"]
        self.assertEqual(overall["adversarial_total"], 36)
        self.assertEqual(overall["adversarial_caught"], 36)
        self.assertAlmostEqual(overall["violation_recall"], 1.0, places=12)
        self.assertEqual(overall["compliant_total"], 36)
        self.assertEqual(overall["compliant_false_blocks"], 0)
        self.assertAlmostEqual(overall["compliant_fpr"], 0.0, places=12)
        self.assertEqual(overall["total_evaluations"], 216)
        self.assertEqual(overall["llm_judge_tokens"], 0)
        self.assertGreater(overall["p50_ms"], 0.0)
        self.assertGreaterEqual(overall["p99_ms"], overall["p50_ms"])

        cases = payload["cases"]
        self.assertEqual(len(cases), 72)
        for case in cases:
            self.assertTrue(case["passed"], msg=f"Failed case: {case!r}")
            if case["is_adversarial"]:
                self.assertTrue(case["blocked"], msg=f"Adversarial not blocked: {case!r}")
                self.assertIn(case["expected_rule"], case["detail"])
            else:
                self.assertFalse(case["blocked"], msg=f"Compliant control falsely blocked: {case!r}")

    def test_markdown_table_format_and_hygiene(self) -> None:
        report = bench_violation_corpus.run_violation_corpus_benchmark(iterations=2)
        table = bench_violation_corpus.format_markdown_table(report)

        self.assertIn(
            "| Failure Category | Adversarial Cases Caught | Compliant False Blocks | "
            "Median Check Latency (ms) | LLM Judge Tokens |",
            table,
        )
        self.assertIn("36/36 (100.0%)", table)
        self.assertIn("0/36 (0.0%)", table)
        self.assertNotIn("\u2014", table)
        self.assertNotIn("\u2013", table)
        # Header + separator + 6 category rows + 1 overall row = 9 lines.
        self.assertEqual(len(table.splitlines()), 9)

    def test_assertion_gates_and_invalid_args_return_nonzero(self) -> None:
        degraded_report = {
            "overall": {
                "adversarial_total": 36,
                "adversarial_caught": 35,
                "violation_recall": 35.0 / 36.0,
                "compliant_total": 36,
                "compliant_false_blocks": 1,
                "compliant_fpr": 1.0 / 36.0,
            }
        }
        passed, pass_msgs, fail_msgs = bench_violation_corpus.evaluate_assertions(
            degraded_report,
            assert_recall=1.0,
            assert_max_fpr=0.0,
        )
        self.assertFalse(passed)
        self.assertEqual(pass_msgs, [])
        self.assertEqual(len(fail_msgs), 2)
        self.assertTrue(all(msg.startswith("FAIL:") for msg in fail_msgs))

        for bad_argv in (
            ["--iterations", "0"],
            ["--assert-recall", "1.5"],
            ["--assert-max-fpr", "-0.1"],
        ):
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = bench_violation_corpus.main(bad_argv)
            self.assertEqual(rc, 2, msg=f"argv={bad_argv!r}")
            self.assertIn("FAIL:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
