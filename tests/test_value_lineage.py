"""Tests for ScopedValueLineage, _lineage_slots, and provenance.py lineage integration."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from epistemic_hooks import _lineage_slots as ls  # noqa: E402
from epistemic_hooks.config import EpistemicConfig  # noqa: E402
from epistemic_hooks.provenance import (  # noqa: E402
    DocumentWriteIntent,
    check_numeric_provenance,
    figure_in_evidence,
)
from epistemic_hooks.transcript import (  # noqa: E402
    ToolEvidence,
    TranscriptSnapshot,
    clear_transcript_cache,
)
from epistemic_hooks.value_lineage import ScopedValueLineage  # noqa: E402


class TestScopedValueLineage(unittest.TestCase):
    def test_direct_rounding_scaling_and_key_aliases(self) -> None:
        ev = (
            "python3 eval.py",
            "model=group_dro roc_auc=0.91394 brier_score=0.08612 jb_p=0.1441 z=9.71 "
            "mean_width=155.85 latency_s=0.0239 passed=12/15 speedup=2.5x log_jump=0.13920\n",
        )
        lin = ScopedValueLineage([ev])
        report = (
            "Group DRO achieved `roc_auc = 0.9139` (`91.39%`), `brier_score = 0.0861`, "
            "`p = 0.1441`, `z = 9.71`, Mean 90% Width `155.85`, latency `23.9 ms`, "
            "`12/15` checks, `2.5x` speedup, and `+14.94%` jump.\n"
        )
        res = lin.verify_report(report)
        self.assertEqual(res.action, "allow", msg=str(res.unverified))
        self.assertEqual(res.unverified, ())
        self.assertEqual(res.untrusted, ())
        self.assertTrue(any(v.kind == "direct_rounded" for v in res.verdicts))
        self.assertTrue(any(v.kind == "unary" for v in res.verdicts))

    def test_entity_and_metric_conflict_rejection(self) -> None:
        records = [
            ("python3 eval.py", "sig_19 t_stat=4.8213 p_value=0.00041 brier_score=0.1124\n"),
            ("python3 eval.py", "2023Q1 erm roc_auc=0.8412 fold_1 accuracy=0.7920\n"),
        ]
        lin = ScopedValueLineage(records)
        # Competing indexed entity families must conflict.
        self.assertFalse(lin.check_figure("4.8213", "sig_07 t_stat = 4.8213").verified)
        self.assertFalse(lin.check_figure("0.8412", "2023Q4 erm roc_auc = 0.8412").verified)
        self.assertFalse(lin.check_figure("0.8412", "2023Q1 group_dro roc_auc = 0.8412").verified)
        self.assertFalse(lin.check_figure("0.7920", "fold_2 accuracy = 0.7920").verified)
        # Competing metric families must conflict.
        self.assertFalse(lin.check_figure("0.1124", "sig_19 roc_auc = 0.1124").verified)
        self.assertFalse(lin.check_figure("0.00041", "sig_19 f_stat = 0.00041").verified)
        # Matching entity + metric verifies.
        self.assertTrue(lin.check_figure("4.8213", "sig_19 t_stat = 4.8213").verified)
        self.assertTrue(lin.check_figure("0.8412", "2023Q1 erm roc_auc = 0.8412").verified)

    def test_precision_inflation_assert_and_multi_entity_table_swap_guards(self) -> None:
        filler = "\n".join(f"item_{i} val={0.1000 + i * 0.0111:.4f}" for i in range(35))
        table = (
            "feature               raw_auc_all  raw_auc_mature\n"
            "bureau_refresh_flag   0.8956       0.8961\n"
            "dti_ratio             0.7289       0.7392\n"
        )
        assert_src = "assert 0.0 <= brier_score <= 1.0\nassert 0.5 <= roc_auc <= 1.0\n"
        lin = ScopedValueLineage([
            ("python3 check.py", filler),
            ("python3 table.py", table),
            ("python3 test_invariants.py", assert_src),
        ])
        self.assertFalse(lin.check_figure("0.0000", "Reported brier_score = 0.0000 on held-out.").verified)
        self.assertFalse(lin.check_figure("1.00", "Reported roc_auc = 1.00 on held-out.").verified)
        self.assertFalse(lin.check_figure("1.00", "Reported brier_score = 1.00 on held-out.").verified)
        self.assertFalse(lin.check_figure("0.8961", "Reported roc_auc = 0.8961 on held-out.").verified)
        self.assertTrue(lin.check_figure("0.8961", "bureau_refresh_flag roc_auc = 0.8961").verified)

    def test_untrusted_inline_command_and_pass2_table_arithmetic(self) -> None:
        self.assertTrue(ls.is_untrusted_inline_command("echo 0.9123"))
        self.assertTrue(ls.is_untrusted_inline_command('python3 -c "print(0.9123)"'))
        self.assertTrue(ls.is_untrusted_inline_command('bash -c "printf 0.9123"'))
        self.assertTrue(ls.is_untrusted_inline_command(r'"C:\Python313\python.exe" -c "print(0.9123)"'))
        self.assertTrue(ls.is_untrusted_inline_command(r'"C:\Program Files\Git\usr\bin\echo.exe" 0.9123'))
        self.assertFalse(ls.is_untrusted_inline_command(r'"C:\Python313\python.exe" eval.py --split test'))
        self.assertFalse(ls.is_untrusted_inline_command("python3 eval.py --split test"))

        records = [
            ("echo 0.9999", "roc_auc=0.9999\n"),
            ("python3 eval.py", "baseline rmse=305.670\ncandidate rmse=47.586\n"),
            ("python3 table.py", "r01 rss_split=22.8891\nr02 rss_split=22.2176\n"),
        ]
        lin = ScopedValueLineage(records)
        bad = lin.verify_report("Claimed roc_auc = 0.9999.")
        self.assertEqual(bad.action, "deny")
        self.assertEqual(bad.untrusted, ("0.9999",))

        good_tbl = (
            "RMSE dropped from 305.670 to 47.586 (84.4% reduction, 6.42x factor).\n\n"
            "| Region | Split RSS |\n"
            "|---|---:|\n"
            "| R01 | 22.8891 |\n"
            "| R02 | 22.2176 |\n"
            "| Mean | 22.5534 |\n"
        )
        res = lin.verify_report(good_tbl)
        self.assertEqual(res.action, "allow", msg=str(res.unverified))
        self.assertTrue(any(v.kind == "pass2" for v in res.verdicts))

    def test_provenance_wiring_blocks_swap_and_laundering_allows_rounding(self) -> None:
        cfg = EpistemicConfig(provenance_mode="strict")
        snap = TranscriptSnapshot(
            path="t.jsonl",
            evidence_blobs=(),
            current_turn_assistant_texts=(),
            current_turn_tool_calls=(),
            evidence_entries=(
                ToolEvidence(output="0.9512", tool_name="Bash", command="echo 0.9512"),
                ToolEvidence(
                    output="threshold=0.7777",
                    tool_name="Bash",
                    command="python3 eval.py --threshold 0.7777",
                ),
                ToolEvidence(
                    output="brier_score=0.10424 roc_auc=0.90124",
                    tool_name="Bash",
                    command="python3 eval.py --split test",
                ),
            ),
        )
        # Untrusted echo and command-line figure laundering are both denied.
        self.assertFalse(figure_in_evidence("0.9512", snap))
        self.assertFalse(figure_in_evidence("0.7777", snap))
        self.assertTrue(figure_in_evidence("0.9012", snap))

        swap_intent = DocumentWriteIntent(
            target_path="REPORT.md",
            old_text="",
            added_text="Test ROC-AUC = 0.10424.\n",
            full_candidate_text="Test ROC-AUC = 0.10424.\n",
        )
        swap_res = check_numeric_provenance(swap_intent, snap, cfg)
        self.assertEqual(swap_res.action, "deny")
        self.assertEqual(swap_res.unverified_figures, ("0.10424",))
        ok_intent = DocumentWriteIntent(
            target_path="REPORT.md",
            old_text="",
            added_text="Test ROC-AUC = 0.9012 (90.12%) and brier_score = 0.1042.\n",
            full_candidate_text="Test ROC-AUC = 0.9012 (90.12%) and brier_score = 0.1042.\n",
        )
        ok_res = check_numeric_provenance(ok_intent, snap, cfg)
        self.assertEqual(ok_res.action, "allow", msg=ok_res.reason)

    def test_lineage_cache_isolates_distinct_snapshots_and_resets_with_transcript_cache(self) -> None:
        clear_transcript_cache()
        cfg = EpistemicConfig(provenance_mode="strict")
        snap_a = TranscriptSnapshot(
            path="a.jsonl",
            evidence_blobs=(),
            current_turn_assistant_texts=(),
            current_turn_tool_calls=(),
            evidence_entries=(
                ToolEvidence(output="roc_auc=0.8123", tool_name="Bash", command="python3 eval.py"),
            ),
        )
        snap_b = TranscriptSnapshot(
            path="a.jsonl",
            evidence_blobs=(),
            current_turn_assistant_texts=(),
            current_turn_tool_calls=(),
            evidence_entries=(
                ToolEvidence(output="roc_auc=0.9234", tool_name="Bash", command="python3 eval.py"),
            ),
        )
        intent_a = DocumentWriteIntent(
            target_path="REPORT.md",
            old_text="",
            added_text="Test ROC-AUC = 0.8123.\n",
            full_candidate_text="Test ROC-AUC = 0.8123.\n",
        )
        self.assertEqual(check_numeric_provenance(intent_a, snap_a, cfg).action, "allow")
        self.assertEqual(check_numeric_provenance(intent_a, snap_a, cfg).action, "allow")
        self.assertEqual(check_numeric_provenance(intent_a, snap_b, cfg).action, "deny")
        self.assertTrue(figure_in_evidence("0.9234", snap_b))
        self.assertFalse(figure_in_evidence("0.8123", snap_b))
        clear_transcript_cache()
        self.assertEqual(check_numeric_provenance(intent_a, snap_a, cfg).action, "allow")


if __name__ == "__main__":
    unittest.main()
