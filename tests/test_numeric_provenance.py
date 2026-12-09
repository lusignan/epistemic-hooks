"""Tests for PreToolUse numeric provenance verification and Antigravity hydration."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from epistemic_hooks.adapters import decide, evaluate_payload  # noqa: E402
from epistemic_hooks.config import EpistemicConfig  # noqa: E402
from epistemic_hooks.provenance import (  # noqa: E402
    check_numeric_provenance,
    extract_decimal_figures,
    extract_empirical_figures,
    extract_write_intents,
)
from epistemic_hooks.transcript import clear_transcript_cache, read_transcript  # noqa: E402
from tests.helpers import write_jsonl  # noqa: E402


class TestNumericProvenance(unittest.TestCase):
    def setUp(self) -> None:
        clear_transcript_cache()

    def test_advisory_vs_strict_modes_both_harnesses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            (ws / "STATUS.md").write_text("Baseline p99 latency: 142.80 ms.\n", encoding="utf-8")
            tr = write_jsonl(
                Path(tmp) / "transcript.jsonl",
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Update STATUS.md"},
                    {"step_index": 2, "type": "TOOL_RESULT", "content": "p99_ms=112.40"},
                ],
            )

            agy_payload = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "transcriptPath": str(tr),
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Target": "Baseline p99 latency: 142.80 ms.",
                        "Replacement": "Baseline p99 latency: 142.80 ms; candidate: 99.45 ms.",
                    },
                },
            }
            cc_payload = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "transcript_path": str(tr),
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": "STATUS.md",
                    "old_string": "Baseline p99 latency: 142.80 ms.",
                    "new_string": "Baseline p99 latency: 142.80 ms; candidate: 99.45 ms.",
                },
            }

            # Advisory mode allows with concise context/reason.
            cfg_adv = EpistemicConfig(provenance_mode="advisory")
            resp_agy_adv = decide(agy_payload, cfg_adv)
            self.assertEqual(resp_agy_adv["decision"], "allow")
            self.assertIn("provenance.unverified_figure", resp_agy_adv["reason"])
            self.assertIn("99.45", resp_agy_adv["reason"])

            resp_cc_adv = decide(cc_payload, cfg_adv)
            hso_adv = resp_cc_adv["hookSpecificOutput"]
            self.assertEqual(hso_adv["hookEventName"], "PreToolUse")
            self.assertIn("provenance.unverified_figure", hso_adv["additionalContext"])
            self.assertIn("99.45", hso_adv["additionalContext"])

            # Strict mode denies on both harnesses.
            cfg_strict = EpistemicConfig(provenance_mode="strict")
            resp_agy_strict = decide(agy_payload, cfg_strict)
            self.assertEqual(resp_agy_strict["decision"], "deny")
            self.assertIn("provenance.unverified_figure", resp_agy_strict["reason"])

            resp_cc_strict = decide(cc_payload, cfg_strict)
            hso_strict = resp_cc_strict["hookSpecificOutput"]
            self.assertEqual(hso_strict["permissionDecision"], "deny")
            self.assertIn("provenance.unverified_figure", hso_strict["permissionDecisionReason"])

    def test_verified_figures_comma_and_signed_variants_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            (ws / "docs").mkdir(parents=True)
            (ws / "docs" / "summary.md").write_text("# Summary\n", encoding="utf-8")
            tr = write_jsonl(
                Path(tmp) / "transcript.jsonl",
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Document query results."},
                    {
                        "step_index": 2,
                        "type": "TOOL_RESULT",
                        "content": "rows_per_sec=1234.56, delta_ms=-18.25, val_loss=0.3142",
                    },
                ],
            )
            payload = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "transcript_path": str(tr),
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "docs/summary.md",
                    "content": (
                        "# Summary\n\n"
                        "Throughput reached 1,234.56 req/s with latency shift -18.25 ms "
                        "and validation loss 0.3142.\n"
                    ),
                },
            }
            cfg = EpistemicConfig(provenance_mode="strict")
            self.assertEqual(decide(payload, cfg), {})

    def test_ignores_existing_semver_dates_ranges_headings_and_code_fences(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            (ws / "docs").mkdir(parents=True)
            (ws / "docs" / "guide.md").write_text(
                "# Guide\n\nExisting baseline latency: 142.85 ms.\n",
                encoding="utf-8",
            )
            tr = write_jsonl(
                Path(tmp) / "transcript.jsonl",
                [{"step_index": 1, "type": "USER_INPUT", "content": "Update guide."}],
            )
            payload = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "transcriptPath": str(tr),
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "docs/guide.md",
                        "Content": (
                            "# Guide\n\n"
                            "## 3.2 Release Notes\n\n"
                            "Existing baseline latency: 142.85 ms.\n"
                            "Released v1.2.3 on 2026-06-15T10:30:00Z (commit range abc1234..def5678).\n"
                            "Connected to 10.0.0.1 without error.\n"
                            "See Section 4.1 for details.\n\n"
                            "```python\n"
                            "synthetic_example = 987.65\n"
                            "```\n"
                        ),
                    },
                },
            }
            cfg = EpistemicConfig(provenance_mode="strict")
            self.assertEqual(decide(payload, cfg), {"decision": "allow"})

    def test_assistant_prose_and_user_input_never_corroborate_figures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            tr = write_jsonl(
                Path(tmp) / "transcript.jsonl",
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Maybe p99 is 77.77 ms?"},
                    {"step_index": 2, "type": "SYSTEM_MESSAGE", "content": "Note: 77.77"},
                    {"step_index": 3, "type": "CHECKPOINT", "content": "Checkpoint 77.77"},
                    {
                        "step_index": 4,
                        "type": "PLANNER_RESPONSE",
                        "content": "I recall latency was 77.77 ms.",
                        "thinking": "77.77 sounds plausible.",
                    },
                ],
            )
            payload = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "transcriptPath": str(tr),
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "REPORT.md",
                        "Content": "Measured p99 latency: 77.77 ms.\n",
                    },
                },
            }
            cfg = EpistemicConfig(provenance_mode="strict")
            resp = decide(payload, cfg)
            self.assertEqual(resp["decision"], "deny")
            self.assertIn("77.77", resp["reason"])

    def test_antigravity_truncated_fields_hydrates_from_transcript_full(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            logs_dir = Path(tmp) / "logs"
            compact = logs_dir / "transcript.jsonl"
            full = logs_dir / "transcript_full.jsonl"

            padding = "x" * 2048
            write_jsonl(
                compact,
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Analyze parquet latency."},
                    {
                        "step_index": 2,
                        "type": "TOOL_RESULT",
                        "content": "truncated preview...",
                        "truncated_fields": ["content"],
                    },
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Writing REPORT.md."},
                ],
            )
            write_jsonl(
                full,
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Analyze parquet latency."},
                    {
                        "step_index": 2,
                        "type": "TOOL_RESULT",
                        "content": f"{padding}\nexact_p99_ms=64.318\n{padding}",
                    },
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Writing REPORT.md."},
                ],
            )

            snap = read_transcript(str(compact), scan_bytes=4096)
            self.assertEqual(snap.hydrated_steps, (2,))
            self.assertIn("64.318", snap.evidence_joined)

            payload = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "transcriptPath": str(compact),
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "REPORT.md",
                        "Content": "Observed exact p99 latency: 64.318 ms.\n",
                    },
                },
            }
            cfg = EpistemicConfig(provenance_mode="strict", transcript_scan_bytes=4096)
            self.assertEqual(decide(payload, cfg), {"decision": "allow"})

    def test_allow_derived_figures_override_and_code_span_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            tr = write_jsonl(
                Path(tmp) / "transcript.jsonl",
                [{"step_index": 1, "type": "USER_INPUT", "content": "Compute ratio."}],
            )
            base_payload = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "transcriptPath": str(tr),
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "DECISIONS.md",
                        "Content": "Derived speedup ratio: 2.75.\n",
                    },
                },
            }
            cfg = EpistemicConfig(provenance_mode="strict")

            # Quoted flag inside inline backticks must NOT bypass.
            quoted = dict(base_payload, lastUserInput="Explain `[allow-derived-figures]` in DECISIONS.md")
            self.assertEqual(decide(quoted, cfg)["decision"], "deny")

            # Unquoted flag bypasses provenance.unverified_figure.
            active = dict(base_payload, lastUserInput="Record ratio [allow-derived-figures]")
            dec = evaluate_payload(active, cfg)
            self.assertEqual(dec.action, "allow")
            self.assertIn("allow-derived-figures", dec.turn_flags)

    def test_bash_redirection_and_multiedit_governed_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            (ws / "STATUS.md").write_text("alpha: 1.00\nbeta: 2.00\n", encoding="utf-8")
            tr = write_jsonl(
                Path(tmp) / "transcript.jsonl",
                [{"step_index": 1, "type": "USER_INPUT", "content": "Update STATUS.md"}],
            )
            cfg = EpistemicConfig(provenance_mode="strict")

            bash_payload = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "transcript_path": str(tr),
                "tool_name": "Bash",
                "tool_input": {"command": 'echo "p99 latency: 55.91 ms" >> STATUS.md'},
            }
            resp_bash = decide(bash_payload, cfg)
            self.assertEqual(resp_bash["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("55.91", resp_bash["hookSpecificOutput"]["permissionDecisionReason"])

            multi_payload = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "transcript_path": str(tr),
                "tool_name": "MultiEdit",
                "tool_input": {
                    "file_path": "STATUS.md",
                    "edits": [
                        {"old_string": "alpha: 1.00", "new_string": "alpha: 1.00"},
                        {"old_string": "beta: 2.00", "new_string": "beta: 3.14"},
                    ],
                },
            }
            resp_multi = decide(multi_payload, cfg)
            self.assertEqual(resp_multi["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("3.14", resp_multi["hookSpecificOutput"]["permissionDecisionReason"])

    def test_inline_backticks_and_thinking_blocks_excluded_from_decimal_figures(self) -> None:
        sample = (
            "<thinking>Hypothetical latency 99.11 ms.</thinking>\n"
            "Example threshold `0.75` and `12.34` in code span, call `foo(0.75)`.\n"
            "Measured p99: 42.50 ms.\n"
        )
        self.assertEqual(
            extract_decimal_figures(sample, include_inline_code=False),
            ("42.50",),
        )
        self.assertEqual(
            extract_decimal_figures(sample, include_inline_code=True),
            ("0.75", "12.34", "42.50"),
        )
        self.assertEqual(
            extract_decimal_figures(sample),
            ("0.75", "12.34", "42.50"),
        )

        selective_sample = (
            "Metrics: `0.900848`, `-0.003681`, `4.23 ms`, `AUC=0.9139`, "
            "`Brier: 0.0982`, `p=0.0012`, `RMSE=51.77`.\n"
            "Non-metrics: `src/model_v2.1.py`, `foo/bar_0.5.json`, `v1.2.3`, "
            "`Python 3.11`, `0.2.0`, `127.0.0.1:8080`, `2026-12-08`, "
            "`--tol=1e-6`, `-n 0.5`, `foo(0.75)`, `x = bar(12.34)`.\n"
        )
        self.assertEqual(
            extract_decimal_figures(selective_sample),
            ("0.900848", "-0.003681", "4.23", "0.9139", "0.0982", "0.0012", "51.77"),
        )
        self.assertEqual(
            extract_decimal_figures(selective_sample, include_inline_code=False),
            (),
        )

    def test_selective_inline_code_metric_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            tr = write_jsonl(
                Path(tmp) / "transcript.jsonl",
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Run eval and update STATUS.md"},
                    {
                        "step_index": 2,
                        "type": "TOOL_RESULT",
                        "content": (
                            "AUC=0.9139 acc=94.2% speedup=2.5x passed=12/15 latency=4.23 ms"
                        ),
                    },
                ],
            )
            snapshot = read_transcript(tr)
            cfg = EpistemicConfig(provenance_mode="strict")

            ungrounded_doc = (
                "Metrics: `0.9139`, `94.2%`, `2.5x`, `12/15`, `AUC=0.9139`, `4.23 ms`, `98.6%`.\n"
            )
            empty_snapshot = read_transcript(
                write_jsonl(
                    Path(tmp) / "empty.jsonl",
                    [{"step_index": 1, "type": "USER_INPUT", "content": "Update STATUS.md"}],
                )
            )
            intents_ungrounded = extract_write_intents(
                "Write",
                {"file_path": "STATUS.md", "content": ungrounded_doc},
                cfg,
                cwd=str(ws),
            )
            res_default = check_numeric_provenance(
                intents_ungrounded[0], empty_snapshot, cfg, cwd=str(ws)
            )
            self.assertEqual(res_default.action, "deny")
            for fig in ("0.9139", "94.2", "2.5x", "12/15", "4.23", "98.6"):
                self.assertIn(fig, res_default.unverified_figures)

            res_strip_all = check_numeric_provenance(
                intents_ungrounded[0],
                empty_snapshot,
                cfg,
                cwd=str(ws),
                include_inline_code=False,
            )
            self.assertEqual(res_strip_all.action, "allow")

            grounded_doc = (
                "Measured `0.9139`, `94.2%`, `2.5x`, `12/15`, `AUC=0.9139`, and `4.23 ms`.\n"
                "Code refs: `src/model_v2.1.py`, `foo/bar_0.5.json`, `v1.2.3`, `Python 3.11`, "
                "`0.2.0`, `127.0.0.1:8080`, `2026-12-08`, `--tol=1e-6`, `-n 0.5`, "
                "`foo(0.75)`, `x = bar(12.34)`.\n"
            )
            intents_grounded = extract_write_intents(
                "Write",
                {"file_path": "STATUS.md", "content": grounded_doc},
                cfg,
                cwd=str(ws),
            )
            res_grounded = check_numeric_provenance(
                intents_grounded[0], snapshot, cfg, cwd=str(ws)
            )
            self.assertEqual(res_grounded.action, "allow", msg=res_grounded.reason)

            self.assertEqual(
                extract_empirical_figures(
                    "Code `foo(0.75)` and `src/model_v2.1.py` vs metric `94.2%` and `1.82x`."
                ),
                ("94.2", "1.82x"),
            )

    def test_append_multi_occurrence_and_hardened_shell_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            (ws / "STATUS.md").write_text(
                "row_a: 1.50\nrow_b: 1.50\n<!-- epistemic_citations -->\n",
                encoding="utf-8",
            )
            (ws / "draft.txt").write_text("Copied p99 latency: 81.25 ms.\n", encoding="utf-8")
            tr = write_jsonl(
                Path(tmp) / "transcript.jsonl",
                [{"step_index": 1, "type": "USER_INPUT", "content": "Update STATUS.md"}],
            )
            cfg = EpistemicConfig(provenance_mode="strict")

            # 1. write_file Append=True preserves existing content in full_candidate_text
            intents_append = extract_write_intents(
                "write_file",
                {"Path": "STATUS.md", "Content": "appended: 61.20\n", "Append": True},
                cfg,
                cwd=str(ws),
            )
            self.assertEqual(len(intents_append), 1)
            self.assertIn("row_a: 1.50", intents_append[0].full_candidate_text)
            self.assertIn("appended: 61.20", intents_append[0].full_candidate_text)
            self.assertEqual(intents_append[0].added_text, "appended: 61.20\n")

            # 2. edit_file & Edit(replace_all=True) replace all occurrences
            intents_ef = extract_write_intents(
                "edit_file",
                {"Path": "STATUS.md", "Target": "1.50", "Replacement": "2.75"},
                cfg,
                cwd=str(ws),
            )
            self.assertEqual(intents_ef[0].full_candidate_text.count("2.75"), 2)

            intents_cc_all = extract_write_intents(
                "Edit",
                {"file_path": "STATUS.md", "old_string": "1.50", "new_string": "2.75", "replace_all": True},
                cfg,
                cwd=str(ws),
            )
            self.assertEqual(intents_cc_all[0].full_candidate_text.count("2.75"), 2)

            # 3. Shell tee -a, sed -i, perl -i, python3 -c, cp
            shell_cases = [
                ('echo "latency: 44.10" | tee -a STATUS.md', "44.10"),
                ("sed -i '' 's/1.50/33.80/g' STATUS.md", "33.80"),
                ("perl -pi -e 's/1.50/22.90/g' STATUS.md", "22.90"),
                ("perl -i -pe 's/1.50/24.70/g' STATUS.md", "24.70"),
                ("perl -pie 's/1.50/25.80/g' STATUS.md", "25.80"),
                ("perl -i.bak -pe 's/1.50/26.90/g' STATUS.md", "26.90"),
                ('python3 -c \'from pathlib import Path; Path("STATUS.md").write_text("p99: 71.40\\n")\'', "71.40"),
                ('python3 -c \'open("STATUS.md", "a").write("p95: 66.30\\n")\'', "66.30"),
                ("cp draft.txt STATUS.md", "81.25"),
            ]
            for cmd, expected_fig in shell_cases:
                resp = decide(
                    {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(ws),
                        "transcript_path": str(tr),
                        "tool_name": "Bash",
                        "tool_input": {"command": cmd},
                    },
                    cfg,
                )
                self.assertEqual(
                    resp["hookSpecificOutput"]["permissionDecision"],
                    "deny",
                    msg=f"Failed to catch shell write: {cmd}",
                )
                self.assertIn(
                    expected_fig,
                    resp["hookSpecificOutput"]["permissionDecisionReason"],
                    msg=f"Expected figure {expected_fig} for command: {cmd}",
                )


if __name__ == "__main__":
    unittest.main()
