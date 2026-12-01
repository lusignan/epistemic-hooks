"""Tests for all four Stop/SubagentStop epistemic claim guards across both harnesses."""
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
from epistemic_hooks.transcript import clear_transcript_cache  # noqa: E402
from tests.helpers import write_jsonl  # noqa: E402


class TestClaimsAndStopGuards(unittest.TestCase):
    def setUp(self) -> None:
        clear_transcript_cache()

    def test_unqueried_absence_blocks_both_harnesses_and_allows_with_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agy_tr = write_jsonl(
                Path(tmp) / "agy.jsonl",
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Check eu-west rows."},
                    {
                        "step_index": 2,
                        "type": "PLANNER_RESPONSE",
                        "content": "There is no data in the table for eu-west.",
                    },
                ],
            )
            cc_tr = write_jsonl(
                Path(tmp) / "cc.jsonl",
                [
                    {"role": "user", "content": "Check eu-west rows."},
                    {
                        "role": "assistant",
                        "content": [{"type": "text", "text": "There is no data in the table for eu-west."}],
                    },
                ],
            )
            cfg = EpistemicConfig.default()

            agy_resp = decide(
                {
                    "hookEventName": "Stop",
                    "transcriptPath": str(agy_tr),
                    "continuationActive": False,
                    "lastAssistantMessage": "There is no data in the table for eu-west.",
                },
                cfg,
            )
            self.assertEqual(agy_resp["decision"], "continue")
            self.assertIn("claims.unqueried_absence", agy_resp["reason"])

            cc_resp = decide(
                {
                    "hook_event_name": "Stop",
                    "transcript_path": str(cc_tr),
                    "stop_hook_active": False,
                    "last_assistant_message": "There is no data in the table for eu-west.",
                },
                cfg,
            )
            self.assertEqual(cc_resp["decision"], "block")
            self.assertIn("claims.unqueried_absence", cc_resp["reason"])

            # [allow-unqueried] turn flag overrides absence block.
            agy_bypass = decide(
                {
                    "hookEventName": "Stop",
                    "transcriptPath": str(agy_tr),
                    "continuationActive": False,
                    "lastUserInput": "Check eu-west rows. [allow-unqueried]",
                    "lastAssistantMessage": "There is no data in the table for eu-west.",
                },
                cfg,
            )
            self.assertEqual(agy_bypass, {"decision": "allow"})

    def test_antigravity_planner_response_tool_calls_satisfy_absence_and_recall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agy_tr = write_jsonl(
                Path(tmp) / "agy_queried.jsonl",
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Check validation loss and ap-south rows."},
                    {
                        "step_index": 2,
                        "type": "PLANNER_RESPONSE",
                        "content": "Querying metrics parquet.",
                        "tool_calls": [
                            {
                                "name": "run_command",
                                "args": {"CommandLine": "duckdb -c \"SELECT * FROM read_parquet('eval.parquet')\""},
                            }
                        ],
                    },
                    {"step_index": 3, "type": "TOOL_RESULT", "content": "val_loss=0.284; ap-south rows=0"},
                    # Background task notification must NOT reset current_turn_tool_calls.
                    {
                        "step_index": 4,
                        "type": "USER_INPUT",
                        "content": "Task id bg-42 finished with result: completed cleanly",
                    },
                    {
                        "step_index": 5,
                        "type": "PLANNER_RESPONSE",
                        "content": "Validation loss was 0.284 and there are no records for ap-south.",
                    },
                ],
            )
            cfg = EpistemicConfig(
                empirical_recall_patterns=(r"\bvalidation loss (?:is|was)\s+\d+\.\d+\b",),
            )
            resp = decide(
                {
                    "hookEventName": "Stop",
                    "transcriptPath": str(agy_tr),
                    "continuationActive": False,
                    "lastAssistantMessage": "Validation loss was 0.284 and there are no records for ap-south.",
                },
                cfg,
            )
            self.assertEqual(resp, {"decision": "allow"})

    def test_claude_code_tool_result_user_row_preserves_current_turn_query(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cc_tr = write_jsonl(
                Path(tmp) / "cc_queried.jsonl",
                [
                    {"role": "user", "content": "Check Redis cache schema."},
                    {
                        "role": "assistant",
                        "content": [
                            {"type": "tool_use", "name": "Read", "input": {"file_path": "schema.sql"}}
                        ],
                    },
                    {
                        "role": "user",
                        "content": [
                            {"type": "tool_result", "tool_use_id": "tu_1", "content": "CREATE TABLE events(id INT);"}
                        ],
                    },
                    {
                        "role": "assistant",
                        "content": [{"type": "text", "text": "The ttl column is not in the schema."}],
                    },
                ],
            )
            cfg = EpistemicConfig.default()
            resp = decide(
                {
                    "hook_event_name": "Stop",
                    "transcript_path": str(cc_tr),
                    "stop_hook_active": False,
                    "last_assistant_message": "The ttl column is not in the schema.",
                },
                cfg,
            )
            self.assertEqual(resp, {})

    def test_recall_attribution_and_unreachable_routes_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tr = write_jsonl(
                Path(tmp) / "empty_turn.jsonl",
                [{"step_index": 1, "type": "USER_INPUT", "content": "Summarize status."}],
            )
            cfg = EpistemicConfig(
                empirical_recall_patterns=(r"\bp99 latency (?:is|was)\s+\d+\.\d+\b",),
                require_owner_quotes_on_attribution=True,
                routes_ledger_heading="## Verified Routes",
            )

            # Trigger all 3 guards at once -> merged into one deterministic Stop block.
            msg_bad = (
                "The p99 latency was 108.42 ms. "
                "The owner explicitly asked to disable retries. "
                "The staging gateway is unreachable."
            )
            dec = evaluate_payload(
                {
                    "hook_event_name": "Stop",
                    "transcript_path": str(tr),
                    "stop_hook_active": False,
                    "last_assistant_message": msg_bad,
                },
                cfg,
            )
            self.assertEqual(dec.action, "block")
            self.assertIn("claims.unqueried_recall", dec.rule_ids)
            self.assertIn("claims.unquoted_attribution", dec.rule_ids)
            self.assertIn("claims.unreachable_without_routes", dec.rule_ids)

            # Satisfy all 3 via backticked citation, >=12-char curly quote, and heading citation.
            msg_good = (
                "Per `latency_report.parquet`, the p99 latency was 108.42 ms. "
                "The owner explicitly asked: \u201cdisable automatic retries on timeouts\u201d. "
                "As documented in `## Verified Routes`, the staging gateway is unreachable."
            )
            dec_ok = evaluate_payload(
                {
                    "hook_event_name": "Stop",
                    "transcript_path": str(tr),
                    "stop_hook_active": False,
                    "last_assistant_message": msg_good,
                },
                cfg,
            )
            self.assertEqual(dec_ok.action, "allow")
            self.assertEqual(dec_ok.response, {})

    def test_loop_breakers_and_subagent_stop_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent_tr = write_jsonl(
                Path(tmp) / "parent.jsonl",
                [
                    {"role": "user", "content": "Run query."},
                    {
                        "role": "assistant",
                        "content": [{"type": "tool_use", "name": "Grep", "input": {"pattern": "latency"}}],
                    },
                ],
            )
            agent_tr = write_jsonl(
                Path(tmp) / "agent.jsonl",
                [
                    {"role": "user", "content": "Subagent task."},
                    {
                        "role": "assistant",
                        "content": [{"type": "text", "text": "No records in the logs for shard-9."}],
                    },
                ],
            )
            cfg = EpistemicConfig.default()

            # Loop-breakers allow immediately even with unqueried absence claim.
            self.assertEqual(
                decide(
                    {
                        "hookEventName": "Stop",
                        "continuationActive": True,
                        "lastAssistantMessage": "There is no data in the table.",
                    },
                    cfg,
                ),
                {"decision": "allow"},
            )
            self.assertEqual(
                decide(
                    {
                        "hook_event_name": "Stop",
                        "stop_hook_active": True,
                        "last_assistant_message": "There is no data in the table.",
                    },
                    cfg,
                ),
                {},
            )

            # SubagentStop with agent_transcript_path MUST NOT inherit parent Grep tool call.
            resp_sub = decide(
                {
                    "hook_event_name": "SubagentStop",
                    "transcript_path": str(parent_tr),
                    "agent_transcript_path": str(agent_tr),
                    "stop_hook_active": False,
                    "last_assistant_message": "No records in the logs for shard-9.",
                },
                cfg,
            )
            self.assertEqual(resp_sub["decision"], "block")
            self.assertIn("claims.unqueried_absence", resp_sub["reason"])

            # SubagentStop omitting agent_transcript_path MUST NOT fall back to parent_tr.
            resp_sub_omitted = decide(
                {
                    "hook_event_name": "SubagentStop",
                    "transcript_path": str(parent_tr),
                    "stop_hook_active": False,
                    "last_assistant_message": "No records in the logs for shard-9.",
                },
                cfg,
            )
            self.assertEqual(resp_sub_omitted["decision"], "block")
            self.assertIn("claims.unqueried_absence", resp_sub_omitted["reason"])

    def test_code_span_masking_prevents_false_triggers_on_quoted_claims(self) -> None:
        cfg = EpistemicConfig(routes_ledger_heading="## Verified Routes")
        quoted_msg = (
            "The regex matches `no data in the table` and `the owner said`.\n"
            "```text\n"
            "endpoint is unreachable; unobservable metric\n"
            "```\n"
        )
        resp = decide(
            {
                "hook_event_name": "Stop",
                "stop_hook_active": False,
                "last_assistant_message": quoted_msg,
            },
            cfg,
        )
        self.assertEqual(resp, {})

    def test_thinking_blocks_excluded_from_stop_claims_clock_and_citations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            agy_tr = write_jsonl(
                Path(tmp) / "agy_think.jsonl",
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Review results."},
                    {
                        "step_index": 2,
                        "type": "PLANNER_RESPONSE",
                        "content": [
                            {"type": "thought", "text": "There is no data in the table."},
                            {"type": "reasoning", "text": "The owner said to stop at 14:2x."},
                            {
                                "type": "text",
                                "text": (
                                    "<thinking>No data in the table; finished at 14:2x; "
                                    "<!-- epistemic_citations --> [ghost](src/ghost.py)</thinking>"
                                    "Analysis completed cleanly."
                                ),
                            },
                        ],
                        "reasoning_content": "Unobservable metric in reasoning_content.",
                    },
                ],
            )
            cc_tr = write_jsonl(
                Path(tmp) / "cc_think.jsonl",
                [
                    {"role": "user", "content": "Review results."},
                    {
                        "role": "assistant",
                        "content": [
                            {"type": "thinking", "text": "There is no data in the logs."},
                            {"type": "reasoning", "text": "The owner requested an urgent change."},
                            {
                                "type": "text",
                                "text": "<antml:thinking>No data in the table at 09:xx.</antml:thinking>All checks passed.",
                            },
                        ],
                    },
                ],
            )
            cfg = EpistemicConfig(routes_ledger_heading="## Verified Routes")

            self.assertEqual(
                decide(
                    {
                        "hookEventName": "Stop",
                        "workspacePaths": [str(ws)],
                        "transcriptPath": str(agy_tr),
                        "continuationActive": False,
                        "lastAssistantMessage": (
                            "<redacted_thinking>endpoint is unreachable at 12:3x</redacted_thinking>"
                            "Analysis completed cleanly."
                        ),
                    },
                    cfg,
                ),
                {"decision": "allow"},
            )
            self.assertEqual(
                decide(
                    {
                        "hook_event_name": "Stop",
                        "cwd": str(ws),
                        "transcript_path": str(cc_tr),
                        "stop_hook_active": False,
                        "last_assistant_message": "<thought>There is no data in the logs.</thought>All checks passed.",
                    },
                    cfg,
                ),
                {},
            )

            # Thinking block containing an inner fenced code block plus an unqueried absence claim
            nested_thinking_msg = (
                "<thinking>\n"
                "Checking snippet:\n"
                "```python\n"
                "x = 1\n"
                "```\n"
                "There is no data in the table.\n"
                "</thinking>\n"
                "All checks passed."
            )
            self.assertEqual(
                decide(
                    {
                        "hook_event_name": "Stop",
                        "cwd": str(ws),
                        "stop_hook_active": False,
                        "last_assistant_message": nested_thinking_msg,
                    },
                    cfg,
                ),
                {},
            )
            self.assertEqual(
                decide(
                    {
                        "hookEventName": "Stop",
                        "workspacePaths": [str(ws)],
                        "continuationActive": False,
                        "lastAssistantMessage": nested_thinking_msg,
                    },
                    cfg,
                ),
                {"decision": "allow"},
            )

    def test_inline_backticks_cannot_spoof_verbatim_attribution_quote(self) -> None:
        cfg = EpistemicConfig(require_owner_quotes_on_attribution=True)
        msg = 'The owner explicitly asked to set `"disable automatic retries on timeout"`.'
        dec = evaluate_payload(
            {
                "hook_event_name": "Stop",
                "stop_hook_active": False,
                "last_assistant_message": msg,
            },
            cfg,
        )
        self.assertEqual(dec.action, "block")
        self.assertIn("claims.unquoted_attribution", dec.rule_ids)

    def test_governed_doc_shell_write_does_not_count_as_query_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tr = write_jsonl(
                Path(tmp) / "shell_write_only.jsonl",
                [
                    {"role": "user", "content": "Check metrics.parquet and update STATUS.md."},
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "name": "Bash",
                                "input": {
                                    "command": 'echo "metrics.parquet had no data" >> STATUS.md'
                                },
                            }
                        ],
                    },
                    {
                        "role": "assistant",
                        "content": [
                            {"type": "text", "text": "There is no data in the table for eu-west."}
                        ],
                    },
                ],
            )
            cfg = EpistemicConfig.default()
            dec = evaluate_payload(
                {
                    "hook_event_name": "Stop",
                    "transcript_path": str(tr),
                    "stop_hook_active": False,
                    "last_assistant_message": "There is no data in the table for eu-west.",
                },
                cfg,
            )
            self.assertEqual(dec.action, "block")
            self.assertIn("claims.unqueried_absence", dec.rule_ids)

    def test_thinking_blocks_with_closed_and_unclosed_fences_preserve_real_prose(self) -> None:
        from epistemic_hooks.transcript import strip_thinking_blocks

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = EpistemicConfig.default()

            # 1. Closed fenced code block inside <thinking> must be stripped cleanly without leaking.
            closed_in_thinking = (
                "<thinking>\n"
                "```md\n"
                "<!-- epistemic_citations -->\n"
                "- [ghost](src/ghost.py)\n"
                "```\n"
                "There is no data in the table.\n"
                "</thinking>\n"
                "Summary completed cleanly."
            )
            stripped_closed = strip_thinking_blocks(closed_in_thinking)
            self.assertNotIn("epistemic_citations", stripped_closed)
            self.assertNotIn("no data in the table", stripped_closed)
            self.assertIn("Summary completed cleanly.", stripped_closed)
            self.assertEqual(stripped_closed.count("\n"), closed_in_thinking.count("\n"))

            self.assertEqual(
                decide(
                    {
                        "hookEventName": "Stop",
                        "workspacePaths": [str(ws)],
                        "continuationActive": False,
                        "lastAssistantMessage": closed_in_thinking,
                    },
                    cfg,
                ),
                {"decision": "allow"},
            )

            # 2. Unclosed code fence inside <thinking> must NOT blank real prose after </thinking>.
            unclosed_in_thinking = (
                "<thinking>\n"
                "```python\n"
                "def draft():\n"
                "</thinking>\n"
                "There is no data in the table. Finished at 14:2x UTC.\n"
                "<!-- epistemic_citations -->\n"
                "- [ghost](src/ghost.py)\n"
            )
            dec_unclosed = evaluate_payload(
                {
                    "hookEventName": "Stop",
                    "workspacePaths": [str(ws)],
                    "continuationActive": False,
                    "lastAssistantMessage": unclosed_in_thinking,
                },
                cfg,
            )
            self.assertEqual(dec_unclosed.action, "block")
            self.assertIn("claims.unqueried_absence", dec_unclosed.rule_ids)
            self.assertIn("clock.placeholder_timestamp", dec_unclosed.rule_ids)
            self.assertIn("citations.missing_path", dec_unclosed.rule_ids)

            # 3. <thinking> inside a real fenced code block is still preserved verbatim by strip_thinking_blocks.
            thinking_in_real_fence = "```md\n<thinking>keep</thinking>\n```\n<antThinking>drop</antThinking>ok"
            self.assertEqual(
                strip_thinking_blocks(thinking_in_real_fence),
                "```md\n<thinking>keep</thinking>\n```\nok",
            )


if __name__ == "__main__":
    unittest.main()
