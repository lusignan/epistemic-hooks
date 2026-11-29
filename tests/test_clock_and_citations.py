"""Tests for clock sanity (future skew & placeholders) and repo-relative citations."""
from __future__ import annotations

import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from epistemic_hooks.adapters import decide, evaluate_payload  # noqa: E402
from epistemic_hooks.clock import parse_iso_timestamp  # noqa: E402
from epistemic_hooks.config import EpistemicConfig  # noqa: E402


class TestClockAndCitations(unittest.TestCase):
    def test_parse_iso_timestamp_python39_safe(self) -> None:
        ts_z = parse_iso_timestamp("2026-11-29T12:30:45Z")
        self.assertIsNotNone(ts_z)
        assert ts_z is not None
        self.assertEqual(ts_z.utcoffset(), dt.timedelta(0))
        self.assertEqual((ts_z.year, ts_z.month, ts_z.day, ts_z.hour, ts_z.minute), (2026, 11, 29, 12, 30))

        ts_pdt = parse_iso_timestamp("2026-07-01 09:15 PDT")
        self.assertIsNotNone(ts_pdt)
        assert ts_pdt is not None
        self.assertEqual(ts_pdt.utcoffset(), dt.timedelta(hours=-7))

    def test_future_timestamp_blocks_and_exempts_horizon_keys(self) -> None:
        now = dt.datetime(2026, 11, 29, 12, 0, 0, tzinfo=dt.timezone.utc)
        cfg = EpistemicConfig(max_clock_skew_seconds=300)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "STATUS.md").write_text("# Status\n", encoding="utf-8")

            # 1 hour ahead on normal status line -> DENY with skew delta.
            bad_payload = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Target": "# Status",
                        "Replacement": "# Status\nUpdated at 2026-11-29T13:00:00Z.",
                    },
                },
            }
            resp = decide(bad_payload, cfg, now=now)
            self.assertEqual(resp["decision"], "deny")
            self.assertIn("clock.future_timestamp", resp["reason"])
            self.assertIn("+3600s", resp["reason"])

            # Intentional horizon keys -> ALLOW.
            exempt_payload = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Content": (
                            "# Status\n"
                            "expires_on: 2026-12-15T00:00:00Z\n"
                            "target_eta: 2026-11-29T18:00:00Z\n"
                            "valid_until: 2027-01-01T00:00:00Z\n"
                            "deadline: 2026-12-01 17:00 UTC\n"
                            "quota_resets: 2026-11-30T00:00:00Z\n"
                            "```text\n"
                            "example_future = 2099-01-01T00:00:00Z\n"
                            "```\n"
                        ),
                    },
                },
            }
            self.assertEqual(decide(exempt_payload, cfg, now=now), {"decision": "allow"})

    def test_placeholder_timestamps_blocked_on_pretool_and_stop(self) -> None:
        cfg = EpistemicConfig.default()
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            pre_payload = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "STATUS.md",
                    "content": "Deployment completed around 12:3x UTC.\n",
                },
            }
            pre_resp = decide(pre_payload, cfg)
            self.assertEqual(pre_resp["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("clock.placeholder_timestamp", pre_resp["hookSpecificOutput"]["permissionDecisionReason"])

            stop_payload = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": "The batch finished around 09:xx PDT.",
            }
            stop_resp = decide(stop_payload, cfg)
            self.assertEqual(stop_resp["decision"], "continue")
            self.assertIn("clock.placeholder_timestamp", stop_resp["reason"])

            # Inline code on Stop must not false-trigger.
            stop_quoted = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": "Never write placeholder strings like `12:3x`.",
            }
            self.assertEqual(decide(stop_quoted, cfg), {"decision": "allow"})

    def test_broken_citations_below_sentinel_and_valid_links(self) -> None:
        cfg = EpistemicConfig.default()
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "src").mkdir()
            (ws / "src" / "real_module.py").write_text("X = 1\n", encoding="utf-8")

            # Broken path ABOVE sentinel is ignored; valid path BELOW sentinel passes.
            above_only = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Content": (
                            "Hypothetical future file [missing](src/not_yet.py)\n"
                            "<!-- epistemic_citations -->\n"
                            "- [real_module.py](src/real_module.py)\n"
                            "- `src/real_module.py`\n"
                            "- [External](https://example.com/docs)\n"
                        ),
                    },
                },
            }
            self.assertEqual(decide(above_only, cfg), {"decision": "allow"})

            # Broken link BELOW sentinel -> DENY.
            broken_below = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Content": (
                            "<!-- epistemic_citations -->\n"
                            "- [ghost.py](src/ghost.py)\n"
                            "- `src/phantom.py`\n"
                        ),
                    },
                },
            }
            dec = evaluate_payload(broken_below, cfg)
            self.assertEqual(dec.action, "deny")
            self.assertIn("citations.missing_path", dec.rule_ids)
            self.assertIn("src/ghost.py", dec.reason)
            self.assertIn("src/phantom.py", dec.reason)

            # Empty sentinel checks entire governed doc.
            cfg_no_sentinel = EpistemicConfig(citation_sentinel="")
            broken_doc = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "REPORT.md",
                    "content": "See [missing](src/missing_script.py) for details.\n",
                },
            }
            resp = decide(broken_doc, cfg_no_sentinel)
            self.assertEqual(resp["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("citations.missing_path", resp["hookSpecificOutput"]["permissionDecisionReason"])

    def test_naive_timestamp_uses_local_timezone_when_now_omitted(self) -> None:
        cfg = EpistemicConfig(max_clock_skew_seconds=300)
        local_now = dt.datetime.now().astimezone()
        local_now_str = local_now.strftime("%Y-%m-%d %H:%M")
        local_future_str = (local_now + dt.timedelta(hours=2)).strftime("%Y-%m-%d %H:%M")

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            ok_payload = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Content": f"Checked at {local_now_str}.\n",
                    },
                },
            }
            self.assertEqual(decide(ok_payload, cfg), {"decision": "allow"})

            future_payload = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Content": f"Checked at {local_future_str}.\n",
                    },
                },
            }
            resp = decide(future_payload, cfg)
            self.assertEqual(resp["decision"], "deny")
            self.assertIn("clock.future_timestamp", resp["reason"])

    def test_stop_checks_governed_docs_on_disk_and_ignores_conversational_empty_sentinel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "src").mkdir()
            target = ws / "src" / "temp_helper.py"
            target.write_text("X = 1\n", encoding="utf-8")
            (ws / "STATUS.md").write_text(
                "# Status\n<!-- epistemic_citations -->\n- [helper](src/temp_helper.py)\n",
                encoding="utf-8",
            )
            # Delete referenced file to simulate `rm`/`git rm` before Stop.
            target.unlink()

            cfg_default = EpistemicConfig.default()
            stop_broken_disk = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": "Cleanup complete.",
            }
            dec = evaluate_payload(stop_broken_disk, cfg_default)
            self.assertEqual(dec.action, "block")
            self.assertIn("citations.missing_path", dec.rule_ids)
            self.assertIn("STATUS.md", dec.reason)
            self.assertIn("src/temp_helper.py", dec.reason)

            # Restore file so disk docs are clean, then test citation_sentinel == "" on Stop prose.
            target.write_text("X = 1\n", encoding="utf-8")
            cfg_empty_sentinel = EpistemicConfig(citation_sentinel="")
            stop_prose = {
                "hook_event_name": "Stop",
                "cwd": str(ws),
                "stop_hook_active": False,
                "last_assistant_message": "We could later add [draft](src/future_draft.py).",
            }
            # Conversational assistant prose must NOT trigger citations.missing_path when sentinel == "".
            self.assertEqual(decide(stop_prose, cfg_empty_sentinel), {})

            # But a placeholder timestamp written to a governed doc on disk IS caught at Stop.
            (ws / "STATUS.md").write_text("# Status\nDeployed at 14:2x UTC.\n", encoding="utf-8")
            dec_ph = evaluate_payload(stop_prose, cfg_empty_sentinel)
            self.assertEqual(dec_ph.action, "block")
            self.assertIn("clock.placeholder_timestamp", dec_ph.rule_ids)
            self.assertIn("STATUS.md", dec_ph.reason)


if __name__ == "__main__":
    unittest.main()
