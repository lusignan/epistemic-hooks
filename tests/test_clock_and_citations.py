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
from epistemic_hooks.transcript import clear_transcript_cache  # noqa: E402
from tests.helpers import write_jsonl  # noqa: E402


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

            # Inline code on PreToolUse governed doc and Stop must not false-trigger.
            pre_quoted = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "docs/notes.md",
                    "content": "Reject blurred strings such as `12:3x` or `09:xx`.\n",
                },
            }
            self.assertEqual(decide(pre_quoted, cfg), {})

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

            cfg_all = EpistemicConfig(stop_scan_mode="all_governed")
            stop_broken_disk = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": "Cleanup complete.",
            }
            dec = evaluate_payload(stop_broken_disk, cfg_all)
            self.assertEqual(dec.action, "block")
            self.assertIn("citations.missing_path", dec.rule_ids)
            self.assertIn("STATUS.md", dec.reason)
            self.assertIn("src/temp_helper.py", dec.reason)

            # Restore file so disk docs are clean, then test citation_sentinel == "" on Stop prose.
            target.write_text("X = 1\n", encoding="utf-8")
            cfg_empty_sentinel = EpistemicConfig(citation_sentinel="", stop_scan_mode="all_governed")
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

    def test_inline_backtick_sentinel_immunity_and_real_sentinel_offset(self) -> None:
        cfg = EpistemicConfig.default()
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "src").mkdir()
            (ws / "src" / "real_module.py").write_text("X = 1\n", encoding="utf-8")

            # Standalone inline-backtick mention of sentinel must NOT activate citation scanning.
            stop_backtick_only = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": (
                    "Configure `<!-- epistemic_citations -->` or ``<!-- epistemic_citations -->`` "
                    "to check links like [draft](src/nonexistent_draft.py) and `src/fake_path.py`."
                ),
            }
            self.assertEqual(decide(stop_backtick_only, cfg), {"decision": "allow"})

            pre_backtick_only = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "docs/guide.md",
                    "content": (
                        "Documenting `<!-- epistemic_citations -->` alongside "
                        "[example](src/does_not_exist.py).\n"
                    ),
                },
            }
            self.assertEqual(decide(pre_backtick_only, cfg), {})

            # Inline-backtick mention BEFORE a real sentinel ignores links above the real sentinel
            # while preserving exact offsets to scan both links and backticks below the real sentinel.
            pre_backtick_then_real = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Content": (
                            "Inline ref `<!-- epistemic_citations -->` and [above](src/above_only.py).\n"
                            "<!-- epistemic_citations -->\n"
                            "- [real](src/real_module.py)\n"
                            "- `src/below_missing.py`\n"
                        ),
                    },
                },
            }
            dec = evaluate_payload(pre_backtick_then_real, cfg)
            self.assertEqual(dec.action, "deny")
            self.assertIn("citations.missing_path", dec.rule_ids)
            self.assertIn("src/below_missing.py", dec.reason)
            self.assertNotIn("src/above_only.py", dec.reason)

    def test_ide_uri_schemes_and_external_file_uris_stop_vs_governed_docs(self) -> None:
        cfg_default = EpistemicConfig.default()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "workspace"
            ext_dir = root / "external docs"
            (ws / "src").mkdir(parents=True)
            ext_dir.mkdir(parents=True)
            (ws / "src" / "real_module.py").write_text("X = 1\n", encoding="utf-8")
            ext_file = ext_dir / "artifact note.md"
            ext_file.write_text("# Artifact\n", encoding="utf-8")
            missing_ext = ext_dir / "missing_artifact.md"

            ext_uri = ext_file.resolve().as_uri()
            ext_uri_line = f"{ext_uri}#L1-L5"
            missing_ext_uri = missing_ext.resolve().as_uri()
            repo_file_uri = (ws / "src" / "real_module.py").resolve().as_uri()

            # 1. IDE URI schemes and existing external file:// URI allowed in Stop prose.
            stop_ok = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": (
                    "Summary complete.\n"
                    "<!-- epistemic_citations -->\n"
                    "- [Sidecar](sidecar://panel/diff)\n"
                    "- [Customization](customization://rules/policy)\n"
                    "- [Command](command:workbench.action.reloadWindow)\n"
                    "- [VSCode](vscode://file/sample)\n"
                    "- [Artifact](" + ext_uri_line + ")\n"
                    "- `sidecar://panel/diff`\n"
                    "- `command:workbench.action.reloadWindow`\n"
                ),
            }
            self.assertEqual(decide(stop_ok, cfg_default), {"decision": "allow"})

            # 2. Custom bare scheme name in ignored_uri_schemes matches both scheme:// and scheme:.
            cfg_custom = EpistemicConfig(ignored_uri_schemes=("customapp",))
            stop_custom = {
                "hook_event_name": "Stop",
                "cwd": str(ws),
                "stop_hook_active": False,
                "last_assistant_message": (
                    "<!-- epistemic_citations -->\n"
                    "- [A](customapp://item/1)\n"
                    "- [B](customapp:action)\n"
                ),
            }
            self.assertEqual(decide(stop_custom, cfg_custom), {})

            # 3. Nonexistent external file:// URI still blocks on Stop prose.
            stop_missing_ext = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": (
                    "<!-- epistemic_citations -->\n"
                    f"- [Missing]({missing_ext_uri})\n"
                ),
            }
            dec_missing = evaluate_payload(stop_missing_ext, cfg_default)
            self.assertEqual(dec_missing.action, "block")
            self.assertIn("citations.missing_path", dec_missing.rule_ids)

            # 4. Existing external file:// URI blocks on Stop when allow_external_existing_file_uris=False.
            cfg_no_ext = EpistemicConfig(allow_external_existing_file_uris=False)
            stop_ext_disallowed = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": (
                    "<!-- epistemic_citations -->\n"
                    f"- [Artifact]({ext_uri_line})\n"
                ),
            }
            dec_disallowed = evaluate_payload(stop_ext_disallowed, cfg_no_ext)
            self.assertEqual(dec_disallowed.action, "block")
            self.assertIn("citations.missing_path", dec_disallowed.rule_ids)

            # 5. Existing external file:// URI still blocks inside governed repo docs (PreToolUse).
            pre_ext = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "STATUS.md",
                    "content": f"<!-- epistemic_citations -->\n- [Artifact]({ext_uri_line})\n",
                },
            }
            dec_pre_ext = evaluate_payload(pre_ext, cfg_default)
            self.assertEqual(dec_pre_ext.action, "deny")
            self.assertIn("citations.missing_path", dec_pre_ext.rule_ids)

            # 6. Existing in-workspace file:// URI passes inside governed repo docs (PreToolUse).
            pre_in_ws = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "STATUS.md",
                    "content": f"<!-- epistemic_citations -->\n- [Module]({repo_file_uri}#L1)\n",
                },
            }
            self.assertEqual(decide(pre_in_ws, cfg_default), {})

    def test_stop_scan_mode_touched_only_and_exclude_doc_globs(self) -> None:
        clear_transcript_cache()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "repo"
            (ws / "docs" / "archive").mkdir(parents=True)
            (ws / "src").mkdir(parents=True)
            (ws / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")

            # Pre-existing broken citation and placeholder time in untouched STATUS.md.
            (ws / "STATUS.md").write_text(
                "# Status\nDeployed at 14:2x UTC.\n<!-- epistemic_citations -->\n- [ghost](src/ghost.py)\n",
                encoding="utf-8",
            )
            # Sealed archive doc with pre-existing placeholder and broken citation.
            (ws / "docs" / "archive" / "legacy.md").write_text(
                "# Legacy\nEnded at 09:xx UTC.\n<!-- epistemic_citations -->\n- [old](src/old.py)\n",
                encoding="utf-8",
            )

            cfg_default = EpistemicConfig.default()
            self.assertEqual(cfg_default.stop_scan_mode, "touched_only")

            # 1. Unrelated turn (no edit to STATUS.md) passes on Stop under default touched_only.
            tr_unrelated = write_jsonl(
                root / "unrelated.jsonl",
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Inspect app.py."},
                    {
                        "step_index": 2,
                        "type": "PLANNER_RESPONSE",
                        "content": "Updating app.py.",
                        "tool_calls": [
                            {
                                "name": "default_api:edit_file",
                                "args": {"Path": "src/app.py", "Target": "X = 1", "Replacement": "X = 2"},
                            }
                        ],
                    },
                ],
            )
            self.assertEqual(
                decide(
                    {
                        "hookEventName": "Stop",
                        "workspacePaths": [str(ws)],
                        "transcriptPath": str(tr_unrelated),
                        "continuationActive": False,
                        "lastAssistantMessage": "Updated src/app.py cleanly.",
                    },
                    cfg_default,
                ),
                {"decision": "allow"},
            )

            # 2. Editing STATUS.md directly still blocks immediately on PreToolUse.
            pre_edit_status = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "default_api:edit_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Target": "# Status",
                        "Replacement": "# Status\nRan at 15:3x UTC.",
                    },
                },
            }
            dec_pre = evaluate_payload(pre_edit_status, cfg_default)
            self.assertEqual(dec_pre.action, "deny")
            self.assertIn("clock.placeholder_timestamp", dec_pre.rule_ids)

            # 3. Touching STATUS.md in current turn via namespaced Antigravity edit_file blocks on Stop.
            tr_touched_agy = write_jsonl(
                root / "touched_agy.jsonl",
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Update STATUS.md."},
                    {
                        "step_index": 2,
                        "type": "PLANNER_RESPONSE",
                        "content": "Editing STATUS.md.",
                        "tool_calls": [
                            {
                                "name": "default_api:edit_file",
                                "args": {"Path": "STATUS.md", "Target": "# Status", "Replacement": "# Status"},
                            }
                        ],
                    },
                ],
            )
            dec_agy_stop = evaluate_payload(
                {
                    "hookEventName": "Stop",
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(tr_touched_agy),
                    "continuationActive": False,
                    "lastAssistantMessage": "Updated STATUS.md.",
                },
                cfg_default,
            )
            self.assertEqual(dec_agy_stop.action, "block")
            self.assertIn("clock.placeholder_timestamp", dec_agy_stop.rule_ids)
            self.assertIn("citations.missing_path", dec_agy_stop.rule_ids)

            # 4. Touching STATUS.md via Claude Code Bash redirect blocks on Stop.
            tr_touched_bash = write_jsonl(
                root / "touched_bash.jsonl",
                [
                    {"role": "user", "content": "Append note to STATUS.md."},
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "name": "Bash",
                                "input": {"command": 'echo "note" >> STATUS.md'},
                            }
                        ],
                    },
                ],
            )
            dec_cc_stop = evaluate_payload(
                {
                    "hook_event_name": "Stop",
                    "cwd": str(ws),
                    "transcript_path": str(tr_touched_bash),
                    "stop_hook_active": False,
                    "last_assistant_message": "Appended note to STATUS.md.",
                },
                cfg_default,
            )
            self.assertEqual(dec_cc_stop.action, "block")
            self.assertIn("STATUS.md", dec_cc_stop.reason)

            # 5. Prior-turn touch to STATUS.md is reset on a new human turn under touched_only.
            tr_prior_turn = write_jsonl(
                root / "prior_turn.jsonl",
                [
                    {"step_index": 1, "type": "USER_INPUT", "content": "Update STATUS.md."},
                    {
                        "step_index": 2,
                        "type": "PLANNER_RESPONSE",
                        "content": "Edited STATUS.md.",
                        "tool_calls": [
                            {
                                "name": "edit_file",
                                "args": {"Path": "STATUS.md", "Target": "# Status", "Replacement": "# Status"},
                            }
                        ],
                    },
                    {"step_index": 3, "type": "USER_INPUT", "content": "Now explain src/app.py."},
                    {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "src/app.py sets X."},
                ],
            )
            self.assertEqual(
                decide(
                    {
                        "hookEventName": "Stop",
                        "workspacePaths": [str(ws)],
                        "transcriptPath": str(tr_prior_turn),
                        "continuationActive": False,
                        "lastAssistantMessage": "src/app.py defines X.",
                    },
                    cfg_default,
                ),
                {"decision": "allow"},
            )

            # 6. exclude_doc_globs skips sealed archives under both all_governed and PreToolUse.
            (ws / "STATUS.md").write_text("# Clean Status\n", encoding="utf-8")
            cfg_exclude_all = EpistemicConfig(
                stop_scan_mode="all_governed",
                exclude_doc_globs=("docs/archive/**",),
            )
            self.assertEqual(
                decide(
                    {
                        "hookEventName": "Stop",
                        "workspacePaths": [str(ws)],
                        "continuationActive": False,
                        "lastAssistantMessage": "Audit complete.",
                    },
                    cfg_exclude_all,
                ),
                {"decision": "allow"},
            )
            pre_excluded = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "docs/archive/legacy.md",
                    "content": "Archived at 09:xx UTC.\n",
                },
            }
            self.assertEqual(decide(pre_excluded, cfg_exclude_all), {})

    def test_malformed_file_uris_do_not_crash_or_fail_open(self) -> None:
        cfg = EpistemicConfig.default()
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)

            # Non-localhost 2-slash and 4-slash file:// URIs must return citations.missing_path,
            # never raise URLError/OSError or cause decide() to fail open across other guards.
            pre_payload = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Content": (
                            "Completed at 14:2x UTC.\n"
                            "<!-- epistemic_citations -->\n"
                            "- [rel](file://src/nonexistent.py)\n"
                            "- [four](file:////nonexistent.py)\n"
                        ),
                    },
                },
            }
            dec_pre = evaluate_payload(pre_payload, cfg)
            self.assertEqual(dec_pre.action, "deny")
            self.assertIn("clock.placeholder_timestamp", dec_pre.rule_ids)
            self.assertIn("citations.missing_path", dec_pre.rule_ids)
            resp_pre = decide(pre_payload, cfg)
            self.assertEqual(resp_pre["decision"], "deny")
            self.assertIn("citations.missing_path", resp_pre["reason"])

            stop_payload = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": (
                    "There is no data in the table.\n"
                    "<!-- epistemic_citations -->\n"
                    "- [rel](file://src/nonexistent.py)\n"
                    "- [four](file:////nonexistent.py)\n"
                ),
            }
            dec_stop = evaluate_payload(stop_payload, cfg)
            self.assertEqual(dec_stop.action, "block")
            self.assertIn("claims.unqueried_absence", dec_stop.rule_ids)
            self.assertIn("citations.missing_path", dec_stop.rule_ids)
            resp_stop = decide(stop_payload, cfg)
            self.assertEqual(resp_stop["decision"], "continue")
            self.assertIn("claims.unqueried_absence", resp_stop["reason"])
            self.assertIn("citations.missing_path", resp_stop["reason"])

    def test_line_col_citations_semicolon_paths_and_multi_backtick_sentinel(self) -> None:
        cfg = EpistemicConfig.default()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "workspace"
            ext_dir = root / "external"
            (ws / "src").mkdir(parents=True)
            ext_dir.mkdir(parents=True)
            mod_file = ws / "src" / "real_module.py"
            mod_file.write_text("X = 1\n", encoding="utf-8")
            semi_file = ext_dir / "a;b.md"
            semi_file.write_text("# Semicolon Note\n", encoding="utf-8")

            mod_uri = mod_file.resolve().as_uri()
            semi_uri = semi_file.resolve().as_uri()

            # 1. :line:col citations in backticks, Markdown links, and file:// URIs plus semicolons.
            stop_line_col = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": (
                    "<!-- epistemic_citations -->\n"
                    "- `src/real_module.py:10:5`\n"
                    "- [mod](src/real_module.py:10:5)\n"
                    f"- [mod-uri]({mod_uri}:10:5)\n"
                    f"- [semi]({semi_uri})\n"
                    f"- [semi-col]({semi_uri}:3:12)\n"
                ),
            }
            self.assertEqual(decide(stop_line_col, cfg), {"decision": "allow"})

            pre_line_col = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "STATUS.md",
                    "content": (
                        "<!-- epistemic_citations -->\n"
                        "- `src/real_module.py:10:5`\n"
                        "- [mod](src/real_module.py:10:5)\n"
                        f"- [mod-uri]({mod_uri}:10:5)\n"
                    ),
                },
            }
            self.assertEqual(decide(pre_line_col, cfg), {})

            # 2. Multi-backtick CommonMark span wrapping inner single backticks masks sentinel.
            stop_double_bt = {
                "hookEventName": "Stop",
                "workspacePaths": [str(ws)],
                "continuationActive": False,
                "lastAssistantMessage": (
                    "Wrapping `` `<!-- epistemic_citations -->` `` in double backticks "
                    "must not trigger checks on [ghost](src/ghost.py) or `src/nope.py`."
                ),
            }
            self.assertEqual(decide(stop_double_bt, cfg), {"decision": "allow"})

            # 3. Multi-backtick span BEFORE a real sentinel preserves exact offsets.
            pre_double_bt_then_real = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "STATUS.md",
                        "Content": (
                            "Example `` `<!-- epistemic_citations -->` `` with [above](src/above.py).\n"
                            "<!-- epistemic_citations -->\n"
                            "- [real](src/real_module.py:1:1)\n"
                            "- `src/missing_below.py:4:2`\n"
                        ),
                    },
                },
            }
            dec_bt = evaluate_payload(pre_double_bt_then_real, cfg)
            self.assertEqual(dec_bt.action, "deny")
            self.assertIn("citations.missing_path", dec_bt.rule_ids)
            self.assertIn("src/missing_below.py:4:2", dec_bt.reason)
            self.assertNotIn("src/above.py", dec_bt.reason)


if __name__ == "__main__":
    unittest.main()
