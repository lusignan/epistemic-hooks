"""Tests for cross-harness fail-open, worktree config inheritance, warnings, and --explain CLI."""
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

from epistemic_hooks import (  # noqa: E402
    DEFAULT_FORBIDDEN_LOG_SUFFIXES,
    DEFAULT_IGNORED_URI_SCHEMES,
    VALID_CHECK_STATUSES,
    VALID_STOP_SCAN_MODES,
    ReportConfig,
    strip_thinking_blocks,
)
from epistemic_hooks.adapters import decide, detect_harness, evaluate_payload  # noqa: E402
from epistemic_hooks.config import EpistemicConfig, load_config  # noqa: E402
from epistemic_hooks.transcript import clear_transcript_cache, read_transcript  # noqa: E402
from tests.helpers import REPO_ROOT, run_hook_subprocess, write_jsonl  # noqa: E402


class TestCrossHarnessAdapters(unittest.TestCase):
    def test_detect_harness_classification(self) -> None:
        self.assertEqual(detect_harness({"toolCall": {"name": "edit_file"}}), "antigravity")
        self.assertEqual(detect_harness({"continuationActive": False}), "antigravity")
        self.assertEqual(detect_harness({"tool_name": "Edit", "tool_input": {}}), "claude-code")
        self.assertEqual(detect_harness({"stop_hook_active": False}), "claude-code")
        self.assertEqual(detect_harness({"agent_transcript_path": "a.jsonl"}), "claude-code")

    def test_malformed_json_and_empty_stdin_fail_open(self) -> None:
        proc_bad = run_hook_subprocess("{not valid json")
        self.assertEqual(proc_bad.returncode, 0)
        self.assertEqual(json.loads(proc_bad.stdout), {"decision": "allow"})

        proc_bad_cc = run_hook_subprocess('{"hook_event_name":"PreToolUse", broken')
        self.assertEqual(proc_bad_cc.returncode, 0)
        self.assertEqual(json.loads(proc_bad_cc.stdout), {})

        proc_empty = run_hook_subprocess("")
        self.assertEqual(proc_empty.returncode, 0)
        self.assertEqual(json.loads(proc_empty.stdout), {"decision": "allow"})

    def test_git_worktree_main_repo_config_inheritance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            main_repo = root / "main_repo"
            git_dir = main_repo / ".git"
            wt_gitdir = git_dir / "worktrees" / "feature-wt"
            wt_gitdir.mkdir(parents=True)
            (wt_gitdir / "commondir").write_text("../..\n", encoding="utf-8")

            # Main repo configures strict mode and routes_ledger_heading.
            (main_repo / ".agents").mkdir(parents=True)
            (main_repo / ".agents" / "epistemic.json").write_text(
                json.dumps(
                    {
                        "provenance_mode": "strict",
                        "routes_ledger_heading": "## Verified Routes",
                        "max_clock_skew_seconds": 120,
                    }
                ),
                encoding="utf-8",
            )

            # Linked worktree overrides ONLY max_clock_skew_seconds -> inherits strict + routes heading!
            worktree = root / "feature-wt"
            worktree.mkdir()
            (worktree / ".git").write_text(f"gitdir: {wt_gitdir}\n", encoding="utf-8")
            (worktree / ".agents").mkdir()
            (worktree / ".agents" / "epistemic.json").write_text(
                json.dumps({"max_clock_skew_seconds": 45}),
                encoding="utf-8",
            )

            env_backup = dict(os.environ)
            os.environ["EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG"] = "1"
            os.environ.pop("EPISTEMIC_HOOKS_CONFIG_PATH", None)
            try:
                cfg = load_config(cwd=str(worktree))
            finally:
                os.environ.clear()
                os.environ.update(env_backup)

            self.assertEqual(cfg.provenance_mode, "strict")
            self.assertEqual(cfg.routes_ledger_heading, "## Verified Routes")
            self.assertEqual(cfg.max_clock_skew_seconds, 45)
            self.assertEqual(cfg.config_warnings, ())
            self.assertGreaterEqual(len(cfg.sources), 3)

    def test_config_warnings_reported_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            (ws / ".agents").mkdir(parents=True)
            (ws / ".agents" / "epistemic.json").write_text(
                json.dumps(
                    {
                        "unknown_top_key": 123,
                        "provenance_mode": "bogus_mode",
                        "absence_claim_patterns": ["[unclosed_regex"],
                        "enabled_guards": {"fake_guard": True, "clock_sanity": False},
                    }
                ),
                encoding="utf-8",
            )
            env_backup = dict(os.environ)
            os.environ["EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG"] = "1"
            os.environ["EPISTEMIC_HOOKS_CONFIG_PATH"] = str(Path(tmp) / "does_not_exist.json")
            try:
                cfg = load_config(cwd=str(ws))
            finally:
                os.environ.clear()
                os.environ.update(env_backup)

            self.assertEqual(cfg.provenance_mode, "advisory")
            self.assertFalse(cfg.enabled_guards.clock_sanity)
            joined = "\n".join(cfg.config_warnings)
            self.assertIn("unknown_top_key", joined)
            self.assertIn("bogus_mode", joined)
            self.assertIn("invalid regex", joined)
            self.assertIn("fake_guard", joined)
            self.assertIn("does not exist", joined)

    def test_bypass_epistemic_flag_and_post_tool_use_passthrough(self) -> None:
        cfg = EpistemicConfig(provenance_mode="strict")
        bypass_resp = decide(
            {
                "hookEventName": "Stop",
                "continuationActive": False,
                "lastUserInput": "Draft outline [bypass-epistemic]",
                "lastAssistantMessage": "There is no data in the table and finished around 14:2x.",
            },
            cfg,
        )
        self.assertEqual(bypass_resp, {"decision": "allow"})

        post_resp = decide({"hookEventName": "PostToolUse", "toolCall": {"name": "edit_file"}}, cfg)
        self.assertEqual(post_resp, {})

    def test_cli_explain_pretty_and_json_with_payload_file(self) -> None:
        env = {
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG": "1",
        }
        proc_pretty = subprocess.run(
            [
                sys.executable,
                "-m",
                "epistemic_hooks",
                "--explain",
                "--pretty",
                "--harness",
                "antigravity",
                "--event",
                "PreToolUse",
            ],
            text=True,
            capture_output=True,
            env=env,
            check=True,
        )
        self.assertIn("Epistemic Hooks Explanation", proc_pretty.stdout)
        self.assertIn("provenance.unverified_figure", proc_pretty.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            pfile = Path(tmp) / "payload.json"
            pfile.write_text(
                json.dumps(
                    {
                        "hook_event_name": "Stop",
                        "stop_hook_active": False,
                        "last_assistant_message": "There is no data in the table for region us-east.",
                    }
                ),
                encoding="utf-8",
            )
            proc_json = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "epistemic_hooks",
                    "--explain",
                    "--payload-file",
                    str(pfile),
                ],
                text=True,
                capture_output=True,
                env=env,
                check=True,
            )
            report = json.loads(proc_json.stdout)
            self.assertEqual(report["harness"], "claude-code")
            self.assertEqual(report["action"], "block")
            self.assertEqual(report["response"]["decision"], "block")

    def test_check_report_config_validation_and_public_exports(self) -> None:
        self.assertEqual(DEFAULT_FORBIDDEN_LOG_SUFFIXES, (".pkl", ".pickle", ".joblib", ".dill"))
        self.assertEqual(VALID_CHECK_STATUSES, frozenset({"pass", "fail", "needs_reader"}))
        self.assertEqual(
            strip_thinking_blocks("a\n<thinking>x\ny</thinking>\nb"),
            "a\n\n\nb",
        )
        self.assertEqual(
            strip_thinking_blocks("```md\n<thinking>keep</thinking>\n```\n<antThinking>drop</antThinking>ok"),
            "```md\n<thinking>keep</thinking>\n```\nok",
        )
        default_cr = ReportConfig()
        self.assertEqual(default_cr.to_dict()["forbidden_log_suffixes"], [".pkl", ".pickle", ".joblib", ".dill"])

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            (ws / ".agents").mkdir(parents=True)
            (ws / ".agents" / "epistemic.json").write_text(
                json.dumps(
                    {
                        "strict_transcript": True,
                        "strict_reader": True,
                        "check_report": {
                            "strict_reader": True,
                            "clock_skew_tolerance_seconds": 30,
                            "forbid_json_log_dumps": True,
                            "forbidden_log_suffixes": ["PKL", ".JobLib", ""],
                            "allowed_log_suffixes": ["csv", ".PARQUET"],
                            "min_budget_hours": 1.5,
                            "min_iterations": 10,
                            "min_external_share": 1.5,
                            "unknown_cr_key": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            env_backup = dict(os.environ)
            os.environ["EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG"] = "1"
            os.environ.pop("EPISTEMIC_HOOKS_CONFIG_PATH", None)
            try:
                cfg = load_config(cwd=str(ws))
            finally:
                os.environ.clear()
                os.environ.update(env_backup)

            self.assertTrue(cfg.strict_transcript)
            self.assertTrue(cfg.strict_reader)
            self.assertTrue(cfg.check_report.strict_reader)
            self.assertEqual(cfg.check_report.clock_skew_tolerance_seconds, 30)
            self.assertTrue(cfg.check_report.forbid_json_log_dumps)
            self.assertEqual(cfg.check_report.forbidden_log_suffixes, (".pkl", ".joblib"))
            self.assertEqual(cfg.check_report.allowed_log_suffixes, (".csv", ".parquet"))
            self.assertEqual(cfg.check_report.min_budget_hours, 1.5)
            self.assertEqual(cfg.check_report.min_iterations, 10)
            self.assertEqual(cfg.check_report.min_external_share, 0.0)
            joined = "\n".join(cfg.config_warnings)
            self.assertIn("unknown_cr_key", joined)
            self.assertIn("min_external_share", joined)

    def test_strict_transcript_unreadable_pretool_and_stop_both_harnesses(self) -> None:
        clear_transcript_cache()
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            ws.mkdir()
            (ws / "STATUS.md").write_text("# Status\n", encoding="utf-8")
            corrupt = Path(tmp) / "corrupt.jsonl"
            corrupt.write_text("not json at all\nstill broken\n", encoding="utf-8")
            missing = Path(tmp) / "missing.jsonl"

            snap_empty_path = read_transcript("")
            self.assertFalse(snap_empty_path.unreadable)
            snap_missing = read_transcript(str(missing))
            self.assertTrue(snap_missing.unreadable)
            self.assertTrue(bool(snap_missing.read_error))
            snap_dir = read_transcript(str(ws))
            self.assertTrue(snap_dir.unreadable)
            snap_corrupt = read_transcript(str(corrupt))
            self.assertTrue(snap_corrupt.unreadable)
            self.assertIn("zero valid JSON", snap_corrupt.read_error)

            cfg_strict = EpistemicConfig(provenance_mode="strict", strict_transcript=True)
            cfg_adv = EpistemicConfig(provenance_mode="advisory", strict_transcript=True)

            # PreToolUse strict -> deny on unreadable transcript (governed doc)
            agy_pre = {
                "hookEventName": "PreToolUse",
                "workspacePaths": [str(ws)],
                "transcriptPath": str(corrupt),
                "toolCall": {
                    "name": "write_file",
                    "args": {"Path": "STATUS.md", "Content": "# Status\nUpdated notes.\n"},
                },
            }
            dec_agy_strict = evaluate_payload(agy_pre, cfg_strict)
            self.assertEqual(dec_agy_strict.action, "deny")
            self.assertIn("epistemic.transcript_unreadable", dec_agy_strict.rule_ids)
            self.assertEqual(dec_agy_strict.response["decision"], "deny")

            # PreToolUse advisory -> advise on both harnesses
            dec_agy_adv = evaluate_payload(agy_pre, cfg_adv)
            self.assertEqual(dec_agy_adv.action, "advise")
            self.assertIn("epistemic.transcript_unreadable", dec_agy_adv.rule_ids)
            self.assertEqual(dec_agy_adv.response["decision"], "allow")
            self.assertIn("epistemic.transcript_unreadable", dec_agy_adv.response["reason"])

            cc_pre = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "transcript_path": str(missing),
                "tool_name": "Write",
                "tool_input": {"file_path": "STATUS.md", "content": "# Status\nUpdated.\n"},
            }
            dec_cc_adv = evaluate_payload(cc_pre, cfg_adv)
            self.assertEqual(dec_cc_adv.action, "advise")
            self.assertIn(
                "epistemic.transcript_unreadable",
                dec_cc_adv.response["hookSpecificOutput"]["additionalContext"],
            )

            # Non-governed write still allows silently even when strict_transcript=True
            non_gov = {
                "hook_event_name": "PreToolUse",
                "cwd": str(ws),
                "transcript_path": str(missing),
                "tool_name": "Write",
                "tool_input": {"file_path": "src/app.py", "content": "X = 1\n"},
            }
            self.assertEqual(decide(non_gov, cfg_strict), {})

            # Stop / SubagentStop -> block on missing or corrupt transcript
            agy_stop = decide(
                {
                    "hookEventName": "Stop",
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(corrupt),
                    "continuationActive": False,
                    "lastAssistantMessage": "All tasks complete.",
                },
                cfg_adv,
            )
            self.assertEqual(agy_stop["decision"], "continue")
            self.assertIn("epistemic.transcript_unreadable", agy_stop["reason"])

            cc_sub = decide(
                {
                    "hook_event_name": "SubagentStop",
                    "cwd": str(ws),
                    "agent_transcript_path": "",
                    "stop_hook_active": False,
                    "last_assistant_message": "All tasks complete.",
                },
                cfg_adv,
            )
            self.assertEqual(cc_sub["decision"], "block")
            self.assertIn("epistemic.transcript_unreadable", cc_sub["reason"])

            # Valid transcript allows cleanly under strict_transcript=True
            valid_tr = write_jsonl(
                Path(tmp) / "valid.jsonl",
                [{"step_index": 1, "type": "USER_INPUT", "content": "Check status."}],
            )
            self.assertEqual(
                decide(
                    {
                        "hookEventName": "Stop",
                        "workspacePaths": [str(ws)],
                        "transcriptPath": str(valid_tr),
                        "continuationActive": False,
                        "lastAssistantMessage": "All tasks complete.",
                    },
                    cfg_strict,
                ),
                {"decision": "allow"},
            )

    def test_edge_case_config_keys_validation_warnings_and_exports(self) -> None:
        self.assertEqual(VALID_STOP_SCAN_MODES, frozenset({"touched_only", "all_governed"}))
        for scheme in ("sidecar://", "customization://", "command:", "vscode:", "jetbrains:"):
            self.assertIn(scheme, DEFAULT_IGNORED_URI_SCHEMES)

        # Verify valid values persist even through load_config's warning-copy EpistemicConfig reconstruction.
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            (ws / ".agents").mkdir(parents=True)
            (ws / ".agents" / "epistemic.json").write_text(
                json.dumps(
                    {
                        "exclude_doc_globs": ["docs/archive/**"],
                        "ignored_uri_schemes": ["SIDECAR://", "CustomApp", "sidecar://"],
                        "allow_external_existing_file_uris": False,
                        "stop_scan_mode": "ALL_GOVERNED",
                    }
                ),
                encoding="utf-8",
            )
            env_backup = dict(os.environ)
            os.environ["EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG"] = "1"
            os.environ["EPISTEMIC_HOOKS_CONFIG_PATH"] = str(Path(tmp) / "missing_override.json")
            try:
                cfg = load_config(cwd=str(ws))
            finally:
                os.environ.clear()
                os.environ.update(env_backup)

            self.assertEqual(cfg.exclude_doc_globs, ("docs/archive/**",))
            self.assertEqual(cfg.ignored_uri_schemes, ("sidecar://", "customapp"))
            self.assertFalse(cfg.allow_external_existing_file_uris)
            self.assertEqual(cfg.stop_scan_mode, "all_governed")
            self.assertTrue(any("does not exist" in w for w in cfg.config_warnings))

            # Verify invalid types/values emit non-crashing warnings and fall back cleanly.
            (ws / ".agents" / "epistemic.json").write_text(
                json.dumps(
                    {
                        "exclude_doc_globs": "not-a-list",
                        "ignored_uri_schemes": ["https://", "", 123],
                        "allow_external_existing_file_uris": "yes",
                        "stop_scan_mode": "invalid_scan_mode",
                    }
                ),
                encoding="utf-8",
            )
            env_backup = dict(os.environ)
            os.environ["EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG"] = "1"
            os.environ.pop("EPISTEMIC_HOOKS_CONFIG_PATH", None)
            try:
                cfg_bad = load_config(cwd=str(ws))
            finally:
                os.environ.clear()
                os.environ.update(env_backup)

            self.assertEqual(cfg_bad.exclude_doc_globs, ())
            self.assertEqual(cfg_bad.ignored_uri_schemes, ("https://",))
            self.assertTrue(cfg_bad.allow_external_existing_file_uris)
            self.assertEqual(cfg_bad.stop_scan_mode, "touched_only")
            joined = "\n".join(cfg_bad.config_warnings)
            self.assertIn("exclude_doc_globs", joined)
            self.assertIn("ignored_uri_schemes", joined)
            self.assertIn("allow_external_existing_file_uris", joined)
            self.assertIn("invalid_scan_mode", joined)


if __name__ == "__main__":
    unittest.main()
