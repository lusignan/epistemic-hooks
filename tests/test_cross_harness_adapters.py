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

from epistemic_hooks.adapters import decide, detect_harness  # noqa: E402
from epistemic_hooks.config import EpistemicConfig, load_config  # noqa: E402
from tests.helpers import REPO_ROOT, run_hook_subprocess  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
