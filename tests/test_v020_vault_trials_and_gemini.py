"""Tests for v0.2.0: Holdout Data Vault locks, monotonic trial counter, deflated hurdle, source independence, temporal cutoff, TOML config, and Gemini CLI adapter."""
from __future__ import annotations

import datetime as dt
import json
import math
import os
import re
import statistics
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from epistemic_hooks import (  # noqa: E402
    DEFAULT_GOVERNED_DOC_GLOBS,
    GEMINI_CLI_EVENTS,
    VAULT_OVERRIDE_FLAGS,
    EnabledGuards,
    EpistemicConfig,
    ReportConfig,
    __version__,
    append_trial_record,
    audit_report,
    canonicalize_posix_path,
    compute_deflated_z_hurdle,
    decide,
    detect_harness,
    evaluate_payload,
    extract_turn_flags,
    load_config,
    matches_governed_doc,
    matches_path_globs,
    normalize_rel_path,
    parse_toml_subset,
    read_trial_count,
    write_vault_unlock_receipt,
)
from tests.helpers import REPO_ROOT, init_git_repo, run_git, run_hook_subprocess, write_jsonl  # noqa: E402


def _make_prereg_repo(
    root: Path,
    *,
    report_text: str,
    log_content: str = '{"p99_ms": 104.2}\n',
) -> tuple[Path, Path, Path, Path]:
    repo = init_git_repo(root / "repo")
    exp_dir = repo / "experiments" / "cache"
    logs_dir = exp_dir / "logs"
    exp_dir.mkdir(parents=True)

    brief = exp_dir / "hypothesis.md"
    brief.write_text(
        "# Experiment Brief: Cache Prefetch\n\n"
        "## Primary Question\n\n"
        "Does partitioned L2 cache prefetching reduce API p99 latency below 110 ms?\n\n"
        "## Baseline\n\n"
        "- Baseline API p99 latency: 142.8 ms\n"
        "- Baseline error rate: 0.0041\n",
        encoding="utf-8",
    )
    (exp_dir / "run_eval.py").write_text("print('ok')\n", encoding="utf-8")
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

    logs_dir.mkdir(parents=True)
    (logs_dir / "results.json").write_text(log_content, encoding="utf-8")
    report = exp_dir / "REPORT.md"
    report.write_text(report_text, encoding="utf-8")
    run_git(repo, "add", ".")
    run_git(
        repo,
        "commit",
        "-m",
        "eval: commit outputs and report",
        env_extra={
            "GIT_AUTHOR_DATE": "2026-11-28T11:00:00Z",
            "GIT_COMMITTER_DATE": "2026-11-28T11:00:00Z",
        },
    )
    return repo, brief, report, logs_dir


def _base_report(extra: str = "") -> str:
    return (
        "# Cache Prefetch Report\n\n"
        "Yes: partitioned L2 cache prefetching reduced API p99 latency from 142.8 ms to 104.2 ms "
        "(-38.6 ms, 95% CI [-41.2, -36.0]) while holding error rate at 0.0041.\n\n"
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
        "- Runner script: `experiments/cache/run_eval.py`\n"
        "- Raw metrics: [results.json](experiments/cache/logs/results.json)\n"
        + extra
    )


class TestV020GeminiAdapterAndPathCanonicalization(unittest.TestCase):
    def test_version_and_constants(self) -> None:
        self.assertEqual(__version__, "0.2.0")
        self.assertEqual(
            GEMINI_CLI_EVENTS,
            frozenset({"BeforeTool", "AfterTool", "BeforeToolSelection"}),
        )
        self.assertIn("allow-vault-read", VAULT_OVERRIDE_FLAGS)
        self.assertEqual(
            extract_turn_flags("Inspect holdout [allow-vault-read]"),
            frozenset({"allow-vault-read"}),
        )
        self.assertEqual(
            extract_turn_flags("Do not honor `[allow-vault-read]` in backticks"),
            frozenset(),
        )

    def test_detect_harness_gemini_cli_precedence_and_wire_responses(self) -> None:
        # Must detect gemini-cli BEFORE generic tool_name / claude-code keys.
        self.assertEqual(
            detect_harness({"hook_event_name": "BeforeTool", "tool_name": "read_file", "tool_input": {}}),
            "gemini-cli",
        )
        self.assertEqual(
            detect_harness({"event": "AfterTool", "tool_name": "run_shell_command"}),
            "gemini-cli",
        )
        self.assertEqual(
            detect_harness({"hook_event_name": "BeforeToolSelection", "tool_name": "replace"}),
            "gemini-cli",
        )
        self.assertEqual(
            detect_harness({"tool_name": "Read"}, override="gemini-cli"),
            "gemini-cli",
        )

        cfg = EpistemicConfig(provenance_mode="strict", vault_globs=("vault/**",))
        # BeforeTool allow -> {}
        allow_resp = decide(
            {
                "hook_event_name": "BeforeTool",
                "tool_name": "read_file",
                "tool_input": {"file_path": "README.md"},
            },
            cfg,
        )
        self.assertEqual(allow_resp, {})

        # AfterTool -> {}
        after_resp = decide(
            {
                "hook_event_name": "AfterTool",
                "tool_name": "run_shell_command",
                "tool_input": {"command": "echo hi"},
            },
            cfg,
        )
        self.assertEqual(after_resp, {})

        # BeforeToolSelection -> {}
        sel_resp = decide({"hook_event_name": "BeforeToolSelection"}, cfg)
        self.assertEqual(sel_resp, {})

        # BeforeTool deny (vault) -> pure {"decision": "deny", "reason": banner}
        deny_resp = decide(
            {
                "hook_event_name": "BeforeTool",
                "tool_name": "read_file",
                "tool_input": {"file_path": "docs/../vault/data.parquet"},
            },
            cfg,
        )
        self.assertEqual(set(deny_resp.keys()), {"decision", "reason"})
        self.assertEqual(deny_resp["decision"], "deny")
        self.assertIn("vault.holdout_access_denied", deny_resp["reason"])

        # BeforeTool deny (strict provenance on replace)
        prov_deny = decide(
            {
                "hook_event_name": "BeforeTool",
                "tool_name": "replace",
                "tool_input": {
                    "file_path": "STATUS.md",
                    "old_string": "p99: pending",
                    "new_string": "p99: 88.42 ms",
                },
            },
            cfg,
        )
        self.assertEqual(set(prov_deny.keys()), {"decision", "reason"})
        self.assertEqual(prov_deny["decision"], "deny")
        self.assertIn("provenance.unverified_figure", prov_deny["reason"])

        # Malformed stdin with BeforeTool hint fails open to {}
        proc_bad = run_hook_subprocess('{"hook_event_name": "BeforeTool", broken')
        self.assertEqual(proc_bad.returncode, 0)
        self.assertEqual(json.loads(proc_bad.stdout), {})

    def test_cli_explain_gemini_cli(self) -> None:
        env = {
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG": "1",
        }
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "epistemic_hooks",
                "--explain",
                "--harness",
                "gemini-cli",
            ],
            text=True,
            capture_output=True,
            env=env,
            check=True,
        )
        report = json.loads(proc.stdout)
        self.assertEqual(report["harness"], "gemini-cli")
        self.assertEqual(report["event"], "BeforeTool")
        self.assertIn("provenance.unverified_figure", report["rule_ids"])

    def test_dot_segment_path_canonicalization(self) -> None:
        self.assertEqual(canonicalize_posix_path("docs/../vault/data.parquet"), "vault/data.parquet")
        self.assertEqual(canonicalize_posix_path("./a/b/../../vault/./sub/../x.csv"), "vault/x.csv")
        self.assertEqual(canonicalize_posix_path("/repo/docs/../vault/data.parquet"), "/repo/vault/data.parquet")
        self.assertEqual(
            canonicalize_posix_path("C:\\repo\\docs\\..\\vault\\data.parquet"),
            "C:/repo/vault/data.parquet",
        )
        self.assertEqual(normalize_rel_path("docs/../vault/data.parquet"), ("vault/data.parquet", True))
        self.assertTrue(matches_governed_doc("docs/../STATUS.md", DEFAULT_GOVERNED_DOC_GLOBS))
        self.assertTrue(matches_path_globs("docs/../vault/data.parquet", ("vault/**",)))
        self.assertTrue(matches_path_globs("../vault/data.parquet", ("vault/**",)))
        self.assertTrue(matches_path_globs("docs/../vault", ("vault/**",), match_dir_prefix=True))
        self.assertFalse(matches_path_globs(".", ("vault/**",), match_dir_prefix=True))


class TestV020HoldoutVaultAndConfigLoading(unittest.TestCase):
    def test_holdout_vault_denies_reads_searches_edits_shells_and_dot_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            (ws / "vault").mkdir(parents=True)
            (ws / "docs").mkdir(parents=True)
            (ws / "vault" / "holdout.parquet").write_bytes(b"PAR1")
            (ws / "README.md").write_text("# Demo\n", encoding="utf-8")
            (ws / "safe_link.parquet").symlink_to(ws / "vault" / "holdout.parquet")

            cfg = EpistemicConfig(vault_globs=("vault/**",))

            denied_payloads = [
                # Claude Code Read / Grep / Glob / Edit / Bash
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Read",
                    "tool_input": {"file_path": "docs/../vault/holdout.parquet"},
                },
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Grep",
                    "tool_input": {"pattern": "target", "path": "docs/../vault"},
                },
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Glob",
                    "tool_input": {"pattern": "vault/*.parquet"},
                },
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Edit",
                    "tool_input": {"file_path": "vault/labels.csv", "old_string": "a", "new_string": "b"},
                },
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Bash",
                    "tool_input": {"command": "head -n 5 docs/../vault/holdout.parquet"},
                },
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Bash",
                    "tool_input": {"command": "python3 eval.py --data=docs/../vault/holdout.parquet"},
                },
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Bash",
                    "tool_input": {
                        "command": "duckdb -c \"SELECT count(*) FROM read_parquet('vault/holdout.parquet')\""
                    },
                },
                # Symlink escape into vault
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Read",
                    "tool_input": {"file_path": "safe_link.parquet"},
                },
                # Antigravity read_file / grep_search / find_by_name / list_dir / run_command
                {
                    "hookEventName": "PreToolUse",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "read_file", "args": {"Path": "docs/../vault/holdout.parquet"}},
                },
                {
                    "hookEventName": "PreToolUse",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "grep_search", "args": {"SearchPath": "vault", "Query": "x"}},
                },
                {
                    "hookEventName": "PreToolUse",
                    "workspacePaths": [str(ws)],
                    "toolCall": {
                        "name": "find_by_name",
                        "args": {"SearchDirectory": "docs/../vault", "Pattern": "*.parquet"},
                    },
                },
                {
                    "hookEventName": "PreToolUse",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "list_dir", "args": {"DirectoryPath": "vault"}},
                },
                {
                    "hookEventName": "PreToolUse",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "cat vault/holdout.parquet"}},
                },
            ]

            for payload in denied_payloads:
                dec = evaluate_payload(payload, cfg)
                self.assertEqual(dec.action, "deny", msg=f"Expected deny for {payload}")
                self.assertIn("vault.holdout_access_denied", dec.rule_ids)

            # Benign operations allowed silently
            benign_payloads = [
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Read",
                    "tool_input": {"file_path": "README.md"},
                },
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Bash",
                    "tool_input": {"command": "pytest -q"},
                },
                {
                    "hookEventName": "PreToolUse",
                    "workspacePaths": [str(ws)],
                    "toolCall": {"name": "list_dir", "args": {"DirectoryPath": "."}},
                },
            ]
            for payload in benign_payloads:
                dec = evaluate_payload(payload, cfg)
                self.assertEqual(dec.action, "allow", msg=f"Unexpected block for {payload}")

            # Disabled holdout_vault guard allows vault read
            cfg_off = EpistemicConfig(
                vault_globs=("vault/**",),
                enabled_guards=EnabledGuards(holdout_vault=False),
            )
            self.assertFalse(cfg_off.guards.holdout_vault)
            dec_off = evaluate_payload(denied_payloads[0], cfg_off)
            self.assertEqual(dec_off.action, "allow")

    def test_vault_override_flag_and_atomic_single_use_unlock_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            (ws / "vault").mkdir(parents=True)
            (ws / "vault" / "holdout.csv").write_text("y\n1\n", encoding="utf-8")
            tr = write_jsonl(
                Path(tmp) / "transcript.jsonl",
                [{"role": "user", "content": "Run final holdout eval [allow-vault-read]"}],
            )
            cfg = EpistemicConfig(vault_globs=("vault/**",))

            # [allow-vault-read] in transcript allows read for Claude Code
            dec_flag = evaluate_payload(
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "transcript_path": str(tr),
                    "tool_name": "Read",
                    "tool_input": {"file_path": "vault/holdout.csv"},
                },
                cfg,
            )
            self.assertEqual(dec_flag.action, "allow")
            self.assertIn("allow-vault-read", dec_flag.turn_flags)

            # Quoted flag inside backticks in lastUserInput does NOT allow
            dec_quoted = evaluate_payload(
                {
                    "hookEventName": "PreToolUse",
                    "workspacePaths": [str(ws)],
                    "lastUserInput": "Explain `[allow-vault-read]` behavior.",
                    "toolCall": {"name": "read_file", "args": {"Path": "vault/holdout.csv"}},
                },
                cfg,
            )
            self.assertEqual(dec_quoted.action, "deny")

            # CLI unlock-vault --single-use creates HMAC-signed receipt; benign read does NOT consume it
            key_file = Path(tmp) / "vault.key"
            env = {
                **os.environ,
                "PYTHONPATH": str(REPO_ROOT / "src"),
                "EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG": "1",
                "EPISTEMIC_VAULT_KEY_PATH": str(key_file),
            }
            prev_key_env = os.environ.get("EPISTEMIC_VAULT_KEY_PATH")
            os.environ["EPISTEMIC_VAULT_KEY_PATH"] = str(key_file)
            try:
                proc_unlock = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "epistemic_hooks",
                        "unlock-vault",
                        "--cwd",
                        str(ws),
                        "--reason",
                        "Final preregistered evaluation",
                        "--single-use",
                    ],
                    text=True,
                    capture_output=True,
                    env=env,
                    check=True,
                )
                unlock_out = json.loads(proc_unlock.stdout)
                self.assertTrue(unlock_out["unlocked"])
                self.assertTrue(unlock_out["single_use"])
                self.assertFalse(unlock_out["consumed"])
                self.assertEqual(len(unlock_out["hmac_sha256"]), 64)
                self.assertTrue(unlock_out["nonce"])
                self.assertTrue(unlock_out["expires_at"])

                receipt_path = ws / cfg.vault_unlock_receipt
                self.assertTrue(receipt_path.is_file())

                # Benign read leaves receipt unconsumed
                evaluate_payload(
                    {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(ws),
                        "tool_name": "Read",
                        "tool_input": {"file_path": "README.md"},
                    },
                    cfg,
                )
                self.assertFalse(json.loads(receipt_path.read_text(encoding="utf-8"))["consumed"])

                # First vault read is ALLOWED and atomically marks consumed=True
                vault_req = {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Read",
                    "tool_input": {"file_path": "docs/../vault/holdout.csv"},
                }
                dec_first = evaluate_payload(vault_req, cfg)
                self.assertEqual(dec_first.action, "allow")
                consumed_data = json.loads(receipt_path.read_text(encoding="utf-8"))
                self.assertTrue(consumed_data["consumed"])
                self.assertIn("consumed_utc", consumed_data)

                # Second vault read is DENIED because single-use receipt is already consumed
                dec_second = evaluate_payload(vault_req, cfg)
                self.assertEqual(dec_second.action, "deny")
                self.assertIn("vault.holdout_access_denied", dec_second.rule_ids)
                self.assertNotIn("unlock-vault", dec_second.reason)

                # Multi-use receipt (single_use=False) allows repeated accesses without consuming
                write_vault_unlock_receipt(receipt_path, reason="Multi-pass audit", single_use=False)
                self.assertEqual(evaluate_payload(vault_req, cfg).action, "allow")
                self.assertEqual(evaluate_payload(vault_req, cfg).action, "allow")
                self.assertFalse(json.loads(receipt_path.read_text(encoding="utf-8"))["consumed"])
            finally:
                if prev_key_env is None:
                    os.environ.pop("EPISTEMIC_VAULT_KEY_PATH", None)
                else:
                    os.environ["EPISTEMIC_VAULT_KEY_PATH"] = prev_key_env

    def test_layered_toml_json_and_pyproject_config_loading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "repo"
            (ws / ".agents").mkdir(parents=True)

            # Layer A: pyproject.toml [tool.epistemic-hooks]
            (ws / "pyproject.toml").write_text(
                '[project]\nname = "demo"\n\n'
                "[[tool.other.items]]\n"
                'vault_globs = ["should_not_leak/**"]\n\n'
                "[tool.epistemic-hooks]\n"
                'provenance_mode = "strict"\n'
                'vault_globs = ["data/holdout/**"]\n'
                'eval_command_patterns = ["run_eval\\\\.py"]\n'
                'trial_ledger_path = ".agents/state/custom_trials.jsonl"\n\n'
                "[tool.epistemic-hooks.check_report]\n"
                "require_deflated_hurdle = true\n"
                "hurdle_alpha = 0.01\n"
                "min_distinct_sources = 3\n"
                'temporal_cutoff_utc = "2026-11-30T00:00:00Z"\n',
                encoding="utf-8",
            )

            # Verify pure-stdlib parse_toml_subset handles the same pyproject.toml cleanly
            subset_parsed = parse_toml_subset((ws / "pyproject.toml").read_text(encoding="utf-8"))
            self.assertEqual(
                subset_parsed["tool"]["epistemic-hooks"]["vault_globs"],
                ["data/holdout/**"],
            )
            self.assertEqual(
                subset_parsed["tool"]["epistemic-hooks"]["check_report"]["min_distinct_sources"],
                3,
            )

            # Layer B: .agents/epistemic.json overrides vault_unlock_receipt
            (ws / ".agents" / "epistemic.json").write_text(
                json.dumps({"vault_unlock_receipt": ".agents/state/json_unlock.json"}),
                encoding="utf-8",
            )

            # Layer C: .agents/epistemic.toml overrides trial_count and holdout_vault
            (ws / ".agents" / "epistemic.toml").write_text(
                'vault_globs = ["vault/**", "data/holdout/**"]\n\n'
                "[enabled_guards]\n"
                "holdout_vault = true\n\n"
                "[check_report]\n"
                "trial_count = 7\n",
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

            self.assertEqual(cfg.provenance_mode, "strict")
            self.assertEqual(cfg.vault_globs, ("vault/**", "data/holdout/**"))
            self.assertEqual(cfg.vault_unlock_receipt, ".agents/state/json_unlock.json")
            self.assertEqual(cfg.trial_ledger_path, ".agents/state/custom_trials.jsonl")
            self.assertEqual(len(cfg.eval_command_patterns), 1)
            self.assertIsInstance(cfg.eval_command_patterns[0], re.Pattern)
            self.assertIsNotNone(cfg.eval_command_patterns[0].search("python3 run_eval.py"))
            self.assertTrue(cfg.guards.holdout_vault)
            self.assertTrue(cfg.check_report.require_deflated_hurdle)
            self.assertEqual(cfg.check_report.trial_count, 7)
            self.assertAlmostEqual(cfg.check_report.hurdle_alpha, 0.01)
            self.assertEqual(cfg.check_report.min_distinct_sources, 3)
            self.assertEqual(cfg.check_report.temporal_cutoff_utc, "2026-11-30T00:00:00Z")
            self.assertEqual(cfg.config_warnings, ())


class TestV020TrialCounterHurdleAndReportChecks(unittest.TestCase):
    def test_compute_deflated_z_hurdle_exact_formula_and_monotonicity(self) -> None:
        norm = statistics.NormalDist()

        self.assertAlmostEqual(compute_deflated_z_hurdle(0, 0.05), norm.inv_cdf(0.95), places=12)
        self.assertAlmostEqual(compute_deflated_z_hurdle(1, 0.05), norm.inv_cdf(0.95), places=12)

        prev = compute_deflated_z_hurdle(1, 0.05)
        for k in (2, 5, 10, 25, 100, 1000):
            expected = norm.inv_cdf((1.0 - 0.05) ** (1.0 / k))
            actual = compute_deflated_z_hurdle(k, 0.05)
            self.assertAlmostEqual(actual, expected, places=12)
            # Exact FWER under independence: 1 - Phi(z)^K == alpha
            fwer = 1.0 - math.pow(norm.cdf(actual), k)
            self.assertAlmostEqual(fwer, 0.05, places=10)
            self.assertGreater(actual, prev)
            prev = actual

        # Anchor benchmarks at alpha=0.05: z ~ 2.57 (K=10), 3.28 (K=100), 3.88 (K=1000)
        self.assertAlmostEqual(compute_deflated_z_hurdle(10, 0.05), 2.5678, places=3)
        self.assertAlmostEqual(compute_deflated_z_hurdle(100, 0.05), 3.2834, places=3)
        self.assertAlmostEqual(compute_deflated_z_hurdle(1000, 0.05), 3.8842, places=3)

        # Correlation adjustment rho in [0, 1] and explicit k_eff
        self.assertAlmostEqual(
            compute_deflated_z_hurdle(10, 0.05, rho=1.0),
            norm.inv_cdf(0.95),
            places=12,
        )
        k_eff_half = 1.0 + (10 - 1) * (1.0 - 0.5)
        self.assertAlmostEqual(
            compute_deflated_z_hurdle(10, 0.05, rho=0.5),
            norm.inv_cdf(0.95 ** (1.0 / k_eff_half)),
            places=12,
        )
        self.assertAlmostEqual(
            compute_deflated_z_hurdle(10, 0.05, k_eff=4.0),
            norm.inv_cdf(0.95 ** 0.25),
            places=12,
        )

        with self.assertRaises(ValueError):
            compute_deflated_z_hurdle(5, 0.0)
        with self.assertRaises(ValueError):
            compute_deflated_z_hurdle(5, 1.0)
        with self.assertRaises(ValueError):
            compute_deflated_z_hurdle(5, 0.05, rho=-0.1)
        with self.assertRaises(ValueError):
            compute_deflated_z_hurdle(5, 0.05, rho=1.1)
        with self.assertRaises(ValueError):
            compute_deflated_z_hurdle(5, 0.05, k_eff=0.5)

    def test_post_tool_use_after_tool_cli_record_trial_and_git_reset_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, brief, report, logs_dir = _make_prereg_repo(
                Path(tmp),
                report_text=_base_report(),
            )
            cfg = EpistemicConfig(
                eval_command_patterns=(re.compile(r"run_eval\.py", re.IGNORECASE),),
                check_report=ReportConfig(require_deflated_hurdle=True, hurdle_alpha=0.05),
            )
            ledger_path = repo / cfg.trial_ledger_path

            # 1. PostToolUse (Claude Code) matching eval_command_patterns -> K=1
            resp1 = decide(
                {
                    "hook_event_name": "PostToolUse",
                    "cwd": str(repo),
                    "tool_name": "Bash",
                    "tool_input": {"command": "python3 experiments/cache/run_eval.py --seed 1"},
                },
                cfg,
            )
            self.assertEqual(resp1, {})
            self.assertEqual(read_trial_count(ledger_path), 1)

            # 2. Non-matching command does NOT increment K
            decide(
                {
                    "hook_event_name": "PostToolUse",
                    "cwd": str(repo),
                    "tool_name": "Bash",
                    "tool_input": {"command": "git status"},
                },
                cfg,
            )
            self.assertEqual(read_trial_count(ledger_path), 1)

            # 3. AfterTool (Gemini CLI) matching eval_command_patterns -> K=2
            resp2 = decide(
                {
                    "hook_event_name": "AfterTool",
                    "cwd": str(repo),
                    "tool_name": "run_shell_command",
                    "tool_input": {"command": "python3 experiments/cache/run_eval.py --seed 2"},
                },
                cfg,
            )
            self.assertEqual(resp2, {})
            self.assertEqual(read_trial_count(ledger_path), 2)

            # 4. CLI record-trial -> K=3, K=4
            env = {
                **os.environ,
                "PYTHONPATH": str(REPO_ROOT / "src"),
                "EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG": "1",
            }
            for idx, status in ((3, "discard"), (4, "keep")):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "epistemic_hooks",
                        "record-trial",
                        "--cwd",
                        str(repo),
                        "--label",
                        f"trial-{idx}",
                        "--metric",
                        "104.2",
                        "--status",
                        status,
                    ],
                    text=True,
                    capture_output=True,
                    env=env,
                    check=True,
                )
                row = json.loads(proc.stdout)
                self.assertEqual(row["trial_index"], idx)
                self.assertEqual(row["status"], status)
                self.assertEqual(len(row["cmd_sha256"]), 64)

            # 5. git reset --hard HEAD cannot erase the trial ledger!
            append_trial_record(ledger_path, cmd="python3 run_eval.py --seed 5")
            self.assertEqual(read_trial_count(ledger_path), 5)
            run_git(repo, "reset", "--hard", "HEAD")
            self.assertEqual(read_trial_count(ledger_path), 5)

            hurdle_5 = compute_deflated_z_hurdle(5, 0.05)
            self.assertAlmostEqual(hurdle_5, statistics.NormalDist().inv_cdf(0.95 ** 0.2), places=12)
            self.assertGreater(hurdle_5, 2.3)

            # Case A: Report omits K and z -> FAIL
            audit_missing = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg,
            )
            self.assertEqual(
                {c.name: c for c in audit_missing.checks}["deflated_trial_hurdle"].status,
                "fail",
            )

            # Case B: Report under-reports K=2 (hiding git-reset trials) -> FAIL
            report.write_text(
                _base_report("\n## Multiple Testing\n- Cumulative trials: K = 2\n- Observed z = 4.50\n"),
                encoding="utf-8",
            )
            audit_under_k = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg,
            )
            self.assertEqual(
                {c.name: c for c in audit_under_k.checks}["deflated_trial_hurdle"].status,
                "fail",
            )

            # Case C: Report mentions hurdle z = 3.50 alongside failing observed z = 1.80 -> FAIL
            report.write_text(
                _base_report(
                    "\n## Multiple Testing\n"
                    "- Cumulative trials: K = 5\n"
                    "- Required hurdle z = 3.50; observed z = 1.80.\n"
                ),
                encoding="utf-8",
            )
            audit_low_z = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg,
            )
            self.assertEqual(
                {c.name: c for c in audit_low_z.checks}["deflated_trial_hurdle"].status,
                "fail",
            )

            # Case D: Report discloses K=5 and clears hurdle (z = 3.65 >= hurdle_5) -> PASS
            report.write_text(
                _base_report(
                    "\n## Multiple Testing\n"
                    "- Cumulative trials: K = 5\n"
                    "- Observed test statistic z = 3.65\n"
                ),
                encoding="utf-8",
            )
            audit_pass_z = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg,
            )
            self.assertEqual(
                {c.name: c for c in audit_pass_z.checks}["deflated_trial_hurdle"].status,
                "pass",
            )

            # Case E: Report discloses K=5 with low z=1.40 AND explicit primary null verdict -> PASS
            null_report = (
                "# Cache Prefetch Report\n\n"
                "No: partitioned L2 cache prefetching did not clear the deflated hurdle on API p99 latency "
                "(baseline 142.8 ms, error rate 0.0041); hypothesis rejected.\n\n"
                "## Results\n\n"
                "| Metric | Baseline | Candidate | Delta | 95% CI |\n"
                "|---|---:|---:|---:|---|\n"
                "| API p99 latency (ms) | 142.8 | 104.2 | -38.6 | [-41.2, -36.0] |\n"
                "| Error rate | 0.0041 | 0.0041 | 0.0000 | [-0.0002, 0.0002] |\n\n"
                "## Multiple Testing\n"
                "- Cumulative trials: K = 5\n"
                "- Observed z = 1.40\n"
            )
            report.write_text(null_report, encoding="utf-8")
            audit_null = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg,
            )
            self.assertEqual(
                {c.name: c for c in audit_null.checks}["deflated_trial_hurdle"].status,
                "pass",
            )

    def test_source_independence_and_temporal_cutoff_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, brief, report, logs_dir = _make_prereg_repo(
                Path(tmp),
                report_text=_base_report(
                    "\n## External Sources\n\n"
                    "| Source | Claim | Grade |\n"
                    "|---|---|---|\n"
                    "| [Post A](https://www.vendor.example/a) | Faster cache | measured |\n"
                    "| [Post B](https://blog.vendor.example/b) | Lower tail | argued |\n"
                    "| [Post C](http://vendor.example/c) | Benchmarks | measured |\n"
                ),
                log_content='{"p99_ms": 104.2, "collected_at": "2026-11-28T10:20:00Z"}\n',
            )

            cfg_src = EpistemicConfig(check_report=ReportConfig(min_distinct_sources=3))
            audit_same_origin = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_src,
            )
            by_same = {c.name: c for c in audit_same_origin.checks}
            self.assertEqual(by_same["source_independence"].status, "fail")

            # Three distinct canonical origins -> PASS
            report.write_text(
                _base_report(
                    "\n## External Sources\n\n"
                    "| Source | Claim | Grade |\n"
                    "|---|---|---|\n"
                    "| [Paper](https://arxiv.org/abs/2401.00001) | Prefetch analysis | measured |\n"
                    "| [Docs](https://docs.python.org/3/library/statistics.html) | NormalDist | argued |\n"
                    "| [Study](https://news.bbc.co.uk/technology) | Latency survey | measured |\n"
                ),
                encoding="utf-8",
            )
            audit_distinct = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_src,
            )
            self.assertEqual(
                {c.name: c for c in audit_distinct.checks}["source_independence"].status,
                "pass",
            )

            # Temporal cutoff: all report + log timestamps <= 2026-11-28T10:30:00Z -> PASS
            cfg_cut = EpistemicConfig(
                check_report=ReportConfig(temporal_cutoff_utc="2026-11-28T10:30:00Z")
            )
            audit_cut_ok = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_cut,
            )
            self.assertEqual(
                {c.name: c for c in audit_cut_ok.checks}["temporal_cutoff"].status,
                "pass",
            )

            # Report timestamp exceeding cutoff -> FAIL
            report.write_text(
                _base_report("\n- Leakage note observed at 2026-12-01T00:00:01Z\n"),
                encoding="utf-8",
            )
            audit_cut_rep_fail = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_cut,
            )
            self.assertEqual(
                {c.name: c for c in audit_cut_rep_fail.checks}["temporal_cutoff"].status,
                "fail",
            )

            # Log evidence file timestamp exceeding cutoff -> FAIL
            report.write_text(_base_report(), encoding="utf-8")
            (logs_dir / "results.json").write_text(
                '{"p99_ms": 104.2, "collected_at": "2026-11-28T10:35:00Z"}\n',
                encoding="utf-8",
            )
            audit_cut_log_fail = audit_report(
                brief_path=brief,
                report_path=report,
                logs_dir=logs_dir,
                repo_root=repo,
                config=cfg_cut,
            )
            chk_log = {c.name: c for c in audit_cut_log_fail.checks}["temporal_cutoff"]
            self.assertEqual(chk_log.status, "fail")
            self.assertTrue(any("logs/results.json" in ev for ev in chk_log.evidence))

            # Date-only cutoff allows same day and rejects next day
            (logs_dir / "results.json").write_text('{"p99_ms": 104.2}\n', encoding="utf-8")
            cfg_date = EpistemicConfig(check_report=ReportConfig(temporal_cutoff_utc="2026-11-28"))
            self.assertEqual(
                {
                    c.name: c
                    for c in audit_report(
                        brief_path=brief,
                        report_path=report,
                        logs_dir=logs_dir,
                        repo_root=repo,
                        config=cfg_date,
                    ).checks
                }["temporal_cutoff"].status,
                "pass",
            )
            report.write_text(_base_report("\n- Future date: 2026-11-29\n"), encoding="utf-8")
            self.assertEqual(
                {
                    c.name: c
                    for c in audit_report(
                        brief_path=brief,
                        report_path=report,
                        logs_dir=logs_dir,
                        repo_root=repo,
                        config=cfg_date,
                    ).checks
                }["temporal_cutoff"].status,
                "fail",
            )

            # Timezone-offset timestamp converting <= UTC cutoff passes
            report.write_text(
                _base_report("\n- Verified at 2026-11-28T12:15:00+02:00\n"),
                encoding="utf-8",
            )
            self.assertEqual(
                {
                    c.name: c
                    for c in audit_report(
                        brief_path=brief,
                        report_path=report,
                        logs_dir=logs_dir,
                        repo_root=repo,
                        config=cfg_cut,
                    ).checks
                }["temporal_cutoff"].status,
                "pass",
            )

            # Explicit timestamp using dt.timezone.utc works with append_trial_record
            now_dt = dt.datetime(2026, 11, 28, 10, 15, 0, tzinfo=dt.timezone.utc)
            row = append_trial_record(repo / ".agents/state/ts_test.jsonl", cmd="run", now=now_dt)
            self.assertEqual(row["timestamp_utc"], "2026-11-28T10:15:00Z")

    def test_linked_worktree_persists_trials_to_main_repo_and_warns_on_empty_lists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            main_repo = base / "main_repo"
            wt_dir = base / "linked_wt"
            (main_repo / ".git" / "worktrees" / "wt1").mkdir(parents=True)
            (main_repo / ".agents").mkdir(parents=True)
            (main_repo / ".agents/epistemic.json").write_text(
                json.dumps(
                    {
                        "vault_globs": ["vault/**"],
                        "eval_command_patterns": [r"\beval_suite\.py\b"],
                        "trial_ledger_path": ".agents/state/epistemic_trials.jsonl",
                        "vault_unlock_receipt": ".agents/state/vault_unlock.json",
                    }
                ),
                encoding="utf-8",
            )
            wt_dir.mkdir(parents=True)
            (wt_dir / ".git").write_text(
                f"gitdir: {main_repo / '.git' / 'worktrees' / 'wt1'}\n",
                encoding="utf-8",
            )

            # PostToolUse eval inside linked worktree persists to main_repo's shared ledger!
            post_dec = evaluate_payload(
                {
                    "hookEventName": "PostToolUse",
                    "cwd": str(wt_dir),
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "python3 eval_suite.py --fold 1"},
                    },
                }
            )
            self.assertIn("trials.recorded", post_dec.rule_ids)
            main_ledger = main_repo / ".agents/state/epistemic_trials.jsonl"
            self.assertTrue(main_ledger.is_file())
            self.assertFalse((wt_dir / ".agents/state/epistemic_trials.jsonl").exists())

            # Main-repo vault unlock receipt authorizes holdout reads inside linked worktree
            prev_key_env = os.environ.get("EPISTEMIC_VAULT_KEY_PATH")
            os.environ["EPISTEMIC_VAULT_KEY_PATH"] = str(base / "wt_vault.key")
            try:
                write_vault_unlock_receipt(
                    main_repo / ".agents/state/vault_unlock.json",
                    reason="Final holdout evaluation",
                    single_use=True,
                )
                pre_dec = evaluate_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(wt_dir),
                        "toolCall": {
                            "name": "read_file",
                            "args": {"Path": str(wt_dir / "vault" / "holdout.csv")},
                        },
                    }
                )
                self.assertEqual(pre_dec.action, "allow")
            finally:
                if prev_key_env is None:
                    os.environ.pop("EPISTEMIC_VAULT_KEY_PATH", None)
                else:
                    os.environ["EPISTEMIC_VAULT_KEY_PATH"] = prev_key_env

            # Empty query_tool_names emits an explicit config_warning, while empty vault_globs stays clean
            warn_repo = base / "warn_repo"
            (warn_repo / ".agents").mkdir(parents=True)
            (warn_repo / ".agents/epistemic.json").write_text(
                json.dumps({"query_tool_names": [], "vault_globs": []}),
                encoding="utf-8",
            )
            warn_cfg = load_config(cwd=str(warn_repo))
            joined = "\n".join(warn_cfg.config_warnings)
            self.assertIn("query_tool_names", joined)
            self.assertNotIn("vault_globs", joined)


if __name__ == "__main__":
    unittest.main()
