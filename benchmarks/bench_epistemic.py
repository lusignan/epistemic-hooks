#!/usr/bin/env python3
"""Microbenchmark suite for epistemic-hooks (2,000 warm iterations + cold hook subprocess)."""
from __future__ import annotations

import argparse
import datetime as dt
import gc
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
HOOK_PATH = REPO_ROOT / "hooks" / "epistemic_guard.py"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from epistemic_hooks.adapters import decide  # noqa: E402
from epistemic_hooks.config import EpistemicConfig  # noqa: E402
from epistemic_hooks.transcript import clear_transcript_cache  # noqa: E402


def _iso_utc(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def _build_antigravity_transcript(path: Path, target_bytes: int, base_ts: float) -> None:
    """Create a realistic ~256 KB Antigravity JSONL transcript with tool outputs and planner calls."""
    lines: list[str] = []
    step = 1
    written = 0
    filler = "SELECT region, quantile_cont(latency_ms, 0.99) FROM api_events.parquet GROUP BY region; " * 6

    while written < max(0, target_bytes - 4096):
        kind = "TOOL_RESULT" if step % 3 != 0 else "PLANNER_RESPONSE"
        rec = json.dumps(
            {
                "step_index": step,
                "type": kind,
                "created_at": _iso_utc(base_ts - 600.0 + step * 0.2),
                "content": f"Step {step}: {filler}",
            },
            separators=(",", ":"),
        )
        lines.append(rec)
        written += len(rec) + 1
        step += 1

    lines.append(
        json.dumps(
            {
                "step_index": step,
                "type": "USER_INPUT",
                "created_at": _iso_utc(base_ts - 15.0),
                "content": "Query api_events.parquet and update STATUS.md with p99 latency.",
            },
            separators=(",", ":"),
        )
    )
    lines.append(
        json.dumps(
            {
                "step_index": step + 1,
                "type": "PLANNER_RESPONSE",
                "created_at": _iso_utc(base_ts - 12.0),
                "content": "Querying api_events.parquet via duckdb.",
                "tool_calls": [
                    {
                        "name": "run_command",
                        "args": {
                            "CommandLine": "duckdb -c \"SELECT quantile(latency_ms, 0.99) FROM read_parquet('api_events.parquet')\""
                        },
                    }
                ],
            },
            separators=(",", ":"),
        )
    )
    lines.append(
        json.dumps(
            {
                "step_index": step + 2,
                "type": "TOOL_RESULT",
                "created_at": _iso_utc(base_ts - 8.0),
                "content": "p99_ms=108.42, baseline_p99_ms=142.80, error_rate=0.0041, cache_hit=0.9412",
            },
            separators=(",", ":"),
        )
    )
    lines.append(
        json.dumps(
            {
                "step_index": step + 3,
                "type": "PLANNER_RESPONSE",
                "created_at": _iso_utc(base_ts - 2.0),
                "content": "Verified api_events.parquet: no records for region ap-south; p99 is 108.42 ms.",
            },
            separators=(",", ":"),
        )
    )

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _summarize(label: str, samples_ms: list[float], count: int) -> dict[str, Any]:
    s = sorted(samples_ms)
    total_s = sum(s) / 1000.0
    ops_per_sec = (count / total_s) if total_s > 0 else 0.0
    return {
        "label": label,
        "iterations": count,
        "p50_ms": _percentile(s, 50.0),
        "p95_ms": _percentile(s, 95.0),
        "p99_ms": _percentile(s, 99.0),
        "ops_per_sec": ops_per_sec,
    }


def run_benchmarks(
    warm_iterations: int = 2000,
    cold_iterations: int = 20,
    *,
    python_bin: str | None = None,
) -> list[dict[str, Any]]:
    """Run 6 warm in-process workloads (2,000 total calls) plus cold hook subprocess invocations."""
    clear_transcript_cache()
    now_dt = dt.datetime(2026, 11, 29, 12, 0, 0, tzinfo=dt.timezone.utc)
    now_ts = now_dt.timestamp()

    cfg_strict = EpistemicConfig(
        provenance_mode="strict",
        routes_ledger_heading="## Verified Routes",
    )
    cfg_advisory = EpistemicConfig.default()

    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp) / "workspace"
        (ws / "docs").mkdir(parents=True)
        (ws / "src").mkdir(parents=True)
        (ws / "src" / "cache.py").write_text("CACHE_VERSION = 1\n", encoding="utf-8")
        (ws / "STATUS.md").write_text(
            "# Service Status\n\nBaseline p99 latency: 142.80 ms.\n<!-- epistemic_citations -->\n"
            "- [cache.py](src/cache.py)\n",
            encoding="utf-8",
        )

        tr_dir = Path(tmp) / "logs"
        tr_path = tr_dir / "transcript.jsonl"
        _build_antigravity_transcript(tr_path, 256 * 1024, now_ts)

        cc_tr = tr_dir / "cc_transcript.jsonl"
        cc_tr.write_text(
            json.dumps({"role": "user", "content": "Check eu-west error logs."})
            + "\n"
            + json.dumps(
                {
                    "role": "assistant",
                    "content": [{"type": "text", "text": "There is no data in the logs for eu-west."}],
                }
            )
            + "\n",
            encoding="utf-8",
        )

        workloads: list[tuple[str, dict[str, Any], EpistemicConfig]] = [
            (
                "PreToolUse: provenance verified (`256 KB` transcript, strict)",
                {
                    "hookEventName": "PreToolUse",
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(tr_path),
                    "toolCall": {
                        "name": "edit_file",
                        "args": {
                            "Path": "STATUS.md",
                            "Target": "Baseline p99 latency: 142.80 ms.",
                            "Replacement": "Baseline p99 latency: 142.80 ms; candidate p99: 108.42 ms (hit rate 0.9412).",
                        },
                    },
                },
                cfg_strict,
            ),
            (
                "PreToolUse: provenance unverified deny (strict)",
                {
                    "hookEventName": "PreToolUse",
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(tr_path),
                    "toolCall": {
                        "name": "edit_file",
                        "args": {
                            "Path": "STATUS.md",
                            "Target": "Baseline p99 latency: 142.80 ms.",
                            "Replacement": "Baseline p99 latency: 142.80 ms; candidate p99: 88.19 ms.",
                        },
                    },
                },
                cfg_strict,
            ),
            (
                "PreToolUse: clock future skew + citations check",
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "transcript_path": str(tr_path),
                    "tool_name": "Edit",
                    "tool_input": {
                        "file_path": "STATUS.md",
                        "old_string": "- [cache.py](src/cache.py)",
                        "new_string": "- Logged at 2026-11-29T14:00:00Z referencing [cache.py](src/cache.py)",
                    },
                },
                cfg_advisory,
            ),
            (
                "PreToolUse: non-governed source edit passthrough",
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Edit",
                    "tool_input": {
                        "file_path": "src/cache.py",
                        "old_string": "CACHE_VERSION = 1",
                        "new_string": "CACHE_VERSION = 2",
                    },
                },
                cfg_strict,
            ),
            (
                "Stop: Antigravity claims (`256 KB` transcript w/ query)",
                {
                    "hookEventName": "Stop",
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(tr_path),
                    "continuationActive": False,
                    "lastAssistantMessage": "Verified api_events.parquet: no records for region ap-south; p99 is 108.42 ms.",
                },
                cfg_strict,
            ),
            (
                "Stop: Claude Code unqueried absence claim block",
                {
                    "hook_event_name": "Stop",
                    "cwd": str(ws),
                    "transcript_path": str(cc_tr),
                    "stop_hook_active": False,
                    "last_assistant_message": "There is no data in the logs for eu-west.",
                },
                cfg_strict,
            ),
        ]

        results: list[dict[str, Any]] = []
        per_workload = max(1, warm_iterations // len(workloads))
        remainder = warm_iterations - per_workload * len(workloads)

        # Warmup pass
        for _, payload, conf in workloads:
            decide(payload, conf, now=now_dt)

        all_warm_samples: list[float] = []
        for idx, (label, payload, conf) in enumerate(workloads):
            iters = per_workload + (1 if idx < remainder else 0)
            samples_ms: list[float] = []
            gc_was_enabled = gc.isenabled()
            gc.collect()
            gc.disable()
            try:
                for _ in range(iters):
                    t0 = time.perf_counter()
                    decide(payload, conf, now=now_dt)
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    samples_ms.append(dt_ms)
            finally:
                if gc_was_enabled:
                    gc.enable()
            all_warm_samples.extend(samples_ms)
            results.append(_summarize(label, samples_ms, iters))

        results.append(
            _summarize(
                "**Aggregate warm in-process (`decide()`)**",
                all_warm_samples,
                len(all_warm_samples),
            )
        )

        # Cold subprocess runs via requested interpreter (default: active sys.executable)
        py_bin = python_bin or sys.executable
        sub_payload = json.dumps(workloads[0][1])
        clean_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG": "1",
        }
        for win_key in ("SYSTEMROOT", "SystemRoot", "COMSPEC", "WINDIR", "TEMP", "TMP"):
            if win_key in os.environ:
                clean_env[win_key] = os.environ[win_key]

        cold_samples_ms: list[float] = []
        for _ in range(cold_iterations):
            t0 = time.perf_counter()
            proc = subprocess.run(
                [py_bin, str(HOOK_PATH)],
                input=sub_payload,
                text=True,
                capture_output=True,
                env=clean_env,
                check=True,
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if not proc.stdout.strip():
                raise RuntimeError("Empty hook stdout during cold benchmark")
            cold_samples_ms.append(dt_ms)

        results.append(
            _summarize(
                f"Cold hook subprocess (`{Path(py_bin).name} ./hooks/epistemic_guard.py`)",
                cold_samples_ms,
                cold_iterations,
            )
        )
        return results


def format_markdown_table(results: list[dict[str, Any]]) -> str:
    """Format benchmark rows into a GitHub-Flavored Markdown table."""
    lines = [
        "| Workload | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | LLM Calls |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in results:
        lines.append(
            f"| {row['label']} | {row['iterations']:,} | {row['p50_ms']:.3f} | "
            f"{row['p95_ms']:.3f} | {row['p99_ms']:.3f} | {row['ops_per_sec']:,.0f} | 0 |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark epistemic-hooks latency.")
    parser.add_argument("--warm-iterations", type=int, default=2000, help="Total warm decide() iterations.")
    parser.add_argument("--cold-iterations", type=int, default=20, help="Cold hook subprocess runs.")
    parser.add_argument(
        "--python-bin",
        type=str,
        default=None,
        help="Python executable for cold hook subprocess runs (default: active sys.executable).",
    )
    parser.add_argument(
        "--assert-p50-ms",
        type=float,
        default=None,
        help="Fail with non-zero exit if any warm workload p50 exceeds this threshold (ms).",
    )
    parser.add_argument(
        "--assert-p99-ms",
        type=float,
        default=None,
        help="Fail with non-zero exit if any warm workload p99 exceeds this threshold (ms).",
    )
    args = parser.parse_args(argv)

    results = run_benchmarks(
        warm_iterations=args.warm_iterations,
        cold_iterations=args.cold_iterations,
        python_bin=args.python_bin,
    )
    print(f"Environment: Python {platform.python_version()} on {platform.system()} {platform.machine()}")
    print()
    print(format_markdown_table(results))

    warm_rows = [r for r in results if not r["label"].startswith("Cold hook subprocess")]
    if args.assert_p50_ms is not None:
        worst_p50 = max(warm_rows, key=lambda r: r["p50_ms"])
        if worst_p50["p50_ms"] > args.assert_p50_ms:
            print(
                f"\nFAIL: '{worst_p50['label']}' warm p50={worst_p50['p50_ms']:.3f} ms "
                f"exceeded --assert-p50-ms {args.assert_p50_ms:.3f} ms",
                file=sys.stderr,
            )
            return 1
        print(
            f"\nPASS: max warm p50={worst_p50['p50_ms']:.3f} ms <= {args.assert_p50_ms:.3f} ms "
            f"(worst workload: {worst_p50['label']})"
        )

    if args.assert_p99_ms is not None:
        worst_p99 = max(warm_rows, key=lambda r: r["p99_ms"])
        if worst_p99["p99_ms"] > args.assert_p99_ms:
            print(
                f"\nFAIL: '{worst_p99['label']}' warm p99={worst_p99['p99_ms']:.3f} ms "
                f"exceeded --assert-p99-ms {args.assert_p99_ms:.3f} ms",
                file=sys.stderr,
            )
            return 1
        print(
            f"\nPASS: max warm p99={worst_p99['p99_ms']:.3f} ms <= {args.assert_p99_ms:.3f} ms "
            f"(worst workload: {worst_p99['label']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
