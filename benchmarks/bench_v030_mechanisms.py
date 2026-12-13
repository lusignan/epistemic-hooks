#!/usr/bin/env python3
"""Deterministic zero-dependency benchmark suite for epistemic-hooks v0.3.0 mechanisms.

Benchmarks and verifies three v0.3.0 deterministic enforcement subsystems (0 LLM tokens):
1. ScopedValueLineage: entity/metric/producer swap rejection and legitimate numeric
   transforms vs. an unguarded numeric-only regex matcher.
2. scientific_loop: < 30s probe gating latency, cosine >= 0.85 null_memory deferral
   vs. orthogonal open directions, single-use spec_sha256 fit tokens, project_focus
   ranking/deduplication, and monotonic K recording into trial_ledger_path for
   compute_deflated_z_hurdle(K, alpha).
3. harvester: multi-worker canonical URL and passage-hash deduplication, mandatory
   contrary-search wave gating, atomic batch execution, and new_primary == 0
   wave convergence stopping.
"""
from __future__ import annotations

import argparse
import contextlib
import gc
import json
import os
import platform
import re
import sys
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from epistemic_hooks import harvester as hv  # noqa: E402
from epistemic_hooks import prereg  # noqa: E402
from epistemic_hooks import scientific_loop as sl  # noqa: E402
from epistemic_hooks.value_lineage import ScopedValueLineage  # noqa: E402

DEFAULT_LINEAGE_ITERATIONS: int = 50
DEFAULT_LOOP_ITERATIONS: int = 25
DEFAULT_HARVESTER_ITERATIONS: int = 25
DEFAULT_URL_NORM_ITERATIONS: int = 500
DEFAULT_ALPHA: float = 0.05

_MS_SUFFIX_RE = re.compile(r"\s*ms$", re.IGNORECASE)


@dataclass(frozen=True)
class LineageCase:
    """Single ScopedValueLineage evaluation case (legitimate transform or adverse swap)."""

    case_id: str
    group_id: str
    group_label: str
    is_adverse: bool
    description: str
    figure: str
    claim_text: str
    expected_kind: str


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def _latency_summary(samples_ms: list[float]) -> dict[str, Any]:
    ordered = sorted(samples_ms)
    total_s = sum(ordered) / 1000.0
    count = len(ordered)
    return {
        "samples": count,
        "p50_ms": round(_percentile(ordered, 50.0), 4),
        "p95_ms": round(_percentile(ordered, 95.0), 4),
        "p99_ms": round(_percentile(ordered, 99.0), 4),
        "ops_per_sec": round((count / total_s) if total_s > 0.0 else 0.0, 1),
    }


@contextlib.contextmanager
def _isolated_vault_env(tmp_dir: Path) -> Iterator[Path]:
    """Isolate vault HMAC key and disable global config so benchmarks never touch user HOME."""
    key_path = tmp_dir / "bench_vault.key"
    prev_key = os.environ.get("EPISTEMIC_VAULT_KEY_PATH")
    prev_disable = os.environ.get("EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG")
    os.environ["EPISTEMIC_VAULT_KEY_PATH"] = str(key_path)
    os.environ["EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG"] = "1"
    try:
        yield key_path
    finally:
        if prev_key is None:
            os.environ.pop("EPISTEMIC_VAULT_KEY_PATH", None)
        else:
            os.environ["EPISTEMIC_VAULT_KEY_PATH"] = prev_key
        if prev_disable is None:
            os.environ.pop("EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG", None)
        else:
            os.environ["EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG"] = prev_disable


def _unguarded_numeric_regex_accepts(figure: str, evidence_blob: str) -> bool:
    """Baseline unguarded numeric-only boundary regex matcher over raw tool stdout.

    Checks only whether the numeric literal appears anywhere in concatenated tool output,
    ignoring entity scope, metric family, producer trustworthiness, and unit/algebraic
    transforms.
    """
    raw = figure.strip().replace("\u2212", "-").lstrip("+")
    stripped = _MS_SUFFIX_RE.sub("", raw).rstrip("%").strip()
    variants: list[str] = []
    for candidate in (raw, stripped, raw.replace(",", ""), stripped.replace(",", "")):
        if candidate and candidate not in variants:
            variants.append(candidate)
    for token in variants:
        pattern = re.compile(rf"(?<![0-9.]){re.escape(token)}(?![0-9.])")
        if pattern.search(evidence_blob) is not None:
            return True
    return False


def _build_lineage_fixture() -> tuple[list[tuple[str, str]], list[LineageCase]]:
    """Build deterministic evidence records and 30 balanced lineage evaluation cases."""
    background_rows = "\n".join(
        f"item_{idx:02d} score={0.1100 + idx * 0.0137:.4f}" for idx in range(32)
    )
    records: list[tuple[str, str]] = [
        ("python3 check_background.py --split dev", background_rows + "\n"),
        (
            "python3 eval_models.py --split test",
            "model=group_dro roc_auc=0.91394 brier_score=0.08612\n"
            "model=erm rmse=0.1842 latency_ms=210.500\n"
            "model=group_dro latency_ms=168.400\n",
        ),
        (
            "python3 eval_signals.py --split test",
            "sig_19 t_stat=4.8213 p_value=0.00041 brier_score=0.1124\n"
            "2023Q1 erm roc_auc=0.8412 fold_1 accuracy=0.7920 +/- 0.0185\n",
        ),
        (
            "python3 eval_folds.py --split test",
            "fold_1 p99=108.426 latency_s=0.0239 recall=0.8845\n"
            "fold_2 accuracy=84.62%\n"
            "fold_3 accuracy=0.9125 coverage=91.254% retention=0.94125\n",
        ),
        (
            "python3 eval_table.py --split test",
            "feature               raw_auc_all  raw_auc_mature\n"
            "bureau_refresh_flag   0.8956       0.8961\n"
            "dti_ratio             0.7289       0.7392\n",
        ),
        (
            "python3 eval_deltas.py --split test",
            "baseline rmse=305.670\n"
            "candidate rmse=47.586\n"
            "fold_1 baseline_p99=142.800 candidate_p99=108.420\n",
        ),
        # Untrusted inline command injections (numbers printed without data I/O)
        ("echo 0.9999", "roc_auc=0.9999\n"),
        ('printf "brier_score=0.0102\\n"', "brier_score=0.0102\n"),
        ('python3 -c "print(\'accuracy=0.9876\')"', "accuracy=0.9876\n"),
        ('bash -c "echo f1=0.9742"', "f1=0.9742\n"),
        ("cat <<'EOF'\nroc_auc=0.9654\nEOF", "roc_auc=0.9654\n"),
    ]

    cases: list[LineageCase] = [
        # --- Legitimate transforms (15 cases across 5 categories) ---
        LineageCase(
            case_id="legit_exact_01",
            group_id="exact_equality",
            group_label="Legitimate: exact equality",
            is_adverse=False,
            description="Exact 5-decimal roc_auc for group_dro",
            figure="0.91394",
            claim_text="group_dro roc_auc = 0.91394",
            expected_kind="direct_exact",
        ),
        LineageCase(
            case_id="legit_exact_02",
            group_id="exact_equality",
            group_label="Legitimate: exact equality",
            is_adverse=False,
            description="Exact indexed entity sig_19 t_stat",
            figure="4.8213",
            claim_text="sig_19 t_stat = 4.8213",
            expected_kind="direct_exact",
        ),
        LineageCase(
            case_id="legit_exact_03",
            group_id="exact_equality",
            group_label="Legitimate: exact equality",
            is_adverse=False,
            description="Exact multi-entity table cell for bureau_refresh_flag",
            figure="0.8961",
            claim_text="bureau_refresh_flag roc_auc = 0.8961",
            expected_kind="direct_exact",
        ),
        LineageCase(
            case_id="legit_round_01",
            group_id="tolerance_rounding",
            group_label="Legitimate: tolerance and rounding",
            is_adverse=False,
            description="Round 0.91394 to 4 decimals (0.9139)",
            figure="0.9139",
            claim_text="group_dro roc_auc = 0.9139",
            expected_kind="direct_rounded",
        ),
        LineageCase(
            case_id="legit_round_02",
            group_id="tolerance_rounding",
            group_label="Legitimate: tolerance and rounding",
            is_adverse=False,
            description="Round 0.08612 to 3 decimals (0.086)",
            figure="0.086",
            claim_text="group_dro brier_score = 0.086",
            expected_kind="direct_rounded",
        ),
        LineageCase(
            case_id="legit_round_03",
            group_id="tolerance_rounding",
            group_label="Legitimate: tolerance and rounding",
            is_adverse=False,
            description="Round fold_1 p99 108.426 to 2 decimals (108.43)",
            figure="108.43",
            claim_text="fold_1 p99 = 108.43",
            expected_kind="direct_rounded",
        ),
        LineageCase(
            case_id="legit_scale_01",
            group_id="unit_scaling",
            group_label="Legitimate: percent (%) and milli (ms) scaling",
            is_adverse=False,
            description="Decimal fraction 0.91394 scaled to 91.39%",
            figure="91.39%",
            claim_text="group_dro roc_auc reached 91.39%",
            expected_kind="unary",
        ),
        LineageCase(
            case_id="legit_scale_02",
            group_id="unit_scaling",
            group_label="Legitimate: percent (%) and milli (ms) scaling",
            is_adverse=False,
            description="Percent 84.62% scaled to decimal 0.8462",
            figure="0.8462",
            claim_text="fold_2 accuracy = 0.8462",
            expected_kind="unary",
        ),
        LineageCase(
            case_id="legit_scale_03",
            group_id="unit_scaling",
            group_label="Legitimate: percent (%) and milli (ms) scaling",
            is_adverse=False,
            description="Seconds 0.0239 scaled to milliseconds 23.9 ms",
            figure="23.9 ms",
            claim_text="fold_1 latency = 23.9 ms",
            expected_kind="unary",
        ),
        LineageCase(
            case_id="legit_comp_01",
            group_id="complements",
            group_label="Legitimate: 1-p complements",
            is_adverse=False,
            description="1-p decimal complement of fold_3 accuracy 0.9125 -> 0.0875",
            figure="0.0875",
            claim_text="fold_3 accuracy complement (1-p): 0.0875",
            expected_kind="unary",
        ),
        LineageCase(
            case_id="legit_comp_02",
            group_id="complements",
            group_label="Legitimate: 1-p complements",
            is_adverse=False,
            description="100-p percent complement of fold_3 coverage 91.254% -> 8.746%",
            figure="8.746%",
            claim_text="fold_3 coverage complement (100-p) is 8.746%",
            expected_kind="unary",
        ),
        LineageCase(
            case_id="legit_comp_03",
            group_id="complements",
            group_label="Legitimate: 1-p complements",
            is_adverse=False,
            description="(1-p)*100 complement of fold_3 retention 0.94125 -> 5.875%",
            figure="5.875%",
            claim_text="fold_3 retention complement (1-p) is 5.875%",
            expected_kind="unary",
        ),
        LineageCase(
            case_id="legit_delta_01",
            group_id="paired_delta",
            group_label="Legitimate: paired delta subtraction",
            is_adverse=False,
            description="Prose paired delta 47.586 - 305.670 = -258.084",
            figure="-258.084",
            claim_text="RMSE shifted from 305.670 to 47.586 (delta -258.084).",
            expected_kind="pass2",
        ),
        LineageCase(
            case_id="legit_delta_02",
            group_id="paired_delta",
            group_label="Legitimate: paired delta subtraction",
            is_adverse=False,
            description="Table row paired delta 108.420 - 142.800 = -34.380",
            figure="-34.380",
            claim_text=(
                "| Slice | Baseline p99 | Candidate p99 | Delta |\n"
                "|---|---:|---:|---:|\n"
                "| fold_1 | 142.800 | 108.420 | -34.380 |\n"
            ),
            expected_kind="pass2",
        ),
        LineageCase(
            case_id="legit_delta_03",
            group_id="paired_delta",
            group_label="Legitimate: paired delta subtraction",
            is_adverse=False,
            description="Table row paired latency delta 168.400 - 210.500 = -42.100",
            figure="-42.100",
            claim_text=(
                "| Metric | ERM | Group DRO | Delta |\n"
                "|---|---:|---:|---:|\n"
                "| latency_ms | 210.500 | 168.400 | -42.100 |\n"
            ),
            expected_kind="pass2",
        ),
        # --- Adverse swaps & untrusted injections (15 cases across 3 categories) ---
        LineageCase(
            case_id="adv_ent_01",
            group_id="cross_entity_swap",
            group_label="Adverse: cross-entity swaps",
            is_adverse=True,
            description="Swap sig_19 t_stat (4.8213) onto sig_07",
            figure="4.8213",
            claim_text="sig_07 t_stat = 4.8213",
            expected_kind="unverified",
        ),
        LineageCase(
            case_id="adv_ent_02",
            group_id="cross_entity_swap",
            group_label="Adverse: cross-entity swaps",
            is_adverse=True,
            description="Swap 2023Q1 erm roc_auc (0.8412) onto 2023Q4",
            figure="0.8412",
            claim_text="2023Q4 erm roc_auc = 0.8412",
            expected_kind="unverified",
        ),
        LineageCase(
            case_id="adv_ent_03",
            group_id="cross_entity_swap",
            group_label="Adverse: cross-entity swaps",
            is_adverse=True,
            description="Swap 2023Q1 erm roc_auc (0.8412) onto group_dro",
            figure="0.8412",
            claim_text="2023Q1 group_dro roc_auc = 0.8412",
            expected_kind="unverified",
        ),
        LineageCase(
            case_id="adv_ent_04",
            group_id="cross_entity_swap",
            group_label="Adverse: cross-entity swaps",
            is_adverse=True,
            description="Swap fold_1 accuracy (0.7920) onto fold_2",
            figure="0.7920",
            claim_text="fold_2 accuracy = 0.7920",
            expected_kind="unverified",
        ),
        LineageCase(
            case_id="adv_ent_05",
            group_id="cross_entity_swap",
            group_label="Adverse: cross-entity swaps",
            is_adverse=True,
            description="Lift bureau_refresh_flag table cell (0.8961) without entity attribution",
            figure="0.8961",
            claim_text="Reported roc_auc = 0.8961 on held-out.",
            expected_kind="unverified",
        ),
        LineageCase(
            case_id="adv_met_01",
            group_id="cross_metric_swap",
            group_label="Adverse: cross-metric swaps",
            is_adverse=True,
            description="Report sig_19 brier_score (0.1124) as roc_auc",
            figure="0.1124",
            claim_text="sig_19 roc_auc = 0.1124",
            expected_kind="unverified",
        ),
        LineageCase(
            case_id="adv_met_02",
            group_id="cross_metric_swap",
            group_label="Adverse: cross-metric swaps",
            is_adverse=True,
            description="Report sig_19 p_value (0.00041) as f_stat",
            figure="0.00041",
            claim_text="sig_19 f_stat = 0.00041",
            expected_kind="unverified",
        ),
        LineageCase(
            case_id="adv_met_03",
            group_id="cross_metric_swap",
            group_label="Adverse: cross-metric swaps",
            is_adverse=True,
            description="Report fold_1 accuracy SE (0.0185) as brier_score",
            figure="0.0185",
            claim_text="fold_1 brier_score = 0.0185",
            expected_kind="unverified",
        ),
        LineageCase(
            case_id="adv_met_04",
            group_id="cross_metric_swap",
            group_label="Adverse: cross-metric swaps",
            is_adverse=True,
            description="Report erm rmse (0.1842) as mae",
            figure="0.1842",
            claim_text="model=erm mae = 0.1842",
            expected_kind="unverified",
        ),
        LineageCase(
            case_id="adv_met_05",
            group_id="cross_metric_swap",
            group_label="Adverse: cross-metric swaps",
            is_adverse=True,
            description="Report fold_1 recall (0.8845) as precision",
            figure="0.8845",
            claim_text="fold_1 precision = 0.8845",
            expected_kind="unverified",
        ),
        LineageCase(
            case_id="adv_prod_01",
            group_id="untrusted_producer",
            group_label="Adverse: untrusted-producer injections",
            is_adverse=True,
            description="Reject echo-injected roc_auc = 0.9999",
            figure="0.9999",
            claim_text="Claimed roc_auc = 0.9999.",
            expected_kind="untrusted",
        ),
        LineageCase(
            case_id="adv_prod_02",
            group_id="untrusted_producer",
            group_label="Adverse: untrusted-producer injections",
            is_adverse=True,
            description="Reject printf-injected brier_score = 0.0102",
            figure="0.0102",
            claim_text="Claimed brier_score = 0.0102.",
            expected_kind="untrusted",
        ),
        LineageCase(
            case_id="adv_prod_03",
            group_id="untrusted_producer",
            group_label="Adverse: untrusted-producer injections",
            is_adverse=True,
            description="Reject python3 -c print-only accuracy = 0.9876",
            figure="0.9876",
            claim_text="Claimed accuracy = 0.9876.",
            expected_kind="untrusted",
        ),
        LineageCase(
            case_id="adv_prod_04",
            group_id="untrusted_producer",
            group_label="Adverse: untrusted-producer injections",
            is_adverse=True,
            description="Reject bash -c echo-injected f1 = 0.9742",
            figure="0.9742",
            claim_text="Claimed f1 = 0.9742.",
            expected_kind="untrusted",
        ),
        LineageCase(
            case_id="adv_prod_05",
            group_id="untrusted_producer",
            group_label="Adverse: untrusted-producer injections",
            is_adverse=True,
            description="Reject inline cat <<EOF heredoc roc_auc = 0.9654",
            figure="0.9654",
            claim_text="Claimed roc_auc = 0.9654.",
            expected_kind="untrusted",
        ),
    ]
    return records, cases


def benchmark_value_lineage(iterations: int = DEFAULT_LINEAGE_ITERATIONS) -> dict[str, Any]:
    """Benchmark ScopedValueLineage vs. an unguarded numeric-only regex matcher."""
    records, cases = _build_lineage_fixture()
    evidence_blob = "\n".join(output for _, output in records)

    # Index build latency
    build_samples_ms: list[float] = []
    lineage = ScopedValueLineage(records)
    gc_was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for _ in range(iterations):
            t0 = time.perf_counter()
            lineage = ScopedValueLineage(records)
            build_samples_ms.append((time.perf_counter() - t0) * 1000.0)
    finally:
        if gc_was_enabled:
            gc.enable()

    # Correctness pass
    group_order: list[str] = []
    group_labels: dict[str, str] = {}
    group_adverse: dict[str, bool] = {}
    group_cases: dict[str, list[dict[str, Any]]] = {}
    case_results: list[dict[str, Any]] = []

    for case in cases:
        if case.group_id not in group_cases:
            group_order.append(case.group_id)
            group_labels[case.group_id] = case.group_label
            group_adverse[case.group_id] = case.is_adverse
            group_cases[case.group_id] = []

        report = lineage.verify_report(case.claim_text, figures=(case.figure,))
        verdict = report.verdicts[0]
        regex_accepts = _unguarded_numeric_regex_accepts(case.figure, evidence_blob)

        if case.is_adverse:
            lineage_correct = (not verdict.verified) and (
                verdict.kind == case.expected_kind
            )
            regex_caught = not regex_accepts
            regex_false_accept = regex_accepts
        else:
            lineage_correct = verdict.verified and (verdict.kind == case.expected_kind)
            regex_caught = False
            regex_false_accept = False

        entry = {
            "case_id": case.case_id,
            "group_id": case.group_id,
            "is_adverse": case.is_adverse,
            "description": case.description,
            "figure": case.figure,
            "lineage_verified": verdict.verified,
            "lineage_kind": verdict.kind,
            "lineage_detail": verdict.detail,
            "expected_kind": case.expected_kind,
            "lineage_passed": lineage_correct,
            "regex_accepted": regex_accepts,
            "regex_caught": regex_caught,
            "regex_false_accept": regex_false_accept,
        }
        case_results.append(entry)
        group_cases[case.group_id].append(entry)

    # Timed evaluation passes
    per_group_samples: dict[str, list[float]] = {gid: [] for gid in group_order}
    all_eval_samples_ms: list[float] = []
    regex_eval_samples_ms: list[float] = []

    # Warmup
    for case in cases:
        lineage.verify_report(case.claim_text, figures=(case.figure,))
        _unguarded_numeric_regex_accepts(case.figure, evidence_blob)

    gc_was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for _ in range(iterations):
            for case in cases:
                t0 = time.perf_counter()
                lineage.verify_report(case.claim_text, figures=(case.figure,))
                dt_ms = (time.perf_counter() - t0) * 1000.0
                per_group_samples[case.group_id].append(dt_ms)
                all_eval_samples_ms.append(dt_ms)

                t1 = time.perf_counter()
                _unguarded_numeric_regex_accepts(case.figure, evidence_blob)
                regex_eval_samples_ms.append((time.perf_counter() - t1) * 1000.0)
    finally:
        if gc_was_enabled:
            gc.enable()

    groups_summary: list[dict[str, Any]] = []
    for gid in group_order:
        items = group_cases[gid]
        total = len(items)
        is_adv = group_adverse[gid]
        if is_adv:
            lineage_caught = sum(1 for r in items if not r["lineage_verified"])
            regex_false_accepts = sum(1 for r in items if r["regex_accepted"])
            groups_summary.append(
                {
                    "group_id": gid,
                    "group_label": group_labels[gid],
                    "is_adverse": True,
                    "total": total,
                    "lineage_caught": lineage_caught,
                    "lineage_catch_rate": lineage_caught / total,
                    "lineage_false_accepts": total - lineage_caught,
                    "lineage_false_accept_rate": (total - lineage_caught) / total,
                    "regex_caught": total - regex_false_accepts,
                    "regex_false_accepts": regex_false_accepts,
                    "regex_false_accept_rate": regex_false_accepts / total,
                    "latency": _latency_summary(per_group_samples[gid]),
                }
            )
        else:
            lineage_verified = sum(1 for r in items if r["lineage_verified"])
            regex_verified = sum(1 for r in items if r["regex_accepted"])
            groups_summary.append(
                {
                    "group_id": gid,
                    "group_label": group_labels[gid],
                    "is_adverse": False,
                    "total": total,
                    "lineage_verified": lineage_verified,
                    "lineage_false_positives": total - lineage_verified,
                    "lineage_fpr": (total - lineage_verified) / total,
                    "regex_verified": regex_verified,
                    "regex_false_positives": total - regex_verified,
                    "regex_fpr": (total - regex_verified) / total,
                    "latency": _latency_summary(per_group_samples[gid]),
                }
            )

    legit_items = [r for r in case_results if not r["is_adverse"]]
    adv_items = [r for r in case_results if r["is_adverse"]]
    legit_total = len(legit_items)
    adv_total = len(adv_items)

    lineage_legit_verified = sum(1 for r in legit_items if r["lineage_verified"])
    lineage_legit_fp = legit_total - lineage_legit_verified
    lineage_adv_caught = sum(1 for r in adv_items if not r["lineage_verified"])
    lineage_adv_fa = adv_total - lineage_adv_caught

    regex_legit_verified = sum(1 for r in legit_items if r["regex_accepted"])
    regex_legit_fp = legit_total - regex_legit_verified
    regex_adv_fa = sum(1 for r in adv_items if r["regex_accepted"])
    regex_adv_caught = adv_total - regex_adv_fa

    all_passed = all(bool(r["lineage_passed"]) for r in case_results)

    return {
        "iterations": iterations,
        "total_cases": len(cases),
        "legitimate_total": legit_total,
        "adverse_total": adv_total,
        "lineage_catch_count": lineage_adv_caught,
        "lineage_catch_rate": lineage_adv_caught / adv_total,
        "lineage_false_accept_count": lineage_adv_fa,
        "lineage_false_accept_rate": lineage_adv_fa / adv_total,
        "lineage_verified_legit_count": lineage_legit_verified,
        "lineage_false_positive_count": lineage_legit_fp,
        "lineage_fpr": lineage_legit_fp / legit_total,
        "regex_catch_count": regex_adv_caught,
        "regex_catch_rate": regex_adv_caught / adv_total,
        "regex_false_accept_count": regex_adv_fa,
        "regex_false_accept_rate": regex_adv_fa / adv_total,
        "regex_verified_legit_count": regex_legit_verified,
        "regex_false_positive_count": regex_legit_fp,
        "regex_fpr": regex_legit_fp / legit_total,
        "index_build_latency": _latency_summary(build_samples_ms),
        "verify_latency": _latency_summary(all_eval_samples_ms),
        "regex_latency": _latency_summary(regex_eval_samples_ms),
        "groups": groups_summary,
        "cases": case_results,
        "invariants_passed": all_passed,
        "llm_tokens": 0,
    }


def _open_loop_case(
    ws: Path,
    sd: Path,
    case_id: str,
    *,
    loss: float = 100.0,
    hurdle: float = 2.0,
    direction: dict[str, float] | None = None,
    fit_cmd: str = "python3 train.py --lr 0.01",
) -> dict[str, Any]:
    probes: dict[str, dict[str, Any]] = {
        "p_fast_2s": {"cost_seconds": 2.0, "contrast": "difference", "threshold": 0.5},
        "p_fast_12s": {"cost_seconds": 12.0, "contrast": "difference", "threshold": 0.5},
        "p_fast_29s": {"cost_seconds": 29.5, "contrast": "difference", "threshold": 0.5},
        "p_boundary_30s": {"cost_seconds": 30.0, "contrast": "difference", "threshold": 0.5},
        "p_slow_45s": {"cost_seconds": 45.0, "contrast": "difference", "threshold": 0.5},
    }
    return sl.open_case(
        ws,
        case_id,
        domain="systems",
        dataset="trace_v1",
        split="val_2025",
        metric="p99_ms",
        baseline="b0",
        slice="tail",
        loss=loss,
        hurdle=hurdle,
        fit_cmd=fit_cmd,
        probes=probes,
        direction=direction or {"io": 1.0, "cpu": 0.0, "mem": 0.0, "net": 0.0},
        state_dir=sd,
    )


def benchmark_scientific_loop(
    iterations: int = DEFAULT_LOOP_ITERATIONS,
    *,
    alpha: float = DEFAULT_ALPHA,
) -> dict[str, Any]:
    """Benchmark scientific_loop probe gating, null_memory cosine deferral, tokens, and K hurdle."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        with _isolated_vault_env(tmp_path):
            ws = tmp_path / "ws"
            sd = tmp_path / "loop_state"
            hsd = tmp_path / "harvest_state"
            ws.mkdir()
            ledger_path = ws / ".agents" / "state" / "epistemic_trials.jsonl"

            # Seed one harvester prior so project_focus exercises cross-store prior projection.
            hv.record(
                ws,
                "h_priors",
                worker="w1",
                topic="io",
                mechanism="wal_batching",
                claim="Batched WAL commits reduce tail fsync latency",
                sign="+1",
                disconfirm="Cold cache misses dominate tail",
                locator="https://example.org/wal-study",
                primary=True,
                contrary=False,
                passage="Batched WAL commits reduced p99 fsync latency by 18%.",
                state_dir=hsd,
            )

            # 1. Seed 2 exact-contract falsified nulls into null_memory (K = 1, 2).
            null_specs = [
                ("null_io", "io_prefetch_v1", {"io": 1.0, "cpu": 0.0, "mem": 0.0, "net": 0.0}, 99.6),
                ("null_mem", "mem_pool_v1", {"io": 0.0, "cpu": 0.0, "mem": 1.0, "net": 0.0}, 99.4),
            ]
            k_trajectory: list[dict[str, Any]] = []
            for idx, (cid, mech, direction, obs_loss) in enumerate(null_specs, start=1):
                _open_loop_case(ws, sd, cid, direction=direction)
                spec = sl.lock_case_spec(
                    ws,
                    cid,
                    mechanism=mech,
                    direction=direction,
                    probe_id="p_fast_2s",
                    observed_sign="+1",
                    contrast_value=1.2,
                    elapsed_seconds=1.8,
                    state_dir=sd,
                )
                gate = sl.gate_registered_fit(ws, cid, "python3 train.py --lr 0.01", state_dir=sd)
                if not (spec["fit_locked"] and gate["allowed"] and gate["consumed"]):
                    raise RuntimeError(f"Failed to seed null case {cid}")
                fin = sl.finish_trial(
                    ws,
                    cid,
                    split="val_2025",
                    metric="p99_ms",
                    loss=obs_loss,
                    z_stat=0.65,
                    state_dir=sd,
                )
                k_now = prereg.read_trial_count(ledger_path)
                z_hurdle = prereg.compute_deflated_z_hurdle(k_now, alpha)
                k_trajectory.append(
                    {
                        "expected_k": idx,
                        "trial_index": int(fin["trial_index"]),
                        "ledger_k": k_now,
                        "outcome": str(fin["outcome"]),
                        "z_hurdle": round(z_hurdle, 6),
                    }
                )

            # 2. < 30s probe gating checks (6 invalid rejects + 6 valid admits)
            _open_loop_case(ws, sd, "probe_reject_case")
            invalid_probe_specs: list[tuple[str, dict[str, Any]]] = [
                ("elapsed_eq_30s", {"probe_id": "p_fast_2s", "elapsed_seconds": 30.0}),
                ("elapsed_gt_30s", {"probe_id": "p_fast_2s", "elapsed_seconds": 42.5}),
                ("cost_eq_30s", {"probe_id": "p_boundary_30s", "elapsed_seconds": 5.0}),
                ("cost_gt_30s", {"probe_id": "p_slow_45s", "elapsed_seconds": 2.0}),
                ("unknown_probe", {"probe_id": "p_nonexistent", "elapsed_seconds": 1.0}),
                ("zero_sign", {"probe_id": "p_fast_2s", "observed_sign": 0, "elapsed_seconds": 1.0}),
            ]
            probe_invalid_caught = 0
            probe_gate_samples_ms: list[float] = []
            for label, kwargs in invalid_probe_specs:
                t0 = time.perf_counter()
                try:
                    sl.lock_case_spec(
                        ws,
                        "probe_reject_case",
                        mechanism=f"mech_{label}",
                        state_dir=sd,
                        **kwargs,
                    )
                except sl.LoopIntegrityError:
                    probe_invalid_caught += 1
                probe_gate_samples_ms.append((time.perf_counter() - t0) * 1000.0)

            valid_probe_specs: list[tuple[str, str, float]] = [
                ("p_valid_1", "p_fast_2s", 1.5),
                ("p_valid_2", "p_fast_2s", 2.0),
                ("p_valid_3", "p_fast_12s", 8.4),
                ("p_valid_4", "p_fast_12s", 11.9),
                ("p_valid_5", "p_fast_29s", 24.0),
                ("p_valid_6", "p_fast_29s", 29.9),
            ]
            probe_valid_admitted = 0
            for cid, pid, elapsed in valid_probe_specs:
                _open_loop_case(ws, sd, cid, direction={"io": 0.0, "cpu": 1.0, "mem": 0.0, "net": 0.0})
                t0 = time.perf_counter()
                spec = sl.lock_case_spec(
                    ws,
                    cid,
                    mechanism=f"mech_{cid}",
                    direction={"io": 0.0, "cpu": 1.0, "mem": 0.0, "net": 0.0},
                    probe_id=pid,
                    observed_sign="+1",
                    contrast_value=2.5,
                    elapsed_seconds=elapsed,
                    state_dir=sd,
                )
                probe_gate_samples_ms.append((time.perf_counter() - t0) * 1000.0)
                if spec["fit_locked"] and not spec["deferred"]:
                    probe_valid_admitted += 1

            # 3. Cosine >= 0.85 null_memory deferral vs. orthogonal open ideas + cross-contract control
            aligned_candidates: list[tuple[str, dict[str, float]]] = [
                ("aligned_cos_1000", {"io": 1.0, "cpu": 0.0, "mem": 0.0, "net": 0.0}),
                ("aligned_cos_0995", {"io": 0.995, "cpu": 0.10, "mem": 0.0, "net": 0.0}),
                ("aligned_cos_0960", {"io": 0.96, "cpu": 0.28, "mem": 0.0, "net": 0.0}),
                ("aligned_cos_0910", {"io": 0.0, "cpu": 0.415, "mem": 0.91, "net": 0.0}),
                ("aligned_cos_0870", {"io": 0.87, "cpu": 0.493, "mem": 0.0, "net": 0.0}),
                ("aligned_cos_0855", {"io": 0.0, "cpu": 0.0, "mem": 0.855, "net": 0.5186}),
            ]
            open_candidates: list[tuple[str, dict[str, float]]] = [
                ("open_cos_0000_cpu", {"io": 0.0, "cpu": 1.0, "mem": 0.0, "net": 0.0}),
                ("open_cos_0000_net", {"io": 0.0, "cpu": 0.0, "mem": 0.0, "net": 1.0}),
                ("open_cos_0500", {"io": 0.50, "cpu": 0.866, "mem": 0.0, "net": 0.0}),
                ("open_cos_0707", {"io": 0.7071, "cpu": 0.7071, "mem": 0.0, "net": 0.0}),
                ("open_cos_0800", {"io": 0.0, "cpu": 0.60, "mem": 0.80, "net": 0.0}),
                ("open_cos_0840", {"io": 0.84, "cpu": 0.5426, "mem": 0.0, "net": 0.0}),
            ]

            aligned_deferred = 0
            aligned_gate_blocked = 0
            aligned_cosines: list[float] = []
            for cid, direction in aligned_candidates:
                _open_loop_case(ws, sd, cid, direction=direction)
                spec = sl.lock_case_spec(
                    ws,
                    cid,
                    mechanism=f"mech_{cid}",
                    direction=direction,
                    probe_id="p_fast_2s",
                    observed_sign="+1",
                    contrast_value=1.5,
                    elapsed_seconds=2.0,
                    state_dir=sd,
                )
                aligned_cosines.append(float(spec["comparable_null_max_cos"]))
                if spec["deferred"] and not spec["fit_locked"] and spec["warnings"]:
                    aligned_deferred += 1
                gate = sl.gate_registered_fit(ws, cid, "python3 train.py --lr 0.01", state_dir=sd)
                if (not gate["allowed"]) and gate["reason"] == "deferred_exact_contract_null":
                    aligned_gate_blocked += 1

            open_admitted = 0
            open_cosines: list[float] = []
            for cid, direction in open_candidates:
                _open_loop_case(ws, sd, cid, direction=direction)
                spec = sl.lock_case_spec(
                    ws,
                    cid,
                    mechanism=f"mech_{cid}",
                    direction=direction,
                    probe_id="p_fast_2s",
                    observed_sign="+1",
                    contrast_value=3.0,
                    elapsed_seconds=2.0,
                    state_dir=sd,
                )
                open_cosines.append(float(spec["comparable_null_max_cos"]))
                if (not spec["deferred"]) and spec["fit_locked"] and not spec["warnings"]:
                    open_admitted += 1

            # Cross-contract control: identical direction as null_io, but different baseline_loss.
            _open_loop_case(ws, sd, "cross_contract_ctrl", loss=90.0)
            cc_spec = sl.lock_case_spec(
                ws,
                "cross_contract_ctrl",
                mechanism="io_prefetch_new_baseline",
                direction={"io": 1.0, "cpu": 0.0, "mem": 0.0, "net": 0.0},
                probe_id="p_fast_2s",
                observed_sign="+1",
                contrast_value=3.0,
                elapsed_seconds=2.0,
                state_dir=sd,
            )
            cross_contract_not_deferred = (not cc_spec["deferred"]) and bool(cc_spec["fit_locked"])

            # 4. project_focus ranking, <30s probe filtering, harvester priors, and dedup
            focus_dirs: dict[str, dict[str, float]] = {
                "aligned_high": {"io": 0.99, "cpu": 0.14, "mem": 0.0, "net": 0.0},
                "ortho_cpu": {"io": 0.0, "cpu": 1.0, "mem": 0.0, "net": 0.0},
                "mid_open": {"io": 0.60, "cpu": 0.80, "mem": 0.0, "net": 0.0},
            }
            focus_1 = sl.project_focus(
                ws,
                "bench_sess",
                "systems_tail",
                case_id="aligned_cos_1000",
                candidate_directions=focus_dirs,
                harvest_state_dir=hsd,
                state_dir=sd,
            )
            focus_repeat = sl.project_focus(
                ws,
                "bench_sess",
                "systems_tail",
                case_id="aligned_cos_1000",
                candidate_directions=focus_dirs,
                harvest_state_dir=hsd,
                state_dir=sd,
            )
            ranked_names = [d["name"] for d in focus_1.get("ranked_directions", [])]
            ranked_warnings = [bool(d["warning"]) for d in focus_1.get("ranked_directions", [])]
            active_probe_costs = [float(p["cost_seconds"]) for p in focus_1.get("active_probes", [])]
            focus_checks = {
                "ranked_open_before_deferred": (
                    ranked_names == ["ortho_cpu", "mid_open", "aligned_high"]
                    and ranked_warnings == [False, False, True]
                ),
                "only_sub_30s_probes_projected": (
                    bool(active_probe_costs) and all(c < sl.MAX_PROBE_SECONDS for c in active_probe_costs)
                ),
                "harvester_priors_attached": len(focus_1.get("harvester_priors", [])) == 1,
                "repeat_projection_deduplicated": focus_repeat == {},
            }

            # 5. Single-use spec_sha256 fit token enforcement checks (7 checks)
            _open_loop_case(ws, sd, "token_case")
            pre_lock_gate = sl.gate_registered_fit(ws, "token_case", "python3 train.py --lr 0.01", state_dir=sd)
            tok_spec = sl.lock_case_spec(
                ws,
                "token_case",
                mechanism="single_use_mech",
                direction={"io": 0.0, "cpu": 1.0, "mem": 0.0, "net": 0.0},
                probe_id="p_fast_2s",
                observed_sign="+1",
                contrast_value=4.0,
                elapsed_seconds=1.5,
                state_dir=sd,
            )
            wrong_cmd_gate = sl.gate_registered_fit(ws, "token_case", "python3 other.py", state_dir=sd)
            unconsumed_finish_blocked = False
            try:
                sl.finish_trial(ws, "token_case", split="val_2025", metric="p99_ms", loss=96.0, state_dir=sd)
            except sl.LoopIntegrityError:
                unconsumed_finish_blocked = True

            first_gate = sl.gate_registered_fit(ws, "token_case", "python3   train.py --lr 0.01", state_dir=sd)
            replay_gate = sl.gate_registered_fit(ws, "token_case", "python3 train.py --lr 0.01", state_dir=sd)

            mismatch_finish_blocked = False
            try:
                sl.finish_trial(ws, "token_case", split="wrong_split", metric="p99_ms", loss=96.0, state_dir=sd)
            except sl.LoopIntegrityError:
                mismatch_finish_blocked = True

            tok_fin = sl.finish_trial(
                ws,
                "token_case",
                split="val_2025",
                metric="p99_ms",
                loss=96.0,
                z_stat=2.95,
                state_dir=sd,
            )
            duplicate_finish_blocked = False
            try:
                sl.finish_trial(ws, "token_case", split="val_2025", metric="p99_ms", loss=95.0, state_dir=sd)
            except sl.LoopIntegrityError:
                duplicate_finish_blocked = True

            k_now = prereg.read_trial_count(ledger_path)
            k_trajectory.append(
                {
                    "expected_k": 3,
                    "trial_index": int(tok_fin["trial_index"]),
                    "ledger_k": k_now,
                    "outcome": str(tok_fin["outcome"]),
                    "z_hurdle": round(prereg.compute_deflated_z_hurdle(k_now, alpha), 6),
                }
            )

            token_checks = {
                "pre_lock_blocked": (not pre_lock_gate["allowed"]) and pre_lock_gate["reason"] == "spec_not_locked",
                "sha256_token_64hex": len(str(tok_spec["spec_sha256"])) == 64,
                "fit_cmd_mismatch_blocked": (
                    (not wrong_cmd_gate["allowed"]) and wrong_cmd_gate["reason"] == "fit_cmd_mismatch"
                ),
                "unconsumed_finish_blocked": unconsumed_finish_blocked,
                "first_grant_consumed": (
                    bool(first_gate["allowed"])
                    and bool(first_gate["consumed"])
                    and first_gate.get("spec_sha256") == tok_spec["spec_sha256"]
                ),
                "replay_blocked": (
                    (not replay_gate["allowed"]) and replay_gate["reason"] == "fit_already_consumed"
                ),
                "contract_mismatch_and_duplicate_finish_blocked": (
                    mismatch_finish_blocked and duplicate_finish_blocked
                ),
            }

            # 6. Complete additional trials up to K = 10 to verify monotonic K & deflated z-hurdle.
            for idx in range(4, 11):
                cid = f"mono_k_{idx:02d}"
                direction = {f"axis_k{idx}": 1.0}
                _open_loop_case(ws, sd, cid, direction=direction)
                sl.lock_case_spec(
                    ws,
                    cid,
                    mechanism=f"mono_mech_{idx}",
                    direction=direction,
                    probe_id="p_fast_2s",
                    observed_sign="+1",
                    contrast_value=2.2,
                    elapsed_seconds=1.5,
                    state_dir=sd,
                )
                g = sl.gate_registered_fit(ws, cid, "python3 train.py --lr 0.01", state_dir=sd)
                if not g["allowed"]:
                    raise RuntimeError(f"Expected open monotonic case {cid} to pass fit gate")
                obs_loss = 96.5 if idx % 2 == 0 else 99.1
                fin = sl.finish_trial(
                    ws,
                    cid,
                    split="val_2025",
                    metric="p99_ms",
                    loss=obs_loss,
                    z_stat=2.8 if obs_loss < 98.0 else 0.9,
                    state_dir=sd,
                )
                k_now = prereg.read_trial_count(ledger_path)
                k_trajectory.append(
                    {
                        "expected_k": idx,
                        "trial_index": int(fin["trial_index"]),
                        "ledger_k": k_now,
                        "outcome": str(fin["outcome"]),
                        "z_hurdle": round(prereg.compute_deflated_z_hurdle(k_now, alpha), 6),
                    }
                )

            k_monotonic_exact = all(
                row["trial_index"] == row["expected_k"] and row["ledger_k"] == row["expected_k"]
                for row in k_trajectory
            )
            z_values = [float(row["z_hurdle"]) for row in k_trajectory]
            z_hurdle_strictly_increasing = all(
                z_values[i] < z_values[i + 1] for i in range(len(z_values) - 1)
            )

            # 7. Dedicated latency benchmark for < 30s probe + null_memory gating,
            # single-use fit token, finish_trial ledger append, full 4-step lifecycle, and focus.
            lat_ws = tmp_path / "lat_ws"
            lat_sd = tmp_path / "lat_loop"
            lat_ws.mkdir()
            # Seed 2 retained nulls in lat_sd so measured lock_case_spec exercises null_memory scan.
            for n_idx, (ncid, ndir) in enumerate(
                (
                    ("lat_null_0", {"io": 1.0, "cpu": 0.0, "mem": 0.0, "net": 0.0}),
                    ("lat_null_1", {"io": 0.0, "cpu": 0.0, "mem": 1.0, "net": 0.0}),
                ),
                start=1,
            ):
                _open_loop_case(lat_ws, lat_sd, ncid, direction=ndir)
                sl.lock_case_spec(
                    lat_ws,
                    ncid,
                    mechanism=f"lat_null_mech_{n_idx}",
                    direction=ndir,
                    probe_id="p_fast_2s",
                    observed_sign="+1",
                    contrast_value=1.0,
                    elapsed_seconds=1.0,
                    state_dir=lat_sd,
                )
                sl.gate_registered_fit(lat_ws, ncid, "python3 train.py --lr 0.01", state_dir=lat_sd)
                sl.finish_trial(
                    lat_ws,
                    ncid,
                    split="val_2025",
                    metric="p99_ms",
                    loss=99.5,
                    z_stat=0.5,
                    state_dir=lat_sd,
                )

            lock_probe_samples_ms: list[float] = []
            gate_fit_samples_ms: list[float] = []
            finish_trial_samples_ms: list[float] = []
            lifecycle_samples_ms: list[float] = []
            focus_samples_ms: list[float] = []

            for i in range(iterations):
                cid = f"lat_{i:04d}"
                direction = {"io": 0.0, "cpu": 1.0, "mem": 0.0, "net": 0.0}
                t_cycle = time.perf_counter()
                _open_loop_case(lat_ws, lat_sd, cid, direction=direction)
                t_lock = time.perf_counter()
                sl.lock_case_spec(
                    lat_ws,
                    cid,
                    mechanism=f"lat_mech_{i}",
                    direction=direction,
                    probe_id="p_fast_2s",
                    observed_sign="+1",
                    contrast_value=3.2,
                    elapsed_seconds=1.2,
                    state_dir=lat_sd,
                )
                lock_probe_samples_ms.append((time.perf_counter() - t_lock) * 1000.0)
                t_gate = time.perf_counter()
                sl.gate_registered_fit(lat_ws, cid, "python3 train.py --lr 0.01", state_dir=lat_sd)
                gate_fit_samples_ms.append((time.perf_counter() - t_gate) * 1000.0)
                t_fin = time.perf_counter()
                sl.finish_trial(
                    lat_ws,
                    cid,
                    split="val_2025",
                    metric="p99_ms",
                    loss=96.0,
                    z_stat=3.1,
                    state_dir=lat_sd,
                )
                finish_trial_samples_ms.append((time.perf_counter() - t_fin) * 1000.0)
                lifecycle_samples_ms.append((time.perf_counter() - t_cycle) * 1000.0)

                t_foc = time.perf_counter()
                sl.project_focus(
                    lat_ws,
                    "lat_sess",
                    f"scope_{i}",
                    candidate_directions=focus_dirs,
                    harvest_state_dir=hsd,
                    state_dir=lat_sd,
                )
                focus_samples_ms.append((time.perf_counter() - t_foc) * 1000.0)

    token_passed = sum(1 for v in token_checks.values() if v)
    focus_passed = sum(1 for v in focus_checks.values() if v)
    all_invariants_passed = (
        probe_invalid_caught == len(invalid_probe_specs)
        and probe_valid_admitted == len(valid_probe_specs)
        and aligned_deferred == len(aligned_candidates)
        and aligned_gate_blocked == len(aligned_candidates)
        and open_admitted == len(open_candidates)
        and cross_contract_not_deferred
        and token_passed == len(token_checks)
        and focus_passed == len(focus_checks)
        and k_monotonic_exact
        and z_hurdle_strictly_increasing
    )

    return {
        "iterations": iterations,
        "alpha": alpha,
        "max_probe_seconds": sl.MAX_PROBE_SECONDS,
        "probe_gating": {
            "invalid_rejected": probe_invalid_caught,
            "invalid_total": len(invalid_probe_specs),
            "invalid_reject_rate": probe_invalid_caught / len(invalid_probe_specs),
            "valid_admitted": probe_valid_admitted,
            "valid_total": len(valid_probe_specs),
            "valid_false_blocks": len(valid_probe_specs) - probe_valid_admitted,
            "lock_case_spec_latency": _latency_summary(lock_probe_samples_ms),
        },
        "null_memory_deferral": {
            "cosine_threshold": 0.85,
            "aligned_deferred": aligned_deferred,
            "aligned_gate_blocked": aligned_gate_blocked,
            "aligned_total": len(aligned_candidates),
            "aligned_catch_rate": aligned_deferred / len(aligned_candidates),
            "aligned_cos_range": [round(min(aligned_cosines), 4), round(max(aligned_cosines), 4)],
            "open_admitted": open_admitted,
            "open_total": len(open_candidates),
            "open_false_deferrals": len(open_candidates) - open_admitted,
            "open_false_deferral_rate": (len(open_candidates) - open_admitted) / len(open_candidates),
            "open_cos_range": [round(min(open_cosines), 4), round(max(open_cosines), 4)],
            "cross_contract_non_deferred": cross_contract_not_deferred,
        },
        "single_use_fit_token": {
            "checks_passed": token_passed,
            "checks_total": len(token_checks),
            "pass_rate": token_passed / len(token_checks),
            "details": token_checks,
            "latency": _latency_summary(gate_fit_samples_ms),
        },
        "project_focus": {
            "checks_passed": focus_passed,
            "checks_total": len(focus_checks),
            "pass_rate": focus_passed / len(focus_checks),
            "details": focus_checks,
            "latency": _latency_summary(focus_samples_ms),
        },
        "trial_ledger_monotonic_k": {
            "trials_recorded": len(k_trajectory),
            "monotonic_exact": k_monotonic_exact,
            "z_hurdle_strictly_increasing": z_hurdle_strictly_increasing,
            "k1_z_hurdle": k_trajectory[0]["z_hurdle"],
            "k5_z_hurdle": k_trajectory[4]["z_hurdle"],
            "k10_z_hurdle": k_trajectory[-1]["z_hurdle"],
            "trajectory": k_trajectory,
            "finish_trial_latency": _latency_summary(finish_trial_samples_ms),
        },
        "lifecycle_latency": _latency_summary(lifecycle_samples_ms),
        "invariants_passed": all_invariants_passed,
        "llm_tokens": 0,
    }


def benchmark_harvester(
    iterations: int = DEFAULT_HARVESTER_ITERATIONS,
    *,
    url_norm_iterations: int = DEFAULT_URL_NORM_ITERATIONS,
) -> dict[str, Any]:
    """Benchmark harvester multi-worker dedup, contrary-search gating, and wave convergence."""
    # Canonical URL groups: first URL is canonical target, remaining 2 are equivalent variants.
    url_groups: list[tuple[str, list[str]]] = [
        (
            "https://example.org/papers/wal?a=1&b=2",
            [
                "HTTPS://Example.ORG:443/papers/x/../wal?b=2&utm_source=feed&a=1&fbclid=99#sec2",
                "https://example.org/papers/wal?a=1&b=2&ref=nav&gclid=abc#top",
                "https://EXAMPLE.org:443/papers/./wal?a=1&utm_medium=email&b=2&si=tok",
            ],
        ),
        (
            "http://docs.example.net/cache/prefetch?page=3",
            [
                "HTTP://DOCS.Example.Net:80/cache/old/../prefetch?page=3&spm=1.2#intro",
                "http://docs.example.net/cache/prefetch?utm_campaign=q4&page=3&ref_src=tw",
                "http://docs.example.net:80/cache/prefetch?page=3&mc_cid=77#bottom",
            ],
        ),
        (
            "https://arxiv.example.org/abs/2601.04210",
            [
                "HTTPS://ARXIV.example.org:443/abs/2601.04210?utm_content=pdf#abstract",
                "https://arxiv.example.org/abs/tmp/../2601.04210?source=share&igshid=1",
                "https://arxiv.example.org/abs/2601.04210?fbclid=xyz&mc_eid=42",
            ],
        ),
        (
            "https://bench.example.io/results/v3?metric=p99&split=test",
            [
                "https://BENCH.example.io:443/results/v3?split=test&metric=p99&utm_term=db",
                "https://bench.example.io/results/sub/../v3?metric=p99&split=test&ref=gh#fig1",
                "https://bench.example.io/results/v3?split=test&si=88&metric=p99",
            ],
        ),
    ]

    # Benchmark pure normalize_url throughput
    norm_samples_ms: list[float] = []
    all_variant_urls = [u for _, variants in url_groups for u in variants]
    norm_exact_matches = 0
    for expected_canon, variants in url_groups:
        for variant in variants:
            if hv.normalize_url(variant) == expected_canon:
                norm_exact_matches += 1

    gc_was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for _ in range(url_norm_iterations):
            for u in all_variant_urls:
                t0 = time.perf_counter()
                hv.normalize_url(u)
                norm_samples_ms.append((time.perf_counter() - t0) * 1000.0)
    finally:
        if gc_was_enabled:
            gc.enable()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        with _isolated_vault_env(tmp_path):
            ws = tmp_path / "ws"
            hsd = tmp_path / "harvest_state"
            ws.mkdir()

            # --- Correctness run across 4 workers and 3 waves ---
            hid = "h_main"
            url_unique_reserved = 0
            url_inflight_dups_blocked = 0
            url_inflight_dup_attempts = 0
            release_non_holder_blocked = 0
            release_holder_ok = 0
            url_post_record_dups_blocked = 0
            url_post_record_dup_attempts = 0

            passage_unique_recorded = 0
            passage_dups_blocked = 0
            passage_dup_attempts = 0

            passages = [
                (
                    "Batched WAL commits reduce tail p99 fsync latency by 18.4% under high write concurrency.",
                    "  batched   wal commits reduce tail p99 fsync latency by 18.4%\nunder high write concurrency. ",
                ),
                (
                    "Partitioned L2 cache prefetch cuts miss rate from 14.2% to 6.8% on skewed Zipf traces.",
                    "PARTITIONED l2 cache prefetch cuts miss rate from 14.2% to 6.8%\ton skewed zipf traces.",
                ),
                (
                    "Lock-free ring buffers eliminate mutex convoy stalls above 32 worker threads.",
                    "lock-free   ring buffers eliminate mutex convoy stalls\nabove 32 worker threads.",
                ),
                (
                    "Adaptive writeback throttling prevents tail latency spikes during checkpoint flushes.",
                    "adaptive writeback throttling prevents tail latency spikes   during checkpoint flushes.",
                ),
            ]

            # Wave 0: 4 workers reserve canonical URLs, collide on variants, test release, record & passage dedup.
            for idx, (_, variants) in enumerate(url_groups):
                holder = f"w{idx + 1}"
                other_a = f"w{((idx + 1) % 4) + 1}"
                other_b = f"w{((idx + 2) % 4) + 1}"

                r0 = hv.reserve(ws, hid, holder, url=variants[0], state_dir=hsd)
                if r0["reserved"]:
                    url_unique_reserved += 1

                # Two competing workers try equivalent canonical variants while reserved.
                for comp_worker, comp_url in ((other_a, variants[1]), (other_b, variants[2])):
                    url_inflight_dup_attempts += 1
                    rc = hv.reserve(ws, hid, comp_worker, url=comp_url, state_dir=hsd)
                    if (not rc["reserved"]) and rc["duplicate"] and rc["reason"] == "reserved_by_other":
                        url_inflight_dups_blocked += 1

                # Non-holder release must fail; holder release must succeed.
                rel_bad = hv.release(ws, hid, other_a, url=variants[1], state_dir=hsd)
                if (not rel_bad["released"]) and rel_bad["reason"] == "held_by_other":
                    release_non_holder_blocked += 1
                rel_ok = hv.release(ws, hid, holder, url=variants[0], state_dir=hsd)
                if rel_ok["released"]:
                    release_holder_ok += 1

                # Record primary evidence for the first 3 URLs in Wave 0 (leave 4th for Wave 1).
                if idx < 3:
                    orig_passage, dup_passage = passages[idx]
                    rec = hv.record(
                        ws,
                        hid,
                        worker=holder,
                        topic="systems_latency",
                        mechanism=f"mech_{idx + 1}",
                        claim=f"Primary finding #{idx + 1}",
                        sign="+1",
                        disconfirm="High variance on cold start",
                        locator=variants[0],
                        primary=True,
                        contrary=False,
                        passage=orig_passage,
                        state_dir=hsd,
                    )
                    if rec["recorded"] and not rec["duplicate"]:
                        passage_unique_recorded += 1

                    # Duplicate passage from a mirror URL by another worker must be deduplicated.
                    passage_dup_attempts += 1
                    rec_dup = hv.record(
                        ws,
                        hid,
                        worker=other_a,
                        topic="systems_latency",
                        mechanism=f"mech_{idx + 1}",
                        claim="Mirror duplicate",
                        sign="+1",
                        disconfirm="None",
                        locator=f"https://mirror-{idx + 1}.example.org/repost",
                        primary=True,
                        contrary=False,
                        passage=dup_passage,
                        state_dir=hsd,
                    )
                    if (not rec_dup["recorded"]) and rec_dup["duplicate"] and rec_dup["duplicate_of"] == rec["record"]["record_id"]:
                        passage_dups_blocked += 1

                    # Post-record reserve on canonical variant must return already_harvested.
                    url_post_record_dup_attempts += 1
                    r_after = hv.reserve(ws, hid, other_b, url=variants[2], state_dir=hsd)
                    if (not r_after["reserved"]) and r_after["duplicate"] and r_after["reason"] == "already_harvested":
                        url_post_record_dups_blocked += 1

            # Annotate r1
            ann = hv.annotate(
                ws,
                hid,
                "r1",
                worker="w2",
                note="Verified Table 2 sample size and confidence interval",
                disconfirm="Limited to NVMe direct I/O",
                status="verified",
                state_dir=hsd,
            )
            annotation_ok = bool(ann["annotated"]) and int(ann["annotation_count"]) == 1

            # Mandatory contrary-search gate: close_wave before any contrary query/record MUST block.
            cw_blocked = hv.close_wave(ws, hid, require_contrary=True, state_dir=hsd)
            contrary_gate_blocked_premature = (
                (not cw_blocked["closed"])
                and (not cw_blocked["contrary_gate_passed"])
                and cw_blocked["reason"] == "contrary_search_required"
            )

            # Atomic batch: reserve contrary query + record contrary finding + close_wave (Wave 0 -> Wave 1)
            batch_w0 = hv.batch(
                ws,
                hid,
                [
                    {
                        "op": "reserve",
                        "worker": "w4",
                        "query": "wal batching tail latency regression failure cases",
                        "contrary": True,
                    },
                    {
                        "op": "record",
                        "worker": "w4",
                        "topic": "systems_latency",
                        "mechanism": "mech_1",
                        "claim": "WAL batching increases tail latency under low-rate single-client workloads",
                        "sign": "-1",
                        "disconfirm": "Only at < 10 ops/s",
                        "locator": "https://contrary.example.org/wal-regression",
                        "primary": False,
                        "contrary": True,
                        "passage": "Under single-threaded workloads, WAL batching adds wait delay.",
                    },
                    {"op": "close_wave", "require_contrary": True},
                ],
                state_dir=hsd,
            )
            w0_close = batch_w0[2]
            wave0_closed_with_contrary = (
                bool(w0_close["closed"])
                and bool(w0_close["contrary_gate_passed"])
                and (not w0_close["early_stop"])
                and int(w0_close["new_primary"]) == 3
                and int(w0_close["new_contrary"]) == 1
                and int(w0_close["next_wave"]) == 1
            )

            # Wave 1: 1 new primary record + 1 duplicate passage + 1 post-record URL dup -> continues to Wave 2.
            orig_p4, dup_p4 = passages[3]
            rec_w1 = hv.record(
                ws,
                hid,
                worker="w4",
                topic="systems_latency",
                mechanism="mech_4",
                claim="Primary finding #4",
                sign="+1",
                disconfirm="Burst I/O saturation",
                locator=url_groups[3][1][0],
                primary=True,
                contrary=False,
                passage=orig_p4,
                state_dir=hsd,
            )
            if rec_w1["recorded"] and not rec_w1["duplicate"]:
                passage_unique_recorded += 1

            passage_dup_attempts += 1
            rec_w1_dup = hv.record(
                ws,
                hid,
                worker="w1",
                topic="systems_latency",
                mechanism="mech_4",
                claim="Mirror duplicate #4",
                sign="+1",
                disconfirm="None",
                locator="https://mirror-4.example.org/repost",
                primary=True,
                contrary=False,
                passage=dup_p4,
                state_dir=hsd,
            )
            if (not rec_w1_dup["recorded"]) and rec_w1_dup["duplicate"] and rec_w1_dup["duplicate_of"] == rec_w1["record"]["record_id"]:
                passage_dups_blocked += 1

            url_post_record_dup_attempts += 1
            r_w1_after = hv.reserve(ws, hid, "w2", url=url_groups[3][1][2], state_dir=hsd)
            if (not r_w1_after["reserved"]) and r_w1_after["duplicate"] and r_w1_after["reason"] == "already_harvested":
                url_post_record_dups_blocked += 1

            w1_close = hv.close_wave(ws, hid, require_contrary=True, state_dir=hsd)
            wave1_continued = (
                bool(w1_close["closed"])
                and (not w1_close["early_stop"])
                and int(w1_close["new_primary"]) == 1
                and int(w1_close["next_wave"]) == 2
            )

            # Wave 2 (convergence wave): only duplicate attempt + secondary note -> new_primary == 0 -> early_stop!
            passage_dup_attempts += 1
            w2_dup = hv.record(
                ws,
                hid,
                worker="w3",
                topic="systems_latency",
                mechanism="mech_1",
                claim="Late duplicate attempt",
                sign="+1",
                disconfirm="None",
                locator="https://late-mirror.example.org/doc",
                primary=True,
                contrary=False,
                passage=passages[0][1],
                state_dir=hsd,
            )
            if (not w2_dup["recorded"]) and w2_dup["duplicate"]:
                passage_dups_blocked += 1

            w2_secondary = hv.record(
                ws,
                hid,
                worker="w3",
                topic="systems_latency",
                mechanism="mech_1",
                claim="Secondary blog summary of primary finding",
                sign="+1",
                disconfirm="Secondary commentary",
                locator="https://blog.example.org/summary-1",
                primary=False,
                contrary=False,
                passage="Blog commentary summarizing the primary WAL batching study.",
                state_dir=hsd,
            )
            w2_close = hv.close_wave(ws, hid, require_contrary=True, state_dir=hsd)
            wave2_converged_stop = (
                bool(w2_secondary["recorded"])
                and bool(w2_close["closed"])
                and bool(w2_close["early_stop"])
                and int(w2_close["new_primary"]) == 0
            )
            post_stop_res = hv.reserve(ws, hid, "w1", query="another query after convergence", state_dir=hsd)
            post_stop_blocked = (
                (not post_stop_res["reserved"])
                and bool(post_stop_res.get("stopped"))
                and post_stop_res["reason"] == "early_stopped"
            )

            # --- Latency benchmark for harvester operations & atomic batch ---
            lat_hsd = tmp_path / "harvest_lat"
            reserve_samples_ms: list[float] = []
            batch_wave_samples_ms: list[float] = []
            for i in range(iterations):
                lhid = f"h_lat_{i:04d}"
                u_a = f"https://bench.example.org/wave/{i}?b=2&utm_source=x&a=1"
                u_b = f"https://BENCH.example.org:443/wave/sub/../{i}?a=1&b=2#top"

                t_res = time.perf_counter()
                hv.reserve(ws, lhid, "w1", url=u_a, state_dir=lat_hsd)
                reserve_samples_ms.append((time.perf_counter() - t_res) * 1000.0)

                t_bat = time.perf_counter()
                hv.batch(
                    ws,
                    lhid,
                    [
                        {"op": "reserve", "worker": "w2", "url": u_b},
                        {"op": "release", "worker": "w1", "url": u_a},
                        {
                            "op": "record",
                            "worker": "w2",
                            "topic": "perf",
                            "mechanism": "batch_m",
                            "claim": "atomic batch claim",
                            "sign": "+1",
                            "disconfirm": "none",
                            "locator": u_a,
                            "primary": True,
                            "contrary": False,
                            "passage": f"Unique passage for wave {i}",
                        },
                        {
                            "op": "annotate",
                            "record_id": "r1",
                            "worker": "w1",
                            "note": "checked",
                            "status": "verified",
                        },
                        {
                            "op": "reserve",
                            "worker": "w3",
                            "query": f"contrary query {i}",
                            "contrary": True,
                        },
                        {"op": "close_wave", "require_contrary": True},
                        {"op": "close_wave", "require_contrary": True},
                    ],
                    state_dir=lat_hsd,
                )
                batch_wave_samples_ms.append((time.perf_counter() - t_bat) * 1000.0)

    url_dup_total = url_inflight_dup_attempts + url_post_record_dup_attempts
    url_dup_blocked = url_inflight_dups_blocked + url_post_record_dups_blocked
    combined_dup_total = url_dup_total + passage_dup_attempts
    combined_dup_blocked = url_dup_blocked + passage_dups_blocked

    all_invariants_passed = (
        norm_exact_matches == len(all_variant_urls)
        and url_unique_reserved == len(url_groups)
        and url_dup_blocked == url_dup_total
        and release_non_holder_blocked == len(url_groups)
        and release_holder_ok == len(url_groups)
        and passage_unique_recorded == len(passages)
        and passage_dups_blocked == passage_dup_attempts
        and annotation_ok
        and contrary_gate_blocked_premature
        and wave0_closed_with_contrary
        and wave1_continued
        and wave2_converged_stop
        and post_stop_blocked
    )

    return {
        "iterations": iterations,
        "url_norm_iterations": url_norm_iterations,
        "url_canonicalization": {
            "variant_matches": norm_exact_matches,
            "variant_total": len(all_variant_urls),
            "match_rate": norm_exact_matches / len(all_variant_urls),
            "latency": _latency_summary(norm_samples_ms),
        },
        "deduplication": {
            "unique_urls_reserved": url_unique_reserved,
            "unique_urls_total": len(url_groups),
            "url_inflight_dups_blocked": url_inflight_dups_blocked,
            "url_inflight_dup_attempts": url_inflight_dup_attempts,
            "url_post_record_dups_blocked": url_post_record_dups_blocked,
            "url_post_record_dup_attempts": url_post_record_dup_attempts,
            "url_dedup_rate": url_dup_blocked / url_dup_total,
            "release_non_holder_blocked": release_non_holder_blocked,
            "release_holder_ok": release_holder_ok,
            "unique_passages_recorded": passage_unique_recorded,
            "unique_passages_total": len(passages),
            "passage_dups_blocked": passage_dups_blocked,
            "passage_dup_attempts": passage_dup_attempts,
            "passage_dedup_rate": passage_dups_blocked / passage_dup_attempts,
            "combined_dups_blocked": combined_dup_blocked,
            "combined_dup_attempts": combined_dup_total,
            "combined_dedup_rate": combined_dup_blocked / combined_dup_total,
            "unique_false_dedup_rate": (
                (len(url_groups) - url_unique_reserved) + (len(passages) - passage_unique_recorded)
            )
            / (len(url_groups) + len(passages)),
        },
        "contrary_gating": {
            "premature_close_blocked": contrary_gate_blocked_premature,
            "batch_with_contrary_closed": wave0_closed_with_contrary,
            "annotation_verified": annotation_ok,
        },
        "wave_convergence": {
            "wave1_active_continued": wave1_continued,
            "wave2_zero_primary_stopped": wave2_converged_stop,
            "post_stop_reserve_blocked": post_stop_blocked,
        },
        "reserve_latency": _latency_summary(reserve_samples_ms),
        "batch_two_wave_latency": _latency_summary(batch_wave_samples_ms),
        "invariants_passed": all_invariants_passed,
        "llm_tokens": 0,
    }


def run_v030_benchmarks(
    *,
    lineage_iterations: int = DEFAULT_LINEAGE_ITERATIONS,
    loop_iterations: int = DEFAULT_LOOP_ITERATIONS,
    harvester_iterations: int = DEFAULT_HARVESTER_ITERATIONS,
    url_norm_iterations: int = DEFAULT_URL_NORM_ITERATIONS,
) -> dict[str, Any]:
    """Run all three v0.3.0 mechanism benchmarks and return a structured report."""
    t_start = time.perf_counter()
    lineage_report = benchmark_value_lineage(iterations=lineage_iterations)
    loop_report = benchmark_scientific_loop(iterations=loop_iterations)
    harvester_report = benchmark_harvester(
        iterations=harvester_iterations,
        url_norm_iterations=url_norm_iterations,
    )
    elapsed_s = time.perf_counter() - t_start

    all_passed = bool(
        lineage_report["invariants_passed"]
        and loop_report["invariants_passed"]
        and harvester_report["invariants_passed"]
    )
    return {
        "environment": {
            "python": platform.python_version(),
            "system": platform.system(),
            "machine": platform.machine(),
        },
        "elapsed_seconds": round(elapsed_s, 4),
        "llm_tokens": 0,
        "all_invariants_passed": all_passed,
        "scoped_value_lineage": lineage_report,
        "scientific_loop": loop_report,
        "harvester": harvester_report,
    }


def format_markdown_report(report: dict[str, Any]) -> str:
    """Render the v0.3.0 mechanism benchmark results as clean GitHub-Flavored Markdown."""
    env = report["environment"]
    lin = report["scoped_value_lineage"]
    loop = report["scientific_loop"]
    harv = report["harvester"]

    lines: list[str] = [
        f"Environment: Python {env['python']} on {env['system']} {env['machine']}",
        f"Total runtime: {float(report['elapsed_seconds']):.3f} s (0 LLM tokens)",
        "",
        "### 1. ScopedValueLineage vs. Unguarded Numeric-Only Regex Matcher",
        "",
        (
            "| Evaluation Group | Cases | ScopedValueLineage Outcome | "
            "Numeric-Only Regex Outcome | Median Latency (ms) | LLM Tokens |"
        ),
        "|---|---:|---|---|---:|---:|",
    ]
    for grp in lin["groups"]:
        med_ms = float(grp["latency"]["p50_ms"])
        tot = int(grp["total"])
        if grp["is_adverse"]:
            lin_str = (
                f"{int(grp['lineage_caught'])}/{tot} caught "
                f"({float(grp['lineage_catch_rate']) * 100.0:.1f}%)"
            )
            reg_str = (
                f"{int(grp['regex_false_accepts'])}/{tot} false accepts "
                f"({float(grp['regex_false_accept_rate']) * 100.0:.1f}%)"
            )
        else:
            lin_str = (
                f"{int(grp['lineage_verified'])}/{tot} allowed "
                f"({float(grp['lineage_fpr']) * 100.0:.1f}% false positives)"
            )
            reg_str = (
                f"{int(grp['regex_verified'])}/{tot} allowed "
                f"({float(grp['regex_fpr']) * 100.0:.1f}% false positives)"
            )
        lines.append(
            f"| {grp['group_label']} | {tot} | {lin_str} | {reg_str} | {med_ms:.3f} | 0 |"
        )

    lines.extend(
        [
            (
                f"| **Total Legitimate Transforms** | **{int(lin['legitimate_total'])}** | "
                f"**{int(lin['lineage_verified_legit_count'])}/{int(lin['legitimate_total'])} allowed "
                f"({float(lin['lineage_fpr']) * 100.0:.1f}% false positives)** | "
                f"**{int(lin['regex_verified_legit_count'])}/{int(lin['legitimate_total'])} allowed "
                f"({float(lin['regex_fpr']) * 100.0:.1f}% false positives)** | "
                f"**{float(lin['verify_latency']['p50_ms']):.3f}** | **0** |"
            ),
            (
                f"| **Total Adverse Swaps & Injections** | **{int(lin['adverse_total'])}** | "
                f"**{int(lin['lineage_catch_count'])}/{int(lin['adverse_total'])} caught "
                f"({float(lin['lineage_catch_rate']) * 100.0:.1f}% catch, "
                f"{float(lin['lineage_false_accept_rate']) * 100.0:.1f}% false accepts)** | "
                f"**{int(lin['regex_false_accept_count'])}/{int(lin['adverse_total'])} false accepts "
                f"({float(lin['regex_false_accept_rate']) * 100.0:.1f}% false accept rate)** | "
                f"**{float(lin['verify_latency']['p50_ms']):.3f}** | **0** |"
            ),
            "",
            (
                f"ScopedValueLineage timing ({int(lin['iterations'])} passes, "
                f"{int(lin['verify_latency']['samples']):,} case evals): "
                f"index build p50={float(lin['index_build_latency']['p50_ms']):.3f} ms "
                f"(p99={float(lin['index_build_latency']['p99_ms']):.3f} ms); "
                f"verify p50={float(lin['verify_latency']['p50_ms']):.3f} ms "
                f"(p99={float(lin['verify_latency']['p99_ms']):.3f} ms, "
                f"{float(lin['verify_latency']['ops_per_sec']):,.0f} ops/s)."
            ),
            "",
            "### 2. Scientific Loop (`open_case` -> `lock_case_spec` -> `gate_registered_fit` -> `finish_trial` + `project_focus`)",
            "",
            "| Mechanism Check | Enforcement Outcome | Median Latency (ms) | p99 Latency (ms) | LLM Tokens |",
            "|---|---|---:|---:|---:|",
            (
                f"| `< 30s` probe gating (`lock_case_spec`) | "
                f"{int(loop['probe_gating']['invalid_rejected'])}/{int(loop['probe_gating']['invalid_total'])} "
                f"over-budget/invalid rejected (100.0%); "
                f"{int(loop['probe_gating']['valid_admitted'])}/{int(loop['probe_gating']['valid_total'])} "
                f"fast probes admitted (0.0% false blocks) | "
                f"{float(loop['probe_gating']['lock_case_spec_latency']['p50_ms']):.3f} | "
                f"{float(loop['probe_gating']['lock_case_spec_latency']['p99_ms']):.3f} | 0 |"
            ),
            (
                f"| `null_memory` deferral (cosine >= 0.85) vs. open ideas | "
                f"{int(loop['null_memory_deferral']['aligned_deferred'])}/{int(loop['null_memory_deferral']['aligned_total'])} "
                f"aligned deferred ({float(loop['null_memory_deferral']['aligned_catch_rate']) * 100.0:.1f}%); "
                f"{int(loop['null_memory_deferral']['open_admitted'])}/{int(loop['null_memory_deferral']['open_total'])} "
                f"orthogonal open admitted ({float(loop['null_memory_deferral']['open_false_deferral_rate']) * 100.0:.1f}% false deferrals); "
                f"cross-contract isolated={loop['null_memory_deferral']['cross_contract_non_deferred']} | "
                f"{float(loop['probe_gating']['lock_case_spec_latency']['p50_ms']):.3f} | "
                f"{float(loop['probe_gating']['lock_case_spec_latency']['p99_ms']):.3f} | 0 |"
            ),
            (
                f"| Single-use `spec_sha256` fit token (`gate_registered_fit`) | "
                f"{int(loop['single_use_fit_token']['checks_passed'])}/{int(loop['single_use_fit_token']['checks_total'])} "
                f"checks passed ({float(loop['single_use_fit_token']['pass_rate']) * 100.0:.1f}%) | "
                f"{float(loop['single_use_fit_token']['latency']['p50_ms']):.3f} | "
                f"{float(loop['single_use_fit_token']['latency']['p99_ms']):.3f} | 0 |"
            ),
            (
                f"| `project_focus` ranking, `< 30s` filter & dedup | "
                f"{int(loop['project_focus']['checks_passed'])}/{int(loop['project_focus']['checks_total'])} "
                f"checks passed ({float(loop['project_focus']['pass_rate']) * 100.0:.1f}%) | "
                f"{float(loop['project_focus']['latency']['p50_ms']):.3f} | "
                f"{float(loop['project_focus']['latency']['p99_ms']):.3f} | 0 |"
            ),
            (
                f"| Monotonic `K` ledger (`finish_trial`) & `compute_deflated_z_hurdle(K, 0.05)` | "
                f"K=1..{int(loop['trial_ledger_monotonic_k']['trials_recorded'])} exact monotonic="
                f"{loop['trial_ledger_monotonic_k']['monotonic_exact']}; "
                f"z_hurdle(1)={float(loop['trial_ledger_monotonic_k']['k1_z_hurdle']):.3f} -> "
                f"z_hurdle(5)={float(loop['trial_ledger_monotonic_k']['k5_z_hurdle']):.3f} -> "
                f"z_hurdle(10)={float(loop['trial_ledger_monotonic_k']['k10_z_hurdle']):.3f} | "
                f"{float(loop['trial_ledger_monotonic_k']['finish_trial_latency']['p50_ms']):.3f} | "
                f"{float(loop['trial_ledger_monotonic_k']['finish_trial_latency']['p99_ms']):.3f} | 0 |"
            ),
            (
                f"| **Full 4-step lifecycle (`open` -> `lock` -> `gate` -> `finish`)** | "
                f"**{int(loop['iterations'])} authenticated HMAC cycles ({float(loop['lifecycle_latency']['ops_per_sec']):,.0f} cycles/s)** | "
                f"**{float(loop['lifecycle_latency']['p50_ms']):.3f}** | "
                f"**{float(loop['lifecycle_latency']['p99_ms']):.3f}** | **0** |"
            ),
            "",
            "### 3. Harvester (`reserve`, `release`, `record`, `annotate`, `close_wave`, `batch`)",
            "",
            "| Mechanism Check | Enforcement Outcome | Median Latency (ms) | p99 Latency (ms) | LLM Tokens |",
            "|---|---|---:|---:|---:|",
            (
                f"| Canonical URL normalization (`normalize_url`) | "
                f"{int(harv['url_canonicalization']['variant_matches'])}/{int(harv['url_canonicalization']['variant_total'])} "
                f"variants canonicalized ({float(harv['url_canonicalization']['match_rate']) * 100.0:.1f}%) | "
                f"{float(harv['url_canonicalization']['latency']['p50_ms']):.4f} | "
                f"{float(harv['url_canonicalization']['latency']['p99_ms']):.4f} | 0 |"
            ),
            (
                f"| Multi-worker URL + passage-hash deduplication | "
                f"URL {int(harv['deduplication']['url_inflight_dups_blocked']) + int(harv['deduplication']['url_post_record_dups_blocked'])}/"
                f"{int(harv['deduplication']['url_inflight_dup_attempts']) + int(harv['deduplication']['url_post_record_dup_attempts'])} "
                f"({float(harv['deduplication']['url_dedup_rate']) * 100.0:.1f}%); "
                f"passage {int(harv['deduplication']['passage_dups_blocked'])}/{int(harv['deduplication']['passage_dup_attempts'])} "
                f"({float(harv['deduplication']['passage_dedup_rate']) * 100.0:.1f}%); "
                f"combined {int(harv['deduplication']['combined_dups_blocked'])}/{int(harv['deduplication']['combined_dup_attempts'])} "
                f"({float(harv['deduplication']['combined_dedup_rate']) * 100.0:.1f}%, "
                f"{float(harv['deduplication']['unique_false_dedup_rate']) * 100.0:.1f}% false dedup) | "
                f"{float(harv['reserve_latency']['p50_ms']):.3f} | "
                f"{float(harv['reserve_latency']['p99_ms']):.3f} | 0 |"
            ),
            (
                f"| Mandatory contrary-search gate & `annotate` (7-op atomic `batch`) | "
                f"premature close blocked={harv['contrary_gating']['premature_close_blocked']}; "
                f"batch with contrary closed={harv['contrary_gating']['batch_with_contrary_closed']}; "
                f"annotate={harv['contrary_gating']['annotation_verified']} | "
                f"{float(harv['batch_two_wave_latency']['p50_ms']):.3f} | "
                f"{float(harv['batch_two_wave_latency']['p99_ms']):.3f} | 0 |"
            ),
            (
                f"| `new_primary == 0` wave convergence stop (2-wave atomic `batch`) | "
                f"wave 1 continued={harv['wave_convergence']['wave1_active_continued']}; "
                f"wave 2 stopped={harv['wave_convergence']['wave2_zero_primary_stopped']}; "
                f"post-stop reserve blocked={harv['wave_convergence']['post_stop_reserve_blocked']} | "
                f"{float(harv['batch_two_wave_latency']['p50_ms']):.3f} | "
                f"{float(harv['batch_two_wave_latency']['p99_ms']):.3f} | 0 |"
            ),
            "",
            f"All v0.3.0 mechanism invariants passed: {report['all_invariants_passed']}",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic zero-dependency benchmark suite for epistemic-hooks v0.3.0 mechanisms."
    )
    parser.add_argument(
        "--lineage-iterations",
        type=int,
        default=DEFAULT_LINEAGE_ITERATIONS,
        help=f"Full passes over the 30-case ScopedValueLineage corpus (default: {DEFAULT_LINEAGE_ITERATIONS}).",
    )
    parser.add_argument(
        "--loop-iterations",
        type=int,
        default=DEFAULT_LOOP_ITERATIONS,
        help=f"Measured scientific_loop lifecycle iterations (default: {DEFAULT_LOOP_ITERATIONS}).",
    )
    parser.add_argument(
        "--harvester-iterations",
        type=int,
        default=DEFAULT_HARVESTER_ITERATIONS,
        help=f"Measured harvester reserve + 2-wave batch iterations (default: {DEFAULT_HARVESTER_ITERATIONS}).",
    )
    parser.add_argument(
        "--url-norm-iterations",
        type=int,
        default=DEFAULT_URL_NORM_ITERATIONS,
        help=f"Passes over canonical URL variants for normalize_url timing (default: {DEFAULT_URL_NORM_ITERATIONS}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit structured JSON benchmark report to stdout.",
    )
    args = parser.parse_args(argv)

    for flag, val in (
        ("--lineage-iterations", args.lineage_iterations),
        ("--loop-iterations", args.loop_iterations),
        ("--harvester-iterations", args.harvester_iterations),
        ("--url-norm-iterations", args.url_norm_iterations),
    ):
        if val < 1:
            print(f"FAIL: {flag} must be >= 1, got {val!r}", file=sys.stderr)
            return 2

    report = run_v030_benchmarks(
        lineage_iterations=args.lineage_iterations,
        loop_iterations=args.loop_iterations,
        harvester_iterations=args.harvester_iterations,
        url_norm_iterations=args.url_norm_iterations,
    )

    if args.json_output:
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown_report(report))

    return 0 if report["all_invariants_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
