---
name: preregistered-eval
description: Runbook for Git-preregistered engineering and ML evaluation experiments verified by `epistemic-hooks check-report`.
---

# Preregistered Evaluation Runbook (`preregistered-eval`)

Use this runbook whenever running an ablation, latency benchmark, query-plan comparison, or model validation study whose conclusions will be archived in a repository report.

## 1. Lock the Brief & Hypothesis Commit First

Before generating any run logs or candidate outputs, create an experiment directory (for example `experiments/<slug>/`) containing:
- `hypothesis.md` (or `brief.md` + `preregistration.md`) stating:
  - One concrete **Primary Question** ending in `?`.
  - Exact **Baseline Metrics** at printed precision (for example `baseline p99 latency: 142.8 ms`, `baseline error rate: 0.0041`).
  - Explicit pass/fail decision criteria and falsification conditions.
- Optional `prereg-manifest.toml` declaring `experiment.primary_question`, `experiment.baseline_metrics`, and `experiment.allowed_write_paths`.

Commit the hypothesis and runner script in Git **before** executing the evaluation:

```bash
git add experiments/<slug>/hypothesis.md experiments/<slug>/run_eval.py
git commit -m "prereg(<slug>): lock hypothesis and baseline criteria"
```

## 2. Protect Holdout Vaults & Track Cumulative Trials (`K`)

Configure `vault_globs` and `eval_command_patterns` in `.agents/epistemic.toml`, `.agents/epistemic.json`, or `pyproject.toml` (`[tool.epistemic-hooks]`) so exploratory iterations cannot leak holdout data and every evaluation run increments the `git reset`-proof trial ledger (`.agents/state/epistemic_trials.jsonl`):

```bash
# Record manual evaluation trials alongside automatic PostToolUse/AfterTool tracking
epistemic-hooks record-trial --label "candidate-v1" --metric "0.842" --status keep

# Unlock the holdout vault only once for final preregistered evaluation
epistemic-hooks unlock-vault --reason "Final locked holdout evaluation" --single-use
```

Execute the committed script, writing outputs strictly inside the declared logs directory (for example `experiments/<slug>/logs/`):

```bash
python3 experiments/<slug>/run_eval.py --out experiments/<slug>/logs/results.json
```

Verify that every number you intend to report appears verbatim in tool output during the active session so `provenance.unverified_figure` passes without overrides.

## 3. Author an Answer-First Report (`REPORT.md`)

Structure `experiments/<slug>/REPORT.md` to satisfy all 12 core deterministic triaged (`pass` / `fail` / `needs_reader`) checks plus any enabled v0.2.0 rigor checks in `epistemic-hooks check-report`:

1. **Answer First (`answer_first`):** Open immediately after the `# Title` with a direct verdict answering the brief's primary question (citing the primary measured result and pass/fail outcome before methods or background).
2. **Graded External Sources (`evidence_grades`):** Any table citing external papers, docs, or prior benchmarks must include a `Grade` column with values strictly in `measured`, `argued`, or `asserted` (or the custom grades declared in `prereg-manifest.toml`).
3. **Baseline Reproduced (`baseline_reproduced`):** Report every declared baseline metric to exact printed precision (never silently round `142.8` to `143`).
4. **Git Preregistration Order (`git_preregistration_order`):** Lock and commit registration/hypothesis files strictly before result artifacts (post-hoc edits after results fail even if initially introduced in the same commit).
5. **Paired Deltas & Uncertainty Intervals (`paired_deltas_and_intervals`):** Every table with a `Delta` / `Diff` / `Gap` / `Lift` / `Change` / `Minus` / `Δ` column must display paired underlying baseline/candidate columns (`fail` if missing without explicit documentation) and an uncertainty interval (`[lo, hi]`, `95% CI`, `SE`, `bootstrap`) or an explicit `exact-count` / `no-resample` disclosure (`needs_reader` if omitted).
6. **Verified Artifact Citations (`cited_artifacts_exist`):** Cite only scripts (`.py`, `.sh`) and logs (`.json`, `.csv`, `.log`, `.parquet`) that exist on disk and are tracked in Git.
7. **Path Containment (`path_containment`):** Keep experiment commits strictly scoped to the declared brief, report, and logs directories (do not mix unrelated `src/` refactors into experiment commits).
8. **Provenance Sources (`provenance_sources`):** Record the exact run command (fenced shell block or metadata line), git commit SHA, and ordered start/end wall timestamps (`fail` on inverted clock order or when required provenance fields are missing; `needs_reader` when optional metadata is incomplete).
9. **Log Storage Hygiene (`log_storage_hygiene`):** Keep `logs/` non-empty with zero `0`-byte artifacts and zero forbidden serialization dumps (`.pkl`, `.pickle`, `.joblib`, `.dill`, plus `.json`/`.jsonl` when `forbid_json_logs` is enabled).
10. **Early-Stop Justification (`early_stop_justification`):** Whenever a minimum compute budget (`min_budget_hours`) or iteration floor (`min_iterations`) is declared and the run stops early, include a closing early-stop section explaining why further compute would not change conclusions and addressing every open question from the brief/manifest.
11. **Evidence Mix Balance (`evidence_mix_balance`):** Maintain configured external/internal source counts, shares, and measured-grade shares (and avoid 100% `asserted` external citations).
12. **Row-Level Paired Quantities in Deltas (`paired_quantities_in_deltas`):** Populate paired baseline and candidate numeric cells on every row reporting a delta (unless `allow_unpaired_deltas` or an explicit `paired quantities omitted` / `pre-computed delta` / `single-series delta` note is present).
13. **Deflated Trial Hurdle (`deflated_trial_hurdle`, opt-in via `require_deflated_hurdle` or `trial_count > 0`):** Disclose cumulative trials `K = max(trial_count, ledger_trial_count)` and report a test statistic `z >= compute_deflated_z_hurdle(K, hurdle_alpha)` (or declare an explicit null/negative verdict).
14. **Source Independence (`source_independence`, opt-in via `min_distinct_sources > 0`):** Ensure cited external URLs/URIs span at least `min_distinct_sources` distinct canonical host/domain origins.
15. **Temporal Cutoff (`temporal_cutoff`, opt-in via `temporal_cutoff_utc`):** Ensure zero ISO-8601 timestamps in the report or evidence logs exceed the declared `temporal_cutoff_utc` horizon.

## 4. Commit Outputs and Verify with `check-report`

Commit the logs and report as a **subsequent** commit strictly after the preregistration commit:

```bash
git add experiments/<slug>/logs/ experiments/<slug>/REPORT.md
git commit -m "eval(<slug>): add measured logs and report"
epistemic-hooks check-report \
  --brief experiments/<slug>/hypothesis.md \
  --report experiments/<slug>/REPORT.md \
  --logs experiments/<slug>/logs \
  --root . \
  --strict-reader
```

All 12 checks must exit `0` (`fail = 0`, and `needs_reader = 0` under `--strict-reader`) before sharing or merging the report. Add `--json` for CI machine parsing.
