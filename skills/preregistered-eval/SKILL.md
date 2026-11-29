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

## 2. Run the Evaluation & Capture Primary Logs

Execute the committed script, writing outputs strictly inside the declared logs directory (for example `experiments/<slug>/logs/`):

```bash
python3 experiments/<slug>/run_eval.py --out experiments/<slug>/logs/results.json
```

Verify that every number you intend to report appears verbatim in tool output during the active session so `provenance.unverified_figure` passes without overrides.

## 3. Author an Answer-First Report (`REPORT.md`)

Structure `experiments/<slug>/REPORT.md` to satisfy all 7 deterministic checks in `epistemic-hooks check-report`:

1. **Answer First:** Open immediately after the `# Title` with a direct verdict answering the brief's primary question (citing the primary measured result and pass/fail outcome before methods or background).
2. **Baseline Reproduced:** Report every declared baseline metric to exact printed precision (never silently round `142.8` to `143`).
3. **Paired Deltas & Uncertainty Intervals:** Every table with a `Delta` / `Diff` / `Gap` column must also display both underlying quantities (`Baseline` and `Candidate`) AND either an uncertainty interval (`[lo, hi]`, `95% CI`, `SE`, `bootstrap`) or an explicit `exact-count` / `non-resampled` disclosure.
4. **Graded External Sources:** Any table citing external papers, docs, or prior benchmarks must include a `Grade` column with values strictly in `measured`, `argued`, or `asserted` (or the custom grades declared in `prereg-manifest.toml`).
5. **Verified Artifact Citations:** Cite only scripts (`.py`, `.sh`) and logs (`.json`, `.csv`, `.log`, `.parquet`) that exist on disk and are tracked in Git.
6. **Path Containment:** Keep experiment commits strictly scoped to the declared brief, report, and logs directories (do not mix unrelated `src/` refactors into experiment commits).

## 4. Commit Outputs and Verify with `check-report`

Commit the logs and report as a **subsequent** commit strictly after the preregistration commit:

```bash
git add experiments/<slug>/logs/ experiments/<slug>/REPORT.md
git commit -m "eval(<slug>): add measured logs and report"
epistemic-hooks check-report \
  --brief experiments/<slug>/hypothesis.md \
  --report experiments/<slug>/REPORT.md \
  --logs experiments/<slug>/logs \
  --root .
```

All 7 checks must exit `0` (`FAIL = 0`) before sharing or merging the report. Add `--json` for CI machine parsing.
