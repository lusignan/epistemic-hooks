<p align="left">
  <a href="#readme"><img alt="epistemic-hooks" src="assets/logo.svg" height="96"></a>
</p>

Coding and research agents often invent rounded metrics in status docs, peek at holdout validation splits during tuning, run uncounted trials until noise clears a fixed bar, or claim data is missing without running a query. **`epistemic-hooks`** (`v0.3.2`) is a zero-dependency Python 3.9+ stdlib `PreToolUse` / `PostToolUse` / `Stop` / `SubagentStop` (`BeforeTool` / `AfterTool`) control plane. It enforces holdout-directory locks, entity- and metric-scoped numeric lineage, session stdout citation checks, multi-trial significance hurdles, a single-repo preregistered scientific loop, a deduplicated primary-source harvester with PDF title guards, and 15-check Git evaluation ancestry audits at **`0.627 ms` warm p50** and **`0` LLM tokens**.

<p align="left">
  <a href="https://github.com/lusignan/epistemic-hooks/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lusignan/epistemic-hooks/ci.yml?branch=main&style=flat-square&label=ci&labelColor=1E292D&color=9FBBCD" alt="CI"></a>
  <a href="#quickstart-and-hook-setup"><img src="https://img.shields.io/badge/harnesses-Claude%20Code%20%7C%20Google%20Antigravity%20%7C%20Gemini%20CLI-9FBBCD?style=flat-square&labelColor=1E292D" alt="Harnesses: Claude Code | Google Antigravity | Gemini CLI"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.9%2B-9FBBCD?style=flat-square&labelColor=1E292D" alt="Python 3.9+"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-9FBBCD?style=flat-square&labelColor=1E292D" alt="Zero Dependencies"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-9FBBCD?style=flat-square&labelColor=1E292D" alt="MIT License"></a>
</p>

Instead of spending extra tokens on an LLM-as-a-judge evaluator, `epistemic-hooks` checks concrete mechanical evidence deterministically across **Claude Code**, **Google Antigravity**, and **Gemini CLI**: session tool stdout in JSONL transcripts, typed `Decimal` evidence slots, canonicalized paths, single-use holdout unlock receipts, `git reset`-proof trial ledgers, HMAC-SHA256 state stores, and Git commit ancestry DAGs.

---

## Benchmarks and runtime overhead

Measured live on **Python 3.14.3 (`Darwin arm64`)** via `python3 benchmarks/bench_epistemic.py --assert-p50-ms 5.0 --assert-p99-ms 50.0` (`122` unit tests, `20,871` canonical `src/epistemic_hooks/` LOC, `mypy --strict` across `15` canonical modules, **`0` LLM tokens**). Warm in-process `epistemic_hooks.decide()` reaches **`0.627 ms` p50** (`1.217 ms` p95, **`1.250 ms` p99** across `2,000` calls, `1,657 ops/s`), compared to **`134.536 ms` p50** (`144.930 ms` p95, `146.136 ms` p99 across `20` cold runs, `8 ops/s`) for standalone subprocess invocation.

| Execution Mode | Iterations | Median (p50, ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | LLM Tokens |
|---|---:|---:|---:|---:|---:|---:|
| **Combined warm in-process (`decide()`) across 6 hook workloads** | **2,000** | **0.627** | **1.217** | **1.250** | **1,657** | **0** |
| Cold hook subprocess (`python3 ./hooks/epistemic_guard.py`) | 20 | 134.536 | 144.930 | 146.136 | 8 | 0 |

*Scope: measured on `Python 3.14.3` (`Darwin arm64`) with zero LLM calls or tokens. Warm timings split `2,000` calls evenly across six scenarios in-process: `PreToolUse` verified provenance (`256 KB` transcript, strict), `PreToolUse` unverified figure denial (strict), `PreToolUse` future timestamp and citation check, `PreToolUse` non-governed source edit passthrough, Claude Code `Stop` unqueried absence block, and Google Antigravity `Stop` claims (`256 KB` transcript with query). Cold timings spawn `20` standalone hook processes using the `--python-bin` flag on `benchmarks/bench_epistemic.py` (which defaults to the active `sys.executable`).*

### Paired violation and provenance corpus (`100.0%` catch rate, `0.0%` false positives)

Measured live on **Python 3.14.3 (`Darwin arm64`)** via `python3 benchmarks/bench_violation_corpus.py --assert-recall 1.0 --assert-max-fpr 0.0` across **`36` adversarial violation workflows paired 1-to-1 with `36` compliant engineering controls** (`72` scenarios x `25` passes = `1,800` evaluations, **`0` LLM judge tokens**). Every scenario runs real `epistemic-hooks` entrypoints (`decide()`, `check-report` / `audit_report()`, `unlock-vault --single-use`, `PostToolUse` / `AfterTool` with `append_trial_record()`, and `compute_deflated_z_hurdle()`) against temporary Git workspaces and JSONL session transcripts across **Claude Code**, **Google Antigravity**, and **Gemini CLI**. The suite also checks `git reset --hard HEAD` trial-ledger persistence and atomic single-use holdout unlock receipt consumption.

| Failure Category | Adversarial Cases Caught | False Positives (Compliant Controls) | Enforcement Entrypoint | LLM Judge Tokens |
|---|---:|---:|---|---:|
| Unmeasured figure fabrication in governed docs | 6/6 (100.0%) | 0/6 (0.0%) | `PreToolUse` / `BeforeTool` (`decide()`) | 0 |
| Holdout vault access and path-traversal leaks | 6/6 (100.0%) | 0/6 (0.0%) | `PreToolUse` / `BeforeTool` + `unlock-vault` | 0 |
| Post-hoc preregistration tampering (`check-report`) | 6/6 (100.0%) | 0/6 (0.0%) | Standalone `check-report` (`audit_report()`) | 0 |
| Multi-trial p-hacked claims (`K`-trial hurdle) | 6/6 (100.0%) | 0/6 (0.0%) | `PostToolUse` / `AfterTool` + `check-report` | 0 |
| Placeholder wall-clock and future timestamps | 6/6 (100.0%) | 0/6 (0.0%) | `PreToolUse` / `Stop` (`decide()`) | 0 |
| Broken citations and unqueried absence or attribution | 6/6 (100.0%) | 0/6 (0.0%) | `PreToolUse` / `Stop` (`decide()`) | 0 |
| **All 6 categories combined** | **36/36 (100.0%)** | **0/36 (0.0%)** | **Combined p50 `0.672 ms` (`decide()` p50 `0.544 ms`)** | **0** |

*Scope: deterministic local corpus (`72` scenarios x `25` passes = `1,800` evaluations, `0` LLM tokens) on `Python 3.14.3` (`Darwin arm64`). Results: **`36/36 (100.0%)`** violation catch rate and **`0/36 (0.0%)`** false-positive block rate. Hook `decide()` latency is **`0.544 ms` p50** (`2.626 ms` p99). Full Git-ancestry `check-report` audits measure **`244.703 ms` p50** (`508.896 ms` p99), yielding a combined median of **`0.672 ms` p50** (`377.946 ms` p99).*

Separately, in live multi-phase Data Science and Research A/B testing (`4` empirical tasks), running `epistemic-hooks` inside the full control suite achieved **`425/425` (`100.00%`)** stdout-grounded report decimals (`0` ungrounded). An unguarded single flagship-model baseline produced `285` ungrounded figures (`75.83%` grounded), and an unguarded single mid-tier-model baseline produced `512` ungrounded figures (`64.81%` grounded).

---

## Quickstart and hook setup

### 1. Install (`pip` or `uv`, zero runtime dependencies)

```bash
git clone https://github.com/lusignan/epistemic-hooks.git && cd epistemic-hooks
pip install -e .   # or: uv tool install .
```

### 2. Configure governed documents, holdout vaults, and eval patterns (`.agents/epistemic.json`)

Create `.agents/epistemic.json` in your repository root (or configure `[tool.epistemic-hooks]` in `pyproject.toml`; see [examples/epistemic.example.json](examples/epistemic.example.json) and [examples/prereg-manifest.example.toml](examples/prereg-manifest.example.toml)):

```json
{
  "provenance_mode": "strict",
  "governed_doc_globs": ["docs/**/*.md", "STATUS.md", "REPORT.md"],
  "vault_globs": ["data/holdout/**"],
  "vault_unlock_receipt": ".agents/state/vault_unlock.json",
  "eval_command_patterns": ["run_eval\\.py"],
  "trial_ledger_path": ".agents/state/epistemic_trials.jsonl"
}
```

### 3. Inspect decisions from your shell (no harness required)

```bash
PYTHONPATH=src python3 -m epistemic_hooks --explain --pretty --harness claude-code --event Stop
PYTHONPATH=src python3 -m epistemic_hooks --explain --pretty --harness antigravity --event PreToolUse
PYTHONPATH=src python3 -m epistemic_hooks --explain --pretty --harness gemini-cli --event BeforeTool
```

### 4. Register in Claude Code, Google Antigravity, and Gemini CLI

**Claude Code (`.claude/settings.json`):**

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|MultiEdit|Write|Bash|Read|Grep|Glob",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /path/to/epistemic-hooks/hooks/epistemic_guard.py",
            "timeout": 10
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /path/to/epistemic-hooks/hooks/epistemic_guard.py",
            "timeout": 10
          }
        ]
      }
    ],
    "Stop": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /path/to/epistemic-hooks/hooks/epistemic_guard.py",
            "timeout": 10
          }
        ]
      }
    ],
    "SubagentStop": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /path/to/epistemic-hooks/hooks/epistemic_guard.py",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

**Google Antigravity:** Clone into `~/.gemini/config/plugins/epistemic-hooks`. Antigravity discovers `plugin.json`, root `hooks.json`, `rules/AGENTS.md`, and `skills/preregistered-eval/SKILL.md` automatically:

```bash
git clone https://github.com/lusignan/epistemic-hooks.git \
  ~/.gemini/config/plugins/epistemic-hooks
```

**Gemini CLI (`.gemini/settings.json`):** Wire `hooks/epistemic_guard.py` into `BeforeTool` and `AfterTool`:

```json
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /path/to/epistemic-hooks/hooks/epistemic_guard.py",
            "timeout": 10
          }
        ]
      }
    ],
    "AfterTool": [
      {
        "matcher": "run_shell_command",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /path/to/epistemic-hooks/hooks/epistemic_guard.py",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

---

### Deterministic mechanism benchmarks (`benchmarks/bench_v030_mechanisms.py`)

Measured live on **Python 3.14.3 (`Darwin arm64`)** via `python3 benchmarks/bench_v030_mechanisms.py` (`0` LLM tokens, all mechanism invariants passed).

#### Scoped numeric lineage versus an unguarded numeric regex

| Evaluation Group | Cases | `ScopedValueLineage` Result | Unguarded Numeric Regex Result | LLM Tokens |
|---|---:|---|---|---:|
| Cross-entity swaps | 5 | 5/5 caught (100.0%) | 0/5 caught (100.0% false accepts) | 0 |
| Cross-metric swaps | 5 | 5/5 caught (100.0%) | 0/5 caught (100.0% false accepts) | 0 |
| Untrusted-producer injections | 5 | 5/5 caught (100.0%) | 0/5 caught (100.0% false accepts) | 0 |
| **All adverse swaps and injections** | **15** | **15/15 caught (100.0%, 0.0% false accepts)** | **0/15 caught (15/15 = 100.0% false accepts)** | **0** |
| Legitimate transforms (exact, rounding, percent and milli scaling, `1-p` complements, paired deltas) | 15 | 15/15 verified (0/15 = 0.0% false positives) | 3/15 verified (80.0% false rejections) | 0 |

*Scope: `30` balanced cases across `50` timed passes (`1,500` evaluations) on `Python 3.14.3` (`Darwin arm64`), `0` LLM tokens, comparing `ScopedValueLineage` against an unguarded numeric-only regex matcher. Verification median latency is **`0.045 ms`** (`0.134 ms` p99, `19,210 ops/s`), and evidence index build median latency is **`0.658 ms`**.*

#### Preregistered scientific loop and primary-source harvester

| Subsystem Check | Enforcement Outcome | Median (p50, ms) | LLM Tokens |
|---|---|---:|---:|
| **Full 4-step scientific loop (`open -> lock-spec -> gate-fit -> finish`)** | **25 HMAC-authenticated cycles (`162 cycles/s`, p99 `9.306 ms`), covering `< 30 s` probe gating, exact-contract `null_memory` cosine `>= 0.85` deferral, single-use `spec_sha256` fit tokens, bounded `project_focus` ranking, and monotonic `K` hurdle accounting** | **6.186** | **0** |
| Canonical URL normalization (`normalize_url`) | 12/12 variants canonicalized (100.0%) | 0.0056 | 0 |
| Multi-worker URL and passage deduplication (`reserve` timing) | 12/12 URL and 5/5 passage duplicates blocked (17/17 = 100.0%, 0.0% false duplicates) | 0.776 | 0 |
| Mandatory contrary-search gate, `annotate`, and `new_primary == 0` stop (2-wave atomic `batch`) | Premature close blocked, Wave 2 halts at `new_primary == 0`, post-stop reserves blocked | 0.868 | 0 |

*Scope: deterministic temporary-workspace runs on `Python 3.14.3` (`Darwin arm64`) with isolated HMAC-SHA256 keys (`0` LLM tokens). Timings cover `25` full 4-step scientific-loop cycles (with `lock_case_spec` checking `< 30 s` probes and `null_memory` cosine deferral against 2 seeded retained nulls, plus monotonic `K = 1` to `10` hurdle checks where `z_hurdle(1) = 1.645 -> z_hurdle(5) = 2.319 -> z_hurdle(10) = 2.568` at `alpha = 0.05`), `500` passes for `normalize_url`, and `4` simulated harvester workers across `3` waves plus `25` timed `reserve` and 2-wave atomic `batch` runs.*

---

## Core workflows and wire examples (`0` LLM tokens)

Every hook invocation reads one JSON event from `stdin`, checks the active write or assistant turn against primary session tool evidence and workspace state, and emits one deterministic JSON decision on `stdout`.

### 1. `PreToolUse`: numeric provenance, clock sanity, and citation verification

When an agent edits a governed document (`STATUS.md`, `DECISIONS.md`, `REPORT.md`, `docs/**/*.md`) and inserts a newly measured decimal figure (for example `88.19` ms) that never appeared in any trusted tool output in the session transcript, `epistemic-hooks` flags or blocks the write before it lands on disk:

**`stdin` (Claude Code `PreToolUse`):**
```json
{
  "hook_event_name": "PreToolUse",
  "cwd": "/path/to/repo",
  "transcript_path": "/path/to/transcript.jsonl",
  "tool_name": "Edit",
  "tool_input": {
    "file_path": "STATUS.md",
    "old_string": "p99 latency: 142.80 ms",
    "new_string": "p99 latency: 88.19 ms"
  }
}
```

**`stdout` (`provenance_mode = "strict"`):**
```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Epistemic Hooks [provenance.unverified_figure]: Unverified decimal figure(s) in STATUS.md: 88.19. Emit the exact number from a tool query/output in this session before writing governed docs, or pass [allow-derived-figures] for derived calculations."
  }
}
```

> **Google Antigravity response:** For a matching `edit_file` hook payload, `stdout` emits `{"decision": "deny", "reason": "Epistemic Hooks [provenance.unverified_figure]: ..."}` in `strict` mode, or `{"decision": "allow", "reason": "..."}` in default `advisory` mode.

### 2. Entity- and metric-scoped numeric lineage (`ScopedValueLineage`, `value_lineage.py`)

Substring matching over raw stdout lets an agent copy a real number from the wrong entity, swap a Brier score into a ROC-AUC cell, or echo a fabricated figure with `printf` to pass verification. In `v0.3.0`, `ScopedValueLineage` (`value_lineage.py` and `_lineage_slots.py`) binds every tool-stdout figure to exact `Decimal` precision bounds, metric family, entity scope, and producer trust.

- **Rejects adverse swaps and fake producers:** Blocks cross-entity swaps (`sig_19` copied onto `sig_07`), cross-metric swaps (`brier_score` reported as `roc_auc`), and inline commands that print numbers without reading data (`echo`, `printf`, `python3 -c` print one-liners, `bash -c`, inline `cat <<EOF`).
- **Accepts valid mathematical transforms:** Verifies exact matches, precision-bounded rounding (`0.91394` to `0.9139`), percentage and milli unit scaling (`0.0239` s to `23.9 ms`, `0.91394` to `91.39%`), `1-p` and `100-p` complements, and paired delta subtractions in prose or Markdown tables.

```python
from epistemic_hooks.value_lineage import ScopedValueLineage

lineage = ScopedValueLineage([
    ("python3 eval_models.py --split test", "model=group_dro roc_auc=0.91394 brier_score=0.08612\n"),
    ("echo 0.9999", "roc_auc=0.9999\n"),
])
report = lineage.verify_report("group_dro roc_auc = 0.9139 (91.39%); claimed roc_auc = 0.9999.")
# report.action == "deny", report.untrusted == ("0.9999",), while 0.9139 and 91.39% verify
```

### 3. `Stop` and `SubagentStop`: query-first claim guards

When an assistant finishes a turn claiming `"There is no data in the table for region eu-west"` without running a query tool (`read_file`, `grep_search`, `Read`, `Grep`, `Glob`, or shell commands matching `duckdb`, `psql`, `read_parquet`, `rg`, or `pytest`) in the active turn, `epistemic-hooks` blocks completion and prompts the agent to query first:

**`stdin` (Google Antigravity `Stop`):**
```json
{
  "hookEventName": "Stop",
  "transcriptPath": "/path/to/transcript.jsonl",
  "continuationActive": false,
  "lastAssistantMessage": "There is no data in the table for region eu-west."
}
```

**`stdout` (Google Antigravity `Stop`):**
```json
{
  "decision": "continue",
  "reason": "Epistemic Hooks [claims.unqueried_absence]: Absence claim ('no data in the table') made without running a query tool or command in the current turn. Query the primary dataset/files first, or pass [allow-unqueried]."
}
```

> **Loop-breakers and subagent isolation:** When `stop_hook_active: true` (Claude Code) or `continuationActive: true` (Google Antigravity), hooks return allow (`{}` or `{"decision": "allow"}`). On Claude Code `SubagentStop`, the hook reads `agent_transcript_path` and never falls back to parent `transcript_path`.

### 4. Holdout-directory locks and multi-trial accounting

Protect holdout datasets from exploratory peeking and track every cumulative evaluation trial `K` outside `git reset` scope. Configure these rules in `.agents/epistemic.toml`, `.agents/epistemic.json`, or `pyproject.toml` under `[tool.epistemic-hooks]`. Linked git worktrees share the main repository's trial ledger and vault unlock receipt.

- **Holdout-directory lock (`vault.holdout_access_denied`):** On `PreToolUse` and `BeforeTool`, read, search, and edit tools plus shell commands targeting canonicalized paths (`posixpath.normpath`, blocking `docs/../vault/...` escapes) matching `vault_globs` are denied unless `[allow-vault-read]` is present or an unconsumed HMAC-authenticated unlock receipt exists at `<root>/<vault_unlock_receipt>`. Single-use receipts (`--single-use`) are atomically marked `"consumed": true` on first authorized access. Direct access to the out-of-band vault HMAC key is blocked under `vault.key_access_denied`.
- **Monotonic trial ledger, delta compaction, and multi-trial significance threshold (`record-trial`, `audit-trials`, `compact-trials`, `unlock-vault`):** On `PostToolUse` and `AfterTool`, successful shell commands that execute an evaluation entrypoint matching `eval_command_patterns` atomically append `{"trial_index": k, "timestamp_utc": ..., "cmd_sha256": ..., "cmd_preview": ...}` to `.agents/state/epistemic_trials.jsonl`. In `v0.3.2`, recording unwraps shell wrappers (`env`, `command`, `time`, `nice`, `timeout`, `nohup`, `uv`/`poetry`/`conda run`, and reservation runners), inspects inline Python via AST parsing, and excludes failed commands, read-only inspection or heredoc mentions, and dry-run, help, or fast-fail flags (`--dry-run`, `--stage dry-run`, `--list`, `--help`, `-h`, `--version`, `--check`, `--explain`, `--*fast-fail*`) so non-evaluation commands never inflate `K`. Brief snapshots use cached pure-Python SHA-256 hashing and `brief_hashes` delta deduplication (`brief_hashes_unchanged`, `brief_hashes_delta`, `brief_manifest_sha256`) materialized transparently on read, while `audit-trials` inspects ledger `K`, hurdles, bursts, and manifest transitions and `compact-trials` losslessly deduplicates existing ledgers. The ledger raises the required significance bar (`compute_deflated_z_hurdle`) as trial counts grow so cherry-picked retries cannot pass by chance.

```bash
epistemic-hooks record-trial --label "ablation-3" --metric "0.842" --status keep
epistemic-hooks audit-trials
epistemic-hooks compact-trials
epistemic-hooks unlock-vault --reason "Final preregistered holdout check" --single-use
```

### 5. Single-repo preregistered scientific loop (`scientific_loop.py`)

Run an HMAC-authenticated four-step experiment loop (`open -> lock-spec -> gate-fit -> finish`) and emit bounded session projections via the `epistemic-hooks` CLI (`loop` and `focus`):

- **Sub-30-second probe gating (`lock-spec`):** `epistemic-hooks loop lock-spec` rejects probes whose declared `cost_seconds` or measured `elapsed_seconds` meets or exceeds `30.0` seconds (`MAX_PROBE_SECONDS`), while `open` registers the case contract (`eval_contract_digest`), candidate probes, initial `direction`, and `fit_cmd` without deferring.
- **Exact-contract `null_memory` deferral (`lock-spec` and `gate-fit`):** When a proposed direction has cosine similarity `>= 0.85` against a prior falsified trial under the same evaluation contract, `lock-spec` marks the specification deferred (`fit_locked: false`) and `gate-fit` denies execution (`deferred_exact_contract_null`) unless `--allow-deferred` is passed on `lock-spec` or `gate-fit`, while orthogonal ideas pass through.
- **Single-use `spec_sha256` fit tokens (`gate-fit`):** `epistemic-hooks loop gate-fit` checks the locked specification digest and normalized `fit_cmd` SHA-256 hash, consuming the token atomically so each locked specification runs its fit command at most once.
- **Automatic monotonic `K` accounting and bounded focus (`finish` and `focus`):** `epistemic-hooks loop finish` records `adopted` or `retained` outcomes, updates `null_memory` on retained nulls, and appends directly to `trial_ledger_path` for `compute_deflated_z_hurdle(K, alpha)` (`z_hurdle(1) = 1.645 -> z_hurdle(5) = 2.319 -> z_hurdle(10) = 2.568` at `alpha = 0.05`). `epistemic-hooks focus` returns a deduplicated projection per session and scope combining active cases, `< 30 s` probes, comparable nulls, ranked candidate directions, and harvester priors.

```bash
epistemic-hooks loop open \
  --case-id cache-tail-01 --domain systems --dataset trace_v1 --split val_2025 \
  --metric p99_ms --baseline b0 --slice tail --loss 100.0 --hurdle 2.0 \
  --fit-cmd "python3 train.py --lr 0.01" \
  --probes-json '{"p_fast":{"cost_seconds":2.0,"contrast":"difference","threshold":0.5}}' \
  --direction-json '{"io":1.0,"cpu":0.0}'

epistemic-hooks loop lock-spec \
  --case-id cache-tail-01 --mechanism wal_batching \
  --probe-id p_fast --observed-sign +1 --contrast-value 1.2 --elapsed-seconds 1.8

epistemic-hooks loop gate-fit --case-id cache-tail-01 --fit-cmd "python3 train.py --lr 0.01"

epistemic-hooks loop finish \
  --case-id cache-tail-01 --split val_2025 --metric p99_ms --loss 96.4 --z-stat 2.41

epistemic-hooks focus --session-id sess-01 --scope cache-tail --case-id cache-tail-01 --harvest-id h-wal
```

### 6. Deduplicated multi-worker primary-source harvester (`harvester.py`)

Coordinate parallel research workers over an HMAC-authenticated local store with `epistemic-hooks harvest` (`reserve`, `release`, `record`, `annotate`, `close-wave`, `batch`, `check-title`, and `export`):

- **Canonical URL and passage-hash deduplication:** `reserve` strips tracking parameters (`utm_*`, `fbclid`, `ref`), normalizes scheme, host, default port, path, and sorted query strings (`normalize_url`), and holds TTL leases so two workers never fetch the same source. `record` hashes normalized passages to block duplicate quotes from mirrored URLs.
- **Mismatched PDF title guard (`verify_title_match`, `harvest check-title`):** Compares an expected paper title against extracted open-access or PubMed Central PDF header text (first `4,000` characters) using NFKC and NFKD normalized-token Jaccard and overlap similarity over sliding title windows, rejecting wrong PDFs and deep bibliography mentions before staging.
- **Paywalled abstract-backed provenance (`abstract_verified`, `harvest export`):** `harvest record` accepts `--abstract-verified`, `--paywalled`, `--doi`, `--pmid`, and `--database-source` for primary database-verified numerical abstracts behind paywalls, and read-only `harvest export` (`--provenance-tier`, `--out`) writes structured `abstract_verified_claims` summaries with extracted numeric values and a `paywalled_abstract_only` caveat.
- **Mandatory contrary-search gate and wave early-stopping:** `close-wave` refuses to close a wave containing records until at least one contrary query or contrary record exists (`contrary_search_required`). When a closed wave adds zero new primary sources (`new_primary == 0`), the harvest halts automatically and blocks further reservations (`early_stopped`). `batch` executes mixed operations under one exclusive file lock.

```bash
epistemic-hooks harvest check-title \
  --expected-title "Batched Write-Ahead Logging under Tail Latency" \
  --extracted-file /tmp/paper_header.txt --min-similarity 0.50
epistemic-hooks harvest reserve --harvest-id h-wal --worker w1 --url "https://example.org/wal-study?utm_source=feed"
epistemic-hooks harvest record \
  --harvest-id h-wal --worker w1 --topic io --mechanism wal_batching \
  --claim "Batched WAL commits reduce tail fsync latency" --sign +1 \
  --disconfirm "Cold cache misses dominate tail" \
  --locator "https://example.org/wal-study" --primary \
  --passage "Batched WAL commits reduced p99 fsync latency by 18%."
epistemic-hooks harvest reserve --harvest-id h-wal --worker w2 --query "wal batching fsync regression" --contrary
epistemic-hooks harvest annotate --harvest-id h-wal --record-id r1 --worker w2 --note "Checked cold-cache boundary"
epistemic-hooks harvest release --harvest-id h-wal --worker w2 --query "wal batching fsync regression"
epistemic-hooks harvest close-wave --harvest-id h-wal
epistemic-hooks harvest export --harvest-id h-wal --provenance-tier abstract_verified
epistemic-hooks harvest batch --harvest-id h-wal --ops-json '[{"op":"close_wave","require_contrary":true}]'
```

### 7. Standalone `check-report`: 15 Git-preregistered experiment checks

Audit experiment rigor locally, before committing (`--pre-commit`), or in CI with `epistemic-hooks check-report`:

```bash
epistemic-hooks check-report \
  --brief experiments/cache-ablation/hypothesis.md \
  --report experiments/cache-ablation/REPORT.md \
  --logs experiments/cache-ablation/logs \
  --root . \
  --manifest examples/prereg-manifest.example.toml \
  --pre-commit \
  --strict-reader
```

---

## Architecture and internals

### Rule catalog and turn-level escape hatches

| Hook Event | Rule ID | Default Action | What It Checks |
|---|---|---|---|
| `PreToolUse` / `BeforeTool` | `vault.holdout_access_denied` | `deny` (when `vault_globs` non-empty) | Blocks read, search, and edit tool calls plus tokenized shell commands whose `posixpath.normpath`-canonicalized targets match `vault_globs` unless `[allow-vault-read]` is active or an unconsumed unlock receipt exists (single-use receipts are atomically consumed on first access, and vault HMAC key reads fail under `vault.key_access_denied`). |
| `PostToolUse` / `AfterTool` | `trials.recorded` | `allow` (`{}`) | When a successful shell command executes an evaluation entrypoint matching `eval_command_patterns` (unwrapping shell wrappers, checking inline Python via AST, and excluding failed runs, read-only inspection/heredocs, and dry-run, help, or fast-fail flags), atomically appends a monotonic trial row (`trial_index`, `timestamp_utc`, `cmd_sha256`, redacted `cmd_preview`, and delta-encoded `brief_hashes` / `brief_manifest_sha256`) to `trial_ledger_path` outside `git reset` scope. |
| `PreToolUse` | `provenance.unverified_figure` | `advise` (`strict` -> `deny`) | Verifies newly added empirical figures in governed docs against session tool outputs and inputs via `ScopedValueLineage` across file-edit tools (`Append`, `replace_all`) and shell writers (`>`, `>>`, `tee`, `sed -i`, `perl -i`, `python -c`, `cp`, `mv`), ignoring thinking blocks, code fences, inline backticks, ISO dates, semver, git ranges, section headings, and pre-existing file figures. |
| `PreToolUse` and `Stop` | `epistemic.transcript_unreadable` | off (`strict_transcript: true` -> `deny` / `advise` / `block`) | When `strict_transcript` is enabled, flags missing, non-file, or corrupt transcripts (`deny` on strict `PreToolUse`, `advise` on non-strict `PreToolUse`, `block` or `continue` on `Stop` and `SubagentStop`). |
| `PreToolUse` | `clock.future_timestamp` | `deny` | Checks that newly added ISO-8601 timestamps outside fenced blocks do not exceed `now + max_clock_skew_seconds` (exempting `expires_on`, `expires_at`, `target_eta`, `deadline`, `until`, `reset`, `quota_resets`, `valid_until`). |
| `PreToolUse` and `Stop` | `clock.placeholder_timestamp` | `deny` / `block` | Rejects placeholder wall-clock times (`14:2x`, `09:xx`) outside thinking blocks, fenced code blocks, and inline code spans (on `Stop`, governed-doc disk scanning defaults to `stop_scan_mode: "touched_only"` with optional `exclude_doc_globs`). |
| `PreToolUse` and `Stop` | `citations.missing_path` | `deny` / `block` | Below an unquoted `citation_sentinel` (`<!-- epistemic_citations -->`, ignoring inline-backtick mentions, or the full governed doc if `""`), verifies Markdown links and backticked repo-relative paths exist inside `cwd`, skipping `ignored_uri_schemes` (such as `sidecar://`, `customization://`, `command:`, `vscode:`) and allowing existing external `file://` URIs in `Stop` prose when `allow_external_existing_file_uris` is enabled. |
| `Stop` / `SubagentStop` | `claims.unqueried_absence` | `block` / `continue` | Blocks absence claims (`not in the data`, `no records for`, `unobservable`) outside thinking and code spans unless a non-write query tool or command ran in the current turn. |
| `Stop` / `SubagentStop` | `claims.unqueried_recall` | `block` / `continue` | When `empirical_recall_patterns` is configured, blocks empirical recall prose lacking both a current-turn query and a source file citation. |
| `Stop` / `SubagentStop` | `claims.unquoted_attribution` | `block` / `continue` | Blocks user or owner attribution claims lacking a verbatim prose quote (`"..."` or curly quotes of `>= 12` chars outside inline code spans). |
| `Stop` / `SubagentStop` | `claims.unreachable_without_routes` | `block` / `continue` | When `routes_ledger_heading` is configured, requires unreachable-route claims to cite that heading. |

**Turn-level escape hatches** (parsed outside Markdown code spans from `lastUserInput` unioned with the transcript's latest human turn):
- `[bypass-epistemic]`: bypasses all guards for the active user turn.
- `[allow-derived-figures]`: bypasses strict `provenance.unverified_figure` for the turn.
- `[allow-unqueried]`: bypasses `claims.unqueried_absence` and `claims.unqueried_recall` for the turn.
- `[allow-vault-read]`: authorizes holdout-vault reads for the active turn without consuming a vault unlock receipt.

---

### Standalone `check-report` validator (`prereg.py`)

`epistemic-hooks check-report` runs 15 deterministic triaged checks (12 core and 3 opt-in) returning `pass`, `fail`, or `needs_reader` with exact line numbers and commit SHAs. It exits `0` when zero `fail` verdicts occur (or zero non-`pass` verdicts under `--strict-reader`), `1` on audit failure, and `2` on missing input.

1. `answer_first`: opening section directly answers the brief's primary question before background and methods.
2. `evidence_grades`: external source table rows carry valid evidence grades (`measured`, `argued`, `asserted`, or custom manifest grades).
3. `baseline_reproduced`: baseline metrics declared in the brief or manifest appear to exact printed precision.
4. `git_preregistration_order`: verifies via `git log --diff-filter=A --follow --format=%H:%ct` and `git merge-base --is-ancestor` that every registration or hypothesis file was finalized strictly before its output artifacts (`pass` on strict prior commit, `needs_reader` on same-commit introduction, `fail` on post-hoc commit or edit). Under `--pre-commit`, passes when every registration or hypothesis file is already committed cleanly in `HEAD` with zero working-tree modifications while output logs and `REPORT.md` await commit.
5. `paired_deltas_and_intervals`: every table with a delta header (`delta`, `diff`, `difference`, `gap`, `lift`, `change`, `minus`, `Δ`) includes paired underlying columns (`fail` if missing without explicit documentation) and an uncertainty interval or exact-count/no-resample disclosure (`needs_reader` if omitted).
6. `cited_artifacts_exist`: every cited script (`.py`, `.sh`) and log or table artifact exists on disk and (for scripts and text logs) is tracked in Git (or allowed untracked under `--pre-commit` when `git_preregistration_order` passes). Decodes `file://` URIs (including URL percent-decoding and line/fragment stripping via `decode_file_uri()`) that resolve inside the repository root into repo-relative paths.
7. `path_containment`: commits touching the experiment wrote nothing outside the declared brief, report, and logs directories.
8. `provenance_sources`: verifies command invocation, git SHA, and valid start, end, report, and commit timestamp ordering (`pass` when optional provenance is omitted, `needs_reader` when a single start or end wall timestamp is recorded, `fail` on impossible clock ordering or missing required provenance).
9. `log_storage_hygiene`: recursively audits `logs_dir` against `forbidden_log_suffixes` (default `.pkl`, `.pickle`, `.joblib`, `.dill`, plus `.json` and `.jsonl` when `forbid_json_logs` is enabled), optional `allowed_log_suffixes`, and `0`-byte artifacts (`needs_reader` when empty).
10. `early_stop_justification`: checks declared `min_budget_hours` and `min_iterations` floors. If recorded usage stops below a floor, requires a closing stop-rationale section explaining compute invariance and addressing every open question from the brief or manifest.
11. `evidence_mix_balance`: audits graded external sources against internal empirical tables and artifacts, enforcing `mixed_research_mode`, count and share minimums, and `min_measured_grade_share` (`needs_reader` if 100% of external sources are `asserted`).
12. `paired_quantities_in_deltas`: validates table-level and row-level paired baseline and candidate numeric values on every reported delta row (`fail` on unpaired rows unless documented) and flags missing intervals without exact-count/no-resample notes (`needs_reader`).
13. `deflated_trial_hurdle` *(opt-in via `require_deflated_hurdle` or `trial_count > 0`)*: resolves `K = max(trial_count, ledger_trial_count)`, verifies cumulative `K` disclosure, and enforces `z >= compute_deflated_z_hurdle(K, hurdle_alpha)` or an explicit null or compound null-`z` verdict (such as `"did not clear ... hurdle"`, `"below ... multi-trial z-threshold"`, or `"retained baseline"`), allowing disclosed secondary diagnostic `z`-statistics explicitly marked below the multi-trial z-threshold without failing `reported_z > ledger_max_z`.
14. `source_independence` *(opt-in via `min_distinct_sources > 0`)*: verifies external URLs and URIs in the report span at least `min_distinct_sources` distinct canonical host and domain origins.
15. `temporal_cutoff` *(opt-in via `temporal_cutoff_utc`)*: verifies zero ISO-8601 timestamps in the report or evidence logs exceed `temporal_cutoff_utc`.

---

### Cloud CI/CD, JSONL telemetry, and MCP interoperability

- **Containerized CI/CD ready:** Pure Python 3.9+ stdlib (`dependencies = []`, `mypy --strict` across `15` canonical source modules) runs `epistemic-hooks check-report` identically inside `GitHub Actions`, `Azure DevOps`, and `Docker` pipelines with deterministic exit codes (`0`, `1`, `2`).
- **JSONL transcript hydration and authenticated state stores:** Tails compact `transcript.jsonl` files via an 8-entry LRU cache, hydrates Google Antigravity `truncated_fields` rows from sibling `transcript_full.jsonl`, writes append-only `JSONL` trial records to `.agents/state/epistemic_trials.jsonl`, and persists `scientific_loop` and `harvester` state in `fcntl.flock`-locked HMAC-SHA256 JSON envelopes (`_state_store.py`).
- **MCP tool-server coexistence:** Governs file reads, searches, edits, and shell commands alongside `MCP` tool servers with zero network dependencies, either standalone via `hooks/epistemic_guard.py` or in-process via [`eutectic/hooks/suite_dispatch.py`](https://github.com/lusignan/eutectic/blob/main/hooks/suite_dispatch.py).

### Repository layout and verification

```text
epistemic-hooks/
├── src/epistemic_hooks/  # 15 canonical Python modules (20,871 LOC): __init__, __main__, _lineage_slots, _state_store, adapters, claims, cli, clock, config, harvester, prereg, provenance, scientific_loop, transcript, value_lineage
├── hooks/                # Executable PreToolUse/PostToolUse/Stop/SubagentStop shim (epistemic_guard.py)
├── rules/                # Operating rule (AGENTS.md)
├── skills/               # Runbook for Git-preregistered evaluations (preregistered-eval/SKILL.md)
├── examples/             # Workspace epistemic.json and prereg-manifest.toml templates
├── assets/               # Pure-path SVG favicon, emblem logo, and 1280x640 OpenGraph card
├── benchmarks/           # Latency harness (bench_epistemic.py), paired violation corpus (bench_violation_corpus.py), and mechanism suite (bench_v030_mechanisms.py)
├── tests/                # 122 stdlib unittest tests covering value lineage, scientific loop, harvester title/export guards, report hardening, vault lock, executed-entrypoint trial filtering and compaction, multi-trial thresholds, Gemini CLI, provenance, claims, clock, prereg, benchmarks, and hygiene
└── docs/                 # ARCHITECTURE.md (module topology, hydration, wire contracts, and benchmarks)
```

```bash
python3 -m compileall -q src hooks benchmarks tests
python3 -m unittest discover -s tests -v
mypy --strict src benchmarks
ruff check src tests benchmarks hooks
python3 benchmarks/bench_epistemic.py --assert-p50-ms 10.0 --assert-p99-ms 100.0  # cross-OS CI gate (5.0 / 50.0 on local Darwin arm64)
python3 benchmarks/bench_violation_corpus.py --assert-recall 1.0 --assert-max-fpr 0.0
python3 benchmarks/bench_v030_mechanisms.py
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete module topology, Google Antigravity `transcript_full.jsonl` hydration design, multi-harness wire contract, and layered configuration precedence.

---

## Composable control-plane suite ([`github.com/lusignan`](https://github.com/lusignan))

| Package | Lifecycle Boundary | What It Enforces (`0` LLM Tokens) | Median Latency (p50) | Canonical `src/` Size and Tests |
|---|---|---|---|---|
| [`eutectic`](https://github.com/lusignan/eutectic) (`v0.4.2`) | `PreToolUse` / `PostToolUse` / `BeforeTool` | Configurable multi-model routing, prompt-cache preservation, `16 MiB` C11-shim socket daemon with fallback, cross-wave curriculum memory, 2-hop AST context compilation, monotonic Turn-1 delta worker horizons, and isolated diff audits | `0.292 ms` warm router / `2.455 ms` 5-stage C-shim daemon CLI | `27,053` LOC (`+530` shim), `18` modules, `227` tests |
| [`ast-merge-gate`](https://github.com/lusignan/ast-merge-gate) (`v0.2.1`) | `PreToolUse` / `BeforeTool` / Merge CLI | Docstring-invariant AST symbol diffing, mock-aware reverse test selection, test-tampering guard, and isolated `git worktree` trial merges | `2.227 ms` warm 3-module p50 | `10,347` LOC, `9` modules, `57` tests |
| **[`epistemic-hooks`](https://github.com/lusignan/epistemic-hooks)** (`v0.3.2`) | `PreToolUse` / `PostToolUse` / `Stop` / CI | Holdout-directory locks, entity- and metric-scoped numeric lineage, `git reset`-proof multi-trial hurdles with executed-entrypoint recording and delta compaction, preregistered scientific loop, primary-source harvester with PDF title guards, and 15-check Git evaluation auditing | `0.627 ms` warm `decide()` p50 | `20,871` LOC, `15` modules, `122` tests |
| [`execution-governor`](https://github.com/lusignan/execution-governor) (`v0.2.3`) | `UserPromptSubmit` / `PreToolUse` / `Stop` | Cross-repo `fcntl`/`msvcrt` CPU and RAM lease broker, live RSS and lifetime-peak-sum watchdog, SHA-256 preflight gate, AST outcome-sweep and cross-worker unedited probe breakers, trial/discard stall breaker, and worktree port isolation | `0.404 ms` warm `decide()` p50 | `12,360` LOC, `9` modules, `72` tests |
| [`git-ledger-rotate`](https://github.com/lusignan/git-ledger-rotate) (`v0.2.1`) | `PreToolUse` / `BeforeTool` / `pre-commit` | Lossless `merge=union` ledger rotation preserving unmerged branch anchors, path-safe manifest checks, `HEAD`-verified shard grandfathering, and SHA-256 frozen-shard seals | `2.766 ms` repository verify p50 | `7,695` LOC, `10` modules, `33` tests |
| **Suite total (5 packages)** | **Full agent lifecycle** | **Zero-dependency Python 3.9+ stdlib control planes across Claude Code, Google Antigravity, Gemini CLI** | **Sub-millisecond warm hooks** | **`78,326` LOC, `61` modules, `511` tests** |

---

## License

MIT (see [`LICENSE`](LICENSE)).
