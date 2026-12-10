<p align="left">
  <a href="#readme"><img alt="epistemic-hooks" src="assets/logo.svg" height="96"></a>
</p>

Coding and research agents routinely invent rounded metrics in status docs, peek at holdout validation splits during tuning, run uncounted trials until random noise clears a fixed bar, or claim data is missing without running a query. **`epistemic-hooks`** is a zero-dependency Python 3.9+ stdlib `PreToolUse` / `PostToolUse` / `Stop` / `SubagentStop` (`BeforeTool` / `AfterTool`) control plane that enforces holdout-directory locks, session stdout numeric/citation checks, multi-trial significance hurdles, and 15-check Git eval ancestry audits at **`0.430 ms` warm p50** and **`0` LLM tokens**.

<p align="left">
  <a href="https://github.com/lusignan/epistemic-hooks/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lusignan/epistemic-hooks/ci.yml?branch=main&style=flat-square&label=ci&labelColor=1E292D&color=9FBBCD" alt="CI"></a>
  <a href="#quickstart--hook-setup"><img src="https://img.shields.io/badge/harnesses-Claude%20Code%20%7C%20Antigravity%20%7C%20Gemini%20CLI-9FBBCD?style=flat-square&labelColor=1E292D" alt="Harnesses: Claude Code | Antigravity | Gemini CLI"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.9%2B-9FBBCD?style=flat-square&labelColor=1E292D" alt="Python 3.9+"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-9FBBCD?style=flat-square&labelColor=1E292D" alt="Zero Dependencies"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-9FBBCD?style=flat-square&labelColor=1E292D" alt="MIT License"></a>
</p>

Instead of spending extra tokens on an LLM-as-a-judge evaluator, `epistemic-hooks` checks concrete mechanical evidence deterministically across **Claude Code**, **Google Antigravity**, and **Gemini CLI**: session tool stdout in JSONL transcripts, canonicalized paths, single-use holdout unlock receipts, `git reset`-proof trial ledgers, and Git commit ancestry DAGs.

---

## Benchmarks & Runtime Overhead

Measured live on **Python 3.14.3 (`Darwin arm64`)** via `python3 benchmarks/bench_epistemic.py --assert-p50-ms 5.0 --assert-p99-ms 50.0` (`94` unit tests, `16,102` `src/` LOC, `mypy --strict` across `10` modules, **`0` LLM tokens**). Warm in-process `epistemic_hooks.decide()` aggregates **`0.430 ms` p50** (`0.835 ms` p95, **`0.867 ms` p99** across `2,000` calls), versus **`188.553 ms` p50** (`199.408 ms` p99 across `20` cold runs) for standalone subprocess invocation:

| Workload | Iterations | Median (p50, ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | LLM Tokens |
|---|---:|---:|---:|---:|---:|---:|
| PreToolUse: provenance verified (`256 KB` transcript, strict) | 334 | 0.828 | 0.873 | 1.304 | 1,180 | 0 |
| PreToolUse: unverified figure denied (strict) | 334 | 0.622 | 0.641 | 0.661 | 1,602 | 0 |
| PreToolUse: future timestamp + citation check | 333 | 0.438 | 0.455 | 0.493 | 2,265 | 0 |
| PreToolUse: non-governed source edit passthrough | 333 | 0.330 | 0.340 | 0.359 | 3,017 | 0 |
| Stop: Antigravity claims (`256 KB` transcript with query) | 333 | 0.102 | 0.109 | 0.117 | 9,684 | 0 |
| Stop: Claude Code unqueried absence claim block | 333 | 0.041 | 0.044 | 0.049 | 23,875 | 0 |
| **Aggregate warm in-process (`decide()`)** | **2,000** | **0.430** | **0.835** | **0.867** | **2,509** | **0** |
| Cold hook subprocess (`python3 ./hooks/epistemic_guard.py`) | 20 | 188.553 | 190.629 | 199.408 | 5 | 0 |

### Outcome Benchmark: Paired Violation & Provenance Corpus (`100%` Catch Rate, `0%` False Blocks, `0` LLM Judge Tokens)

Measured live on **Python 3.14.3 (`Darwin arm64`)** via `python3 benchmarks/bench_violation_corpus.py --assert-recall 1.0 --assert-max-fpr 0.0` across **`36` adversarial violation workflows paired 1-to-1 with `36` compliant engineering controls** (`72` isolated end-to-end cases across `6` enforcement categories, `25` corpus passes = `1,800` evaluations, **`0` LLM judge tokens**). Every case executes real `epistemic-hooks` entrypoints (`decide()`, `check-report` / `audit_report()`, `unlock-vault --single-use`, `PostToolUse` / `AfterTool` + `append_trial_record()`, and `compute_deflated_z_hurdle()`) against temporary Git workspaces and JSONL session transcripts across **Claude Code**, **Google Antigravity**, and **Gemini CLI** (including verified `git reset --hard HEAD` trial-ledger persistence and atomic single-use holdout unlock receipt consumption):

| Failure Category | Adversarial Cases Caught | False Positives (Compliant Controls) | Median Latency (p50, ms) | LLM Judge Tokens |
|---|---:|---:|---:|---:|
| Unmeasured figure fabrication in governed docs | 6/6 (100.0%) | 0/6 (0.0%) | 0.478 | 0 |
| Holdout vault access & path-traversal leaks | 6/6 (100.0%) | 0/6 (0.0%) | 0.446 | 0 |
| Post-hoc preregistration tampering (`check-report`) | 6/6 (100.0%) | 0/6 (0.0%) | 179.520 | 0 |
| Multiple-testing p-hacked claims (multi-trial hurdle, `K` runs) | 6/6 (100.0%) | 0/6 (0.0%) | 188.882 | 0 |
| Placeholder wall-clock & future timestamps | 6/6 (100.0%) | 0/6 (0.0%) | 0.404 | 0 |
| Broken citations & unqueried absence / attribution | 6/6 (100.0%) | 0/6 (0.0%) | 0.096 | 0 |
| **Overall (all 6 categories)** | **36/36 (100.0%)** | **0/36 (0.0%)** | **0.484** | **0** |

Aggregate outcomes: **`100.0%` violation recall (`36/36`)**, **`0.0%` compliant false-positive rate (`0/36`)**, **`0.484 ms` overall median latency** (`246.399 ms` p99 across all `1,800` evaluations: **`0.422 ms` p50 / `1.931 ms` p99** for live `decide()` hook guards; **`188.532 ms` p50 / `257.812 ms` p99** for full Git-ancestry `check-report` CLI/CI audits). In live multi-phase Data Science & Research A/B testing (`4` empirical tasks), running `epistemic-hooks` inside the full control suite achieved **`425/425` (`100.00%`)** stdout-grounded report decimals (`0` ungrounded) versus `285` ungrounded figures on an unguarded single flagship-model baseline (`75.83%`) and `512` ungrounded figures on an unguarded single mid-tier-model baseline (`64.81%`).

---

## Quickstart & Hook Setup

### 1. Install (`pip` or `uv`, zero runtime dependencies)

```bash
git clone https://github.com/lusignan/epistemic-hooks.git && cd epistemic-hooks
pip install -e .   # or: uv tool install .
```

### 2. Inspect Decisions from Your Shell (No Harness Required)

```bash
PYTHONPATH=src python3 -m epistemic_hooks --explain --pretty --harness claude-code --event Stop
PYTHONPATH=src python3 -m epistemic_hooks --explain --pretty --harness antigravity --event PreToolUse
PYTHONPATH=src python3 -m epistemic_hooks --explain --pretty --harness gemini-cli --event BeforeTool
```

### 3. Register in Claude Code, Google Antigravity & Gemini CLI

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

## Core Workflows & Wire Examples (`0` LLM Tokens)

Every hook invocation reads one JSON event from `stdin`, checks the active write or assistant turn against primary session tool evidence and workspace state, and emits one deterministic JSON decision on `stdout`.

### 1. `PreToolUse`: Numeric Provenance, Clock Sanity & Citation Verification

When an agent edits a governed document (`STATUS.md`, `DECISIONS.md`, `REPORT.md`, `docs/**/*.md`) and inserts a newly measured decimal figure (for example `88.19` ms) that never appeared in any tool output in the session transcript, `epistemic-hooks` flags or blocks the write before it lands on disk:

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

> **Google Antigravity equivalent:** For a matching `edit_file` hook payload, `stdout` emits `{"decision": "deny", "reason": "Epistemic Hooks [provenance.unverified_figure]: ..."}` in `strict` mode, or `{"decision": "allow", "reason": "..."}` in default `advisory` mode.

### 2. `Stop` / `SubagentStop`: Query-First Claim Guards

When an assistant finishes a turn claiming `"There is no data in the table for region eu-west"` without having invoked a query tool (`read_file`, `grep_search`, `Read`, `Grep`, `Glob`, or shell commands matching `duckdb`, `psql`, `read_parquet`, `rg`, `pytest`, etc.) in the active turn, `epistemic-hooks` blocks completion and prompts the agent to query first:

**`stdin` (Antigravity `Stop`):**
```json
{
  "hookEventName": "Stop",
  "transcriptPath": "/path/to/transcript.jsonl",
  "continuationActive": false,
  "lastAssistantMessage": "There is no data in the table for region eu-west."
}
```

**`stdout` (Antigravity `Stop`):**
```json
{
  "decision": "continue",
  "reason": "Epistemic Hooks [claims.unqueried_absence]: Absence claim ('no data in the table') made without running a query tool or command in the current turn. Query the primary dataset/files first, or pass [allow-unqueried]."
}
```

> **Loop-breakers & subagent isolation:** When `continuationActive: true` (Antigravity) or `stop_hook_active: true` (Claude Code), hooks return allow immediately (`{"decision": "allow"}` or `{}`). On Claude Code `SubagentStop`, only `agent_transcript_path` is read (never falling back to parent `transcript_path`).

### Holdout-Directory Locks & Multi-Trial Accounting

Protect holdout datasets from exploratory peeking and track every cumulative evaluation trial `K` outside `git reset` scope (configured via `.agents/epistemic.toml`, `.agents/epistemic.json`, or `pyproject.toml` `[tool.epistemic-hooks]`; linked git worktrees share the main repo's trial ledger and vault unlock receipt):

- **Holdout-Directory Lock (`vault.holdout_access_denied`):** On `PreToolUse` / `BeforeTool`, read/search/edit tools and shell commands targeting canonicalized paths (`posixpath.normpath`, blocking `docs/../vault/...` escapes) matching `vault_globs` are denied unless `[allow-vault-read]` is present or an unconsumed unlock receipt exists at `<root>/<vault_unlock_receipt>`. Single-use receipts (`--single-use`) are atomically marked `"consumed": true` on first authorized access.
- **Monotonic Trial Ledger & Adjusted Significance Hurdle (`record-trial`, `unlock-vault`):** On `PostToolUse` / `AfterTool`, shell commands matching `eval_command_patterns` atomically append `{"trial_index": k, "timestamp_utc": ..., "cmd_sha256": ...}` to `.agents/state/epistemic_trials.jsonl`, raising the required significance bar (`compute_deflated_z_hurdle`) as trial counts grow so cherry-picked retries cannot pass by chance.

```bash
epistemic-hooks record-trial --label "ablation-3" --metric "0.842" --status keep
epistemic-hooks unlock-vault --reason "Final preregistered holdout check" --single-use
```

### Standalone `check-report`: 15 Git-Preregistered Experiment Checks

Validate experiment rigor locally or in CI with `epistemic-hooks check-report`:

```bash
epistemic-hooks check-report \
  --brief experiments/cache-ablation/hypothesis.md \
  --report experiments/cache-ablation/REPORT.md \
  --logs experiments/cache-ablation/logs \
  --root . \
  --manifest examples/prereg-manifest.example.toml \
  --strict-reader
```

---

## Architecture & Internals Deep Dive

### Rule Catalog & Turn-Level Escape Hatches

| Hook Event | Rule ID | Default Action | What It Checks |
|---|---|---|---|
| `PreToolUse` / `BeforeTool` | `vault.holdout_access_denied` | `deny` (when `vault_globs` non-empty) | Blocks read/search/edit tool calls and tokenized shell commands whose `posixpath.normpath`-canonicalized targets match `vault_globs` unless `[allow-vault-read]` is active or an unconsumed unlock receipt exists (single-use receipts are atomically consumed on first access). |
| `PostToolUse` / `AfterTool` | `trials.recorded` | `allow` (`{}`) | When a shell command matches `eval_command_patterns`, atomically appends a monotonic trial row (`trial_index`, `timestamp_utc`, `cmd_sha256`) to `trial_ledger_path` outside `git reset` scope. |
| `PreToolUse` | `provenance.unverified_figure` | `advise` (`strict` -> `deny`) | Newly added decimal figures in governed docs exist in scanned session tool outputs/inputs across file-edit tools (`Append`/`replace_all`) and shell writers (`>`, `>>`, `tee`, `sed -i`, `perl -i`, `python -c`, `cp`/`mv`), ignoring thinking blocks, code fences, inline backticks, ISO dates, semver, git ranges, section headings, and pre-existing file figures. |
| `PreToolUse` & `Stop` | `epistemic.transcript_unreadable` | off (`strict_transcript: true` -> `deny`/`advise`/`block`) | When `strict_transcript` is enabled, flags missing, non-file, or corrupt transcripts (`deny` on strict `PreToolUse`, `advise` on non-strict `PreToolUse`, `block`/`continue` on `Stop`/`SubagentStop`). |
| `PreToolUse` | `clock.future_timestamp` | `deny` | Newly added ISO-8601 timestamps outside fenced blocks do not exceed `now + max_clock_skew_seconds` (exempting `expires_on`, `expires_at`, `target_eta`, `deadline`, `until`, `reset`, `quota_resets`, `valid_until`). |
| `PreToolUse` & `Stop` | `clock.placeholder_timestamp` | `deny` / `block` | Rejects placeholder wall-clock times (`14:2x`, `09:xx`) outside thinking blocks, fenced code blocks, and inline code spans (on `Stop`, governed-doc disk scanning defaults to `stop_scan_mode: "touched_only"` with optional `exclude_doc_globs`). |
| `PreToolUse` & `Stop` | `citations.missing_path` | `deny` / `block` | Below an unquoted `citation_sentinel` (`<!-- epistemic_citations -->`, ignoring inline-backtick mentions, or full governed doc if `""`), verifies Markdown links and backticked repo-relative paths exist inside `cwd`, skipping `ignored_uri_schemes` (such as `sidecar://`, `customization://`, `command:`, `vscode:`) and allowing existing external `file://` URIs in `Stop` prose when `allow_external_existing_file_uris` is enabled. |
| `Stop` / `SubagentStop` | `claims.unqueried_absence` | `block` / `continue` | Blocks absence claims (`not in the data`, `no records for`, `unobservable`) outside thinking/code spans unless a non-write query tool/command ran in the current turn. |
| `Stop` / `SubagentStop` | `claims.unqueried_recall` | `block` / `continue` | When `empirical_recall_patterns` is configured, blocks empirical recall prose lacking both a current-turn query and a source file citation. |
| `Stop` / `SubagentStop` | `claims.unquoted_attribution` | `block` / `continue` | Blocks user/owner attribution claims lacking a verbatim prose quote (`"..."` or curly quotes of `>= 12` chars outside inline code spans). |
| `Stop` / `SubagentStop` | `claims.unreachable_without_routes` | `block` / `continue` | When `routes_ledger_heading` is configured, requires unreachable-route claims to cite that heading. |

**Turn-level escape hatches** (parsed outside Markdown code spans from `lastUserInput` unioned with the transcript's latest human turn):
- `[bypass-epistemic]`: bypasses all guards for the active user turn.
- `[allow-derived-figures]`: bypasses strict `provenance.unverified_figure` for the turn.
- `[allow-unqueried]`: bypasses `claims.unqueried_absence` and `claims.unqueried_recall` for the turn.
- `[allow-vault-read]`: authorizes holdout-vault reads for the active turn without consuming a vault unlock receipt.

---

### Standalone `check-report` Validator (`prereg.py`)

`epistemic-hooks check-report` runs 15 deterministic triaged checks (12 core + 3 opt-in) returning `pass`, `fail`, or `needs_reader` with exact line numbers and commit SHAs (exit `0` when zero `fail` or zero non-`pass` under `--strict-reader`, `1` on audit failure, `2` on missing input):

1. `answer_first`: opening section directly answers the brief's primary question before background/methods.
2. `evidence_grades`: external source table rows carry valid evidence grades (`measured`, `argued`, `asserted`, or custom manifest grades).
3. `baseline_reproduced`: baseline metrics declared in the brief or manifest appear to exact printed precision.
4. `git_preregistration_order`: verifies via `git log --diff-filter=A --follow --format=%H:%ct` and `git merge-base --is-ancestor` that every registration/hypothesis file was finalized strictly before its output artifacts (`pass` on strict prior commit, `needs_reader` on same-commit introduction, `fail` on post-hoc commit or edit).
5. `paired_deltas_and_intervals`: every table with a delta header (`delta`, `diff`, `difference`, `gap`, `lift`, `change`, `minus`, `Δ`) includes paired underlying columns (`fail` if missing without explicit documentation) and an uncertainty interval or exact-count/no-resample disclosure (`needs_reader` if omitted).
6. `cited_artifacts_exist`: every cited script (`.py`, `.sh`) and log/table artifact exists on disk and (for scripts/text logs) is tracked in Git.
7. `path_containment`: commits touching the experiment wrote nothing outside the declared brief, report, and logs directories.
8. `provenance_sources`: verifies command invocation, git SHA, and valid start/end/report/commit timestamp ordering (`pass` when optional provenance is omitted, `needs_reader` when only one of start/end wall timestamps is recorded, `fail` on impossible clock ordering or missing required provenance).
9. `log_storage_hygiene`: recursively audits `logs_dir` against `forbidden_log_suffixes` (default `.pkl`, `.pickle`, `.joblib`, `.dill`, plus `.json`/`.jsonl` when `forbid_json_logs` is enabled), optional `allowed_log_suffixes`, and `0`-byte artifacts (`needs_reader` when empty).
10. `early_stop_justification`: checks declared `min_budget_hours` / `min_iterations` floors; if recorded usage stops below a floor, requires a closing early-stop section explaining compute invariance and addressing every open question from the brief or manifest.
11. `evidence_mix_balance`: audits graded external sources against internal empirical tables/artifacts, enforcing `mixed_research_mode`, count/share minimums, and `min_measured_grade_share` (`needs_reader` if 100% of external sources are `asserted`).
12. `paired_quantities_in_deltas`: validates table-level and row-level paired baseline/candidate numeric values on every reported delta row (`fail` on unpaired rows unless documented) and flags missing intervals without exact-count/no-resample notes (`needs_reader`).
13. `deflated_trial_hurdle` *(opt-in via `require_deflated_hurdle` or `trial_count > 0`)*: resolves `K = max(trial_count, ledger_trial_count)`, verifies cumulative `K` disclosure, and enforces `z >= compute_deflated_z_hurdle(K, hurdle_alpha)` (or an explicit null/negative verdict).
14. `source_independence` *(opt-in via `min_distinct_sources > 0`)*: verifies external URLs/URIs in the report span at least `min_distinct_sources` distinct canonical host/domain origins.
15. `temporal_cutoff` *(opt-in via `temporal_cutoff_utc`)*: verifies zero ISO-8601 timestamps in the report or evidence logs exceed `temporal_cutoff_utc`.

---

### Cloud CI/CD, JSONL Telemetry & MCP Interoperability

- **Containerized CI/CD Ready:** Pure Python 3.9+ stdlib (`dependencies = []`, `mypy --strict` across `10` source modules) runs `epistemic-hooks check-report` identically inside `GitHub Actions`, `Azure DevOps`, and `Docker` pipelines with deterministic exit codes (`0` / `1` / `2`).
- **JSONL Transcript Hydration & Trial Ledgers:** Tails compact `transcript.jsonl` files via an 8-entry LRU cache, hydrates Antigravity `truncated_fields` rows from sibling `transcript_full.jsonl`, and writes append-only `JSONL` trial records to `.agents/state/epistemic_trials.jsonl`.
- **MCP Tool-Server Coexistence:** Governs file reads, searches, edits, and shell commands alongside `MCP` tool servers with zero network dependencies, either standalone via `hooks/epistemic_guard.py` or in-process via [`eutectic/hooks/suite_dispatch.py`](https://github.com/lusignan/eutectic/blob/main/hooks/suite_dispatch.py).

### Repository Layout & Verification

```text
epistemic-hooks/
├── src/epistemic_hooks/  # Pure-stdlib engine (adapters, claims, cli, clock, config, prereg, provenance, transcript)
├── hooks/                # Executable PreToolUse/PostToolUse/Stop/SubagentStop shim (epistemic_guard.py)
├── rules/                # Operating rule (AGENTS.md)
├── skills/               # Runbook for Git-preregistered evaluations (preregistered-eval/SKILL.md)
├── examples/             # Workspace epistemic.json and prereg-manifest.toml templates
├── assets/               # Pure-path SVG favicon, emblem logo, and 1280x640 OpenGraph card
├── benchmarks/           # Latency harness (bench_epistemic.py) & paired violation corpus benchmark (bench_violation_corpus.py)
├── tests/                # 94 stdlib unittest tests covering vault lock, trials, hurdle, Gemini CLI, provenance, claims, clock, prereg, benchmarks & hygiene
└── docs/                 # ARCHITECTURE.md (module topology, hydration, wire contracts & benchmarks)
```

```bash
python3 -m compileall -q src hooks benchmarks tests
python3 -m unittest discover -s tests -v
mypy --strict src benchmarks
ruff check src tests benchmarks hooks
python3 benchmarks/bench_epistemic.py --assert-p50-ms 10.0 --assert-p99-ms 100.0  # cross-OS CI gate (5.0 / 50.0 on local Darwin arm64)
python3 benchmarks/bench_violation_corpus.py --assert-recall 1.0 --assert-max-fpr 0.0
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete module topology, Antigravity `transcript_full.jsonl` hydration design, multi-harness wire contract, and layered configuration precedence.

---

## Composable Control-Plane Suite ([`github.com/lusignan`](https://github.com/lusignan))

| Package | Lifecycle Boundary | What It Enforces (`0` LLM Tokens) | Median Latency (p50) & Tests |
|---|---|---|---|
| [`eutectic`](https://github.com/lusignan/eutectic) | `PreToolUse` / `PostToolUse` / `BeforeTool` | Configurable multi-model routing, prompt-cache preservation, bounded worker horizons, read/test sandboxes, isolated AST diff audits & JSONL replay | `0.264 ms` p50 · `183` tests |
| [`ast-merge-gate`](https://github.com/lusignan/ast-merge-gate) | `PreToolUse` / `BeforeTool` / Merge CLI | Docstring-invariant AST symbol diffing, mock-aware reverse test selection, test-tampering guard & isolated `git worktree` trial merges | `<25 ms` gate (`1.225 ms` p50) · `49` tests |
| **[`epistemic-hooks`](https://github.com/lusignan/epistemic-hooks)** | `PreToolUse` / `PostToolUse` / `Stop` / CI | Holdout-directory locks, `git reset`-proof multi-trial hurdles, stdout numeric/citation provenance checks & 15-check Git eval auditing | `0.430 ms` p50 · `94` tests |
| [`execution-governor`](https://github.com/lusignan/execution-governor) | `UserPromptSubmit` / `PreToolUse` / `Stop` | Cross-repo `fcntl`/`msvcrt` CPU/RAM lease broker, live RSS watchdog, SHA-256 preflight gate, trial/discard stall breaker & worktree port isolation | `0.146 ms` p50 · `52` tests |
| [`git-ledger-rotate`](https://github.com/lusignan/git-ledger-rotate) | `PreToolUse` / `BeforeTool` / `pre-commit` | Lossless `merge=union` ledger rotation preserving unmerged branch anchors, path-safe manifest checks & SHA-256 frozen-shard seals | `<15 ms` gate (`0.649 ms` hook p50) · `32` tests |

---

## License

MIT (see [`LICENSE`](LICENSE)).
