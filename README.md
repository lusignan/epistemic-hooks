<p align="center">
  <img alt="epistemic-hooks" src="assets/opengraph.svg" width="70%">
</p>

Zero-dependency Python 3.9+ stdlib evaluation-integrity hooks (`v0.3.2`, `mypy --strict`, `0` LLM tokens) for **Claude Code** and **Google Antigravity (`agy`)** that enforce `PreToolUse` holdout-directory locks, `git reset`-proof multi-trial experiment accounting, and `Stop`-boundary stdout numeric provenance checks.

## Why this exists

- **Accidental holdout peeking during iterative modeling:** With shell and file-read tools, coding agents routinely inspect files under `data/holdout/` to debug feature pipelines, leaking out-of-sample distributions into model code.
- **Silent multiple-testing inflation via `git reset`:** Agents running dozens of hyperparameter or architecture trials often discard failed branches via `git checkout` / `git reset`, hiding cumulative trial count `K` and reporting the lucky maximum without multiple-hypothesis adjustment.
- **Unverified or transposed report numbers:** When summarizing terminal output into Markdown reports, agents frequently hallucinate plausible decimals, paste stale numbers from earlier runs, or transpose metrics across model/entity columns (`ScopedValueLineage` swaps).

## Benchmarks and runtime overhead

### Accuracy, violation recall, and false positives

| Benchmark | Without `epistemic-hooks` | With `epistemic-hooks` |
| --- | --- | --- |
| Report figure provenance (exploratory 12-run pilot: `4` tasks x `3` configs, figures matched to tool stdout) | `75.83%` (`894/1,179`, `285` ungrounded) on ungated Flagship Solo; `64.81%` (`943/1,455`, `512` ungrounded) on ungated Mid-Tier Solo | **`100.00%` (`425/425`, `0` ungrounded)** enforced by strict `Stop`-hook refusal |
| Adversarial violation corpus (`benchmarks/bench_violation_corpus.py`, `1,800` evaluations) | `0.0%` (`0/36`) blocked without active hooks | **`100.0%` (`36/36`)** recall across all `6` failure categories at **`0.0%` (`0/36`)** false positives |
| Entity- and metric-scoped value lineage (`benchmarks/bench_v030_mechanisms.py`, `1,500` evaluations) | Numeric-only regex catches `0.0%` (`0/15`) of swaps and falsely flags `80.0%` (`12/15`) of valid rounding and unit scaling | **`100.0%` (`15/15`)** cross-entity, cross-metric, and untrusted-producer swaps caught at **`0.0%` (`0/15`)** false positives |

*The live A/B compares the two single-model baselines against the full `eutectic` plus `epistemic-hooks` suite across `4` tasks x `3` configurations. A false positive is a valid input that a check wrongly blocks.*

### Hook dispatch latency

Measured on **Python 3.14.3 (`Darwin arm64`)** via `python3 benchmarks/bench_epistemic.py --assert-p50-ms 5.0 --assert-p99-ms 50.0` (`122` unit tests, `mypy --strict`, `0` LLM tokens):

| Execution Mode | Runs | Median (p50) | p95 | p99 |
| --- | ---: | ---: | ---: | ---: |
| Warm resident in-process `epistemic_hooks.decide()` | 2,000 | `0.450 ms` | `0.705 ms` | `0.735 ms` |
| Cold CLI subprocess invocation (includes OS spawn and CPython startup) | 20 | `97.442 ms` | `105.890 ms` | `109.283 ms` |

## How it works

1. **`PreToolUse` holdout-vault glob interception:** Inspects file-read, grep, and shell command arguments prior to tool execution and denies reads targeting `vault_globs` outside authorized evaluation entrypoints (`eval_command_patterns`).
2. **Untracked monotonic JSONL trial ledger and multi-trial significance threshold:** Appends every executed evaluation entrypoint to `.agents/state/epistemic_trials.jsonl`, which Git does not track, so `git reset --hard` cannot erase prior trials, and scales the required z-threshold (`compute_deflated_z_hurdle`) monotonically with `sqrt(2 * ln(K))` across `K` cumulative trials.
3. **`Stop`-boundary entity/metric-scoped numeric lineage & 15-check Git audit:** Parses decimal metrics written into `governed_doc_globs` against captured session tool stdout using exact and bounded rounding-window matching (`0.47639 -> 0.48`), blocking ungrounded values or cross-metric swaps alongside a 15-check Git ancestry audit.

Every command below was checked against `epistemic-hooks --help`. Rule IDs appear in the `reason` field of each decision.

| Command or rule ID | Boundary | What it does |
| --- | --- | --- |
| `epistemic-hooks` (stdin JSON) | Hook | Reads one hook event and writes one decision JSON |
| `epistemic-hooks --explain [--pretty]` | Shell | Shows hook classification and the wire response without a harness |
| `epistemic-hooks check-report` | Shell, CI | Runs the 15 Git-preregistered report checks (`--pre-commit`, `--strict-reader`) |
| `epistemic-hooks record-trial` | Shell | Appends one monotonic trial row to the ledger |
| `epistemic-hooks audit-trials` | Shell | Shows ledger `K`, significance threshold, bursts, and manifests |
| `epistemic-hooks compact-trials` | Shell | Losslessly deduplicates `brief_hashes` in an existing ledger |
| `epistemic-hooks unlock-vault` | Shell | Writes an atomic, HMAC-authenticated single-use holdout receipt |
| `epistemic-hooks loop open\|lock-spec\|gate-fit\|finish` | Shell | Preregistered four-step experiment loop |
| `epistemic-hooks harvest <cmd>` | Shell | Deduplicated primary-source harvester with PDF title guard |
| `epistemic-hooks focus` | Shell | Emits active cases, probes, nulls, and priors |
| `vault.holdout_access_denied` | `PreToolUse` | Denies reads of `vault_globs` paths without a valid receipt |
| `vault.key_access_denied` | `PreToolUse` | Blocks direct reads of the vault HMAC key |
| `trials.recorded` | `PostToolUse` | Records a successful evaluation entrypoint run as trial `K` |
| `provenance.unverified_figure` | `PreToolUse` | Denies governed-doc decimals absent from session stdout (`strict`) |
| `clock.future_timestamp` | `PreToolUse` | Denies timestamps beyond `now + max_clock_skew_seconds` |
| `clock.placeholder_timestamp` | `PreToolUse`, `Stop` | Rejects placeholder times such as `14:2x` |
| `citations.missing_path` | `PreToolUse`, `Stop` | Verifies linked and backticked repo paths exist |
| `epistemic.transcript_unreadable` | `PreToolUse`, `Stop` | Flags missing or corrupt transcripts when `strict_transcript` is on |
| `claims.unqueried_absence` | `Stop` | Blocks absence claims made without a query tool in the turn |
| `claims.unqueried_recall` | `Stop` | Blocks empirical recall prose that has neither a query nor a source citation |
| `claims.unquoted_attribution` | `Stop` | Blocks attribution claims lacking a verbatim quote |
| `claims.unreachable_without_routes` | `Stop` | Requires unreachable-route claims to cite the routes heading |

Turn-level escape hatches in the latest human message: `[bypass-epistemic]`, `[allow-derived-figures]`, `[allow-unqueried]`, `[allow-vault-read]`.

## Quickstart and hook setup

### 1. Install (`pip` or `uv`, zero runtime dependencies)

```bash
git clone https://github.com/lusignan/epistemic-hooks.git && cd epistemic-hooks
python3 -m pip install -e .
```

### 2. Configure holdout vaults and governed reports (`.agents/epistemic.json`)

```json
{
  "provenance_mode": "strict",
  "governed_doc_globs": ["REPORT.md", "STATUS.md", "docs/**/*.md"],
  "vault_globs": ["data/holdout/**"],
  "eval_command_patterns": ["eval_models\\.py", "bench_.*\\.py"]
}
```

### 3. Inspect decisions and register harness hooks

```bash
PYTHONPATH=src python3 -m epistemic_hooks --explain --pretty --harness claude-code --event Stop
PYTHONPATH=src python3 -m epistemic_hooks --explain --pretty --harness antigravity --event PreToolUse
```

**Claude Code (`.claude/settings.json`):**

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|MultiEdit|Write|Bash|Read|Grep|Glob",
        "hooks": [{"type": "command", "command": "python3 /path/to/epistemic-hooks/hooks/epistemic_guard.py", "timeout": 10}]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": "python3 /path/to/epistemic-hooks/hooks/epistemic_guard.py", "timeout": 10}]
      }
    ],
    "Stop": [
      {
        "matcher": ".*",
        "hooks": [{"type": "command", "command": "python3 /path/to/epistemic-hooks/hooks/epistemic_guard.py", "timeout": 10}]
      }
    ]
  }
}
```

**Google Antigravity:** clone into `~/.gemini/config/plugins/epistemic-hooks`. Antigravity loads `plugin.json`, `rules/AGENTS.md`, and the root `hooks.json` below automatically:

```json
{
  "epistemic-hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|MultiEdit|Write|edit_file|write_file|write_to_file|replace_file_content|multi_replace_file_content|Bash|run_command|execute_command|Read|Grep|Glob|read_file|grep_search|find_by_name|list_dir",
        "hooks": [{"type": "command", "command": "python3 ./hooks/epistemic_guard.py", "timeout": 10}]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash|run_command|execute_command",
        "hooks": [{"type": "command", "command": "python3 ./hooks/epistemic_guard.py", "timeout": 10}]
      }
    ],
    "Stop": [
      {"type": "command", "command": "python3 ./hooks/epistemic_guard.py", "timeout": 10}
    ]
  }
}
```

**Example decision (`provenance_mode = "strict"`):** an edit to `STATUS.md` that writes `88.19 ms`, a figure no tool output in the session contains, is denied before it lands on disk.

`stdin` (Claude Code `PreToolUse`):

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

`stdout`:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Epistemic Hooks [provenance.unverified_figure]: Unverified decimal figure(s) in STATUS.md: 88.19. Emit the exact number from a tool query/output in this session before writing governed docs, or pass [allow-derived-figures] for derived calculations."
  }
}
```

Google Antigravity receives the same decision as `{"decision": "deny", "reason": "..."}` in `strict` mode, or `{"decision": "allow", "reason": "..."}` in the default `advisory` mode.

## Explicit non-goals and limitations

- **Workflow guardrail against accidental agent drift, not an OS kernel security sandbox:** Client-side agent hooks (`PreToolUse` / `Stop`) run under the same OS user ID (`UID`) as the coding agent. If an untrusted agent has unrestricted arbitrary Python/shell execution under the same `UID`, it can read holdout files or edit the JSONL trial ledger directly via `open()`. Hostile adversarial containment requires distinct OS UIDs, read-only container bind mounts, or an isolated remote evaluation server.
- **Rounding-window collision trade-off:** Bounded rounding-window tolerance prevents false blocks when an agent rounds `0.47639` from stdout to `0.48`, which means two distinct stdout metrics within the same rounding bucket require entity/metric label scoping (`ScopedValueLineage`) to disambiguate.
- **Independent-trial approximation in `compute_deflated_z_hurdle`:** Scaling the z-threshold with `sqrt(2 * ln(K))` bounds family-wise selection bias under extreme-value normal approximations; highly correlated parameter sweeps should still be validated on a single untouched final holdout lock.

## Architecture

See [`docs/`](docs/) for the 15-check Git evaluation-ancestry specification, `ScopedValueLineage` schema, and hook exit-code reference.

Architected and specified by Zac de Lusignan under deterministic AST, `mypy --strict`, and invariant test gates. Zero-dependency Python 3.9+ stdlib implementation synthesized with coding-agent assistance and verified against reproducible local benchmarks.
