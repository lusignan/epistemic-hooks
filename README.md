<p align="left">
  <a href="#readme"><img alt="epistemic-hooks" src="assets/logo.svg" height="96"></a>
</p>

**Zero-dependency, deterministic `PreToolUse` / `Stop` / `SubagentStop` epistemic verification hooks and Git-preregistered experiment report auditor for Claude Code and Google Antigravity (`0` LLM calls, pure Python 3.9+ stdlib).**

<p align="left">
  <a href="https://github.com/lusignan/epistemic-hooks/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lusignan/epistemic-hooks/ci.yml?branch=main&style=flat-square&label=ci&labelColor=1E292D&color=9FBBCD" alt="CI"></a>
  <a href="#30-second-quickstart"><img src="https://img.shields.io/badge/harnesses-Claude%20Code%20%7C%20Antigravity-9FBBCD?style=flat-square&labelColor=1E292D" alt="Harnesses: Claude Code | Antigravity"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.9%2B-9FBBCD?style=flat-square&labelColor=1E292D" alt="Python 3.9+"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-9FBBCD?style=flat-square&labelColor=1E292D" alt="Zero Dependencies"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-9FBBCD?style=flat-square&labelColor=1E292D" alt="MIT License"></a>
</p>

Coding and research agents routinely invent rounded metrics when updating status docs, claim a column or log event is "not in the data" without running a query, paraphrase user instructions without quoting them, or commit hypotheses *after* seeing evaluation outputs. `epistemic-hooks` closes those failure modes deterministically at hook boundaries and in CI with zero third-party packages and zero LLM token cost.

---

## How It Works (Deterministic, `0` LLM Calls)

Every hook invocation reads one JSON event from `stdin`, checks the active write or assistant turn against primary session tool evidence and workspace state, and emits one deterministic JSON decision on `stdout`.

### 1. `PreToolUse`: Numeric Provenance, Clock Sanity & Citation Gates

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

### 3. Standalone `check-report`: 7-Check Git-Preregistered Experiment Auditor

Validate experiment rigor locally or in CI with `epistemic-hooks check-report`:

```bash
epistemic-hooks check-report \
  --brief experiments/cache-ablation/hypothesis.md \
  --report experiments/cache-ablation/REPORT.md \
  --logs experiments/cache-ablation/logs \
  --root . \
  --manifest examples/prereg-manifest.example.toml
```

---

## 30-Second Quickstart

### 1. Install (`pip` or `uv`, zero runtime dependencies)

```bash
git clone https://github.com/lusignan/epistemic-hooks.git && cd epistemic-hooks
pip install -e .   # or: uv tool install .
```

### 2. Inspect Decisions from Your Shell (No Harness Required)

```bash
PYTHONPATH=src python3 -m epistemic_hooks --explain --pretty --harness antigravity --event PreToolUse
PYTHONPATH=src python3 -m epistemic_hooks --explain --pretty --harness claude-code --event Stop
```

### 3. Register in Claude Code (`.claude/settings.json`)

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|MultiEdit|Write|Bash",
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

### 4. Install in Google Antigravity (`~/.gemini/config/plugins/epistemic-hooks`)

```bash
git clone https://github.com/lusignan/epistemic-hooks.git \
  ~/.gemini/config/plugins/epistemic-hooks
```

Antigravity discovers `plugin.json`, root `hooks.json`, `rules/AGENTS.md`, and `skills/preregistered-eval/SKILL.md` with zero external dependencies.

---

## Rule Catalog & Turn-Level Escape Hatches

| Hook Event | Rule ID | Default Action | What It Checks |
|---|---|---|---|
| `PreToolUse` | `provenance.unverified_figure` | `advise` (`strict` -> `deny`) | Newly added decimal figures in governed docs exist in scanned session tool outputs/inputs (ignoring fenced code blocks, ISO dates, semver, git ranges, section headings, and pre-existing file figures). |
| `PreToolUse` | `clock.future_timestamp` | `deny` | Newly added ISO-8601 timestamps outside fenced blocks do not exceed `now + max_clock_skew_seconds` (exempting `expires_on`, `expires_at`, `target_eta`, `deadline`, `until`, `reset`, `quota_resets`, `valid_until`). |
| `PreToolUse` & `Stop` | `clock.placeholder_timestamp` | `deny` / `block` | Rejects placeholder wall-clock times (`14:2x`, `09:xx`) outside fenced code blocks. |
| `PreToolUse` & `Stop` | `citations.missing_path` | `deny` / `block` | Below `citation_sentinel` (`<!-- epistemic_citations -->`, or full governed doc if `""`), verifies Markdown links and backticked repo-relative paths exist inside `cwd`. |
| `Stop` / `SubagentStop` | `claims.unqueried_absence` | `block` / `continue` | Blocks absence claims (`not in the data`, `no records for`, `unobservable`) unless a query tool/command ran in the current turn. |
| `Stop` / `SubagentStop` | `claims.unqueried_recall` | `block` / `continue` | When `empirical_recall_patterns` is configured, blocks empirical recall prose lacking both a current-turn query and a source file citation. |
| `Stop` / `SubagentStop` | `claims.unquoted_attribution` | `block` / `continue` | Blocks user/owner attribution claims lacking a verbatim quote (`"..."` or curly quotes of `>= 12` chars). |
| `Stop` / `SubagentStop` | `claims.unreachable_without_routes` | `block` / `continue` | When `routes_ledger_heading` is configured, requires unreachable-route claims to cite that heading. |

**Turn-level escape hatches** (parsed outside Markdown code spans from `lastUserInput` unioned with the transcript's latest human turn):
- `[bypass-epistemic]`: bypasses all guards for the active user turn.
- `[allow-derived-figures]`: bypasses strict `provenance.unverified_figure` for the turn.
- `[allow-unqueried]`: bypasses `claims.unqueried_absence` and `claims.unqueried_recall` for the turn.

---

## Standalone `check-report` Validator (`prereg.py`)

`epistemic-hooks check-report` runs 7 deterministic checks returning `PASS`, `FAIL`, or `NEEDS_REVIEW` with exact line numbers and commit SHAs (exit `0` when zero `FAIL`, `1` when `>= 1` `FAIL`, `2` on missing input):

1. `answer_first`: opening section directly answers the brief's primary question before background/methods.
2. `evidence_grades`: external source table rows carry valid evidence grades (`measured`, `argued`, `asserted`, or custom manifest grades).
3. `baseline_reproduced`: baseline metric(s) declared in the brief or manifest appear to exact printed precision.
4. `git_preregistration_order`: verifies via `git log --format=%H:%ct` and `git merge-base --is-ancestor` that every registration/hypothesis file was committed strictly before the output artifacts it predicts (`FAIL` if post-hoc, `NEEDS_REVIEW` if introduced in the same commit SHA).
5. `paired_deltas_and_intervals`: every table reporting a delta/difference (`Δ`, `delta`, `diff`, `gap`) shows paired underlying quantities plus an uncertainty interval (`[lo, hi]`, `95% CI`, `SE`, `bootstrap`) or an explicit exact-count / non-resampled disclosure.
6. `cited_artifacts_exist`: every cited script (`.py`, `.sh`) and log/table artifact exists on disk and (for scripts/text logs) is tracked in Git.
7. `path_containment`: commits touching the experiment wrote nothing outside the declared brief, report, and logs directories.

---

## Latency Benchmarks & Development

### Measured Latency (`benchmarks/bench_epistemic.py`)

Measured on **Python 3.14.3 (`Darwin arm64`)**. Sub-millisecond figures (`0.034 ms` p50 non-governed source edit passthrough; `0.215 ms` p50 Claude Code unqueried absence Stop block with governed-doc disk check; `0.222 ms` p50 Antigravity `256 KB` Stop claims; `0.217 ms` aggregate warm p50, `0.288 ms` p95, `0.315 ms` p99 across `2,000` calls; max workload p50 `0.283 ms`, p99 `0.347 ms`) apply to **warm in-process `epistemic_hooks.decide()`** calls, whereas standalone CLI hook invocations (`python3 ./hooks/epistemic_guard.py`, `114.282 ms` p50, `115.122 ms` p95, `115.708 ms` p99 across `20` cold runs) are dominated by cold Python interpreter process startup rather than guard evaluation:

| Workload | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | LLM Calls |
|---|---:|---:|---:|---:|---:|---:|
| PreToolUse: provenance verified (`256 KB` transcript, strict) | 334 | 0.283 | 0.314 | 0.347 | 3,483 | 0 |
| PreToolUse: provenance unverified deny (strict) | 334 | 0.219 | 0.241 | 0.273 | 4,513 | 0 |
| PreToolUse: clock future skew + citations check | 333 | 0.131 | 0.144 | 0.175 | 7,493 | 0 |
| PreToolUse: non-governed source edit passthrough | 333 | 0.034 | 0.040 | 0.056 | 28,704 | 0 |
| Stop: Antigravity claims (`256 KB` transcript w/ query) | 333 | 0.222 | 0.274 | 0.314 | 4,372 | 0 |
| Stop: Claude Code unqueried absence claim block | 333 | 0.215 | 0.241 | 0.268 | 4,581 | 0 |
| **Aggregate warm in-process (`decide()`)** | **2,000** | **0.217** | **0.288** | **0.315** | **5,336** | **0** |
| Cold hook subprocess (`python3 ./hooks/epistemic_guard.py`) | 20 | 114.282 | 115.122 | 115.708 | 9 | 0 |

### Repository Layout

```text
epistemic-hooks/
├── src/epistemic_hooks/  # Pure-stdlib engine (adapters, claims, cli, clock, config, prereg, provenance, transcript)
├── hooks/                # Executable PreToolUse/Stop/SubagentStop shim (epistemic_guard.py)
├── rules/                # Operating rule (AGENTS.md)
├── skills/               # Runbook for Git-preregistered evaluations (preregistered-eval/SKILL.md)
├── examples/             # Workspace epistemic.json and prereg-manifest.toml templates
├── assets/               # Pure-path SVG favicon, emblem logo, and 1280x640 OpenGraph card
├── benchmarks/           # Warm decide() & cold subprocess latency harness (bench_epistemic.py)
├── tests/                # 40 stdlib unittest tests covering provenance, claims, clock, prereg, adapters & hygiene
└── docs/                 # ARCHITECTURE.md (module topology, hydration, wire contracts & benchmarks)
```

### Development & Verification

```bash
python3 -m compileall -q src hooks benchmarks tests
python3 -m unittest discover -s tests -v
mypy --strict src
ruff check src tests benchmarks hooks
python3 benchmarks/bench_epistemic.py --assert-p50-ms 5.0 --assert-p99-ms 50.0
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete module topology, Antigravity `transcript_full.jsonl` hydration design, multi-harness wire contract, and layered configuration precedence.

---

## License

MIT (see [`LICENSE`](LICENSE)).
