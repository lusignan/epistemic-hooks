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

### 3. Standalone `check-report`: 12-Check Triaged Git-Preregistered Experiment Auditor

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

---

## Standalone `check-report` Validator (`prereg.py`)

`epistemic-hooks check-report` runs 12 deterministic triaged checks returning `pass`, `fail`, or `needs_reader` with exact line numbers and commit SHAs (exit `0` when zero `fail` or zero non-`pass` under `--strict-reader`, `1` on audit failure, `2` on missing input):

1. `answer_first`: opening section directly answers the brief's primary question before background/methods.
2. `evidence_grades`: external source table rows carry valid evidence grades (`measured`, `argued`, `asserted`, or custom manifest grades).
3. `baseline_reproduced`: baseline metric(s) declared in the brief or manifest appear to exact printed precision.
4. `git_preregistration_order`: verifies via `git log --diff-filter=A --follow --format=%H:%ct` and `git merge-base --is-ancestor` that every registration/hypothesis file was finalized strictly before its output artifacts (`pass` on strict prior commit, `needs_reader` on same-commit introduction, `fail` on post-hoc commit or edit).
5. `paired_deltas_and_intervals`: every table with a delta header (`delta`, `diff`, `difference`, `gap`, `lift`, `change`, `minus`, `Δ`) includes paired underlying columns (`fail` if missing without explicit documentation) and an uncertainty interval or exact-count/no-resample disclosure (`needs_reader` if omitted).
6. `cited_artifacts_exist`: every cited script (`.py`, `.sh`) and log/table artifact exists on disk and (for scripts/text logs) is tracked in Git.
7. `path_containment`: commits touching the experiment wrote nothing outside the declared brief, report, and logs directories.
8. `provenance_sources`: verifies command invocation, git SHA, and valid start/end/report/commit timestamp ordering (`pass` when optional provenance is omitted, `needs_reader` when only one of start/end wall timestamps is recorded, `fail` on impossible clock ordering or missing required provenance).
9. `log_storage_hygiene`: recursively audits `logs_dir` against `forbidden_log_suffixes` (default `.pkl`, `.pickle`, `.joblib`, `.dill`, plus `.json`/`.jsonl` when `forbid_json_logs` is enabled), optional `allowed_log_suffixes`, and `0`-byte artifacts (`needs_reader` when empty).
10. `early_stop_justification`: checks declared `min_budget_hours` / `min_iterations` floors; if recorded usage stops below a floor, requires a closing early-stop section explaining compute invariance and addressing every open question from the brief or manifest.
11. `evidence_mix_balance`: audits graded external sources against internal empirical tables/artifacts, enforcing `mixed_research_mode`, count/share minimums, and `min_measured_grade_share` (`needs_reader` if 100% of external sources are `asserted`).
12. `paired_quantities_in_deltas`: validates table-level and row-level paired baseline/candidate numeric values on every reported delta row (`fail` on unpaired rows unless documented) and flags missing intervals without exact-count/no-resample notes (`needs_reader`).

---

## Latency Benchmarks & Development

### Measured Latency (`benchmarks/bench_epistemic.py`)

Measured on **Python 3.14.3 (`Darwin arm64`)**. Sub-millisecond figures (`0.035 ms` p50 non-governed source edit passthrough; `0.225 ms` p50 Claude Code unqueried absence Stop block with governed-doc disk check; `0.265 ms` p50 Antigravity `256 KB` Stop claims; `0.228 ms` aggregate warm p50, `0.301 ms` p95, `0.313 ms` p99 across `2,000` calls; max workload p50 `0.298 ms`, p99 `0.356 ms`) apply to **warm in-process `epistemic_hooks.decide()`** calls, whereas standalone CLI hook invocations (`python3 ./hooks/epistemic_guard.py`, `121.666 ms` p50, `122.574 ms` p95, `123.581 ms` p99 across `20` cold runs) are dominated by cold Python interpreter process startup rather than guard evaluation:

| Workload | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | LLM Calls |
|---|---:|---:|---:|---:|---:|---:|
| PreToolUse: provenance verified (`256 KB` transcript, strict) | 334 | 0.298 | 0.313 | 0.356 | 3,326 | 0 |
| PreToolUse: provenance unverified deny (strict) | 334 | 0.230 | 0.239 | 0.254 | 4,332 | 0 |
| PreToolUse: clock future skew + citations check | 333 | 0.136 | 0.146 | 0.161 | 7,313 | 0 |
| PreToolUse: non-governed source edit passthrough | 333 | 0.035 | 0.038 | 0.043 | 28,147 | 0 |
| Stop: Antigravity claims (`256 KB` transcript w/ query) | 333 | 0.265 | 0.278 | 0.296 | 3,751 | 0 |
| Stop: Claude Code unqueried absence claim block | 333 | 0.225 | 0.238 | 0.269 | 4,401 | 0 |
| **Aggregate warm in-process (`decide()`)** | **2,000** | **0.228** | **0.301** | **0.313** | **5,008** | **0** |
| Cold hook subprocess (`python3 ./hooks/epistemic_guard.py`) | 20 | 121.666 | 122.574 | 123.581 | 8 | 0 |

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
├── tests/                # 61 stdlib unittest tests covering provenance, claims, clock, 12-check prereg, adapters & hygiene
└── docs/                 # ARCHITECTURE.md (module topology, hydration, wire contracts & benchmarks)
```

### Development & Verification

```bash
python3 -m compileall -q src hooks benchmarks tests
python3 -m unittest discover -s tests -v
mypy --strict src
ruff check src tests benchmarks hooks
python3 benchmarks/bench_epistemic.py --assert-p50-ms 10.0 --assert-p99-ms 100.0  # cross-OS CI gate (5.0 / 50.0 on local Darwin arm64)
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete module topology, Antigravity `transcript_full.jsonl` hydration design, multi-harness wire contract, and layered configuration precedence.

---

## Related Control-Plane Packages

| Package | Lifecycle Boundary | Deterministic Guarantee (`0` LLM Tokens) |
|---|---|---|
| [`model-router`](https://github.com/lusignan/model-router) | `PreToolUse` / `PostToolUse` | 8-stage subagent role routing, `Builder != Auditor` clean-room AST audit packets, JSONL replay & dual-window 429 failover |
| [`execution-governor`](https://github.com/lusignan/execution-governor) | `PreInvocation` / `PreToolUse` / `Stop` | Cross-repo CPU/RAM lease broker, live RSS process-group watchdog, SHA-256 preflight gate, Dual-ETA clock & shell-hang firewall |
| **[`epistemic-hooks`](https://github.com/lusignan/epistemic-hooks)** | `PreToolUse` / `Stop` / CI | Session numeric-provenance verification, query-first absence guards & 12-check Git-preregistered experiment auditing |
| [`ast-merge-gate`](https://github.com/lusignan/ast-merge-gate) | `PreToolUse` / Merge CLI | Comment/docstring-invariant AST symbol diffing, `<25 ms` 1-hop reverse test index & detached `git worktree` trial-merge receipts |
| [`git-ledger-rotate`](https://github.com/lusignan/git-ledger-rotate) | `PreToolUse` / `pre-commit` | `merge=union` Retained-Anchor archival rotation across unmerged branches & SHA-256 frozen-shard immutability checks |

---

## License

MIT (see [`LICENSE`](LICENSE)).
