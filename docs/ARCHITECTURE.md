# Epistemic Hooks Architecture

This document specifies the internal architecture of `epistemic-hooks`: its multi-harness wire adapter (**Google Antigravity** and **Claude Code**), JSONL transcript reader with Antigravity `truncated_fields` hydration, deterministic `PreToolUse` and `Stop` verification guards, standalone Git-preregistered report auditor (`check-report`), layered worktree-aware configuration, and measured latency profile.

---

## 1. Module Topology

`epistemic-hooks` ships zero third-party runtime dependencies (pure Python 3.9+ stdlib, `mypy --strict` clean) organized as an acyclic directed graph across eight core modules under `src/epistemic_hooks/`:

| Module | Layer | Responsibility |
|---|---|---|
| `config.py` | Layer 0 | Immutable `EpistemicConfig` and `EnabledGuards`, Python 3.9-safe `glob_to_regex` (`**/` -> `(?:.+/)?`), regex compilation cache, 5-layer JSON merge with git-worktree `.git`-file main-repo inheritance, and non-crashing `config_warnings` diagnostics. |
| `transcript.py` | Layer 1 | Fast binary tail-seek JSONL reader with an 8-entry LRU cache keyed on `(path, mtime_ns, size, full_mtime_ns, full_size, scan_bytes, max_rows)`, Antigravity `truncated_fields` step-index hydration from sibling `transcript_full.jsonl`, Claude Code `tool_result`-aware user turn boundaries, Antigravity background-task boundary filtering, and line-preserving Markdown code-span strippers. |
| `provenance.py` | Layer 2 | Extracts governed-document write intents across Claude Code (`Edit`, `MultiEdit`, `Write`, `Bash`) and Antigravity (`edit_file`, `write_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`, `run_command`, `execute_command`), filters non-empirical numbers (fenced code blocks, ISO dates, semver, git ranges, section headings, pre-existing file figures), and verifies newly added decimal figures against `TranscriptSnapshot.evidence_blobs`. |
| `clock.py` | Layer 2 | Python 3.9-safe regex ISO-8601 parser (`parse_iso_timestamp`), `clock.future_timestamp` skew detector with explicit horizon-key exemptions, `clock.placeholder_timestamp` detector (`14:2x`, `09:xx`), and `citations.missing_path` workspace-contained file link/backtick verifier. |
| `claims.py` | Layer 2 | Four `Stop` / `SubagentStop` claim guards (`claims.unqueried_absence`, `claims.unqueried_recall`, `claims.unquoted_attribution`, `claims.unreachable_without_routes`) separating code-span-stripped prose matching from fenced-stripped citation and quote validation. |
| `prereg.py` | Layer 2 | Standalone `check-report` auditor with Python 3.9+ TOML subset fallback (`load_toml_text`), fenced-code-aware Markdown section and GFM table parsers, and 7 checks (`answer_first`, `evidence_grades`, `baseline_reproduced`, `git_preregistration_order`, `paired_deltas_and_intervals`, `cited_artifacts_exist`, `path_containment`). |
| `adapters.py` | Layer 3 | Constant-time harness detection (`detect_harness`), turn escape-hatch parser (`[bypass-epistemic]`, `[allow-derived-figures]`, `[allow-unqueried]`), unconditional loop-breakers (`continuationActive`, `stop_hook_active`), strict `SubagentStop` `agent_transcript_path` isolation, multi-guard violation merging, and fail-open wire serialization. |
| `cli.py` / `__main__.py` | Layer 4 | Default `stdin` -> `stdout` hook dispatcher (lazy `argparse` import to keep cold hook startup lean), `--explain [--harness] [--event] [--payload-file] [--cwd] [--pretty]`, and `check-report` subcommand. |

The executable hook shim [`hooks/epistemic_guard.py`](../hooks/epistemic_guard.py) prepends `src/` to `sys.path`, re-exports the public API, and invokes `cli.main()`.

---

## 2. Multi-Harness Wire Protocol (`adapters.py`)

`detect_harness(payload, override="auto")` classifies payloads in `O(1)` by top-level keys:

| Event / Outcome | Google Antigravity (`antigravity`) | Claude Code (`claude-code`) |
|---|---|---|
| `PreToolUse` allow silently | `{"decision": "allow"}` | `{}` |
| `PreToolUse` advisory note | `{"decision": "allow", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "Epistemic Hooks [<rule>]: ..."}}` |
| `PreToolUse` deny | `{"decision": "deny", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "Epistemic Hooks [<rule>]: ..."}}` |
| `Stop` / `SubagentStop` pass | `{"decision": "allow"}` | `{}` |
| `Stop` / `SubagentStop` block | `{"decision": "continue", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"decision": "block", "reason": "Epistemic Hooks [<rule>]: ..."}` |
| Loop-breaker flag | `continuationActive == true` -> `{"decision": "allow"}` | `stop_hook_active == true` -> `{}` |
| `PostToolUse` / fail-open | `{}` on `PostToolUse`; `{"decision": "allow"}` on malformed JSON | `{}` |

### Execution Flow

```mermaid
flowchart TD
    In["stdin Hook JSON\n(PreToolUse / Stop / SubagentStop)"] --> Parse{"Valid JSON?"}
    Parse -- "No" --> FO["Fail-Open Allow\n({} or decision:allow)"]
    Parse -- "Yes" --> Loop{"continuationActive or\nstop_hook_active?"}
    Loop -- "True" --> Allow0["Immediate Allow\n(loop_breaker)"]
    Loop -- "False" --> Flag{"[bypass-epistemic]\noutside code spans?"}
    Flag -- "Yes" --> Allow1["Allow\n(turn_flag.bypass_epistemic)"]
    Flag -- "No" --> Ev{"Hook Event"}
    Ev -- "PreToolUse" --> Gov{"Target matches\ngoverned_doc_globs?"}
    Gov -- "No" --> Allow2["Allow Silently"]
    Gov -- "Yes" --> TR1["Read / Hydrate Transcript\n(8-entry LRU cache)"]
    TR1 --> PreChecks["Run clock + citations +\nnumeric provenance"]
    PreChecks --> Wire1["Emit deny / advise / allow"]
    Ev -- "Stop / SubagentStop" --> TR2["Read Transcript\n(SubagentStop: agent_transcript_path only)"]
    TR2 --> StopChecks["Run 4 claims guards +\nplaceholder clock + citations"]
    StopChecks --> Wire2["Emit merged block/continue or allow"]
```

---

## 3. Transcript Normalization & Antigravity Hydration (`transcript.py`)

Agent transcripts differ across harnesses in three critical ways that break naive line scanners:

1. **Evidence isolation:** `TranscriptSnapshot.evidence_blobs` collects **only** tool outputs (`TOOL_RESULT`, `GENERIC`, Claude Code `tool_result` blocks) and tool-call inputs (`PLANNER_RESPONSE.tool_calls`, Claude Code `assistant` `tool_use` inputs). Assistant prose, `thinking` blocks, `USER_INPUT`, `SYSTEM_MESSAGE`, and `CHECKPOINT` rows are strictly excluded so an assistant cannot self-corroborate a hallucinated number by writing it in prose first.
2. **Antigravity `truncated_fields` hydration:** Compact `transcript.jsonl` files truncate large tool outputs and attach a non-empty `truncated_fields` list alongside `step_index`. Whenever any scanned row has truthy `truncated_fields`, `transcript.py` streams sibling `transcript_full.jsonl` to hydrate those exact `step_index` entries so numbers emitted inside large Parquet/SQL tables are never falsely flagged as unverified.
3. **Accurate current-turn boundaries:**
   - In **Claude Code**, tool results arrive as `role == "user"` rows containing `type == "tool_result"` blocks. `transcript.py` never resets `current_turn_tool_calls` or `current_turn_assistant_texts` on pure `tool_result` rows; only genuine human text turns start a new turn.
   - In **Antigravity**, background-task completion notifications (`Task id ... finished with result ...`) arrive as `USER_INPUT` rows. `transcript.py` filters those notifications so prior tool calls in the active turn remain visible to Stop guards.

```mermaid
sequenceDiagram
    participant Hook as epistemic_guard.py
    participant Cache as 8-Entry LRU Cache
    participant Compact as transcript.jsonl
    participant Full as transcript_full.jsonl

    Hook->>Cache: lookup(path, mtime_ns, size, full_mtime_ns, full_size, scan_bytes, max_rows)
    alt Cache Hit
        Cache-->>Hook: cached TranscriptSnapshot
    else Cache Miss
        Hook->>Compact: tail-seek last scan_bytes (<= max_rows)
        Compact-->>Hook: rows (step_index 42 has truncated_fields=["content"])
        Hook->>Full: stream for step_index in {42}
        Full-->>Hook: full TOOL_RESULT row for step 42
        Hook->>Cache: store hydrated TranscriptSnapshot
    end
```

---

## 4. Layered Configuration & Git-Worktree Inheritance (`config.py`)

`load_config(cwd="", workspace_paths=())` merges layers in ascending priority without ever raising on malformed files (surfacing unknown keys, invalid modes, and invalid regexes in `config_warnings`):

1. `EpistemicConfig.default()` (`source="defaults"`).
2. Global `~/.gemini/config/epistemic.json` and `$PLUGIN_DATA/epistemic.json` (skipped when `EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG=1`).
3. **Git-worktree main-repo inheritance:** Walks upward to `.git`. If `.git` is a pointer file (`gitdir: ...`), resolves `<gitdir>/commondir` (or `gitdir.parent.parent` when under `worktrees/`) to `<main_repo>` and loads `<main_repo>/.agents/epistemic.json` before `<worktree>/.agents/epistemic.json`.
4. Ancestor `<dir>/.agents/epistemic.json` from repository root down to `cwd`.
5. `EPISTEMIC_HOOKS_CONFIG_PATH` environment variable (highest priority; missing or invalid file records a warning in `config_warnings`).

---

## 5. Git-Preregistered Report Auditor (`prereg.py`)

`epistemic-hooks check-report` parses Markdown headings and GFM tables with a fence-aware scanner (so `#` comments and `|` pipes inside fenced code blocks never distort structure) and executes 7 independent checks:

- `git_preregistration_order` queries `git log --diff-filter=A --follow --format=%H:%ct` for registration files (`registration*`, `hypothes*`, `prereg*`) and output artifacts, then verifies strict topological precedence via `git merge-base --is-ancestor`:
  - Registration commit strict ancestor of output commit -> `PASS`.
  - Output commit strict ancestor of registration commit (post-hoc registration) -> `FAIL`.
  - Exact same first commit SHA -> `NEEDS_REVIEW`.
- `path_containment` inspects `git diff-tree --no-commit-id --name-only -r --root <sha>` across every commit touching experiment files to verify zero writes leaked outside declared brief, report, logs, or manifest-approved directories.
- On Python 3.9 and 3.10 where stdlib `tomllib` is absent, `load_toml_text()` seamlessly falls back to `parse_toml_subset()`.

---

## 6. Measured Latency Profile (`benchmarks/bench_epistemic.py`)

Measured on **Python 3.14.3 (`Darwin arm64`)**. Sub-millisecond latencies (`0.034 ms` p50 non-governed source edit passthrough; `0.215 ms` p50 Claude Code unqueried absence Stop block with governed-doc disk check; `0.222 ms` p50 Antigravity `256 KB` Stop claims; `0.217 ms` aggregate warm p50, `0.288 ms` p95, `0.315 ms` p99 across `2,000` calls; max workload p50 `0.283 ms`, p99 `0.347 ms`) apply to **warm in-process `epistemic_hooks.decide()`** calls, whereas standalone CLI hook latency (`114.282 ms` p50, `115.122 ms` p95, `115.708 ms` p99 across `20` cold runs) is dominated by cold Python interpreter process startup rather than guard evaluation:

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
