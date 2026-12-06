# Epistemic Hooks Architecture

This document specifies the internal architecture of `epistemic-hooks` (`v0.2.0`): its multi-harness wire adapter (**Google Antigravity**, **Claude Code**, and **Gemini CLI**), JSONL transcript reader with Antigravity `truncated_fields` hydration, deterministic `PreToolUse` / `BeforeTool` holdout data vault lock, `PostToolUse` / `AfterTool` `git reset`-proof monotonic trial counter, `Stop` claim guards, standalone Git-preregistered report auditor (`check-report`), layered worktree-aware JSON/TOML configuration, and measured latency profile.

---

## 1. Module Topology

`epistemic-hooks` ships zero third-party runtime dependencies (pure Python 3.9+ stdlib, `mypy --strict` clean) organized as an acyclic directed graph across eight core modules under `src/epistemic_hooks/`:

| Module | Layer | Responsibility |
|---|---|---|
| `config.py` | Layer 0 | Immutable `EpistemicConfig`, `EnabledGuards` (including `holdout_vault`), and `ReportConfig` / `CheckReportConfig` (with `vault_globs`, `vault_unlock_receipt`, `eval_command_patterns`, `trial_ledger_path`, and 19 `check_report` knobs), Python 3.9+ `load_toml_text` / `parse_toml_subset`, `posixpath.normpath`-backed `canonicalize_posix_path` / `matches_path_globs` / `matches_governed_doc`, regex compilation cache, 5-layer JSON/TOML merge (`pyproject.toml`, `.agents/epistemic.json`, `.agents/epistemic.toml`) with git-worktree `.git`-file main-repo inheritance, and non-crashing `config_warnings` diagnostics. |
| `transcript.py` | Layer 1 | Fast binary tail-seek JSONL reader with an 8-entry LRU cache keyed on `(path, mtime_ns, size, full_mtime_ns, full_size, scan_bytes, max_rows)`, unreadable-transcript state (`unreadable`, `read_error`), current-turn `write_targets` extraction, Antigravity `truncated_fields` step-index hydration from sibling `transcript_full.jsonl`, Claude Code `tool_result`-aware user turn boundaries, Antigravity background-task boundary filtering, and line-preserving code-span and thinking-block strippers (`strip_thinking_blocks`). |
| `provenance.py` | Layer 2 | Extracts governed-document write intents (normalizing namespaced tool names and honoring `exclude_doc_globs`) across Claude Code (`Edit`, `MultiEdit`, `Write`, `Bash`), Antigravity (`edit_file`, `write_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`, `run_command`, `execute_command`), and Gemini CLI (`replace`, `write_file`, `run_shell_command`), including `Append=True`, multi-occurrence replacements, and hardened shell writers (`>`, `>|`, `>>`, `tee`, `sed -i`, `perl -i`, `python -c`, `cp`/`mv`); filters non-empirical numbers (thinking blocks, code fences, inline backticks, ISO dates, semver, git ranges, section headings, pre-existing file figures), and verifies newly added decimal figures against `TranscriptSnapshot.evidence_blobs`. |
| `clock.py` | Layer 2 | Python 3.9-safe regex ISO-8601 parser (`parse_iso_timestamp`), `clock.future_timestamp` skew detector with explicit horizon-key exemptions, `clock.placeholder_timestamp` detector (`HH:xx` blurred wall-clock strings), and `citations.missing_path` verifier with inline-backtick/thinking sentinel masking, `ignored_uri_schemes` filtering, strict workspace containment for governed docs, and optional existing external `file://` URI resolution on `Stop` prose. |
| `claims.py` | Layer 2 | Four `Stop` / `SubagentStop` claim guards (`claims.unqueried_absence`, `claims.unqueried_recall`, `claims.unquoted_attribution`, `claims.unreachable_without_routes`) excluding thinking blocks, fenced code, inline backticks (including quote spoof protection), and governed-doc shell writes from query evidence. |
| `prereg.py` | Layer 2 | Standalone `check-report` auditor with `git reset`-proof monotonic trial ledger (`read_trial_count`, `append_trial_record`), `compute_deflated_z_hurdle(k_trials, alpha)` using `statistics.NormalDist().inv_cdf`, fenced-code-aware Markdown section and GFM table parsers, triaged `pass` / `fail` / `needs_reader` verdicts with `--strict-reader`, 12 core checks, and 3 opt-in v0.2.0 checks (`deflated_trial_hurdle`, `source_independence`, `temporal_cutoff`). |
| `adapters.py` | Layer 3 | Constant-time harness detection (`detect_harness` prioritizing `gemini-cli` `BeforeTool`/`AfterTool`/`BeforeToolSelection` before generic `tool_name`), turn escape-hatch parser (`[bypass-epistemic]`, `[allow-derived-figures]`, `[allow-unqueried]`, `[allow-vault-read]`), `PreToolUse`/`BeforeTool` holdout data vault lock with `posixpath.normpath` canonicalization, shell tokenization, and atomic single-use unlock receipt consumption (`write_vault_unlock_receipt`), `PostToolUse`/`AfterTool` monotonic trial recording, unconditional loop-breakers, strict `SubagentStop` isolation, `strict_transcript` enforcement, `stop_scan_mode` disk scanning, and fail-open wire serialization. |
| `cli.py` / `__main__.py` | Layer 4 | Default `stdin` -> `stdout` hook dispatcher (lazy `argparse` import to keep cold hook startup lean), `--explain [--harness antigravity|claude-code|gemini-cli] [--event] [--payload-file] [--cwd] [--pretty]`, `check-report [--strict-reader] [--json]`, `record-trial [--cwd] [--label] [--metric] [--status keep|discard]`, and `unlock-vault [--cwd] --reason ... [--single-use]`. |

The executable hook shim [`hooks/epistemic_guard.py`](../hooks/epistemic_guard.py) prepends `src/` to `sys.path`, re-exports the public API, and invokes `cli.main()`.

---

## 2. Multi-Harness Wire Protocol (`adapters.py`)

`detect_harness(payload, override="auto")` classifies payloads in `O(1)` by event name (`BeforeTool`, `AfterTool`, `BeforeToolSelection` -> `gemini-cli` checked before generic `tool_name`) and top-level keys:

| Event / Outcome | Google Antigravity (`antigravity`) | Claude Code (`claude-code`) | Gemini CLI (`gemini-cli`) |
|---|---|---|---|
| `PreToolUse` / `BeforeTool` allow silently | `{"decision": "allow"}` | `{}` | `{}` |
| `PreToolUse` / `BeforeTool` advisory note | `{"decision": "allow", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "Epistemic Hooks [<rule>]: ..."}}` | `{"decision": "allow", "reason": "Epistemic Hooks [<rule>]: ..."}` |
| `PreToolUse` / `BeforeTool` deny | `{"decision": "deny", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "Epistemic Hooks [<rule>]: ..."}}` | `{"decision": "deny", "reason": "Epistemic Hooks [<rule>]: ..."}` |
| `Stop` / `SubagentStop` pass | `{"decision": "allow"}` | `{}` | `{}` |
| `Stop` / `SubagentStop` block | `{"decision": "continue", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"decision": "block", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"decision": "deny", "reason": "Epistemic Hooks [<rule>]: ..."}` |
| Loop-breaker flag | `continuationActive == true` -> `{"decision": "allow"}` | `stop_hook_active == true` -> `{}` | n/a |
| `PostToolUse` / `AfterTool` / fail-open | `{}` on `PostToolUse`; `{"decision": "allow"}` on malformed JSON | `{}` | `{}` |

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
2. Global `~/.gemini/config/epistemic.{json,toml}` and `$PLUGIN_DATA/epistemic.{json,toml}` (skipped when `EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG=1`).
3. **Git-worktree main-repo inheritance:** Walks upward to `.git`. If `.git` is a pointer file (`gitdir: ...`), resolves `<gitdir>/commondir` (or `gitdir.parent.parent` when under `worktrees/`) to `<main_repo>` and loads `<main_repo>/pyproject.toml` (`[tool.epistemic-hooks]`), `<main_repo>/.agents/epistemic.json`, and `<main_repo>/.agents/epistemic.toml` before the worktree layers.
4. Ancestor `pyproject.toml`, `.agents/epistemic.json`, and `.agents/epistemic.toml` from repository root down to `cwd`.
5. `EPISTEMIC_HOOKS_CONFIG_PATH` environment variable (supports `.json` and `.toml`; highest priority; missing or invalid file records a warning in `config_warnings`).

---

## 5. Holdout Data Vault Lock, Monotonic Trial Counter & `check-report` (`adapters.py`, `prereg.py`)

- **Holdout Data Vault (`vault.holdout_access_denied`):** On `PreToolUse` / `BeforeTool`, whenever `conf.guards.holdout_vault` is enabled and `conf.vault_globs` is non-empty, target paths from read/search/edit tools and tokenized arguments from shell tools (`Bash`, `run_command`, `execute_command`, `run_shell_command`) are canonicalized with `posixpath.normpath` (blocking dot-segment escapes such as `docs/../vault/data.parquet`) and matched against `vault_globs`. Access is denied unless `[allow-vault-read]` is active or an unconsumed unlock receipt exists at `<cwd>/<conf.vault_unlock_receipt>`. Single-use receipts (`"single_use": true`) are atomically marked `"consumed": true` via temp-file + `os.replace` upon allowing the first access.
- **`git reset`-Proof Monotonic Trial Counter (`K`):** On `PostToolUse` / `AfterTool`, shell commands matching `conf.eval_command_patterns` atomically append `{"trial_index": k, "timestamp_utc": ..., "cmd_sha256": ...}` to `<cwd>/<conf.trial_ledger_path>` (default `.agents/state/epistemic_trials.jsonl`, outside `git reset` scope), locked with `fcntl.flock` on POSIX. Manual trials can be appended via `epistemic-hooks record-trial`.
- **Standalone Report Auditor (`prereg.py`):** `epistemic-hooks check-report` executes 12 core triaged checks plus 3 opt-in v0.2.0 checks returning `pass`, `fail`, or `needs_reader` (with `--strict-reader` promoting `needs_reader` to exit `1`):
  - `deflated_trial_hurdle`: when `require_deflated_hurdle` is True or `trial_count > 0`, resolves `K = max(trial_count, ledger_trial_count)`, computes `compute_deflated_z_hurdle(K, hurdle_alpha)` via `statistics.NormalDist().inv_cdf` and the Euler-Mascheroni normal-maximum expectation, and verifies cumulative `K` disclosure plus either `z >= hurdle` or an explicit null/negative verdict.
  - `source_independence`: when `min_distinct_sources > 0`, verifies external URLs/URIs in the report span at least `min_distinct_sources` distinct canonical host/domain origins.
  - `temporal_cutoff`: when `temporal_cutoff_utc` is non-empty, verifies zero ISO-8601 timestamps in the report or evidence logs exceed `temporal_cutoff_utc`.
  - `git_preregistration_order` queries `git log --diff-filter=A --follow --format=%H:%ct` and latest commit metadata for registration files (`registration*`, `hypothes*`, `prereg*`) and output artifacts, verifying strict topological precedence via `git merge-base --is-ancestor`:
    - Registration first and latest commits strict ancestors of output commit -> `pass`.
    - Exact same first and latest commit SHA -> `needs_reader`.
    - Post-hoc registration commit or post-hoc edit after output commit (including edits after a same-commit introduction) -> `fail`.
  - `provenance_sources`, `log_storage_hygiene`, `early_stop_justification`, `evidence_mix_balance`, and `paired_quantities_in_deltas` audit run commands/SHAs/timestamp monotonicity, log suffix and non-empty storage hygiene, closing early-stop rationales against declared compute floors and open questions, external/internal evidence mix balances, and row-level paired baseline/candidate quantities in delta tables.
  - `path_containment` inspects `git diff-tree --no-commit-id --name-only -r --root <sha>` across every commit touching experiment files to verify zero writes leaked outside declared brief, report, logs, or manifest-approved directories.
  - On Python 3.9 and 3.10 where stdlib `tomllib` is absent, `load_toml_text()` seamlessly falls back to `parse_toml_subset()`.

---

## 6. Measured Latency Profile (`benchmarks/bench_epistemic.py`)

Measured on **Python 3.14.3 (`Darwin arm64`)**. Sub-millisecond latencies (`0.035 ms` p50 non-governed source edit passthrough; `0.225 ms` p50 Claude Code unqueried absence Stop block with governed-doc disk check; `0.265 ms` p50 Antigravity `256 KB` Stop claims; `0.228 ms` aggregate warm p50, `0.301 ms` p95, `0.313 ms` p99 across `2,000` calls; max workload p50 `0.298 ms`, p99 `0.356 ms`) apply to **warm in-process `epistemic_hooks.decide()`** calls, whereas standalone CLI hook latency (`121.666 ms` p50, `122.574 ms` p95, `123.581 ms` p99 across `20` cold runs) is dominated by cold Python interpreter process startup rather than guard evaluation:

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
