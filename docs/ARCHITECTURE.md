# Epistemic hooks architecture

This document specifies the internal architecture of `epistemic-hooks` (`v0.3.2`, `20,871` canonical `src/epistemic_hooks/` LOC across `15` `.py` modules, `122` stdlib unit tests): its multi-harness wire adapter (**Claude Code**, **Google Antigravity**, and **Gemini CLI**), JSONL transcript reader with Antigravity `truncated_fields` hydration, entity- and metric-scoped numeric value lineage verifier (`ScopedValueLineage`), deterministic `PreToolUse` / `BeforeTool` holdout data vault lock, `PostToolUse` / `AfterTool` `git reset`-proof monotonic trial counter with executed-entrypoint matching, exit-code exclusion, `brief_hashes` delta deduplication, and `audit-trials` / `compact-trials` diagnostics, `Stop` claim guards, standalone Git-preregistered report auditor (`check-report` with `--pre-commit` and `file://` URI decoding), single-repo scientific preregistration and fit-gate loop (`scientific_loop`), deduplicated primary-source falsification harvester (`harvester` with PDF title verification and `abstract_verified` exports), layered worktree-aware JSON/TOML configuration, and measured latency profile.

---

## 1. Module topology

`epistemic-hooks` ships zero third-party runtime dependencies (pure Python 3.9+ stdlib, `mypy --strict` clean) organized as an acyclic directed graph under `src/epistemic_hooks/`:

| Module | Layer | Responsibility |
|---|---|---|
| `config.py` | Layer 0 | Immutable `EpistemicConfig`, `EnabledGuards` (including `holdout_vault`), and `ReportConfig` / `CheckReportConfig` (with `vault_globs`, `vault_unlock_receipt`, `eval_command_patterns`, `trial_ledger_path`, and 19 `check_report` knobs), Python 3.9+ `load_toml_text` / `parse_toml_subset`, `posixpath.normpath`-backed `canonicalize_posix_path` / `matches_path_globs` / `matches_governed_doc`, regex compilation cache, 5-layer JSON/TOML merge (`pyproject.toml`, `.agents/epistemic.json`, `.agents/epistemic.toml`) with git-worktree `.git`-file main-repo inheritance, and non-crashing `config_warnings` diagnostics. |
| `transcript.py` | Layer 1 | Fast binary tail-seek JSONL reader with an 8-entry LRU cache keyed on `(path, mtime_ns, size, full_mtime_ns, full_size, scan_bytes, max_rows)`, unreadable-transcript state (`unreadable`, `read_error`), current-turn `write_targets` extraction, Claude Code `tool_result`-aware user turn boundaries, Google Antigravity `truncated_fields` step-index hydration from sibling `transcript_full.jsonl` and background-task boundary filtering, and line-preserving code-span and thinking-block strippers (`strip_thinking_blocks`). |
| `_lineage_slots.py` / `value_lineage.py` | Layer 2 | Entity- and metric-scoped `Decimal` value lineage verifier (`ScopedValueLineage`, `FigureVerdict`, `LineageReport`) extracting typed evidence slots (`SlotRecord`) from tool stdout while rejecting untrusted producers and cross-entity or cross-metric mismatches across exact, rounded, unit-scaled, complement, and pairwise-derived figures. |
| `provenance.py` | Layer 2 | Extracts governed-document write intents (normalizing namespaced tool names and honoring `exclude_doc_globs`) across Claude Code (`Edit`, `MultiEdit`, `Write`, `Bash`), Google Antigravity (`edit_file`, `write_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`, `run_command`, `execute_command`), and Gemini CLI (`replace`, `write_file`, `run_shell_command`), including `Append=True`, multi-occurrence replacements, and hardened shell writers (`>`, `>|`, `>>`, `tee`, `sed -i`, `perl -i`, `python -c`, `cp`/`mv`). Filters non-empirical numbers and verifies newly added figures against `TranscriptSnapshot.evidence_blobs` via `ScopedValueLineage`. |
| `clock.py` | Layer 2 | Python 3.9-safe regex ISO-8601 parser (`parse_iso_timestamp`), `clock.future_timestamp` skew detector with explicit horizon-key exemptions, `clock.placeholder_timestamp` detector (`HH:xx` blurred wall-clock strings), shared `decode_file_uri()` helper (URL percent-decoding, localhost/drive handling, and `#fragment`/`?query`/`:line[:col]` stripping), and `citations.missing_path` verifier with inline-backtick/thinking sentinel masking, `ignored_uri_schemes` filtering, strict workspace containment for governed docs, and optional existing external `file://` URI resolution on `Stop` prose. |
| `claims.py` | Layer 2 | Four `Stop` / `SubagentStop` claim guards (`claims.unqueried_absence`, `claims.unqueried_recall`, `claims.unquoted_attribution`, `claims.unreachable_without_routes`) excluding thinking blocks, fenced code, inline backticks (including quote spoof protection), and governed-doc shell writes from query evidence. |
| `prereg.py` | Layer 2 | Standalone `check-report` auditor with `git reset`-proof monotonic trial ledger (`read_trial_count`, `read_trial_records`, `append_trial_record`), pure-Python `(path, mtime_ns, size)` cached brief hashing (`clear_brief_hash_cache`, `compute_brief_manifest_sha256`, `experiments/**` prioritized up to 512 briefs), `brief_hashes` delta/unchanged encoding with transparent read reconstruction (`reconstruct_trial_brief_hashes`), redacted `cmd_preview`, read-only ledger diagnostics (`audit_trial_ledger`, `format_trial_audit`), lossless in-place compaction (`compact_trial_ledger`, `format_trial_compact`), `compute_deflated_z_hurdle(k_trials, alpha)` using `statistics.NormalDist().inv_cdf`, fenced-code-aware Markdown section and GFM table parsers, `file://` URI decoding in `cited_artifacts_exist`, `--pre-commit` mode, expanded compound null-`z` and below-hurdle diagnostic `z` handling, triaged `pass` / `fail` / `needs_reader` verdicts with `--strict-reader`, 12 core checks, and 3 opt-in checks (`deflated_trial_hurdle`, `source_independence`, `temporal_cutoff`). |
| `adapters.py` | Layer 3 | Constant-time harness detection (`detect_harness` prioritizing `gemini-cli` `BeforeTool`/`AfterTool`/`BeforeToolSelection` before generic `tool_name`), turn escape-hatch parser (`[bypass-epistemic]`, `[allow-derived-figures]`, `[allow-unqueried]`, `[allow-vault-read]`), `PreToolUse`/`BeforeTool` holdout data vault lock with `posixpath.normpath` canonicalization, shell tokenization, out-of-band vault HMAC key management (`_load_or_create_vault_key`, `vault.key_access_denied`), atomic JSON persistence (`_atomic_write_json`), single-use vault receipt consumption (`write_vault_unlock_receipt`), `PostToolUse`/`AfterTool` monotonic trial recording with cross-harness failure exclusion (`_extract_post_tool_failed`), shell-wrapper unwrapping (`_strip_shell_wrappers`), heredoc stripping (`_extract_and_strip_heredocs`), executed-entrypoint and AST inline-Python filtering (`_has_executed_eval_entrypoint`), per-segment dry-run and fast-fail exclusion (`_is_dry_run_eval_command`), unconditional loop-breakers, strict `SubagentStop` isolation, `strict_transcript` enforcement, `stop_scan_mode` disk scanning, and fail-open wire serialization. |
| `_state_store.py` | Layer 3 | Internal authenticated JSON state helper shared by `scientific_loop.py` and `harvester.py`. Reuses `adapters._load_or_create_vault_key` and `adapters._atomic_write_json` with POSIX `fcntl.flock` exclusive locking, symlink refusal, `0o700` directory and `0o600` file permissions, and `epistemic-hooks.state.v1` `hmac_sha256` envelopes. |
| `scientific_loop.py` | Layer 3 | Single-repo epistemic case preregistration (`open_case`), settled `< 30.0 s` probe validation and exact-contract null-memory cosine (`>= 0.85`) deferral (`lock_case_spec`), single-use `spec_sha256` fit gating (`gate_registered_fit`), unified outcome recording appending directly to the workspace `prereg.append_trial_record` ledger (`finish_trial`), and session+scope deduplicated `project_focus`. |
| `harvester.py` | Layer 3 | Deduplicated primary-source falsification harvester (`reserve`, `release`, `record`, `annotate`, `close_wave`, `batch`, `verify_title_match`, `export`) enforcing canonical URL and passage deduplication, TTL-bounded worker reservations, 4,000-character header sliding-window PDF title verification, `abstract_verified` paywalled DOI/PMID numerical-abstract summaries, mandatory contrary-search wave gating, and adaptive wave halting when `new_primary == 0`. |
| `cli.py` / `__main__.py` | Layer 4 | Default `stdin` -> `stdout` hook dispatcher (lazy `argparse` import avoids CLI parse overhead during hook invocations), `--explain [--harness claude-code|antigravity|gemini-cli] [--event] [--payload-file] [--cwd] [--pretty]`, `check-report [--pre-commit] [--strict-reader] [--json]`, `record-trial`, `audit-trials [--json]`, `compact-trials [--json]`, the single-use vault receipt subcommand, `loop (open|lock-spec|gate-fit|finish)`, `harvest (reserve|release|record|annotate|close-wave|batch|check-title|export)`, and `focus`. |

The executable hook shim [`hooks/epistemic_guard.py`](../hooks/epistemic_guard.py) prepends `src/` to `sys.path`, re-exports the public API, and invokes `cli.main()`.

---

## 2. Multi-harness wire protocol (`adapters.py`)

`detect_harness(payload, override="auto")` classifies payloads in `O(1)` by event name (`BeforeTool`, `AfterTool`, `BeforeToolSelection` -> `gemini-cli` checked before generic `tool_name`) and top-level keys:

| Event / Outcome | Claude Code (`claude-code`) | Google Antigravity (`antigravity`) | Gemini CLI (`gemini-cli`) |
|---|---|---|---|
| `PreToolUse` / `BeforeTool` allow without note | `{}` | `{"decision": "allow"}` | `{}` |
| `PreToolUse` / `BeforeTool` advisory note | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": "Epistemic Hooks [<rule>]: ..."}}` | `{"decision": "allow", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"decision": "allow", "reason": "Epistemic Hooks [<rule>]: ..."}` |
| `PreToolUse` / `BeforeTool` deny | `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "Epistemic Hooks [<rule>]: ..."}}` | `{"decision": "deny", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"decision": "deny", "reason": "Epistemic Hooks [<rule>]: ..."}` |
| `Stop` / `SubagentStop` pass | `{}` | `{"decision": "allow"}` | `{}` |
| `Stop` / `SubagentStop` block | `{"decision": "block", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"decision": "continue", "reason": "Epistemic Hooks [<rule>]: ..."}` | `{"decision": "deny", "reason": "Epistemic Hooks [<rule>]: ..."}` |
| Loop-breaker flag | `stop_hook_active == true` -> `{}` | `continuationActive == true` -> `{"decision": "allow"}` | n/a |
| `PostToolUse` / `AfterTool` / fail-open | `{}` | `{}` on `PostToolUse` and `{"decision": "allow"}` on malformed JSON | `{}` |

### Execution flow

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

## 3. Transcript normalization and Antigravity hydration (`transcript.py`)

Agent transcripts differ across harnesses in three critical ways that break naive line scanners:

1. **Evidence isolation:** `TranscriptSnapshot.evidence_blobs` collects tool outputs (`TOOL_RESULT`, `GENERIC`, Claude Code `tool_result` blocks) and tool-call inputs (`PLANNER_RESPONSE.tool_calls`, Claude Code `assistant` `tool_use` inputs). Assistant prose, `thinking` blocks, `USER_INPUT`, `SYSTEM_MESSAGE`, and `CHECKPOINT` rows are strictly excluded so an assistant cannot self-corroborate a hallucinated number by writing it in prose first.
2. **Antigravity `truncated_fields` hydration:** Compact `transcript.jsonl` files truncate large tool outputs and attach a non-empty `truncated_fields` list alongside `step_index`. Whenever any scanned row has truthy `truncated_fields`, `transcript.py` streams sibling `transcript_full.jsonl` to hydrate those exact `step_index` entries so numbers emitted inside large Parquet/SQL tables are never falsely flagged as unverified.
3. **Accurate current-turn boundaries:**
   - In **Claude Code**, tool results arrive as `role == "user"` rows containing `type == "tool_result"` blocks. `transcript.py` never resets `current_turn_tool_calls` or `current_turn_assistant_texts` on pure `tool_result` rows, while genuine human text turns start a new turn.
   - In **Google Antigravity**, background-task completion notifications (`Task id ... finished with result ...`) arrive as `USER_INPUT` rows. `transcript.py` filters those notifications so prior tool calls in the active turn remain visible to Stop guards.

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

## 4. Layered configuration and git-worktree inheritance (`config.py`)

`load_config(cwd="", workspace_paths=())` merges layers in ascending priority without raising on malformed files (recording unknown keys, invalid modes, and invalid regexes in `config_warnings`):

1. `EpistemicConfig.default()` (`source="defaults"`).
2. Global `~/.gemini/config/epistemic.{json,toml}` and `$PLUGIN_DATA/epistemic.{json,toml}` (skipped when `EPISTEMIC_HOOKS_DISABLE_GLOBAL_CONFIG=1`).
3. **Git-worktree main-repo inheritance:** Walks upward to `.git`. If `.git` is a pointer file (`gitdir: ...`), resolves `<gitdir>/commondir` (or `gitdir.parent.parent` when under `worktrees/`) to `<main_repo>` and loads `<main_repo>/pyproject.toml` (`[tool.epistemic-hooks]`), `<main_repo>/.agents/epistemic.json`, and `<main_repo>/.agents/epistemic.toml` before the worktree layers.
4. Ancestor `pyproject.toml`, `.agents/epistemic.json`, and `.agents/epistemic.toml` from repository root down to `cwd`.
5. `EPISTEMIC_HOOKS_CONFIG_PATH` environment variable (supports `.json` and `.toml`, highest priority, missing or invalid file records a warning in `config_warnings`).

---

## 5. Holdout data vault lock, monotonic trial counter, and `check-report` (`adapters.py`, `prereg.py`)

- **Holdout Data Vault (`vault.holdout_access_denied`):** On `PreToolUse` / `BeforeTool`, whenever `conf.guards.holdout_vault` is enabled and `conf.vault_globs` is non-empty, target paths from read/search/edit tools and tokenized arguments from shell tools (`Bash`, `run_command`, `execute_command`, `run_shell_command`) are canonicalized with `posixpath.normpath` (blocking dot-segment escapes such as `docs/../vault/data.parquet`) and matched against `vault_globs`. Access is denied unless `[allow-vault-read]` is active or an unconsumed HMAC-authenticated vault receipt exists at `<cwd>/<conf.vault_unlock_receipt>`. Single-use receipts (`"single_use": true`) are atomically marked `"consumed": true` via temp-file and `os.replace` upon allowing the first access. Direct access to the out-of-band HMAC key (`resolve_vault_key_path()`) is blocked under `vault.key_access_denied`.
- **`git reset`-Proof Monotonic Trial Counter (`K`):** On `PostToolUse` / `AfterTool`, successful shell commands (`_extract_post_tool_failed()` across Claude Code, Google Antigravity, and Gemini CLI) that execute an evaluation entrypoint matching `conf.eval_command_patterns` atomically append `{"trial_index": k, "timestamp_utc": ..., "cmd_sha256": ..., "cmd_preview": ...}` to `<cwd>/<conf.trial_ledger_path>` (default `.agents/state/epistemic_trials.jsonl`, outside `git reset` scope), locked with `fcntl.flock` on POSIX. `_has_executed_eval_entrypoint()` unwraps shell wrappers (`_strip_shell_wrappers`), strips heredoc bodies (`_extract_and_strip_heredocs`), parses inline Python via AST (`_inline_python_executes_eval`), and combines with `_is_dry_run_eval_command()` so read-only inspection commands, failed runs, and dry-run, help, or fast-fail flags (`--dry-run`, `--stage dry-run`, `--stage=dry-run`, `--list`, `--help`, `-h`, `--version`, `--check`, `--explain`, `--*fast-fail*`) skip auto-append while compound commands running a real evaluation stage still record. Brief snapshots use cached pure-Python SHA-256 hashing (`clear_brief_hash_cache`, `experiments/**` prioritized up to 512 briefs, zero `git` subprocesses) and `brief_hashes` delta deduplication (`brief_hashes_unchanged`, `brief_hashes_delta`, `brief_manifest_sha256`) materialized transparently by `read_trial_records()` and `check-report`. Manual trials can be appended via `epistemic-hooks record-trial`, ledgers can be inspected via `epistemic-hooks audit-trials` or losslessly deduplicated via `epistemic-hooks compact-trials`, and finished scientific-loop trials automatically append via `scientific_loop.finish_trial`.
- **Standalone Report Auditor (`prereg.py`):** `epistemic-hooks check-report` executes 12 core triaged checks plus 3 opt-in checks returning `pass`, `fail`, or `needs_reader` (with `--strict-reader` promoting `needs_reader` to exit `1` and `--pre-commit` validating pre-committed registration briefs while output artifacts await commit):
  - `deflated_trial_hurdle`: when `require_deflated_hurdle` is True or `trial_count > 0`, resolves `K = max(trial_count, ledger_trial_count)`, computes `compute_deflated_z_hurdle(K, hurdle_alpha)` via `statistics.NormalDist().inv_cdf`, and verifies cumulative `K` disclosure plus either `z >= hurdle` or an explicit null or compound null-`z` verdict (such as `"did not clear ... hurdle"`, `"below ... deflated z-hurdle"`, or `"retained baseline"`). When a primary null verdict is stated, disclosed companion diagnostic `z`-statistics explicitly marked below the multi-trial z-threshold do not trip `reported_z > ledger_max_z`.
  - `cited_artifacts_exist`: normalizes Markdown links and backticked artifact paths, reusing `clock.decode_file_uri()` to decode `file://` URIs resolving inside `repo_root` into repo-relative paths. Under `--pre-commit`, untracked output artifacts are allowed only when `git_preregistration_order` passes.
  - `source_independence`: when `min_distinct_sources > 0`, verifies external URLs/URIs in the report span at least `min_distinct_sources` distinct canonical host/domain origins.
  - `temporal_cutoff`: when `temporal_cutoff_utc` is non-empty, verifies zero ISO-8601 timestamps in the report or evidence logs exceed `temporal_cutoff_utc`.
  - `git_preregistration_order` queries `git log --diff-filter=A --follow --format=%H:%ct` and latest commit metadata for registration files (`registration*`, `hypothes*`, `prereg*`) and output artifacts, verifying strict topological precedence via `git merge-base --is-ancestor`:
    - Registration first and latest commits strict ancestors of output commit -> `pass` (or under `--pre-commit`, every registration file committed cleanly in `HEAD` with zero working-tree diffs while outputs await commit -> `pass`).
    - Same first and latest commit SHA -> `needs_reader`.
    - Post-hoc registration commit or post-hoc edit after output commit (including edits after a same-commit introduction) -> `fail`.
  - `provenance_sources`, `log_storage_hygiene`, `early_stop_justification`, `evidence_mix_balance`, and `paired_quantities_in_deltas` audit run commands/SHAs/timestamp monotonicity, log suffix and non-empty storage hygiene, closing stop rationales against declared compute floors and open questions, external/internal evidence mix balances, and row-level paired baseline/candidate quantities in delta tables.
  - `path_containment` inspects `git diff-tree --no-commit-id --name-only -r --root <sha>` across every commit touching experiment files to verify zero writes leaked outside declared brief, report, logs, or manifest-approved directories.
  - On Python 3.9 and 3.10 where stdlib `tomllib` is absent, `load_toml_text()` falls back to `parse_toml_subset()`.

---

## 6. Scoped value lineage, scientific loop, and harvester (`value_lineage.py`, `scientific_loop.py`, `harvester.py`)

- **Entity- and Metric-Scoped Value Lineage (`value_lineage.py`, `_lineage_slots.py`):** `ScopedValueLineage` parses session tool stdout into typed `SlotRecord` entries carrying exact `Decimal` values, precision bounds (`lo`, `hi`), metric family, key name, entity families, and producer trust. When `provenance.py` evaluates a governed-document edit, `ScopedValueLineage.verify_report()` checks each reported figure against scoped evidence slots across exact matches, precision-bounded rounding, percentage/milli unit scaling, complements (`1 - x`, `100 - x`), and pairwise differences/ratios, while blocking figures copied from untrusted producers or swapped across incompatible entities or metrics.
- **Single-Repo Scientific Preregistration Loop (`scientific_loop.py`, `_state_store.py`):** Persists workspace case state in an HMAC-authenticated JSON store (`EPISTEMIC_LOOP_DIR`, reusing `adapters._load_or_create_vault_key`, `adapters._atomic_write_json`, and `fcntl.flock` without copying multi-family dyad commit/reveal protocols):
  - `open_case(...)` preregisters an immutable evaluation contract (`eval_contract_digest`), fit command hash (`fit_cmd_sha256`), optional sub-30-second probes, and residual direction vector.
  - `lock_case_spec(...)` validates settled `< 30.0 s` probe metadata (`MAX_PROBE_SECONDS`), checks exact-contract `null_memory` cosine similarity (setting `deferred=True` whenever cosine `>= 0.85` unless `allow_deferred=True`), and creates a single-use `spec_sha256` fit-gate token.
  - `gate_registered_fit(...)` verifies the locked spec token and normalized `fit_cmd` hash, consuming the token atomically so a preregistered fit command executes at most once per locked spec.
  - `finish_trial(...)` scores `adopted` versus `retained` outcomes (recording retained directions into `null_memory`) and calls `prereg.append_trial_record(...)` against `load_config(cwd=str(workspace)).trial_ledger_path` so finished loop runs increment the canonical monotonic trial count `K` consumed by `compute_deflated_z_hurdle(K, alpha)`.
  - `project_focus(...)` emits session+scope deduplicated JSON projections combining active cases, `< 30.0 s` probes, comparable nulls, ranked candidate directions, and `harvester` priors.
- **Primary-Source Falsification Harvester (`harvester.py`):** Shares `_state_store.py` (`EPISTEMIC_HARVEST_DIR`) to coordinate multi-worker evidence collection with canonical URL and passage-hash deduplication, TTL-expiring reservations (`reserve`, `release`), structured claim and annotation records (`record`, `annotate`), `verify_title_match()` / `harvest check-title` PDF header mismatch blocking (`4,000`-character header window, NFKC/NFKD normalized-token Jaccard and overlap similarity), `abstract_verified` paywalled DOI/PMID numerical-abstract provenance and read-only `export()` summaries (`abstract_verified_claims` with `extracted_numbers` and `caveat="paywalled_abstract_only"`), mandatory contrary-search gating and `new_primary == 0` wave halting (`close_wave`), and single-lock atomic `batch` execution.

---

## 7. Measured latency profile (`benchmarks/bench_epistemic.py`)

Measured live on **Python 3.14.3 (`Darwin arm64`)** for `epistemic-hooks v0.3.2` (`20,871` canonical `src/epistemic_hooks/` LOC across `15` modules, `122` unit tests, `0` LLM tokens). Sub-millisecond latency (**`0.627 ms` combined warm p50**, `1.217 ms` p95, `1.250 ms` p99 across `2,000` calls, `1,657 ops/s`) applies to **warm in-process `epistemic_hooks.decide()`** calls across all six hook workloads, whereas standalone CLI hook latency (**`134.536 ms` p50**, `144.930 ms` p95, `146.136 ms` p99 across `20` cold runs, `8 ops/s`) is dominated by cold Python interpreter process startup rather than guard evaluation:

| Execution Mode | Iterations | Median (p50, ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | LLM Calls |
|---|---:|---:|---:|---:|---:|---:|
| **Combined warm in-process (`decide()`) across 6 hook workloads** | **2,000** | **0.627** | **1.217** | **1.250** | **1,657** | **0** |
| Cold hook subprocess (`python3 ./hooks/epistemic_guard.py`) | 20 | 134.536 | 144.930 | 146.136 | 8 | 0 |

Complementing `bench_epistemic.py`, `benchmarks/bench_v030_mechanisms.py` measures `ScopedValueLineage` at `0.045 ms` verify p50 (`0.134 ms` p99, `19,210 ops/s`) and `0.658 ms` index build p50 (`15/15` legitimate allowed with `0.0%` false positives, `15/15` adverse caught with `0.0%` false accepts), the 4-step HMAC scientific loop at `6.186 ms` p50 (`9.306 ms` p99, `162 cycles/s`), and harvester URL and passage deduplication at `0.776 ms` p50 (`17/17`, `0.0%` false duplicates) plus contrary-search batch gating at `0.868 ms` p50. The paired violation corpus (`benchmarks/bench_violation_corpus.py`) achieves `100.0%` violation recall (`36/36`) and `0.0%` compliant false-positive rate (`0/36`) at `0.544 ms` hook `decide()` p50 (`0.672 ms` combined p50).
