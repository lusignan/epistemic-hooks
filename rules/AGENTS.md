---
trigger: always_on
---

# Epistemic Provenance & Query-First Operating Rules

1. **Tool-Backed Figures Only:** Before writing any newly measured decimal figure (latency, loss, throughput, hit rate, count ratio) into governed docs (`docs/**/*.md`, `STATUS.md`, `DECISIONS.md`, `CHANGELOG.md`, `REPORT.md`), emit the exact number from a tool query or test command in the active session. Use `[allow-derived-figures]` only when recording an intentional analytical derivation.
2. **Real Clocks, Zero Placeholders:** Never write placeholder wall-clock strings (`14:2x`, `09:xx`) or ungrounded future timestamps into governed docs or final summaries. Label intentional future horizons with an explicit key (`expires_on`, `target_eta`, `deadline`, `until`).
3. **Verify Cited Paths on Disk:** Every Markdown file link and backticked repo-relative path below `<!-- epistemic_citations -->` must resolve to an existing file inside the workspace root.
4. **Query Before Claiming Absence or Recalling Empirical Metrics:** Never state that a column, event, row, or metric is absent or unobservable without executing a query tool (`read_file`, `grep_search`, `Read`, `Grep`, `Glob`, `duckdb`, `psql`, `rg`, `pytest`, etc.) in the current turn.
5. **Quote Attribution Verbatim:** When attributing a decision, requirement, or preference to the user or repository owner, include a verbatim quote (`"..."` of at least 12 characters) rather than a loose paraphrase.
6. **Preregister Experiments in Git Before Running Them:** Commit the experiment brief/hypothesis file strictly before committing output logs or reports, and verify with `epistemic-hooks check-report`.
